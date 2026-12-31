//! Discovery, evaluation, and reporting for installed compatibility components.
//!
//! This module loads declarations from system, local, runtime, application, and
//! bundle sources and evaluates candidate component sets for lifecycle operations.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::str;

use anyver::Version;
use anyver::VersionReq;
use format::parse_component;
use reportify::ErrorExt;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::format::BundleComponents;
use rugix_bundle_core::Scope;
use sidex::types::JsonValue;
use sidex::types::Seq;
use system_runtime_spec::Records;
use system_runtime_spec::types::common::Diagnostic;
use system_runtime_spec::types::common::Severity;
use system_runtime_spec::types::component::CapabilityDeclaration;
use system_runtime_spec::types::component::CapabilitySelectorDeclaration;
use system_runtime_spec::types::component::CompatibilityProblem;
use system_runtime_spec::types::component::ComponentDeclaration;

use crate::apps::manager::AppManager;
use crate::error::CtrlResult;
use crate::schema::config::ComponentSourceConfig;
use crate::schema::config::Config;
use crate::schema::output::CapabilityOutput;
use crate::schema::output::CapabilitySelectorOutput;
use crate::schema::output::ClaimOutput;
use crate::schema::output::ComponentConflictProblemOutput;
use crate::schema::output::ComponentDiagnosticOutput;
use crate::schema::output::ComponentDiagnosticSeverityOutput;
use crate::schema::output::ComponentOutput;
use crate::schema::output::ComponentProblemOutput;
use crate::schema::output::ComponentRefOutput;
use crate::schema::output::ComponentRootOutput;
use crate::schema::output::ComponentSourceKindOutput;
use crate::schema::output::ComponentSourceOutput;
use crate::schema::output::ComponentsCheckOutput;
use crate::schema::output::ComponentsOutput;
use crate::schema::output::DuplicateClaimProblemOutput;
use crate::schema::output::DuplicateComponentProblemOutput;
use crate::schema::output::LoadedComponentOutput;
use crate::schema::output::UnsatisfiedRequirementProblemOutput;

mod format;

const SYNTHETIC_COMPONENT_ROOT: &str = "rugix:synthetic";

/// Source of the components of the system and the device.
///
/// The sources are exclusive. Combining them would show components twice if a system
/// declares them for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComponentSource {
    /// The deprecated directories of Rugix Ctrl and the synthetic component `rugix.host`.
    #[default]
    Rugix,
    /// The directories of the System Runtime Specification.
    SystemRuntime,
}

impl ComponentSource {
    /// Source that the device configuration selects.
    pub fn from_config(config: &Config) -> Self {
        match config
            .compatibility
            .as_ref()
            .and_then(|compatibility| compatibility.source.as_ref())
        {
            None | Some(ComponentSourceConfig::Rugix) => Self::Rugix,
            Some(ComponentSourceConfig::SystemRuntime) => Self::SystemRuntime,
        }
    }

    /// Standard component roots of the source on a system with the given root directory.
    fn roots(self, root: &Path) -> Vec<ComponentLocation> {
        let directory = match self {
            Self::Rugix => "rugix/components",
            Self::SystemRuntime => "system-runtime/components",
        };
        [
            (ComponentSourceKindOutput::System, "usr/lib"),
            (ComponentSourceKindOutput::Local, "etc"),
            (ComponentSourceKindOutput::Runtime, "run"),
        ]
        .into_iter()
        .map(|(kind, prefix)| ComponentLocation::new(kind, root.join(prefix).join(directory)))
        .collect()
    }
}

/// Installed components loaded from all active component roots.
#[derive(Debug, Clone)]
pub struct InstalledComponents {
    roots: Vec<ComponentLocation>,
    /// Locations of components outside `roots`, which directory configurations can add.
    other_locations: Vec<ComponentLocation>,
    /// Component declarations. Each has a path below one of the locations.
    records: Records,
}

impl InstalledComponents {
    /// Load installed components from the given source and from the active apps.
    pub fn load(apps: &AppManager, source: ComponentSource) -> CtrlResult<Self> {
        let root = Path::new("/");
        let mut components = match source {
            ComponentSource::Rugix => Self::load_rugix(root)?,
            // Directory configurations can add the directories of apps for other readers.
            ComponentSource::SystemRuntime => {
                Self::discover(root).without_files_below(apps.apps_dir())
            }
        };
        components.load_active_app_roots(apps)?;
        Ok(components)
    }

    /// Load the components of the deprecated source below a root directory.
    fn load_rugix(root: &Path) -> CtrlResult<Self> {
        let mut components = Self {
            roots: Vec::new(),
            other_locations: Vec::new(),
            records: Records::new(),
        };
        for root in ComponentSource::Rugix.roots(root) {
            components.load_root(root)?;
        }
        components.load_synthetic_components();
        Ok(components)
    }

    /// Discover the components of the System Runtime Specification below a root
    /// directory.
    ///
    /// Files that cannot be used are skipped with a diagnostic, which makes the
    /// components inconsistent. An update that replaces such a file can still be
    /// installed.
    fn discover(root: &Path) -> Self {
        let location = |kind, path: &str| ComponentLocation::new(kind, root.join(path));
        Self {
            roots: ComponentSource::SystemRuntime.roots(root),
            other_locations: vec![
                location(ComponentSourceKindOutput::System, "usr"),
                location(ComponentSourceKindOutput::Runtime, "run"),
                location(ComponentSourceKindOutput::Local, ""),
            ],
            records: Records::discover(root),
        }
    }

    /// Build inventory output for all loaded components.
    pub fn output(&self) -> ComponentsOutput {
        ComponentsOutput::new(self.root_outputs().into(), self.component_outputs().into())
            .with_diagnostics(diagnostic_outputs(
                &self.records.check_compatibility().diagnostics,
            ))
    }

    /// Build inventory output for components with the given component ID.
    pub fn output_for_component(&self, component_id: &str) -> CtrlResult<ComponentsOutput> {
        let components = self
            .component_outputs()
            .into_iter()
            .filter(|component| component.component.id == component_id)
            .collect::<Vec<_>>();
        if components.is_empty() {
            bail!("component {component_id:?} not found");
        }
        Ok(ComponentsOutput::new(
            self.root_outputs().into(),
            components.into(),
        ))
    }

    /// Check the loaded component set for internal consistency.
    pub fn check_output(&self) -> ComponentsCheckOutput {
        let report = self.records.check_compatibility();
        let problems = report
            .problems
            .iter()
            .map(|problem| self.problem_output(problem))
            .collect();
        ComponentsCheckOutput::new(
            self.root_outputs().into(),
            self.component_outputs().into(),
            report.consistent,
            problems,
        )
        .with_diagnostics(diagnostic_outputs(&report.diagnostics))
    }

    /// Check the component inventory that would remain after a bundle is installed.
    pub(crate) fn check_update(
        &self,
        scope: &Scope,
        declared: Option<Vec<(String, ComponentDeclaration)>>,
    ) -> ComponentsCheckOutput {
        let mut candidate = match scope {
            Scope::System => self.without_locations(is_system_location),
            Scope::Incremental => self.without_component_ids(
                declared
                    .iter()
                    .flatten()
                    .map(|(_, component)| component.id.as_str()),
            ),
            Scope::App(app) => self.without_locations(|location| is_app_location(location, app)),
        };
        if let Some(declared) = declared {
            candidate.add_bundle_components(declared);
        }
        candidate.check_output()
    }

    /// Check replacement of one app's installed components.
    pub fn check_app_update(
        &self,
        app: &str,
        bundle_components: Option<&BundleComponents>,
    ) -> CtrlResult<ComponentsCheckOutput> {
        let declared = bundle_components
            .map(bundle_component_declarations)
            .transpose()?;
        Ok(self.check_update(&Scope::App(app.to_owned()), declared))
    }

    /// Check whether removing the active components for an app is consistent.
    pub fn check_app_removal(&self, app: &str) -> ComponentsCheckOutput {
        self.without_locations(|location| is_app_location(location, app))
            .check_output()
    }

    /// Check whether replacing the active components for an app with components
    /// from another generation is consistent.
    pub fn check_app_generation(
        &self,
        app: &str,
        generation: u64,
        component_root: impl Into<PathBuf>,
    ) -> CtrlResult<ComponentsCheckOutput> {
        let mut candidate = self.without_locations(|location| is_app_location(location, app));
        candidate.load_root(ComponentLocation::app(
            app.to_owned(),
            generation,
            component_root,
        ))?;
        Ok(candidate.check_output())
    }

    /// Whether changing the active generation of an app adds problems to the installed
    /// components, where a `generation` of `None` deactivates the app.
    ///
    /// Unlike the consistency checks, this ignores problems that exist already, so that
    /// they never block changes that are unrelated to them.
    pub fn app_change_adds_problems(
        &self,
        app: &str,
        generation: Option<(u64, PathBuf)>,
    ) -> CtrlResult<bool> {
        let mut candidate = self.without_locations(|location| is_app_location(location, app));
        if let Some((generation, component_root)) = generation {
            candidate.load_root(ComponentLocation::app(
                app.to_owned(),
                generation,
                component_root,
            ))?;
        }
        let existing = normalized_problems(&self.records);
        Ok(normalized_problems(&candidate.records)
            .iter()
            .any(|problem| !existing.contains(problem)))
    }

    /// Warnings about component files on a system with the given root directory that are
    /// ignored or in a deprecated directory, where `source` is the source of the
    /// installed components.
    pub fn warnings(&self, source: ComponentSource, root: &Path) -> Vec<ComponentDiagnosticOutput> {
        let loaded = (0..self.records.components().count())
            .map(|position| self.path(position))
            .collect::<HashSet<_>>();
        let is_ignored = |path: &Path| {
            fs::canonicalize(path).map_or(true, |path| !loaded.contains(path.as_path()))
        };
        let mut warnings = Vec::new();
        for directories in [ComponentSource::Rugix, ComponentSource::SystemRuntime] {
            for ComponentLocation { path, .. } in directories.roots(root) {
                let message = match (source, directories) {
                    (ComponentSource::Rugix, ComponentSource::Rugix)
                        if may_contain_files(&path, |_| true) =>
                    {
                        "this component directory is deprecated; declare the components in \
                         the `system-runtime` directories and set `compatibility.source` to \
                         \"system-runtime\""
                    }
                    (ComponentSource::Rugix, ComponentSource::SystemRuntime)
                        if may_contain_files(&path, |_| true) =>
                    {
                        "the components in this directory are ignored because \
                         `compatibility.source` is not \"system-runtime\""
                    }
                    (ComponentSource::SystemRuntime, ComponentSource::Rugix)
                        if may_contain_files(&path, is_ignored) =>
                    {
                        "components in this directory are ignored because \
                         `compatibility.source` is \"system-runtime\""
                    }
                    (ComponentSource::SystemRuntime, ComponentSource::SystemRuntime)
                        if may_contain_files(&path, is_toml_file) =>
                    {
                        "the TOML files in this directory are ignored; components must be \
                         JSON files"
                    }
                    _ => continue,
                };
                warnings.push(
                    ComponentDiagnosticOutput::new(
                        ComponentDiagnosticSeverityOutput::Warning,
                        message.to_owned(),
                    )
                    .with_path(Some(path.to_string_lossy().into_owned().into())),
                );
            }
        }
        warnings
    }

    fn root_outputs(&self) -> Vec<ComponentRootOutput> {
        self.roots
            .iter()
            .map(ComponentLocation::root_output)
            .collect()
    }

    fn component_outputs(&self) -> Vec<LoadedComponentOutput> {
        self.records
            .components()
            .enumerate()
            .map(|(position, component)| {
                LoadedComponentOutput::new(
                    self.source_output(position),
                    component_output(component),
                )
            })
            .collect()
    }

    fn load_root(&mut self, root: ComponentLocation) -> CtrlResult<()> {
        let mut components = Vec::new();
        for path in find_component_files(&root.path)? {
            let component = read_component_file(&path)?;
            components.push((path, component));
        }
        self.add_root(root, components);
        Ok(())
    }

    fn add_bundle_components(&mut self, components: Vec<(String, ComponentDeclaration)>) {
        let root = ComponentLocation::bundle_root();
        let components = components
            .into_iter()
            .map(|(path, component)| (root.path.join(path), component))
            .collect();
        self.add_root(root, components);
    }

    /// Add a root with the components loaded from the given paths below it.
    fn add_root(
        &mut self,
        root: ComponentLocation,
        components: Vec<(PathBuf, ComponentDeclaration)>,
    ) {
        let mut added = Records::new();
        for (path, component) in components {
            added.push_json_with_path::<ComponentDeclaration>(
                to_json(&component),
                Some(path.to_string_lossy().into_owned()),
            );
        }
        self.records = self.records.with_replaced_files(|_| false, &added);
        self.roots.push(root);
    }

    fn load_active_app_roots(&mut self, manager: &AppManager) -> CtrlResult<()> {
        let apps = manager.list_apps().whatever("unable to list apps")?;
        for app in apps {
            let Some(generation) = manager
                .contribution_generation(&app)
                .whatever("unable to read app state")
                .field_display("app", &app)?
            else {
                continue;
            };
            let root_path = manager
                .generation_dir(&app, generation)
                .whatever("invalid app name")?
                .join(".rugix/components");
            self.load_root(ComponentLocation::app(app, generation, root_path))?;
        }
        Ok(())
    }

    fn load_synthetic_components(&mut self) {
        let root = ComponentLocation::synthetic_root();
        let component = synthetic_host_component();
        let path = root.path.join(&component.id);
        self.add_root(root, vec![(path, component)]);
    }

    fn without_locations(&self, remove: impl Fn(&ComponentLocation) -> bool) -> Self {
        Self {
            roots: self
                .roots
                .iter()
                .filter(|root| !remove(root))
                .cloned()
                .collect(),
            other_locations: self.other_locations.clone(),
            records: self
                .records
                .with_replaced_files(|path| remove(&self.source(path)), &Records::new()),
        }
    }

    fn without_files_below(&self, directory: &Path) -> Self {
        let directory = fs::canonicalize(directory).unwrap_or_else(|_| directory.to_owned());
        Self {
            roots: self.roots.clone(),
            other_locations: self.other_locations.clone(),
            records: self
                .records
                .with_replaced_files(|path| path.starts_with(&directory), &Records::new()),
        }
    }

    fn without_component_ids<'a>(&self, component_ids: impl IntoIterator<Item = &'a str>) -> Self {
        let component_ids = component_ids.into_iter().collect::<HashSet<_>>();
        let replaced = self
            .records
            .components()
            .enumerate()
            .filter(|(_, component)| component_ids.contains(component.id.as_str()))
            .map(|(position, _)| self.path(position))
            .collect::<HashSet<_>>();
        Self {
            roots: self.roots.clone(),
            other_locations: self.other_locations.clone(),
            records: self
                .records
                .with_replaced_files(|path| replaced.contains(path), &Records::new()),
        }
    }

    fn problem_output(&self, problem: &CompatibilityProblem) -> ComponentProblemOutput {
        match problem {
            CompatibilityProblem::DuplicateComponent(problem) => {
                ComponentProblemOutput::DuplicateComponent(DuplicateComponentProblemOutput::new(
                    problem.id.clone(),
                    problem
                        .declarations
                        .iter()
                        .map(|position| self.source_output(*position))
                        .collect(),
                ))
            }
            CompatibilityProblem::DuplicateClaim(problem) => {
                ComponentProblemOutput::DuplicateClaim(DuplicateClaimProblemOutput::new(
                    problem.id.clone(),
                    problem
                        .components
                        .iter()
                        .zip(&problem.declarations)
                        .map(|(id, position)| self.component_ref_output(id, *position))
                        .collect(),
                ))
            }
            CompatibilityProblem::UnsatisfiedRequirement(problem) => {
                ComponentProblemOutput::UnsatisfiedRequirement(
                    UnsatisfiedRequirementProblemOutput::new(
                        self.component_ref_output(&problem.component, problem.declaration),
                        selector_output(&problem.selector),
                    ),
                )
            }
            CompatibilityProblem::Conflict(problem) => {
                ComponentProblemOutput::Conflict(ComponentConflictProblemOutput::new(
                    self.component_ref_output(&problem.component, problem.declaration),
                    selector_output(&problem.selector),
                    self.component_ref_output(&problem.provider, problem.provider_declaration),
                    capability_output(&problem.capability),
                ))
            }
        }
    }

    fn component_ref_output(&self, component_id: &str, position: usize) -> ComponentRefOutput {
        ComponentRefOutput::new(component_id.to_owned())
            .with_source(Some(self.source_output(position)))
    }

    fn source_output(&self, position: usize) -> ComponentSourceOutput {
        self.source(self.path(position)).source_output()
    }

    /// Path of the component at a position of the records.
    fn path(&self, position: usize) -> &Path {
        self.records
            .path::<ComponentDeclaration>(position)
            .map(Path::new)
            .expect("components are added with their path")
    }

    /// Location of a file or directory below one of the known locations.
    fn source(&self, path: &Path) -> ComponentLocation {
        self.roots
            .iter()
            .chain(&self.other_locations)
            .find(|root| path.starts_with(&root.path))
            .map(|root| root.file_location(path.to_owned()))
            .expect("components are below a known location")
    }
}

/// Write bundle-declared component metadata to a component root.
pub fn write_bundle_components(
    bundle_components: &BundleComponents,
    root: &Path,
) -> CtrlResult<()> {
    validate_bundle_components(bundle_components)?;
    prepare_component_root_parent(root)?;
    remove_component_root(root)?;
    fs::create_dir_all(root)
        .whatever("unable to create component root")
        .field_debug("path", root)?;

    let mut files = bundle_components.files.iter().collect::<Vec<_>>();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    for file in files {
        let path = root.join(&file.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .whatever("unable to create component file parent directory")
                .field_debug("path", parent)?;
        }
        fs::write(&path, &file.data.raw)
            .whatever("unable to write component file")
            .field_debug("path", &path)?;
    }
    Ok(())
}

/// Validate bundle-declared component metadata.
pub fn validate_bundle_components(bundle_components: &BundleComponents) -> CtrlResult<()> {
    bundle_component_declarations(bundle_components).map(|_| ())
}

/// Parse and validate component files embedded in a bundle.
pub(crate) fn bundle_component_declarations(
    bundle_components: &BundleComponents,
) -> CtrlResult<Vec<(String, ComponentDeclaration)>> {
    let mut paths = HashSet::new();
    let mut files = bundle_components.files.iter().collect::<Vec<_>>();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut components = Vec::new();
    for file in files {
        validate_bundle_component_path(&file.path)?;
        if !paths.insert(file.path.as_str()) {
            bail!("duplicate bundle component file path: {:?}", file.path);
        }
        components.push((file.path.clone(), read_bundle_component_file(file)?));
    }
    Ok(components)
}

#[derive(Debug, Clone)]
struct ComponentLocation {
    kind: ComponentSourceKindOutput,
    path: PathBuf,
    app: Option<String>,
    generation: Option<u64>,
}

impl ComponentLocation {
    fn new(kind: ComponentSourceKindOutput, path: impl Into<PathBuf>) -> Self {
        Self {
            kind,
            path: path.into(),
            app: None,
            generation: None,
        }
    }

    fn app(app: String, generation: u64, path: impl Into<PathBuf>) -> Self {
        Self {
            kind: ComponentSourceKindOutput::App,
            path: path.into(),
            app: Some(app),
            generation: Some(generation),
        }
    }

    fn bundle_root() -> Self {
        Self {
            kind: ComponentSourceKindOutput::Bundle,
            path: PathBuf::from("components"),
            app: None,
            generation: None,
        }
    }

    fn synthetic_root() -> Self {
        Self {
            kind: ComponentSourceKindOutput::Synthetic,
            path: PathBuf::from(SYNTHETIC_COMPONENT_ROOT),
            app: None,
            generation: None,
        }
    }

    fn file_location(&self, path: PathBuf) -> Self {
        Self {
            kind: self.kind.clone(),
            path,
            app: self.app.clone(),
            generation: self.generation,
        }
    }

    fn root_output(&self) -> ComponentRootOutput {
        ComponentRootOutput::new(self.kind.clone(), self.path.to_string_lossy().into_owned())
            .with_app(self.app.clone().map(Into::into))
            .with_generation(self.generation)
    }

    fn source_output(&self) -> ComponentSourceOutput {
        ComponentSourceOutput::new(self.kind.clone(), self.path.to_string_lossy().into_owned())
            .with_app(self.app.clone().map(Into::into))
            .with_generation(self.generation)
    }
}

/// Compatibility problems of components, independent of the order in which they were
/// loaded.
fn normalized_problems(records: &Records) -> Vec<CompatibilityProblem> {
    let mut problems = records.check_compatibility().problems;
    for problem in &mut problems {
        match problem {
            CompatibilityProblem::DuplicateComponent(problem) => problem.declarations.clear(),
            CompatibilityProblem::DuplicateClaim(problem) => {
                problem.components.sort();
                problem.declarations.clear();
            }
            CompatibilityProblem::UnsatisfiedRequirement(problem) => problem.declaration = 0,
            CompatibilityProblem::Conflict(problem) => {
                problem.declaration = 0;
                problem.provider_declaration = 0;
            }
        }
    }
    problems
}

fn is_system_location(location: &ComponentLocation) -> bool {
    matches!(&location.kind, ComponentSourceKindOutput::System)
}

fn is_app_location(location: &ComponentLocation, app: &str) -> bool {
    matches!(&location.kind, ComponentSourceKindOutput::App) && location.app.as_deref() == Some(app)
}

fn synthetic_host_component() -> ComponentDeclaration {
    ComponentDeclaration::new("rugix.host").with_provides(Some(vec![
        CapabilityDeclaration::new("host.arch").with_value(Some(std::env::consts::ARCH.into())),
        rugix_ctrl_capability(rugix_version::RUGIX_GIT_VERSION),
    ]))
}

fn rugix_ctrl_capability(version: &str) -> CapabilityDeclaration {
    let capability = CapabilityDeclaration::new("rugix.ctrl");
    let normalized = version.strip_prefix('v').unwrap_or(version);
    for candidate in [version, normalized] {
        if Version::parse(candidate).is_ok() {
            return capability.with_version(Some(candidate.into()));
        }
    }
    capability.with_value(Some(version.into()))
}

fn prepare_component_root_parent(root: &Path) -> CtrlResult<()> {
    let Some(parent) = root.parent() else {
        return Ok(());
    };

    let metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .whatever("unable to create component root parent")
                .field_debug("path", parent)?;
            return Ok(());
        }
        Err(error) => {
            return Err(error
                .whatever("unable to inspect component root parent")
                .field_debug("path", parent));
        }
    };

    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        return Ok(());
    }

    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        fs::remove_file(parent)
    } else {
        fs::remove_dir_all(parent)
    }
    .whatever("unable to remove existing component root parent")
    .field_debug("path", parent)?;

    fs::create_dir_all(parent)
        .whatever("unable to create component root parent")
        .field_debug("path", parent)
}

fn remove_component_root(root: &Path) -> CtrlResult<()> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error
                .whatever("unable to inspect component root")
                .field_debug("path", root));
        }
    };
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(root)
    } else {
        fs::remove_file(root)
    }
    .whatever("unable to remove existing component root")
    .field_debug("path", root)
}

/// Convert a component to its public inventory representation.
pub(crate) fn component_output(component: &ComponentDeclaration) -> ComponentOutput {
    let selectors = |selectors: &Option<Vec<CapabilitySelectorDeclaration>>| {
        selectors.iter().flatten().map(selector_output).collect()
    };
    ComponentOutput::new(
        component.id.clone(),
        component
            .provides
            .iter()
            .flatten()
            .map(capability_output)
            .collect(),
        component
            .claims
            .iter()
            .flatten()
            .map(|claim| ClaimOutput::new(claim.id.clone()))
            .collect(),
        selectors(&component.requires),
        selectors(&component.conflicts),
    )
    .with_version(component.version.clone().map(Into::into))
}

fn capability_output(capability: &CapabilityDeclaration) -> CapabilityOutput {
    CapabilityOutput::new(capability.id.clone())
        .with_version(capability.version.clone().map(Into::into))
        .with_value(capability.value.clone().map(Into::into))
}

fn selector_output(selector: &CapabilitySelectorDeclaration) -> CapabilitySelectorOutput {
    // Consumers of the output know requirements in their normalized form.
    let version = selector.version.as_ref().map(|version| {
        VersionReq::parse(version).map_or_else(|_| version.clone(), |version| version.to_string())
    });
    CapabilitySelectorOutput::new(selector.id.clone())
        .with_version(version.map(Into::into))
        .with_value(selector.value.clone().map(Into::into))
}

/// Convert diagnostics to their public representation, if there are any.
fn diagnostic_outputs(diagnostics: &[Diagnostic]) -> Option<Seq<ComponentDiagnosticOutput>> {
    let outputs = diagnostics
        .iter()
        .map(|diagnostic| {
            let severity = match diagnostic.severity {
                Severity::Error => ComponentDiagnosticSeverityOutput::Error,
                Severity::Warning => ComponentDiagnosticSeverityOutput::Warning,
            };
            ComponentDiagnosticOutput::new(severity, diagnostic.message.clone())
                .with_path(diagnostic.path.clone().map(Into::into))
        })
        .collect::<Vec<_>>();
    (!outputs.is_empty()).then(|| outputs.into())
}

/// Whether a component directory contains files that match, or cannot be read.
fn may_contain_files(directory: &Path, matches: impl Fn(&Path) -> bool) -> bool {
    find_component_files(directory).map_or(true, |files| files.iter().any(|file| matches(file)))
}

fn to_json(component: &ComponentDeclaration) -> JsonValue {
    sidex::formats::json::to_value(component).expect("component declarations are valid JSON")
}

fn find_component_files(root: &Path) -> CtrlResult<Vec<PathBuf>> {
    let mut component_files = Vec::new();
    collect_component_files(root, &mut component_files)?;
    component_files.sort();
    Ok(component_files)
}

fn collect_component_files(root: &Path, component_files: &mut Vec<PathBuf>) -> CtrlResult<()> {
    let metadata = match fs::metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error
                .whatever("unable to inspect component root")
                .field_debug("path", root));
        }
    };
    if !metadata.is_dir() {
        return Err(whatever!("component root is not a directory").field_debug("path", root));
    }

    let entries = fs::read_dir(root)
        .whatever("unable to read component directory")
        .field_debug("path", root)?;
    for entry in entries {
        let entry = entry
            .whatever("unable to read component directory entry")
            .field_debug("path", root)?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .whatever("unable to inspect component directory entry")
            .field_debug("path", &path)?;
        if file_type.is_dir() {
            collect_component_files(&path, component_files)?;
        } else if is_component_file(&path) && is_regular_file(&path)? {
            component_files.push(path);
        }
    }

    Ok(())
}

fn read_component_file(path: &Path) -> CtrlResult<ComponentDeclaration> {
    let content = fs::read_to_string(path)
        .whatever("unable to read component file")
        .field_debug("path", path)?;
    parse_component(path, &content)
}

fn read_bundle_component_file(
    file: &rugix_bundle::format::BundleComponentFile,
) -> CtrlResult<ComponentDeclaration> {
    validate_bundle_component_path(&file.path)?;
    let content = str::from_utf8(&file.data.raw)
        .whatever("bundle component file is not UTF-8")
        .field_debug("path", &file.path)?;
    parse_component(Path::new(&file.path), content).field_debug("path", &file.path)
}

fn validate_bundle_component_path(path: &str) -> CtrlResult<()> {
    // A validated path has one spelling, so that distinct paths name distinct files.
    if rugix_fs::path::ValidatedRelativePath::new(path).is_err() {
        bail!("invalid bundle component path: {path:?}");
    }
    let path = Path::new(path);
    if !is_component_file(path) {
        bail!("unsupported bundle component file extension: {path:?}");
    }
    Ok(())
}

fn is_component_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("toml") || extension.eq_ignore_ascii_case("json")
        })
}

fn is_toml_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("toml"))
}

fn is_regular_file(path: &Path) -> CtrlResult<bool> {
    fs::metadata(path)
        .map(|metadata| metadata.is_file())
        .whatever("unable to inspect component file")
        .field_debug("path", path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rugix_bundle::format::BundleComponentFile;
    use system_runtime_spec::types::component::ClaimDeclaration;

    /// Discovery traverses subdirectories and returns component declarations in path
    /// order.
    #[test]
    fn loads_components_recursively_in_path_order() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join("components");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(
            root.join("z.toml"),
            r#"
id = "component.z"
version = "1.0.0"
"#,
        )
        .unwrap();
        fs::write(
            root.join("nested/a.toml"),
            r#"
id = "component.a"
"#,
        )
        .unwrap();

        let mut components = installed([]);
        components
            .load_root(ComponentLocation::new(
                ComponentSourceKindOutput::Local,
                root,
            ))
            .unwrap();

        let ids = components
            .records
            .components()
            .map(|component| component.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, ["component.a", "component.z"]);
    }

    /// Loading a component file carries its declared resource claims into the installed
    /// set.
    #[test]
    fn loads_component_claims_from_metadata() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join("components");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("app.toml"),
            r#"
id = "app.web"

[[claims]]
id = "network.tcp.8080"
"#,
        )
        .unwrap();

        let mut components = installed([]);
        components
            .load_root(ComponentLocation::new(
                ComponentSourceKindOutput::Local,
                root,
            ))
            .unwrap();

        let component = components.records.components().next().unwrap();
        assert_eq!(component.claims.as_ref().unwrap()[0].id, "network.tcp.8080");
    }

    /// A duplicate component diagnostic reports both declaration sources.
    #[test]
    fn reports_duplicate_component_sources() {
        let source_a = ComponentLocation {
            kind: ComponentSourceKindOutput::Local,
            path: PathBuf::from("/etc/rugix/components/a.toml"),
            app: None,
            generation: None,
        };
        let source_b = ComponentLocation {
            kind: ComponentSourceKindOutput::Runtime,
            path: PathBuf::from("/run/rugix/components/b.toml"),
            app: None,
            generation: None,
        };
        let components = installed([
            (source_a, ComponentDeclaration::new("component.duplicate")),
            (source_b, ComponentDeclaration::new("component.duplicate")),
        ]);

        let output = components.check_output();
        assert!(!output.consistent);
        assert_eq!(output.problems.len(), 1);
        let ComponentProblemOutput::DuplicateComponent(problem) = &output.problems[0] else {
            panic!("expected duplicate component problem");
        };
        assert_eq!(problem.id, "component.duplicate");
        assert_eq!(problem.sources.len(), 2);
    }

    /// A conflict diagnostic identifies both components and their sources.
    #[test]
    fn reports_conflict_participants_as_component_refs() {
        let provider_source = ComponentLocation {
            kind: ComponentSourceKindOutput::Local,
            path: PathBuf::from("/etc/rugix/components/provider.toml"),
            app: None,
            generation: None,
        };
        let consumer_source = ComponentLocation {
            kind: ComponentSourceKindOutput::Runtime,
            path: PathBuf::from("/run/rugix/components/consumer.toml"),
            app: None,
            generation: None,
        };
        let components = installed([
            (
                provider_source,
                ComponentDeclaration::new("component.provider")
                    .with_provides(Some(vec![CapabilityDeclaration::new("service.modbus")])),
            ),
            (
                consumer_source,
                ComponentDeclaration::new("component.consumer").with_conflicts(Some(vec![
                    CapabilitySelectorDeclaration::new("service.modbus"),
                ])),
            ),
        ]);

        let output = components.check_output();
        assert!(!output.consistent);
        assert_eq!(output.problems.len(), 1);
        let ComponentProblemOutput::Conflict(problem) = &output.problems[0] else {
            panic!("expected conflict problem");
        };
        assert_eq!(problem.component.id, "component.consumer");
        assert_eq!(
            problem
                .component
                .source
                .as_ref()
                .map(|source| source.path.as_str()),
            Some("/run/rugix/components/consumer.toml")
        );
        assert_eq!(problem.provider.id, "component.provider");
        assert_eq!(
            problem
                .provider
                .source
                .as_ref()
                .map(|source| source.path.as_str()),
            Some("/etc/rugix/components/provider.toml")
        );
    }

    /// A duplicate resource claim diagnostic identifies the components that own it.
    #[test]
    fn reports_duplicate_claim_participants_as_component_refs() {
        let first_source = ComponentLocation {
            kind: ComponentSourceKindOutput::Local,
            path: PathBuf::from("/etc/rugix/components/first.toml"),
            app: None,
            generation: None,
        };
        let second_source = ComponentLocation {
            kind: ComponentSourceKindOutput::Runtime,
            path: PathBuf::from("/run/rugix/components/second.toml"),
            app: None,
            generation: None,
        };
        let components = installed([
            (
                first_source,
                ComponentDeclaration::new("component.first")
                    .with_claims(Some(vec![ClaimDeclaration::new("network.tcp.8080")])),
            ),
            (
                second_source,
                ComponentDeclaration::new("component.second")
                    .with_claims(Some(vec![ClaimDeclaration::new("network.tcp.8080")])),
            ),
        ]);

        let output = components.check_output();
        assert!(!output.consistent);
        assert_eq!(output.problems.len(), 1);
        let ComponentProblemOutput::DuplicateClaim(problem) = &output.problems[0] else {
            panic!("expected duplicate claim problem");
        };
        assert_eq!(problem.id, "network.tcp.8080");
        assert_eq!(
            problem
                .components
                .iter()
                .map(|component| component.id.as_str())
                .collect::<Vec<_>>(),
            ["component.first", "component.second"]
        );
        assert_eq!(
            problem.components[0]
                .source
                .as_ref()
                .map(|source| source.path.as_str()),
            Some("/etc/rugix/components/first.toml")
        );
        assert_eq!(
            problem.components[1]
                .source
                .as_ref()
                .map(|source| source.path.as_str()),
            Some("/run/rugix/components/second.toml")
        );
    }

    /// A full update candidate replaces system components and keeps other components.
    #[test]
    fn system_update_candidate_replaces_system_components() {
        let components = installed([(
            ComponentLocation {
                kind: ComponentSourceKindOutput::System,
                path: PathBuf::from("/usr/lib/rugix/components/os.toml"),
                app: None,
                generation: None,
            },
            ComponentDeclaration::new("system.os"),
        )]);

        let output = components.check_update(
            &rugix_bundle_core::Scope::System,
            Some(
                super::bundle_component_declarations(&bundle_components([(
                    "os.toml",
                    r#"
id = "system.os"
version = "2.0.0"
"#,
                )]))
                .unwrap(),
            ),
        );

        assert!(output.consistent);
        assert_eq!(output.components.len(), 1);
        assert_eq!(output.components[0].component.id, "system.os");
        assert!(matches!(
            output.components[0].source.kind,
            ComponentSourceKindOutput::Bundle
        ));
    }

    /// An incremental candidate replaces only the IDs declared by the update.
    #[test]
    fn incremental_update_candidate_replaces_declared_component_ids() {
        let components = installed([
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::System,
                    path: PathBuf::from("/usr/lib/rugix/components/runtime.toml"),
                    app: None,
                    generation: None,
                },
                ComponentDeclaration::new("runtime.container"),
            ),
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/foo/generations/1/.rugix/components/app.toml"),
                    app: Some("foo".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.foo"),
            ),
        ]);

        let output = components.check_update(
            &rugix_bundle_core::Scope::Incremental,
            Some(
                super::bundle_component_declarations(&bundle_components([(
                    "runtime.toml",
                    r#"
id = "runtime.container"
version = "2.0.0"
"#,
                )]))
                .unwrap(),
            ),
        );

        assert!(output.consistent);
        assert_eq!(
            output
                .components
                .iter()
                .map(|component| component.component.id.as_str())
                .collect::<Vec<_>>(),
            ["app.foo", "runtime.container"]
        );
        assert!(matches!(
            output.components[1].source.kind,
            ComponentSourceKindOutput::Bundle
        ));
    }

    /// An update replaces the touched app's declarations, including when it drops them
    /// all.
    #[test]
    fn app_update_replaces_only_the_touched_apps_components() {
        let components = installed([
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/foo/generations/1/.rugix/components/app.toml"),
                    app: Some("foo".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.foo"),
            ),
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/bar/generations/1/.rugix/components/app.toml"),
                    app: Some("bar".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.bar"),
            ),
        ]);

        let output = components
            .check_app_update(
                "foo",
                Some(&bundle_components([(
                    "app.toml",
                    r#"
id = "app.foo"
version = "2.0.0"
"#,
                )])),
            )
            .unwrap();

        assert!(output.consistent);
        assert_eq!(
            output
                .components
                .iter()
                .map(|component| component.component.id.as_str())
                .collect::<Vec<_>>(),
            ["app.bar", "app.foo"]
        );
        assert!(matches!(
            output.components[1].source.kind,
            ComponentSourceKindOutput::Bundle
        ));

        let output = components.check_app_update("foo", None).unwrap();

        assert!(output.consistent);
        assert_eq!(output.components.len(), 1);
        assert_eq!(output.components[0].component.id, "app.bar");
    }

    /// An app removal candidate drops the active components of that app.
    #[test]
    fn app_removal_candidate_removes_active_app_components() {
        let components = installed([
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/foo/generations/1/.rugix/components/app.toml"),
                    app: Some("foo".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.foo"),
            ),
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/bar/generations/1/.rugix/components/app.toml"),
                    app: Some("bar".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.bar"),
            ),
        ]);

        let output = components.check_app_removal("foo");

        assert!(output.consistent);
        assert_eq!(output.components.len(), 1);
        assert_eq!(output.components[0].component.id, "app.bar");
    }

    /// An activation candidate substitutes the selected generation's components.
    #[test]
    fn app_generation_candidate_replaces_active_app_components() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join(".rugix/components");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("app.toml"),
            r#"
id = "app.foo"
version = "2.0.0"
"#,
        )
        .unwrap();
        let components = installed([
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/foo/generations/1/.rugix/components/app.toml"),
                    app: Some("foo".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.foo"),
            ),
            (
                ComponentLocation {
                    kind: ComponentSourceKindOutput::App,
                    path: PathBuf::from("/data/apps/bar/generations/1/.rugix/components/app.toml"),
                    app: Some("bar".to_owned()),
                    generation: Some(1),
                },
                ComponentDeclaration::new("app.bar"),
            ),
        ]);

        let output = components.check_app_generation("foo", 2, root).unwrap();

        assert!(output.consistent);
        assert_eq!(
            output
                .components
                .iter()
                .map(|component| component.component.id.as_str())
                .collect::<Vec<_>>(),
            ["app.bar", "app.foo"]
        );
        assert!(matches!(
            output.components[1].source.kind,
            ComponentSourceKindOutput::App
        ));
        assert_eq!(output.components[1].source.generation, Some(2));
    }

    /// The synthetic host component advertises the host facts used in compatibility
    /// checks.
    #[test]
    fn synthetic_host_component_provides_basic_host_facts() {
        let component = synthetic_host_component();
        assert_eq!(component.id, "rugix.host");
        let provides = component.provides.unwrap();
        assert!(provides.iter().any(|capability| {
            capability.id == "host.arch"
                && capability.value.as_deref() == Some(std::env::consts::ARCH)
        }));
        assert!(provides.iter().any(|capability| {
            capability.id == "rugix.ctrl"
                && (capability.version.is_some() || capability.value.is_some())
        }));
    }

    /// The host capability reports release versions and preserves other build
    /// identifiers.
    #[test]
    fn rugix_ctrl_capability_represents_build_version() {
        for (build_version, version, value) in [
            ("1.2.3", Some("1.2.3"), None),
            ("v1.2.3", Some("1.2.3"), None),
            ("unknown", None, Some("unknown")),
        ] {
            let capability = rugix_ctrl_capability(build_version);
            assert_eq!(capability.id, "rugix.ctrl");
            assert_eq!(capability.version.as_deref(), version, "{build_version}");
            assert_eq!(capability.value.as_deref(), value, "{build_version}");
        }
    }

    /// Component diagnostics distinguish synthetic declarations from filesystem sources.
    #[test]
    fn synthetic_components_are_reported_with_synthetic_source() {
        let mut components = installed([]);
        components.load_synthetic_components();

        let output = components.output();
        assert_eq!(output.roots.len(), 1);
        assert!(matches!(
            output.roots[0].kind,
            ComponentSourceKindOutput::Synthetic
        ));
        assert_eq!(output.components.len(), 1);
        assert!(matches!(
            output.components[0].source.kind,
            ComponentSourceKindOutput::Synthetic
        ));
    }

    /// Verifies that declared component files need distinct normalized paths with a known
    /// extension and valid content.
    #[test]
    fn declared_component_files_are_validated() {
        let bundle_component_declarations = |files: &[(&str, &[u8])]| {
            let bundle = BundleComponents::new(
                files
                    .iter()
                    .map(|(path, data)| BundleComponentFile::new(*path, data.to_vec()))
                    .collect(),
            );
            super::bundle_component_declarations(&bundle)
        };
        let component = b"id = \"a\"\n".as_slice();
        for path in [
            "",
            "/a.toml",
            "./a.toml",
            "x/../a.toml",
            "x//a.toml",
            "a\\b.toml",
            "a.yaml",
        ] {
            assert!(
                bundle_component_declarations(&[(path, component)]).is_err(),
                "{path:?}"
            );
        }
        assert!(
            bundle_component_declarations(&[("a.toml", component), ("a.toml", component)]).is_err()
        );
        assert!(bundle_component_declarations(&[("a.toml", b"not toml".as_slice())]).is_err());
        let declared = bundle_component_declarations(&[
            ("z.json", br#"{"id": "z"}"#.as_slice()),
            ("nested/a.toml", component),
        ])
        .unwrap();
        assert_eq!(
            declared
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["nested/a.toml", "z.json"]
        );
    }

    /// Installing bundle component metadata recreates its relative paths in the component
    /// root.
    #[test]
    fn writes_bundle_components_to_component_root() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join(".rugix/components");

        write_bundle_components(
            &bundle_components([("nested/app.toml", "id = \"app.foo\"\n")]),
            &root,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(root.join("nested/app.toml")).unwrap(),
            "id = \"app.foo\"\n"
        );
    }

    /// Writing component metadata refuses two declarations for the same path.
    #[test]
    fn rejects_duplicate_bundle_component_paths_when_writing() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join(".rugix/components");
        let error = write_bundle_components(
            &bundle_components([
                ("app.toml", "id = \"app.foo\"\n"),
                ("app.toml", "id = \"app.bar\"\n"),
            ]),
            &root,
        )
        .unwrap_err();

        assert!(format!("{error:?}").contains("duplicate bundle component"));
    }

    /// An invalid replacement leaves the current component root intact.
    #[test]
    fn failed_bundle_component_validation_does_not_remove_existing_root() {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().join(".rugix/components");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("existing.toml"), "id = \"existing\"\n").unwrap();

        let error = write_bundle_components(
            &bundle_components([("../invalid.toml", "id = \"invalid\"\n")]),
            &root,
        )
        .unwrap_err();

        assert!(format!("{error:?}").contains("invalid bundle component path"));
        assert_eq!(
            fs::read_to_string(root.join("existing.toml")).unwrap(),
            "id = \"existing\"\n"
        );
    }

    /// Writing component metadata replaces a symlink without writing through it.
    #[cfg(unix)]
    #[test]
    fn bundle_component_writer_replaces_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let tempdir = tempfile::tempdir().unwrap();
        let generation_dir = tempdir.path().join("generation");
        let symlink_target = tempdir.path().join("outside");
        fs::create_dir_all(&generation_dir).unwrap();
        fs::create_dir_all(symlink_target.join("components")).unwrap();
        fs::write(
            symlink_target.join("components/outside.toml"),
            "id = \"outside\"\n",
        )
        .unwrap();
        symlink(&symlink_target, generation_dir.join(".rugix")).unwrap();

        let root = generation_dir.join(".rugix/components");
        write_bundle_components(
            &bundle_components([("app.toml", "id = \"app.foo\"\n")]),
            &root,
        )
        .unwrap();

        let rugix_metadata = fs::symlink_metadata(generation_dir.join(".rugix")).unwrap();
        assert!(rugix_metadata.is_dir());
        assert!(!rugix_metadata.file_type().is_symlink());
        assert_eq!(
            fs::read_to_string(root.join("app.toml")).unwrap(),
            "id = \"app.foo\"\n"
        );
        assert_eq!(
            fs::read_to_string(symlink_target.join("components/outside.toml")).unwrap(),
            "id = \"outside\"\n"
        );
    }

    /// The device configuration selects the source, and existing configurations keep
    /// the deprecated one.
    #[test]
    fn configuration_selects_the_component_source() {
        for (config, source) in [
            ("", ComponentSource::Rugix),
            (
                "[compatibility]\nrequire-bundle-components = true",
                ComponentSource::Rugix,
            ),
            (
                "[compatibility]\nsource = \"rugix\"",
                ComponentSource::Rugix,
            ),
            (
                "[compatibility]\nsource = \"system-runtime\"",
                ComponentSource::SystemRuntime,
            ),
        ] {
            let config = toml::from_str::<Config>(config).unwrap();
            assert_eq!(ComponentSource::from_config(&config), source);
        }
    }

    /// Each source reads only its own directories. Only the deprecated source provides
    /// `rugix.host`.
    #[test]
    fn component_sources_are_exclusive() {
        let root = system_root([
            ("usr/lib/rugix/components/old.toml", "id = \"old\""),
            (
                "usr/lib/system-runtime/components/new.json",
                r#"{"id": "new"}"#,
            ),
        ]);

        let ids = |components: InstalledComponents| {
            components
                .component_outputs()
                .into_iter()
                .map(|component| component.component.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(InstalledComponents::load_rugix(root.path()).unwrap()),
            ["old", "rugix.host"]
        );
        assert_eq!(ids(InstalledComponents::discover(root.path())), ["new"]);
    }

    /// Warnings name the directories whose files are deprecated or ignored, and only
    /// those.
    #[test]
    fn warnings_name_deprecated_and_ignored_directories() {
        let root = system_root([
            ("usr/lib/rugix/components/old.toml", "id = \"old\""),
            ("etc/rugix/components/shared.json", r#"{"id": "shared"}"#),
            ("etc/system-runtime/components/new.json", r#"{"id": "new"}"#),
            (
                "etc/system-runtime/directories/rugix.json",
                r#"{"components": ["/etc/rugix/components"]}"#,
            ),
            ("run/system-runtime/components/old.toml", "id = \"old\""),
        ]);
        let paths = |components: InstalledComponents, source| {
            components
                .warnings(source, root.path())
                .into_iter()
                .map(|warning| {
                    Path::new(&*warning.path.unwrap())
                        .strip_prefix(root.path())
                        .unwrap()
                        .to_owned()
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(
            paths(
                InstalledComponents::load_rugix(root.path()).unwrap(),
                ComponentSource::Rugix
            ),
            [
                Path::new("usr/lib/rugix/components"),
                Path::new("etc/rugix/components"),
                Path::new("etc/system-runtime/components"),
                Path::new("run/system-runtime/components"),
            ]
        );
        assert_eq!(
            paths(
                InstalledComponents::discover(root.path()),
                ComponentSource::SystemRuntime
            ),
            [
                Path::new("usr/lib/rugix/components"),
                Path::new("run/system-runtime/components"),
            ]
        );
    }

    /// System updates replace the components of the image. Components of the device and
    /// at runtime remain, and overrides from the device apply to the updated image.
    #[test]
    fn system_updates_replace_discovered_image_components() {
        let root = system_root([
            (
                "usr/lib/system-runtime/components/api.json",
                r#"{"id": "api", "owner": "acme", "provides": [{"id": "api.v1"}]}"#,
            ),
            (
                "usr/lib/system-runtime/directories/vendor.json",
                r#"{"components": ["/usr/share/vendor/components"]}"#,
            ),
            (
                "usr/share/vendor/components/vendor.json",
                r#"{"id": "vendor", "owner": "vendor"}"#,
            ),
            (
                "etc/system-runtime/components/site.json",
                r#"{"id": "site", "owner": "site", "requires": [{"id": "api.v1"}]}"#,
            ),
            (
                "run/system-runtime/components/docker.json",
                r#"{"id": "docker", "owner": "docker"}"#,
            ),
        ]);
        let installed = InstalledComponents::discover(root.path());
        let check = |api: &str| {
            let api = ComponentDeclaration::new("api")
                .with_owner(Some("acme".into()))
                .with_provides(Some(vec![CapabilityDeclaration::new(api)]));
            installed.check_update(&Scope::System, Some(vec![("api.json".into(), api)]))
        };

        assert!(installed.check_output().consistent);
        let update = check("api.v1");
        assert!(update.consistent);
        let mut ids = update
            .components
            .iter()
            .map(|component| component.component.id.as_str())
            .collect::<Vec<_>>();
        ids.sort();
        assert_eq!(ids, ["api", "docker", "site"]);
        assert!(!check("api.v2").consistent);
    }

    /// A file that cannot be used makes the components inconsistent until an update
    /// replaces it.
    #[test]
    fn unusable_discovered_files_make_components_inconsistent() {
        let root = system_root([("usr/lib/system-runtime/components/broken.json", "{")]);
        let installed = InstalledComponents::discover(root.path());

        let check = installed.check_output();
        assert!(!check.consistent);
        let diagnostics = check.diagnostics.unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert!(matches!(
            diagnostics[0].severity,
            ComponentDiagnosticSeverityOutput::Error
        ));
        assert!(
            diagnostics[0]
                .path
                .as_ref()
                .is_some_and(|path| path.ends_with("broken.json"))
        );

        let update = installed.check_update(&Scope::System, None);
        assert!(update.consistent);
        assert!(update.diagnostics.is_none());
    }

    /// Components of an app count once if a directory configuration adds them too.
    #[test]
    fn discovered_app_components_are_not_loaded_twice() {
        let root = system_root([
            (
                "usr/lib/system-runtime/directories/rugix-apps.json",
                r#"{"components": ["/var/lib/rugix/apps/*/generations/1/.rugix/components"]}"#,
            ),
            (
                "var/lib/rugix/apps/web/generations/1/.rugix/components/app.json",
                r#"{"id": "app.web"}"#,
            ),
        ]);
        let apps_dir = root.path().join("var/lib/rugix/apps");
        let discovered = InstalledComponents::discover(root.path());
        assert_eq!(discovered.component_outputs().len(), 1);

        let mut installed = discovered.without_files_below(&apps_dir);
        installed
            .load_root(ComponentLocation::app(
                "web".into(),
                1,
                apps_dir.join("web/generations/1/.rugix/components"),
            ))
            .unwrap();

        let components = installed.component_outputs();
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].source.app.as_deref(), Some("web"));
    }

    /// Create a root directory with the given files.
    fn system_root<const N: usize>(files: [(&str, &str); N]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for (path, content) in files {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        root
    }

    fn installed<const N: usize>(
        components: [(ComponentLocation, ComponentDeclaration); N],
    ) -> InstalledComponents {
        let mut installed = InstalledComponents {
            roots: Vec::new(),
            other_locations: Vec::new(),
            records: Records::new(),
        };
        for (source, component) in components {
            let path = source.path.clone();
            installed.add_root(source, vec![(path, component)]);
        }
        installed
    }

    fn bundle_components<const N: usize>(files: [(&str, &str); N]) -> BundleComponents {
        BundleComponents::new(
            files
                .into_iter()
                .map(|(path, data)| BundleComponentFile::new(path, data.as_bytes().to_vec()))
                .collect(),
        )
    }
}
