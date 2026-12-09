//! Installed components and the candidate sets that updates and app changes produce.

use std::collections::HashSet;

use reportify::bail;
use rugix_component_set::Component;
use rugix_component_set::ComponentId;
use rugix_component_set::ComponentSet;
use rugix_component_set::Problem;

use crate::AdmissionResult;
use crate::format::parse_component;

/// Where a component comes from, as far as updates replace components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin<'a> {
    /// The system, which full system updates replace.
    System,
    /// The active generation of the app with this name.
    App(&'a str),
    /// Any other source, such as local or runtime declarations.
    Other,
}

/// Source of a component, chosen by the caller to report where components come from.
pub trait ComponentSource: Clone {
    /// Origin of components from this source.
    fn origin(&self) -> Origin<'_>;

    /// Source of the component a bundle declares in the file at `path`.
    fn bundle_file(path: &str) -> Self;

    /// Source of all components a bundle declares.
    fn bundle_root() -> Self;
}

/// Sources that are not reported, for callers that only need the decision.
impl ComponentSource for () {
    fn origin(&self) -> Origin<'_> {
        Origin::Other
    }

    fn bundle_file(_path: &str) -> Self {}

    fn bundle_root() -> Self {}
}

/// Component with its source.
#[derive(Debug, Clone)]
pub struct Entry<S> {
    /// Source of the component.
    pub source: S,
    /// The component.
    pub component: Component,
}

/// Set of components with their sources and the roots they were loaded from.
#[derive(Debug, Clone)]
pub struct Inventory<S> {
    /// Roots the components were loaded from.
    pub roots: Vec<S>,
    /// The components.
    pub components: Vec<Entry<S>>,
}

impl<S> Default for Inventory<S> {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            components: Vec::new(),
        }
    }
}

impl<S: ComponentSource> Inventory<S> {
    /// The components as a set, for checking their consistency.
    pub fn component_set(&self) -> ComponentSet {
        ComponentSet::new(
            self.components
                .iter()
                .map(|entry| entry.component.clone())
                .collect(),
        )
    }

    /// Whether the components are consistent.
    pub fn is_consistent(&self) -> bool {
        self.component_set().check().is_consistent()
    }

    /// Add a root with the components loaded from it.
    pub fn with_root(mut self, root: S, components: Vec<Entry<S>>) -> Self {
        self.components.extend(components);
        self.roots.push(root);
        self
    }

    /// Components after a full system update that declares `declared`, which replace the
    /// system's components.
    pub fn system_update(&self, declared: &[(String, Component)]) -> Self {
        self.without(|source| source.origin() == Origin::System)
            .with_declared(declared)
    }

    /// Components after an incremental update that declares `declared`, which replace the
    /// installed components with the same IDs.
    pub fn incremental_update(&self, declared: &[(String, Component)]) -> Self {
        let ids = declared
            .iter()
            .map(|(_, component)| component.id())
            .collect::<Vec<_>>();
        self.without_component_ids(&ids).with_declared(declared)
    }

    /// Components after installing a generation of `app` that declares `declared`, which
    /// replace the app's active components.
    pub fn app_update(&self, app: &str, declared: Option<&[(String, Component)]>) -> Self {
        let candidate = self.app_removal(app);
        match declared {
            Some(declared) => candidate.with_declared(declared),
            None => candidate,
        }
    }

    /// Components after removing or deactivating `app`.
    pub fn app_removal(&self, app: &str) -> Self {
        self.without(|source| source.origin() == Origin::App(app))
    }

    /// Components after activating a generation of `app` whose components were loaded
    /// from `root`.
    pub fn app_generation(&self, app: &str, root: S, components: Vec<Entry<S>>) -> Self {
        self.app_removal(app).with_root(root, components)
    }

    /// Whether changing the active generation of `app` to the one whose components were
    /// loaded from `root`, or deactivating it for `None`, adds problems.
    ///
    /// Problems that exist already are ignored, so that they never block changes that are
    /// unrelated to them.
    pub fn app_change_adds_problems(
        &self,
        app: &str,
        generation: Option<(S, Vec<Entry<S>>)>,
    ) -> bool {
        let candidate = match generation {
            Some((root, components)) => self.app_generation(app, root, components),
            None => self.app_removal(app),
        };
        let existing = normalized_problems(&self.component_set());
        normalized_problems(&candidate.component_set())
            .iter()
            .any(|problem| !existing.contains(problem))
    }

    /// The inventory without the sources for which `remove` holds.
    pub fn without(&self, remove: impl Fn(&S) -> bool) -> Self {
        Self {
            roots: self
                .roots
                .iter()
                .filter(|root| !remove(root))
                .cloned()
                .collect(),
            components: self
                .components
                .iter()
                .filter(|entry| !remove(&entry.source))
                .cloned()
                .collect(),
        }
    }

    fn without_component_ids(&self, ids: &[&ComponentId]) -> Self {
        Self {
            roots: self.roots.clone(),
            components: self
                .components
                .iter()
                .filter(|entry| !ids.contains(&entry.component.id()))
                .cloned()
                .collect(),
        }
    }

    fn with_declared(self, declared: &[(String, Component)]) -> Self {
        let components = declared
            .iter()
            .map(|(path, component)| Entry {
                source: S::bundle_file(path),
                component: component.clone(),
            })
            .collect();
        self.with_root(S::bundle_root(), components)
    }
}

/// Parse the component files a bundle declares, in path order.
///
/// Each file must have a normalized relative path, so that distinct paths name distinct
/// files, and a `.toml` or `.json` extension, which selects its format.
pub fn declared_components(files: &[(&str, &[u8])]) -> AdmissionResult<Vec<(String, Component)>> {
    let mut files = files.to_vec();
    files.sort_by(|left, right| left.0.cmp(right.0));
    let mut paths = HashSet::new();
    let mut components = Vec::new();
    for (path, data) in files {
        validate_declared_path(path)?;
        if !paths.insert(path) {
            bail!("duplicate bundle component file path: {path:?}");
        }
        let Ok(content) = std::str::from_utf8(data) else {
            bail!("bundle component file is not valid UTF-8: {path:?}");
        };
        components.push((
            path.to_owned(),
            parse_component(std::path::Path::new(path), content)?,
        ));
    }
    Ok(components)
}

/// Check that `path` is a normalized relative path of a component file.
///
/// This applies the rules that Rugix Ctrl applies to paths it writes: no empty, `.`, or
/// `..` components, no leading separator, no backslashes, NUL bytes, or drive prefixes.
fn validate_declared_path(path: &str) -> AdmissionResult<()> {
    let valid = !path.is_empty()
        && !path.contains(['\0', '\\'])
        && !(path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic())
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."));
    if !valid {
        bail!("invalid bundle component path: {path:?}");
    }
    let has_extension = std::path::Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("toml") || extension.eq_ignore_ascii_case("json")
        });
    if !has_extension {
        bail!("unsupported bundle component file extension: {path:?}");
    }
    Ok(())
}

/// Problems of a component set, independent of the order in which components were loaded.
fn normalized_problems(component_set: &ComponentSet) -> Vec<Problem> {
    let mut problems = component_set.check().problems().to_vec();
    for problem in &mut problems {
        if let Problem::DuplicateClaim { components, .. } = problem {
            components.sort();
        }
    }
    problems
}
