//! Operations concerning installed applications.

use indexmap::IndexMap;
use reportify::ResultExt;
use reportify::bail;
use rugix_admission::AdmissionPolicy;
use rugix_admission::AppChange;
use rugix_admission::AppChangeAdmitted;
use rugix_admission::AppChangeOverrides;
use rugix_admission::AppChangeRejected;
use rugix_admission::BundlePolicy;
use rugix_admission::BundleVersions;
use rugix_admission::Minimum;
use rugix_admission::MinimumSource;
use rugix_admission::Scope;
use rugix_admission::check_versions;
use rugix_admission::effective_minimum;
use rugix_authorization::AppLifecycle;
use rugix_bundle::manifest::AppExport;
use rugix_bundle::manifest::app_exports::ManifestExport;
use serde::Deserialize;
use serde::Serialize;
use sidex::types::Str;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::EventSink;
use super::NoEvent;
use super::Operation;
use super::local::ExecutionContext;
use crate::apps::logs::LogQuery;
use crate::apps::manager::Activation;
use crate::apps::manager::ActivationLock;
use crate::apps::manager::AppLock;
use crate::apps::manager::AppManager;
use crate::error::CtrlResult;
use crate::schema::apps::AppConfiguration;
use crate::schema::apps::AppState;
use crate::schema::output::AppConfigurationSetOutput;
use crate::schema::output::AppExportOutput;
use crate::schema::output::AppGcAppOutput;
use crate::schema::output::AppHttpExportOutput;
use crate::schema::output::AppInfoOutput;
use crate::schema::output::AppListEntryOutput;
use crate::schema::output::AppLogRecord;
use crate::schema::output::AppMinimumSourceOutput;
use crate::schema::output::AppMinimumVersionOutput;
use crate::schema::output::ComponentsCheckOutput;
use crate::schema::output::GenerationInfoOutput;

/// List installed applications.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ListApps;

impl Operation for ListApps {
    type Input = ();
    type Event = NoEvent;
    type Output = IndexMap<String, AppListEntryOutput>;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        context.with_app_manager(list_apps)
    }
}

/// Query an installed application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryApp {
    pub(crate) name: String,
}

/// Query the effective JSON configuration of an installed application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryAppConfiguration {
    pub(crate) name: String,
}

impl Operation for QueryAppConfiguration {
    type Input = ();
    type Event = NoEvent;
    type Output = Option<AppConfiguration>;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        context.with_app_manager(|manager| {
            let _lock = manager
                .lock_app(&self.name)
                .whatever("unable to lock app")?;
            manager
                .read_configuration(&self.name, &lifecycle)
                .whatever("unable to read app configuration")
        })
    }
}

/// Query the JSON Schema declared by an installed application's active or latest
/// generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryAppConfigurationSchema {
    pub(crate) name: String,
}

impl Operation for QueryAppConfigurationSchema {
    type Input = ();
    type Event = NoEvent;
    type Output = Option<AppConfiguration>;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        context.with_app_manager(|manager| {
            let _lock = manager
                .lock_app(&self.name)
                .whatever("unable to lock app")?;
            manager
                .read_configuration_schema(&self.name)
                .whatever("unable to read app configuration schema")
        })
    }
}

/// Set and apply a new JSON configuration revision for an installed application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetAppConfiguration {
    pub(crate) name: String,
    pub(crate) configuration: AppConfiguration,
}

impl Operation for SetAppConfiguration {
    type Input = ();
    type Event = NoEvent;
    type Output = AppConfigurationSetOutput;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        context.with_app_manager(|manager| {
            let lock = manager
                .lock_app(&self.name)
                .whatever("unable to lock app")?;
            let revision = manager
                .set_configuration(&lock, &self.configuration, &lifecycle)
                .whatever("unable to set app configuration")?;
            Ok(AppConfigurationSetOutput::new(revision))
        })
    }
}

impl Operation for QueryApp {
    type Input = ();
    type Event = NoEvent;
    type Output = AppInfoOutput;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| query_app(manager, policy.bundles(), self.name))
    }
}

/// Read the most recent log records of an application's workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryAppLogs {
    pub(crate) name: String,
    pub(crate) query: LogQuery,
}

/// Records are events rather than the output, so that each takes a frame of its own
/// through the daemon.
impl Operation for QueryAppLogs {
    type Input = ();
    type Event = AppLogRecord;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        let records = context.with_app_manager(|manager| {
            manager
                .read_logs(&self.name, &self.query, &lifecycle)
                .whatever("unable to read app logs")
        })?;
        for record in records {
            events.emit(record);
        }
        Ok(())
    }
}

/// Activate an application generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateApp {
    pub(crate) name: String,
    pub(crate) generation: Option<u64>,
    pub(crate) configuration: Option<AppConfiguration>,
    pub(crate) skip_compatibility_check: bool,
    /// Allow activating a generation below the app's minimum version.
    #[serde(default)]
    pub(crate) allow_downgrade: bool,
}

impl Operation for ActivateApp {
    type Input = ();
    type Event = AppLifecycleEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle =
            authorize_lifecycle(context, self.skip_compatibility_check, self.allow_downgrade)?;
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| {
            activate_app(
                manager,
                &policy,
                self.name,
                self.generation,
                self.configuration.as_ref(),
                &lifecycle,
                events,
            )
        })
    }
}

/// Deactivate an application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeactivateApp {
    pub(crate) name: String,
    pub(crate) skip_compatibility_check: bool,
}

impl Operation for DeactivateApp {
    type Input = ();
    type Event = AppLifecycleEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, self.skip_compatibility_check, false)?;
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| {
            deactivate_app(manager, &policy, &self.name, &lifecycle, events)
        })
    }
}

/// Start an active application's workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartApp {
    pub(crate) name: String,
}

impl Operation for StartApp {
    type Input = ();
    type Event = NoEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        context.with_app_manager(|manager| start_app(manager, &self.name, &lifecycle))
    }
}

/// Stop an active application's workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopApp {
    pub(crate) name: String,
}

impl Operation for StopApp {
    type Input = ();
    type Event = NoEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        context.with_app_manager(|manager| stop_app(manager, &self.name, &lifecycle))
    }
}

/// Roll an application back to its previous generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackApp {
    pub(crate) name: String,
    pub(crate) skip_compatibility_check: bool,
    /// Allow rolling back to a generation below the app's minimum version.
    #[serde(default)]
    pub(crate) allow_downgrade: bool,
}

impl Operation for RollbackApp {
    type Input = ();
    type Event = AppLifecycleEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle =
            authorize_lifecycle(context, self.skip_compatibility_check, self.allow_downgrade)?;
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| {
            rollback_app(manager, &policy, &self.name, &lifecycle, events)
        })
    }
}

/// Remove an application and its generations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveApp {
    pub(crate) name: String,
    pub(crate) skip_compatibility_check: bool,
}

impl Operation for RemoveApp {
    type Input = ();
    type Event = AppLifecycleEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, self.skip_compatibility_check, false)?;
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| {
            remove_app(manager, &policy, &self.name, &lifecycle, events)
        })
    }
}

/// Garbage collect old application generations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GarbageCollectApps {
    pub(crate) name: Option<String>,
    pub(crate) keep: usize,
}

impl Operation for GarbageCollectApps {
    type Input = ();
    type Event = NoEvent;
    type Output = IndexMap<String, AppGcAppOutput>;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let lifecycle = authorize_lifecycle(context, false, false)?;
        let policy = context.admission_policy()?;
        context.with_app_manager(|manager| {
            garbage_collect_apps(manager, &policy, self.name, self.keep, &lifecycle)
        })
    }
}

/// An event emitted while changing application lifecycle state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AppLifecycleEvent {
    /// An activation attempt completed.
    ActivationCompleted {
        app: String,
        generation: u64,
        outcome: String,
    },
    /// A component compatibility check failed.
    CompatibilityCheckFailed {
        /// Component compatibility report.
        report: ComponentsCheckOutput,
    },
}

fn list_apps(manager: &AppManager) -> CtrlResult<IndexMap<String, AppListEntryOutput>> {
    let apps = manager.list_apps().whatever("unable to list apps")?;
    let entries = apps
        .iter()
        .map(|app| {
            let status = resolve_app_status(manager.app_status(app).ok());
            let generation = match manager.current_generation(app) {
                Ok(generation) => generation,
                Err(error) => {
                    tracing::error!(app, error = ?error, "unable to read app state");
                    None
                }
            };
            let metadata = generation.and_then(|generation| {
                manager
                    .generation_dir(app, generation)
                    .ok()
                    .and_then(|generation_dir| AppManager::read_metadata(&generation_dir))
            });
            (
                app.clone(),
                AppListEntryOutput::new(status)
                    .with_generation(generation)
                    .with_orchestrator(read_orchestrator(manager, app, generation).map(Into::into))
                    .with_metadata(metadata.map(Into::into)),
            )
        })
        .collect();
    Ok(entries)
}

fn query_app(
    manager: &AppManager,
    policy: &BundlePolicy,
    app: String,
) -> CtrlResult<AppInfoOutput> {
    let status = resolve_app_status(manager.app_status(&app).ok());
    let generations = manager
        .list_generations(&app)
        .whatever("unable to list generations")?;
    let current = manager
        .current_generation(&app)
        .whatever("unable to read app state")?;
    let lifecycle = manager
        .read_state(&app)
        .whatever("unable to read app state")?;
    let desired_configuration_revision = manager
        .desired_configuration_revision(&app)
        .whatever("unable to read desired app configuration revision")?;
    let floor = manager
        .effective_floor(&app)
        .whatever("unable to read the app's floor")?;
    let scope = Scope::App(app.clone());
    let minimum_version = minimum_output(effective_minimum(policy, floor.as_ref(), &scope));
    let generation_entries = generations
        .iter()
        .map(|generation| {
            let versions = manager.generation_versions(&app, generation.meta.number);
            let refused = match &versions {
                Ok(versions) => check_versions(policy, floor.as_ref(), &scope, versions, None)
                    .err()
                    .map(|rejection| rejection.to_string()),
                Err(error) => Some(format!("{error}")),
            };
            let versions = versions.ok();
            let metadata = manager
                .generation_dir(&app, generation.meta.number)
                .ok()
                .and_then(|generation_dir| AppManager::read_metadata(&generation_dir));
            GenerationInfoOutput::new(
                generation.meta.number,
                generation.complete,
                Some(generation.meta.number) == current,
                generation.meta.staged == Some(true),
            )
            .with_created_at(created_at(&generation.meta).map(Into::into))
            .with_last_activated(generation.meta.last_activated.clone())
            .with_configuration_revision(generation.meta.configuration_revision)
            .with_metadata(metadata.map(Into::into))
            .with_origin(generation.meta.origin.clone())
            .with_version(
                versions
                    .as_ref()
                    .and_then(BundleVersions::version)
                    .map(|version| version.to_string().into()),
            )
            .with_version_floor(
                versions
                    .as_ref()
                    .and_then(BundleVersions::floor)
                    .map(|floor| floor.to_string().into()),
            )
            .with_products(
                versions
                    .as_ref()
                    .filter(|versions| !versions.products().is_empty())
                    .map(|versions| {
                        versions
                            .products()
                            .iter()
                            .map(|product| product.as_str().into())
                            .collect()
                    }),
            )
            .with_refused(refused.map(Into::into))
        })
        .collect();
    let orchestrator = read_orchestrator(manager, &app, current);
    let exports = read_exports(manager, &app, current);
    Ok(
        AppInfoOutput::new(app, status, lifecycle, generation_entries)
            .with_orchestrator(orchestrator.map(Into::into))
            .with_desired_configuration_revision(desired_configuration_revision)
            .with_exports(exports.map(Into::into))
            .with_minimum_version(minimum_version),
    )
}

/// Output of the effective `minimum` of an app.
fn minimum_output(minimum: Option<Minimum>) -> Option<AppMinimumVersionOutput> {
    minimum.map(|minimum| {
        AppMinimumVersionOutput::new(
            Str::from(minimum.version.to_string()),
            match minimum.source {
                MinimumSource::Configured => AppMinimumSourceOutput::Configured,
                MinimumSource::Floor => AppMinimumSourceOutput::Floor,
            },
        )
    })
}

/// Read the exports of an app's active generation for inspection output.
fn read_exports(
    manager: &AppManager,
    app: &str,
    generation: Option<u64>,
) -> Option<Vec<AppExportOutput>> {
    let generation = generation?;
    match manager.read_exports(app, generation) {
        Ok(exports) => Some(exports.into_iter().map(export_output).collect()),
        Err(error) => {
            tracing::error!(app, generation, error = ?error, "unable to read app manifest");
            None
        }
    }
}

/// Convert an export of a manifest into its inspection output with defaults applied.
fn export_output(export: ManifestExport) -> AppExportOutput {
    let extensions = (!export.extensions.is_empty()).then_some(export.extensions);
    match export.export {
        AppExport::Http(http) => {
            let id = Str::from(http.id);
            let title = http.title.unwrap_or_else(|| id.clone());
            let path = http.path.unwrap_or_else(|| "/".into());
            AppExportOutput::Http(
                AppHttpExportOutput::new(id, title, http.port, path).with_extensions(extensions),
            )
        }
    }
}

/// Read the orchestrator of an app's active generation for inspection output.
fn read_orchestrator(manager: &AppManager, app: &str, generation: Option<u64>) -> Option<String> {
    let generation = generation?;
    match manager.read_orchestrator(app, generation) {
        Ok(orchestrator) => Some(orchestrator),
        Err(error) => {
            tracing::error!(app, generation, error = ?error, "unable to read app manifest");
            None
        }
    }
}

/// Report a creation timestamp only when the generation recorded one.
///
/// `AppManager::list_generations` synthesizes metadata with an empty timestamp for a
/// generation whose `generation.json` is missing or unreadable.
fn created_at(generation: &crate::schema::apps::AppGeneration) -> Option<String> {
    Some(generation.created_at.clone())
        .filter(|created_at| !created_at.is_empty())
        .map(Into::into)
}

fn activate_app(
    manager: &AppManager,
    policy: &AdmissionPolicy,
    app: String,
    generation: Option<u64>,
    configuration: Option<&AppConfiguration>,
    lifecycle: &AppLifecycle,
    events: &mut dyn EventSink<AppLifecycleEvent>,
) -> CtrlResult<()> {
    let lock = manager.lock_app(&app).whatever("unable to lock app")?;
    let generation = match generation {
        Some(generation) => generation,
        None => manager
            .last_activated_generation(&app)
            .whatever("unable to find last activated generation")?
            .ok_or_else(|| {
                reportify::whatever!("no previously activated generation found for {app}")
            })?,
    };
    // The check holds until the activation, as no other app changes its components
    // meanwhile.
    let mut activation_lock = manager
        .lock_activation(&lock)
        .whatever("unable to lock app activation")?;
    let admitted = admit_app_change(
        manager,
        &lock,
        &mut activation_lock,
        policy,
        &app,
        AppChange::Activate(generation),
        lifecycle_overrides(lifecycle),
        |report| require_compatible_components(report, events),
    )?;
    let target = manager
        .prepare_configuration(
            &lock,
            generation,
            configuration.map(|configuration| (configuration, lifecycle.configuration_change())),
        )
        .whatever("unable to prepare app configuration")?;
    let activation =
        manager.activate_deployment(&lock, target, admitted, Activation::operator(lifecycle));
    let state = manager
        .read_state(&app)
        .whatever("unable to read activation result")?;
    let outcome = app_activation_outcome(generation, activation.is_ok(), &state);
    if outcome == "activated" {
        info!(app, generation, outcome, "app activation completed");
    } else {
        error!(app, generation, outcome, "app activation did not complete");
    }
    events.emit(AppLifecycleEvent::ActivationCompleted {
        app,
        generation,
        outcome: outcome.to_owned(),
    });
    activation.whatever("unable to activate generation")
}

fn deactivate_app(
    manager: &AppManager,
    policy: &AdmissionPolicy,
    app: &str,
    lifecycle: &AppLifecycle,
    events: &mut dyn EventSink<AppLifecycleEvent>,
) -> CtrlResult<()> {
    let lock = manager.lock_app(app).whatever("unable to lock app")?;
    let mut activation = manager
        .lock_activation(&lock)
        .whatever("unable to lock app activation")?;
    if manager
        .current_generation(app)
        .whatever("unable to read app state")?
        .is_none()
    {
        bail!("app {app} has no active generation");
    }
    let admitted = admit_app_change(
        manager,
        &lock,
        &mut activation,
        policy,
        app,
        AppChange::Deactivate,
        lifecycle_overrides(lifecycle),
        |report| require_compatible_components(report, events),
    )?;
    manager
        .deactivate(&lock, admitted, lifecycle)
        .whatever("unable to deactivate app")
}

fn start_app(manager: &AppManager, app: &str, lifecycle: &AppLifecycle) -> CtrlResult<()> {
    let lock = manager.lock_app(app).whatever("unable to lock app")?;
    manager
        .start_app(&lock, lifecycle)
        .whatever("unable to start app workload")
}

fn stop_app(manager: &AppManager, app: &str, lifecycle: &AppLifecycle) -> CtrlResult<()> {
    let lock = manager.lock_app(app).whatever("unable to lock app")?;
    manager
        .stop_app(&lock, lifecycle)
        .whatever("unable to stop app workload")
}

fn rollback_app(
    manager: &AppManager,
    policy: &AdmissionPolicy,
    app: &str,
    lifecycle: &AppLifecycle,
    events: &mut dyn EventSink<AppLifecycleEvent>,
) -> CtrlResult<()> {
    let lock = manager.lock_app(app).whatever("unable to lock app")?;
    let mut activation = manager
        .lock_activation(&lock)
        .whatever("unable to lock app activation")?;
    let generation = manager
        .rollback_target_generation(app)
        .whatever("unable to determine rollback target generation")?;
    let admitted = admit_app_change(
        manager,
        &lock,
        &mut activation,
        policy,
        app,
        AppChange::Activate(generation),
        lifecycle_overrides(lifecycle),
        |report| require_compatible_components(report, events),
    )?;
    manager
        .rollback(&lock, admitted, lifecycle)
        .whatever("unable to rollback app")
}

fn remove_app(
    manager: &AppManager,
    policy: &AdmissionPolicy,
    app: &str,
    lifecycle: &AppLifecycle,
    events: &mut dyn EventSink<AppLifecycleEvent>,
) -> CtrlResult<()> {
    let lock = manager.lock_app(app).whatever("unable to lock app")?;
    let mut activation = manager
        .lock_activation(&lock)
        .whatever("unable to lock app activation")?;
    let is_active = manager
        .current_generation(app)
        .whatever("unable to read app state")?
        .is_some();
    let admitted = is_active
        .then(|| {
            admit_app_change(
                manager,
                &lock,
                &mut activation,
                policy,
                app,
                AppChange::Deactivate,
                lifecycle_overrides(lifecycle),
                |report| require_compatible_components(report, events),
            )
        })
        .transpose()?;
    manager
        .remove_app(&lock, admitted, lifecycle)
        .whatever("unable to remove app")?;
    // Garbage collection waits for unrelated installations, which must not hold up
    // operations on this app or activations of others.
    drop(activation);
    drop(lock);
    collect_store_garbage(manager);
    Ok(())
}

fn garbage_collect_apps(
    manager: &AppManager,
    policy: &AdmissionPolicy,
    app: Option<String>,
    keep: usize,
    lifecycle: &AppLifecycle,
) -> CtrlResult<IndexMap<String, AppGcAppOutput>> {
    let app_names = match app {
        Some(name) => vec![name],
        None => manager.list_apps().whatever("unable to list apps")?,
    };
    let mut results = IndexMap::new();
    for name in &app_names {
        let lock = manager.lock_app(name).whatever("unable to lock app")?;
        let removed = manager
            .gc(&lock, keep, policy.bundles(), lifecycle)
            .whatever("unable to garbage collect")?;
        results.insert(name.clone(), AppGcAppOutput::new(removed.into()));
    }
    collect_store_garbage(manager);
    Ok(results)
}

/// Free store space of removed generations after app removals succeeded.
///
/// Failures are logged, because they do not undo the removals and the next garbage
/// collection retries.
fn collect_store_garbage(manager: &AppManager) {
    if let Err(error) = manager.collect_store_garbage() {
        warn!("unable to collect store garbage: {error:?}");
    }
}

fn require_compatible_components(
    report: ComponentsCheckOutput,
    events: &mut dyn EventSink<AppLifecycleEvent>,
) -> CtrlResult<()> {
    if report.consistent {
        return Ok(());
    }
    events.emit(AppLifecycleEvent::CompatibilityCheckFailed { report });
    bail!("component compatibility check failed")
}

fn app_activation_outcome(requested: u64, succeeded: bool, state: &AppState) -> &'static str {
    if succeeded {
        return "activated";
    }
    match state {
        AppState::Active(active) if active.generation != requested => "rolled-back",
        AppState::Error(error) if error.from.is_some() => "rollback-failed",
        _ => "failed",
    }
}

fn resolve_app_status(
    status: Option<crate::apps::orchestrators::AppStatus>,
) -> crate::apps::orchestrators::AppStatus {
    status.unwrap_or(crate::apps::orchestrators::AppStatus::Unknown)
}

/// Admit `change` of `app` under `policy` while `lock`, the app's lock, and
/// `activation` are held, with the checks that `overrides` does not skip.
///
/// The installed components are loaded only if the compatibility check runs. An
/// activation always loads the generation's components and versions and the app's floor.
/// `report` renders the inconsistent components after a rejected change and fails.
#[expect(clippy::too_many_arguments, reason = "each input decides admission")]
pub(crate) fn admit_app_change<'guard>(
    manager: &AppManager,
    lock: &'guard AppLock,
    activation: &'guard mut ActivationLock,
    policy: &AdmissionPolicy,
    app: &str,
    change: AppChange,
    overrides: AppChangeOverrides<'_>,
    report: impl FnOnce(ComponentsCheckOutput) -> CtrlResult<()>,
) -> CtrlResult<AppChangeAdmitted<'guard, ActivationLock>> {
    let generation = match change {
        AppChange::Activate(generation) => Some(crate::components::load_generation_components(
            manager, app, generation,
        )?),
        AppChange::Deactivate => None,
    };
    let skips_compatibility = overrides.compatibility.is_some();
    let locked =
        crate::components::load_locked(manager, lock, activation, change, skips_compatibility)?;
    // The version override matters only if it admits a generation below its minimum.
    let skips_minimum = overrides.version.is_some()
        && match (change, &generation, locked.floor()) {
            (AppChange::Activate(number), Some(generation), Some(floor))
                if floor.active() != Some(number) =>
            {
                matches!(
                    rugix_admission::check_versions(
                        policy.bundles(),
                        floor.floor(),
                        &rugix_admission::Scope::App(app.to_owned()),
                        generation.versions(),
                        None,
                    ),
                    Err(rugix_admission::VersionRejection::BelowMinimum { .. })
                )
            }
            _ => false,
        };
    match rugix_admission::admit_app_change(locked, policy, app, change, generation, overrides)
        .whatever("unable to check app compatibility")?
    {
        Ok(admitted) => {
            if skips_compatibility {
                warn!("skipped app compatibility check");
            }
            if skips_minimum {
                warn!("skipped app version check, activating a generation below its minimum");
            }
            Ok(admitted)
        }
        Err(AppChangeRejected::Version(rejection)) => bail!("{rejection}"),
        Err(AppChangeRejected::Incompatible(candidate)) => {
            report(
                crate::components::InstalledComponents::from_inventory(candidate).check_output(),
            )?;
            bail!("component compatibility check failed")
        }
    }
}

/// VerificationOverrides of app changes that `lifecycle` permits.
pub(crate) fn lifecycle_overrides(lifecycle: &AppLifecycle) -> AppChangeOverrides<'_> {
    AppChangeOverrides {
        compatibility: lifecycle.admission_override(),
        version: lifecycle.version_override(),
    }
}

/// Authorize managing apps for the requester of `context`.
fn authorize_lifecycle(
    context: &ExecutionContext<'_>,
    skip_compatibility_check: bool,
    allow_downgrade: bool,
) -> CtrlResult<AppLifecycle> {
    context
        .authority()
        .authorize_app_lifecycle(skip_compatibility_check, allow_downgrade)
        .whatever("app operation not permitted")
}

#[cfg(test)]
mod tests {
    use super::app_activation_outcome;
    use crate::schema::apps::AppState;
    use crate::schema::apps::AppStateActive;
    use crate::schema::apps::AppStateError;

    #[test]
    fn activation_outcomes_distinguish_rollback_states() {
        assert_eq!(
            app_activation_outcome(2, true, &AppState::Active(AppStateActive::new(2))),
            "activated"
        );
        assert_eq!(
            app_activation_outcome(2, false, &AppState::Active(AppStateActive::new(1))),
            "rolled-back"
        );
        assert_eq!(
            app_activation_outcome(
                2,
                false,
                &AppState::Error(AppStateError::new(2, "failure".to_owned()).with_from(Some(1)))
            ),
            "rollback-failed"
        );
        assert_eq!(
            app_activation_outcome(
                2,
                false,
                &AppState::Error(AppStateError::new(2, "failure".to_owned()))
            ),
            "failed"
        );
    }

    /// Verifies that `apps info` reports the stricter of the configured minimum and the
    /// floor, with its source.
    #[test]
    fn app_info_reports_the_stricter_minimum() {
        use super::minimum_output;
        use crate::schema::output::AppMinimumSourceOutput;
        let version =
            |version: &str| rugix_admission::component_set::Version::parse(version).unwrap();
        let output = |configured: Option<&str>, floor: Option<&str>| {
            let mut policy = rugix_admission::BundlePolicy::new();
            if let Some(configured) = configured {
                policy = policy.with_minimum_app_version("web", version(configured));
            }
            minimum_output(rugix_admission::effective_minimum(
                &policy,
                floor.map(version).as_ref(),
                &rugix_admission::Scope::App("web".to_owned()),
            ))
            .map(|minimum| {
                let floor = matches!(minimum.source, AppMinimumSourceOutput::Floor);
                (minimum.version.to_string(), floor)
            })
        };
        assert_eq!(output(None, None), None);
        assert_eq!(output(Some("2.0"), None), Some(("2.0".to_owned(), false)));
        assert_eq!(
            output(Some("2.0"), Some("1.0")),
            Some(("2.0".to_owned(), false))
        );
        assert_eq!(
            output(Some("2.0"), Some("3.0")),
            Some(("3.0".to_owned(), true))
        );
        assert_eq!(output(None, Some("1.0")), Some(("1.0".to_owned(), true)));
    }
}
