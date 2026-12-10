//! Persistent generation, lifecycle, rollback, and configuration management for Rugix
//! Apps.

use std::fs;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_authorization::AppLifecycle;
use rugix_store::Store;
use tracing::warn;

use super::AppsResult;
use super::config;
use super::files::GenerationFiles;
use super::logs;
use super::logs::LogQuery;
use super::manifest;
use super::orchestrators;
use super::orchestrators::AppContext;
use super::orchestrators::AppStatus;
use crate::schema::apps::AppDirectoryFormat;
use crate::schema::apps::AppGeneration;
use crate::schema::apps::AppState;
use crate::schema::apps::AppsConfig;
use crate::schema::output::AppLogRecord;

mod floors;
mod gc;

pub(crate) use floors::load_floor;
mod generations;
mod lifecycle;

pub use lifecycle::Activation;
mod revisions;
mod state;

/// Latest version of the app directory format.
///
/// Increase it only for changes to the files in an app directory that an older Rugix
/// Ctrl would misinterpret, and migrate app directories with older versions.
const APP_DIRECTORY_FORMAT_VERSION: u32 = 1;

/// Exclusive lock on one app, held for the duration of a mutating operation.
///
/// Mutating operations take the lock instead of an app name, so they can only change the
/// app the lock protects. The lock is released when this guard is dropped.
pub struct AppLock {
    /// Name of the locked app.
    app: String,
    /// Directory of the apps whose manager took the lock.
    apps_dir: PathBuf,
    /// Advisory lock on the app's lock file.
    _flock: nix::fcntl::Flock<fs::File>,
}

/// Exclusive lock on changing the active generations, across all apps.
///
/// Held together with an app's [`AppLock`] from the final compatibility check through
/// the activation, deactivation, rollback, or removal, so that a concurrent change of
/// another app cannot invalidate the check. Released when this guard is dropped.
pub struct ActivationLock {
    /// Directory of the apps whose activations the lock protects.
    apps_dir: PathBuf,
    _flock: nix::fcntl::Flock<fs::File>,
}

impl ActivationLock {
    /// Whether the lock protects the activations of `manager`'s apps.
    pub(crate) fn protects(&self, manager: &AppManager) -> bool {
        self.apps_dir == manager.apps_dir
    }
}

impl AppLock {
    /// Name of the locked app.
    pub fn app(&self) -> &str {
        &self.app
    }

    /// Whether the lock protects an app of `manager`.
    pub(crate) fn protects(&self, manager: &AppManager) -> bool {
        self.apps_dir == manager.apps_dir
    }
}

/// A generation with its completeness status resolved from the filesystem.
pub struct ResolvedGeneration {
    /// The persisted generation metadata.
    pub meta: AppGeneration,
    /// Whether the generation is complete (has the `.rugix/complete` marker).
    pub complete: bool,
    /// Whether `meta` and `complete` are known, which they are unless reading the
    /// metadata or checking the completion marker failed. Missing metadata, as of an
    /// interrupted installation, is known to be default.
    pub known: bool,
    /// Position of the last activation among those of the app's generations, `None` for
    /// a generation that was never activated.
    pub activation_order: Option<ActivationOrder>,
}

/// Position of an activation among those of an app's generations, ordered as
/// activations happened.
///
/// Activations are ordered by their sequence, which does not depend on the clock.
/// Activations by Rugix Ctrl 1.5 and earlier have no sequence and are ordered by time:
/// before all others, or after them if they happened after the newest activation with a
/// sequence, as after a downgrade. Activations at the same time are ordered by
/// generation number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ActivationOrder {
    /// Whether the activation comes before, among, or after those with a sequence.
    group: ActivationGroup,
    sequence: u64,
    time: jiff::Timestamp,
    generation: u64,
}

impl ActivationOrder {
    /// Generation that was activated.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the activation has no sequence but happened after the newest one with a
    /// sequence, so that the next activation has to give it one.
    pub(crate) fn needs_sequence(&self) -> bool {
        self.group == ActivationGroup::AfterSequenced
    }

    /// Order the activations of all generations of an app.
    pub(crate) fn assign(generations: &mut [ResolvedGeneration]) {
        // A corrupted timestamp of the newest sequenced activation makes the time of the
        // next one count, which at worst moves an unsequenced activation after it.
        let newest_sequenced = generations
            .iter()
            .filter_map(|generation| {
                Some((
                    generation.meta.activation_sequence?,
                    activation_time(&generation.meta)?,
                ))
            })
            .max()
            .map(|(_, time)| time);
        for generation in generations {
            let meta = &generation.meta;
            generation.activation_order = meta.last_activated.as_ref().map(|_| {
                // Timestamps are parsed rather than compared as strings, because they
                // carry fractional seconds only when those are non-zero.
                let time = activation_time(meta).unwrap_or(jiff::Timestamp::MIN);
                let group = match meta.activation_sequence {
                    Some(_) => ActivationGroup::Sequenced,
                    None if newest_sequenced.is_some_and(|newest| time > newest) => {
                        ActivationGroup::AfterSequenced
                    }
                    None => ActivationGroup::BeforeSequenced,
                };
                ActivationOrder {
                    group,
                    sequence: meta.activation_sequence.unwrap_or(0),
                    time,
                    generation: meta.number,
                }
            });
        }
    }
}

/// Group of an activation in [`ActivationOrder`], in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ActivationGroup {
    BeforeSequenced,
    Sequenced,
    AfterSequenced,
}

/// Time of the last activation recorded in generation metadata, if it can be read.
fn activation_time(generation: &AppGeneration) -> Option<jiff::Timestamp> {
    generation.last_activated.as_deref()?.parse().ok()
}

/// Directory of the app lock files.
///
/// Locks only matter while a process holds them, so they live in `/run`, which every
/// boot starts empty. Earlier Rugix Ctrl versions, which a device may roll back to, never
/// see them in the apps directory.
pub const APP_LOCKS_DIR: &str = "/run/rugix/app-locks";

/// Manages app generations on the data partition.
pub struct AppManager {
    /// Root directory for all apps.
    apps_dir: PathBuf,
    /// Directory of the app lock files.
    locks_dir: PathBuf,
    /// Store holding the files of generations that opt into it.
    store: Store,
    /// Resolved service manager name.
    service_manager: String,
}

impl AppManager {
    /// Create a new app manager.
    pub fn new(apps_dir: PathBuf, store: Store, apps_config: AppsConfig) -> Self {
        let service_manager = config::effective_service_manager(&apps_config);
        Self {
            apps_dir,
            locks_dir: PathBuf::from(APP_LOCKS_DIR),
            store,
            service_manager,
        }
    }

    /// Keep the lock files in `locks_dir` instead of [`APP_LOCKS_DIR`].
    #[cfg(test)]
    pub(crate) fn with_locks_dir(mut self, locks_dir: PathBuf) -> Self {
        self.locks_dir = locks_dir;
        self
    }

    /// Store holding the files of generations that opt into it.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Payload files of an existing generation.
    pub fn generation_files(&self, app_name: &str, generation: u64) -> AppsResult<GenerationFiles> {
        validate_app_name(app_name)?;
        self.read_directory_format_version(app_name)?;
        if !self.generation_dir_unchecked(app_name, generation).exists() {
            reportify::bail!("app {app_name} has no generation {generation}");
        }
        Ok(self.files_unchecked(app_name, generation))
    }

    fn files_unchecked(&self, app_name: &str, generation: u64) -> GenerationFiles {
        GenerationFiles::new(
            self.store.clone(),
            app_name,
            generation,
            self.generation_dir_unchecked(app_name, generation),
        )
    }

    /// Acquire the exclusive lock on changing the active generations, across all apps.
    ///
    /// Requires the lock of the app to change, so that both locks are always taken in
    /// the same order. See [`ActivationLock`].
    pub fn lock_activation(&self, _app: &AppLock) -> AppsResult<ActivationLock> {
        fs::create_dir_all(&self.locks_dir).whatever("unable to create app lock directory")?;
        // App names cannot start with a dot, so this name never collides with an app's.
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.locks_dir.join(".activation"))
            .whatever("unable to open activation lock file")?;
        let flock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_file, errno)| errno)
            .whatever("unable to acquire activation lock")?;
        Ok(ActivationLock {
            apps_dir: self.apps_dir.clone(),
            _flock: flock,
        })
    }

    /// Acquire an exclusive advisory lock for the given app.
    ///
    /// The lock file is `<app>` in [`APP_LOCKS_DIR`], outside the app directory, so that
    /// removing an app does not remove its lock while the remover still holds it.
    /// Callers must hold the returned [`AppLock`] for the duration of the mutating
    /// operation. The lock is released when the guard is dropped.
    ///
    /// Fails for an app directory with an unsupported format version and records the
    /// format version of an app directory that has none. Locking an app that does not
    /// exist creates no app directory.
    pub fn lock_app(&self, app_name: &str) -> AppsResult<AppLock> {
        validate_app_name(app_name)?;
        let lock_path = self.lock_path(app_name);
        fs::create_dir_all(lock_path.parent().expect("lock files are in a directory"))
            .whatever("unable to create app lock directory")?;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .whatever("unable to open app lock file")?;
        let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_file, errno)| errno)
            .whatever("unable to acquire app lock")?;
        let lock = AppLock {
            app: app_name.to_owned(),
            apps_dir: self.apps_dir.clone(),
            _flock: lock,
        };
        if self.app_dir(app_name).is_dir() {
            self.ensure_directory_format(app_name)?;
        }
        Ok(lock)
    }

    /// Record the format version of an app directory that has none.
    ///
    /// Fails for an app directory with an unsupported format version.
    fn ensure_directory_format(&self, app_name: &str) -> AppsResult<()> {
        if self.read_directory_format_version(app_name)?.is_none() {
            let format = AppDirectoryFormat::new(APP_DIRECTORY_FORMAT_VERSION);
            let content = serde_json::to_vec_pretty(&format)
                .whatever("unable to serialize app directory format")?;
            rugix_fs::durable::atomic_write(&self.directory_format_path(app_name), &content)
                .whatever("unable to write app directory format")?;
        }
        Ok(())
    }

    /// Read the format version of an app directory, if it records one.
    ///
    /// Fails for versions this Rugix Ctrl does not support, so that it never changes or
    /// interprets an app directory written by a newer version.
    fn read_directory_format_version(&self, app_name: &str) -> AppsResult<Option<u32>> {
        let content = match fs::read_to_string(self.directory_format_path(app_name)) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).whatever("unable to read app directory format"),
        };
        let version = serde_json::from_str::<AppDirectoryFormat>(&content)
            .whatever("unable to parse app directory format")?
            .format_version;
        if !(1..=APP_DIRECTORY_FORMAT_VERSION).contains(&version) {
            reportify::bail!(
                "app {app_name} has directory format version {version}, which this Rugix Ctrl \
                 does not support (supported: 1 to {APP_DIRECTORY_FORMAT_VERSION})"
            );
        }
        Ok(Some(version))
    }

    /// Path to the lock file of an app.
    fn lock_path(&self, app_name: &str) -> PathBuf {
        self.locks_dir.join(app_name)
    }

    /// Path to the directory of an app.
    fn app_dir(&self, app_name: &str) -> PathBuf {
        self.apps_dir.join(app_name)
    }

    /// Path to the generations directory of an app.
    fn generations_dir(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name).join("generations")
    }

    /// Path to a specific generation directory.
    pub fn generation_dir(&self, app_name: &str, number: u64) -> AppsResult<PathBuf> {
        validate_app_name(app_name)?;
        Ok(self.generation_dir_unchecked(app_name, number))
    }

    fn generation_dir_unchecked(&self, app_name: &str, number: u64) -> PathBuf {
        self.generations_dir(app_name).join(number.to_string())
    }

    /// Path to the data directory of an app.
    fn data_dir(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name).join("data")
    }

    /// Path to the device-specific configuration revisions of an app.
    fn configurations_dir(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name).join("configurations")
    }

    /// Path to a device-specific configuration revision.
    fn configuration_path(&self, app_name: &str, revision: u64) -> PathBuf {
        self.configurations_dir(app_name)
            .join(format!("{revision}.json"))
    }

    /// Path to the format file of an app directory.
    fn directory_format_path(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name).join(".rugix/format.json")
    }

    /// Path to the state file of an app.
    fn state_path(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name).join(".rugix/state.json")
    }

    /// Path to the desired revision and revision-allocation state.
    fn configuration_state_path(&self, app_name: &str) -> PathBuf {
        self.app_dir(app_name)
            .join(".rugix/configuration-state.json")
    }

    /// Get status of the currently active generation.
    pub fn app_status(&self, app_name: &str) -> AppsResult<AppStatus> {
        validate_app_name(app_name)?;
        let Some(deployment) = self.current_deployment(app_name)? else {
            return Ok(AppStatus::Stopped);
        };
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        if !gen_dir.exists() {
            return Ok(AppStatus::Stopped);
        }
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery: false,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        orchestrator
            .status(&ctx)
            .whatever("failed to get app status")
    }

    /// Read the most recent log records of an app's workload.
    ///
    /// The orchestrator of the current generation, or of the newest complete generation
    /// if there is no current one, determines where the logs are. Takes no lock, so that
    /// reading logs never waits for a transition. Requires the requester's `lifecycle`
    /// permit.
    pub fn read_logs(
        &self,
        app_name: &str,
        query: &LogQuery,
        _lifecycle: &AppLifecycle,
    ) -> AppsResult<Vec<AppLogRecord>> {
        validate_app_name(app_name)?;
        let deployment = self.current_or_newest_complete_deployment(app_name)?;
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery: false,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        let sources = orchestrator
            .log_sources(&ctx, query)
            .whatever("failed to determine log sources")?;
        logs::read_logs(sources, query, &logs::app_log_format(&manifest))
    }

    /// List all installed apps.
    pub fn list_apps(&self) -> AppsResult<Vec<String>> {
        let mut apps = Vec::new();
        if !self.apps_dir.exists() {
            return Ok(apps);
        }
        let entries = fs::read_dir(&self.apps_dir).whatever("unable to read apps directory")?;
        for entry in entries {
            let entry = entry.whatever("unable to read directory entry")?;
            if entry
                .file_type()
                .whatever("unable to get file type")?
                .is_dir()
                && let Some(name) = entry.file_name().to_str()
            {
                if validate_app_name(name).is_ok() {
                    apps.push(name.to_owned());
                } else {
                    warn!(app = name, "ignoring directory with invalid app name");
                }
            }
        }
        apps.sort();
        Ok(apps)
    }
}

/// A generation and the device-specific configuration revision used with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppDeployment {
    /// Generation number.
    pub generation: u64,
    /// Configuration revision the generation is deployed with, if any.
    pub configuration_revision: Option<u64>,
}

impl AppDeployment {
    /// Construct a deployment pair.
    pub fn new(generation: u64, configuration_revision: Option<u64>) -> Self {
        Self {
            generation,
            configuration_revision,
        }
    }
}

/// Select the generation to expose to component and health readers.
fn contribution_generation(state: &AppState) -> Option<u64> {
    match state {
        AppState::Active(state) => Some(state.generation),
        AppState::Starting(state) => Some(state.generation),
        AppState::Stopping(state) => Some(state.generation),
        AppState::Switching(state) => state.from,
        AppState::Inactive | AppState::Error(_) => None,
    }
}

/// Return every deployment pair that must remain available for lifecycle recovery.
fn state_deployments(state: &AppState) -> Vec<AppDeployment> {
    match state {
        AppState::Inactive => Vec::new(),
        AppState::Active(state) => vec![AppDeployment::new(
            state.generation,
            state.configuration_revision,
        )],
        AppState::Starting(state) => vec![AppDeployment::new(
            state.generation,
            state.configuration_revision,
        )],
        AppState::Stopping(state) => vec![AppDeployment::new(
            state.generation,
            state.configuration_revision,
        )],
        AppState::Switching(state) => [
            state.from.map(|generation| {
                AppDeployment::new(generation, state.from_configuration_revision)
            }),
            state
                .to
                .map(|generation| AppDeployment::new(generation, state.to_configuration_revision)),
        ]
        .into_iter()
        .flatten()
        .collect(),
        AppState::Error(state) => {
            let mut deployments = Vec::with_capacity(2);
            if let Some(generation) = state.from {
                deployments.push(AppDeployment::new(
                    generation,
                    state.from_configuration_revision,
                ));
            }
            deployments.push(AppDeployment::new(
                state.to,
                state.to_configuration_revision,
            ));
            deployments
        }
    }
}

/// Validate an app name before using it in filesystem paths.
fn validate_app_name(app_name: &str) -> AppsResult<()> {
    rugix_bundle::manifest::validate_app_name(app_name).whatever("invalid app name")
}

fn finalize_generation_with(
    synchronize: impl FnOnce() -> AppsResult<()>,
    mark_complete: impl FnOnce() -> AppsResult<()>,
) -> AppsResult<()> {
    synchronize()?;
    mark_complete()
}

#[cfg(test)]
mod tests;
