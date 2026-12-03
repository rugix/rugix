//! Persistent generation, lifecycle, rollback, and configuration management for Rugix
//! Apps.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_store::GcSummary;
use rugix_store::Store;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::config::apps::AppConfiguration;
use crate::config::apps::AppConfigurationState;
use crate::config::apps::AppDirectoryFormat;
use crate::config::apps::AppGeneration;
use crate::config::apps::AppState;
use crate::config::apps::AppStateActive;
use crate::config::apps::AppStateError;
use crate::config::apps::AppStateStarting;
use crate::config::apps::AppStateStopping;
use crate::config::apps::AppStateSwitching;
use crate::config::apps::AppsConfig;
use crate::config::output::AppLogRecord;
use crate::payload_db::PayloadState;

use super::AppsResult;
use super::config;
use super::configuration;
use super::files::GenerationFiles;
use super::logs;
use super::logs::LogQuery;
use super::manifest;
use super::orchestrators;
use super::orchestrators::AppContext;
use super::orchestrators::AppStatus;

/// Latest version of the app directory format.
///
/// Increase it only for changes to the files in an app directory that an older Rugix
/// Ctrl would misinterpret, and migrate app directories with older versions.
const APP_DIRECTORY_FORMAT_VERSION: u32 = 1;

/// An advisory file lock held for the duration of a mutating operation.
///
/// The lock is released when this guard is dropped (via [`nix::fcntl::Flock`]).
pub type AppLock = nix::fcntl::Flock<fs::File>;

/// A generation with its completeness status resolved from the filesystem.
pub struct ResolvedGeneration {
    /// The persisted generation metadata.
    pub meta: AppGeneration,
    /// Whether the generation is complete (has the `.rugix/complete` marker).
    pub complete: bool,
}

/// Manages app generations on the data partition.
pub struct AppManager {
    /// Root directory for all apps.
    apps_dir: PathBuf,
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
            store,
            service_manager,
        }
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

    /// Acquire an exclusive advisory lock for the given app.
    ///
    /// The lock file is created in `<app_dir>/.rugix/lock`. Callers must hold the
    /// returned [`AppLock`] for the duration of the mutating operation. The lock
    /// is released when the guard is dropped.
    ///
    /// Fails for an app directory with an unsupported format version and records the
    /// format version of an app directory that has none.
    pub fn lock_app(&self, app_name: &str) -> AppsResult<AppLock> {
        validate_app_name(app_name)?;
        let lock_dir = self.app_dir(app_name).join(".rugix");
        fs::create_dir_all(&lock_dir).whatever("unable to create app .rugix directory")?;
        let lock_path = lock_dir.join("lock");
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
        if self.read_directory_format_version(app_name)?.is_none() {
            let format = AppDirectoryFormat::new(APP_DIRECTORY_FORMAT_VERSION);
            let content = serde_json::to_vec_pretty(&format)
                .whatever("unable to serialize app directory format")?;
            rugix_common::fsutils::atomic_write(&self.directory_format_path(app_name), &content)
                .whatever("unable to write app directory format")?;
        }
        Ok(lock)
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

    /// Write the state of an app.
    fn write_state(&self, app_name: &str, state: &AppState) -> AppsResult<()> {
        let path = self.state_path(app_name);
        let content =
            serde_json::to_string_pretty(state).whatever("unable to serialize app state")?;
        rugix_common::fsutils::atomic_write(&path, content.as_bytes())
            .whatever("unable to write app state")?;
        self.sync_current_generation(app_name, state)
    }

    /// Reconcile the derived generation symlink with the durable lifecycle state.
    fn sync_current_generation(&self, app_name: &str, state: &AppState) -> AppsResult<()> {
        let app_dir = self.app_dir(app_name);
        let current = app_dir.join("current");
        let existing = match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Some(fs::read_link(&current).whatever("unable to read current generation link")?)
            }
            Ok(_) => reportify::bail!("current generation path is not a symlink"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).whatever("unable to inspect current generation link"),
        };
        let target = contribution_generation(state)
            .map(|number| PathBuf::from(format!("generations/{number}")));
        if existing == target {
            return Ok(());
        }
        if let Some(target) = target {
            let temporary = tempfile::Builder::new()
                .prefix(".current-")
                .tempdir_in(&app_dir)
                .whatever("unable to create temporary generation link directory")?;
            let link = temporary.path().join("link");
            symlink(&target, &link).whatever("unable to create current generation link")?;
            fs::rename(&link, &current).whatever("unable to replace current generation link")?;
        } else {
            fs::remove_file(&current).whatever("unable to remove current generation link")?;
        }
        fs::File::open(&app_dir)
            .whatever("unable to open app directory")?
            .sync_all()
            .whatever("unable to sync current generation link")
    }

    /// Read the persisted app state, defaulting to `Inactive` if absent.
    pub fn read_state(&self, app_name: &str) -> AppsResult<AppState> {
        validate_app_name(app_name)?;
        self.read_directory_format_version(app_name)?;
        let path = self.state_path(app_name);
        match fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content).whatever("unable to parse app state"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(AppState::Inactive),
            Err(err) => Err(err).whatever("unable to read app state"),
        }
    }

    /// Read configuration state, defaulting to an empty state if absent.
    fn read_configuration_state(&self, app_name: &str) -> AppsResult<AppConfigurationState> {
        let path = self.configuration_state_path(app_name);
        match fs::read_to_string(&path) {
            Ok(content) => {
                serde_json::from_str(&content).whatever("unable to parse app configuration state")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(AppConfigurationState::new())
            }
            Err(error) => Err(error).whatever("unable to read app configuration state"),
        }
    }

    /// Persist configuration state atomically.
    fn write_configuration_state(
        &self,
        app_name: &str,
        state: &AppConfigurationState,
    ) -> AppsResult<()> {
        let content = serde_json::to_vec_pretty(state)
            .whatever("unable to serialize app configuration state")?;
        rugix_common::fsutils::atomic_write(&self.configuration_state_path(app_name), &content)
            .whatever("unable to write app configuration state")
    }

    /// Read the desired device-specific configuration revision.
    fn read_configuration_revision(&self, app_name: &str) -> AppsResult<Option<u64>> {
        Ok(self.read_configuration_state(app_name)?.revision)
    }

    /// Persist the desired device-specific configuration revision.
    fn write_configuration_revision(
        &self,
        app_name: &str,
        revision: Option<u64>,
    ) -> AppsResult<()> {
        let state = self
            .read_configuration_state(app_name)?
            .with_revision(revision);
        self.write_configuration_state(app_name, &state)
    }

    /// Return the effective application configuration.
    pub fn read_configuration(&self, app_name: &str) -> AppsResult<Option<AppConfiguration>> {
        validate_app_name(app_name)?;
        let generation = self.configuration_generation(app_name)?;
        let manifest = manifest::load(&generation)?;
        let revision = self.read_configuration_revision(app_name)?;
        let revision_path = revision.map(|revision| self.configuration_path(app_name, revision));
        Ok(configuration::load_effective(&generation, &manifest, revision, revision_path)?.value)
    }

    /// Return the JSON Schema declared by the current app generation.
    pub fn read_configuration_schema(
        &self,
        app_name: &str,
    ) -> AppsResult<Option<AppConfiguration>> {
        validate_app_name(app_name)?;
        let generation = self.configuration_generation(app_name)?;
        let manifest = manifest::load(&generation)?;
        configuration::load_schema(&generation, &manifest)
    }

    /// Store and apply a new device-specific JSON configuration revision.
    ///
    /// The caller must hold the [`AppLock`] for this app.
    #[tracing::instrument(level = "info", skip(self, _lock, value), fields(app = app_name))]
    pub fn set_configuration(
        &self,
        _lock: &AppLock,
        app_name: &str,
        value: &AppConfiguration,
    ) -> AppsResult<u64> {
        validate_app_name(app_name)?;
        let active = match self.read_state(app_name)? {
            AppState::Inactive => None,
            AppState::Active(state) => Some(AppDeployment::new(
                state.generation,
                state.configuration_revision,
            )),
            AppState::Starting(..)
            | AppState::Stopping(..)
            | AppState::Switching(..)
            | AppState::Error(..) => {
                reportify::bail!(
                    "unable to set app configuration while lifecycle state requires recovery"
                );
            }
        };
        let generation_dir = self.configuration_generation(app_name)?;
        let revision = self.store_configuration_in(app_name, &generation_dir, value)?;

        match active {
            // Re-applying the document an active app already runs with would otherwise
            // restart a healthy workload for nothing.
            Some(active) if active.configuration_revision == Some(revision) => {
                info!(app = app_name, revision, "app configuration unchanged");
            }
            Some(active) => {
                let target = AppDeployment::new(active.generation, Some(revision));
                self.do_switch(app_name, Some(active), Some(target), false)?;
            }
            None => self.write_configuration_revision(app_name, Some(revision))?,
        }
        Ok(revision)
    }

    /// Resolve the deployment a generation should be activated as.
    ///
    /// A supplied document is validated against the configuration schema declared by
    /// `generation` and stored as a revision. This is what allows a generation that
    /// tightens its schema to be installed together with a document satisfying it,
    /// since [`Self::set_configuration`] can only validate against the generation an
    /// app currently runs. Without a document, the app's desired revision is carried
    /// forward.
    ///
    /// The resulting effective configuration is validated against the generation, so
    /// callers can fail an installation before any workload is stopped.
    ///
    /// The caller must hold the [`AppLock`] for this app.
    #[tracing::instrument(level = "info", skip(self, _lock, configuration), fields(app = app_name))]
    pub fn prepare_configuration(
        &self,
        _lock: &AppLock,
        app_name: &str,
        generation: u64,
        configuration: Option<&AppConfiguration>,
    ) -> AppsResult<AppDeployment> {
        validate_app_name(app_name)?;
        let revision = match configuration {
            Some(configuration) => {
                let generation_dir = self.generation_dir_unchecked(app_name, generation);
                Some(self.store_configuration_in(app_name, &generation_dir, configuration)?)
            }
            None => self.read_configuration_revision(app_name)?,
        };
        let deployment = AppDeployment::new(generation, revision);
        self.resolve_configuration(app_name, deployment)?;
        Ok(deployment)
    }

    /// Validate a document against a generation and store it as a revision.
    fn store_configuration_in(
        &self,
        app_name: &str,
        generation_dir: &Path,
        value: &AppConfiguration,
    ) -> AppsResult<u64> {
        let manifest = manifest::load(generation_dir)?;
        configuration::validate(generation_dir, &manifest, value)?;
        let content = configuration::serialize(value)?;
        if let Some(revision) = self.desired_revision_with_content(app_name, &content)? {
            return Ok(revision);
        }

        let revision = self.allocate_configuration_revision(app_name)?;
        let configurations_dir = self.configurations_dir(app_name);
        fs::create_dir_all(&configurations_dir)
            .whatever("unable to create app configurations directory")?;
        fs::set_permissions(&configurations_dir, fs::Permissions::from_mode(0o700))
            .whatever("unable to protect app configurations directory")?;
        rugix_common::fsutils::atomic_write(&self.configuration_path(app_name, revision), &content)
            .whatever("unable to write app configuration revision")?;
        Ok(revision)
    }

    /// Return the desired revision if its stored document is `content`.
    ///
    /// Reusing it keeps revision numbers stable when a rollout supplies the same
    /// document on every installation.
    fn desired_revision_with_content(
        &self,
        app_name: &str,
        content: &[u8],
    ) -> AppsResult<Option<u64>> {
        let Some(revision) = self.read_configuration_revision(app_name)? else {
            return Ok(None);
        };
        match fs::read(self.configuration_path(app_name, revision)) {
            Ok(stored) => Ok((stored == content).then_some(revision)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).whatever("unable to read app configuration revision"),
        }
    }

    /// Check for and recover any interrupted transition for a single app.
    ///
    /// The caller must hold the [`AppLock`] for this app.
    pub fn recover_app(&self, _lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let state = self.read_state(app_name)?;
        self.sync_current_generation(app_name, &state)?;
        match state {
            AppState::Switching(AppStateSwitching {
                from,
                from_configuration_revision,
                to,
                to_configuration_revision,
                recovery,
            }) => {
                let from = from
                    .map(|generation| AppDeployment::new(generation, from_configuration_revision));
                let to =
                    to.map(|generation| AppDeployment::new(generation, to_configuration_revision));
                if recovery.unwrap_or(false) {
                    warn!(
                        app = app_name,
                        ?from,
                        ?to,
                        "recovering interrupted switch that was itself a recovery"
                    );
                } else {
                    info!(app = app_name, ?from, ?to, "recovering interrupted switch");
                }
                self.do_switch(app_name, from, to, true)?;
            }
            AppState::Starting(AppStateStarting {
                generation,
                configuration_revision,
            }) => {
                info!(app = app_name, generation, "recovering interrupted start");
                let deployment = AppDeployment::new(generation, configuration_revision);
                if let Err(e) = self.run_start(app_name, deployment, true) {
                    warn!(app = app_name, generation, "start recovery failed: {e:?}");
                }
                self.write_active_state(app_name, deployment)?;
            }
            AppState::Stopping(AppStateStopping {
                generation,
                configuration_revision,
            }) => {
                info!(app = app_name, generation, "recovering interrupted stop");
                let deployment = AppDeployment::new(generation, configuration_revision);
                if let Err(e) = self.run_stop(app_name, deployment, true) {
                    warn!(app = app_name, generation, "stop recovery failed: {e:?}");
                }
                self.write_active_state(app_name, deployment)?;
            }
            AppState::Error(error_state) => {
                let failed_state = AppState::Error(error_state.clone());
                let AppStateError {
                    from,
                    from_configuration_revision,
                    to,
                    to_configuration_revision,
                    message,
                } = error_state;
                // Try to recover by activating the previously working generation first. If there
                // was none, or if that also fails, try the generation that originally failed. The
                // underlying issue may have been transient.
                let target = match from {
                    Some(generation) => AppDeployment::new(generation, from_configuration_revision),
                    None => AppDeployment::new(to, to_configuration_revision),
                };
                info!(
                    app = %app_name,
                    from,
                    to,
                    target = target.generation,
                    %message,
                    "recovering from error state"
                );
                if let Err(e) = self.run_activate(app_name, target, true) {
                    warn!(
                        app = app_name,
                        target = target.generation,
                        "recovery activation failed: {e:?}"
                    );
                    self.write_state(app_name, &failed_state)?;
                    // If we tried `from` and it failed, fall back to `to`.
                    if from.is_some() {
                        info!(app = app_name, to, "falling back to failed generation");
                        let target = AppDeployment::new(to, to_configuration_revision);
                        if let Err(e) = self.run_activate(app_name, target, true) {
                            warn!(app = app_name, to, "fallback activation also failed: {e:?}");
                            self.write_state(app_name, &failed_state)?;
                        }
                    }
                }
            }
            // Nothing to recover.
            AppState::Inactive | AppState::Active(..) => {}
        }
        Ok(())
    }

    /// Check for and recover interrupted transitions across all apps.
    ///
    /// Acquires the lock for each app internally.
    pub fn recover_all(&self) -> AppsResult<()> {
        let apps = self.list_apps()?;
        for app_name in &apps {
            match self.lock_app(app_name) {
                Ok(lock) => {
                    if let Err(e) = self.recover_app(&lock, app_name) {
                        warn!(app = %app_name, "recovery failed: {e:?}");
                    }
                }
                Err(e) => {
                    warn!(app = %app_name, "unable to lock app for recovery: {e:?}");
                }
            }
        }
        Ok(())
    }

    /// Allocate the next generation number and create its directory.
    ///
    /// The caller must hold the [`AppLock`] for this app for the duration of the
    /// installation that follows.
    pub fn create_generation(&self, _lock: &AppLock, app_name: &str) -> AppsResult<(u64, PathBuf)> {
        validate_app_name(app_name)?;
        let generations_dir = self.generations_dir(app_name);
        fs::create_dir_all(&generations_dir).whatever("unable to create generations directory")?;
        fs::create_dir_all(self.data_dir(app_name))
            .whatever("unable to create app data directory")?;

        let next = self.next_generation_number(app_name)?;
        // Generation numbers are reused after the highest generation is removed. Refs
        // left behind by an earlier generation with this number must not leak into it.
        self.store
            .remove(&GenerationFiles::generation_ref(app_name, next))
            .whatever("unable to remove refs of stored files")?;
        let gen_dir = generations_dir.join(next.to_string());
        fs::create_dir_all(&gen_dir).whatever("unable to create generation directory")?;
        Ok((next, gen_dir))
    }

    /// Determine the number of the next generation.
    fn next_generation_number(&self, app_name: &str) -> AppsResult<u64> {
        let generations_dir = self.generations_dir(app_name);
        let mut max = 0u64;
        if generations_dir.exists() {
            let entries =
                fs::read_dir(&generations_dir).whatever("unable to read generations directory")?;
            for entry in entries {
                let entry = entry.whatever("unable to read directory entry")?;
                if let Some(name) = entry.file_name().to_str()
                    && let Ok(n) = name.parse::<u64>()
                {
                    max = max.max(n);
                }
            }
        }
        Ok(max + 1)
    }

    /// Write generation metadata.
    pub fn write_generation_metadata(
        &self,
        gen_dir: &Path,
        generation: &AppGeneration,
    ) -> AppsResult<()> {
        let metadata = serde_json::to_string_pretty(generation)
            .whatever("unable to serialize generation metadata")?;
        rugix_common::fsutils::atomic_write(
            &gen_dir.join(".rugix/generation.json"),
            metadata.as_bytes(),
        )
        .whatever("unable to write generation metadata")?;
        Ok(())
    }

    /// Mark a generation as complete (all payloads have been fully written).
    ///
    /// The marker file is fsynced, and the parent directory is fsynced afterwards,
    /// so that the marker survives a crash.
    pub fn mark_complete(gen_dir: &Path) -> AppsResult<()> {
        let rugix_dir = gen_dir.join(".rugix");
        fs::create_dir_all(&rugix_dir).whatever("unable to create .rugix directory")?;
        let marker_path = rugix_dir.join("complete");
        let file = fs::File::create(&marker_path).whatever("unable to create complete marker")?;
        file.sync_all().whatever("unable to sync complete marker")?;
        drop(file);
        // Fsync the directory so the new entry is durable.
        fs::File::open(&rugix_dir)
            .whatever("unable to open generation metadata directory")?
            .sync_all()
            .whatever("unable to sync generation metadata directory")?;
        Ok(())
    }

    /// Synchronize a generation tree and only then create its durable completion marker.
    pub fn finalize_generation(gen_dir: &Path) -> AppsResult<()> {
        finalize_generation_with(
            || {
                rugix_common::fsutils::sync_tree(gen_dir)
                    .whatever("unable to synchronize app generation")
            },
            || Self::mark_complete(gen_dir),
        )
    }

    /// Check whether a generation is complete (fully installed).
    pub fn is_complete(gen_dir: &Path) -> bool {
        gen_dir.join(".rugix/complete").exists()
    }

    /// Read user-supplied metadata for a generation, if present.
    pub fn read_metadata(gen_dir: &Path) -> Option<serde_json::Value> {
        let path = gen_dir.join("app-meta.json");
        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(err) => {
                error!(path = ?path, error = %err, "unable to read metadata file");
                return None;
            }
        };
        match serde_json::from_str(&content) {
            Ok(value) => Some(value),
            Err(err) => {
                error!(path = ?path, error = %err, "unable to parse metadata file");
                None
            }
        }
    }

    /// Save per-payload state (hashes, sizes) for a generation.
    pub fn save_payload_states(
        gen_dir: &Path,
        states: &HashMap<String, PayloadState>,
    ) -> AppsResult<()> {
        let path = gen_dir.join(".rugix/payloads.json");
        fs::create_dir_all(path.parent().unwrap()).whatever("unable to create .rugix directory")?;
        let json =
            serde_json::to_string_pretty(states).whatever("unable to serialize payload states")?;
        rugix_common::fsutils::atomic_write(&path, json.as_bytes())
            .whatever("unable to write payload states")?;
        Ok(())
    }

    /// Load per-payload state for a generation. Returns empty map if absent.
    pub fn load_payload_states(gen_dir: &Path) -> HashMap<String, PayloadState> {
        let path = gen_dir.join(".rugix/payloads.json");
        let Ok(content) = fs::read_to_string(&path) else {
            return HashMap::new();
        };
        serde_json::from_str(&content).unwrap_or_default()
    }

    /// Update the generation metadata to record the current time as `last_activated`.
    fn mark_activated(gen_dir: &Path, configuration_revision: Option<u64>) -> AppsResult<()> {
        let meta_path = gen_dir.join(".rugix/generation.json");
        let content =
            fs::read_to_string(&meta_path).whatever("unable to read generation metadata")?;
        let mut generation: AppGeneration =
            serde_json::from_str(&content).whatever("unable to parse generation metadata")?;
        generation.last_activated = Some(jiff::Timestamp::now().to_string().into());
        generation.configuration_revision = configuration_revision;
        let updated = serde_json::to_string_pretty(&generation)
            .whatever("unable to serialize generation metadata")?;
        rugix_common::fsutils::atomic_write(&meta_path, updated.as_bytes())
            .whatever("unable to write generation metadata")?;
        Ok(())
    }

    /// Activate a generation with exactly the given configuration revision.
    ///
    /// The deployment is activated as given, which is what lets a caller restore a
    /// generation together with the revision it previously ran, including no revision
    /// at all. Use [`Self::prepare_configuration`] to resolve the revision for a new
    /// activation.
    ///
    /// If another generation is currently active it is deactivated first.
    ///
    /// If activation fails, the previous generation is automatically rolled back.
    ///
    /// If rollback also fails, the app enters the `error` state.
    ///
    /// The caller must hold the [`AppLock`] for this app.
    pub fn activate_deployment(
        &self,
        _lock: &AppLock,
        app_name: &str,
        target: AppDeployment,
    ) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let gen_dir = self.generation_dir_unchecked(app_name, target.generation);
        if !Self::is_complete(&gen_dir) {
            reportify::bail!("generation is not complete (installation may have been interrupted)");
        }

        self.resolve_configuration(app_name, target)?;
        let from = self.current_deployment(app_name)?;
        self.do_switch(app_name, from, Some(target), false)
    }

    /// Deactivate the current generation.
    ///
    /// The caller must hold the [`AppLock`] for this app.
    pub fn deactivate(&self, _lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let Some(current) = self.current_deployment(app_name)? else {
            reportify::bail!("app {app_name} has no active generation");
        };

        self.do_switch(app_name, Some(current), None, false)
    }

    /// Execute a switch: deactivate `from` (if set), then activate `to` (if set).
    ///
    /// On activation failure, attempts to roll back to the `from` generation.
    ///
    /// If rollback also fails, transitions to the `Error` state.
    fn do_switch(
        &self,
        app_name: &str,
        from: Option<AppDeployment>,
        to: Option<AppDeployment>,
        recovery: bool,
    ) -> AppsResult<()> {
        let switching = AppStateSwitching::new()
            .with_from(from.map(|deployment| deployment.generation))
            .with_from_configuration_revision(
                from.and_then(|deployment| deployment.configuration_revision),
            )
            .with_to(to.map(|deployment| deployment.generation))
            .with_to_configuration_revision(
                to.and_then(|deployment| deployment.configuration_revision),
            )
            .with_recovery(Some(recovery));
        let switching = AppState::Switching(switching);
        self.write_state(app_name, &switching)?;

        if let Some(from_deployment) = from
            && let Err(e) = self.run_deactivate(app_name, from_deployment, recovery)
        {
            if to.is_some() {
                // We're switching to a new generation. Press on despite the deactivation
                // failure so we don't leave nothing running.
                warn!(
                    app = app_name,
                    generation = from_deployment.generation,
                    "deactivation of old generation failed, continuing with activation: {e:?}"
                );
            } else {
                // Pure deactivation with no target. Propagate the error.
                return Err(e);
            }
        }

        let Some(to_deployment) = to else {
            // Pure deactivation, already done.
            self.write_state(app_name, &AppState::Inactive)?;
            info!(app = app_name, recovery, "generation deactivated");
            return Ok(());
        };

        if let Err(err) = self.run_activate(app_name, to_deployment, recovery) {
            error!(
                app = app_name,
                generation = to_deployment.generation,
                "activation failed: {err:?}"
            );
            // Activation may have persisted Active before publishing its link failed.
            self.write_state(app_name, &switching)?;
            // Try to clean up any residual resources from the failed activation
            // (e.g. partially started containers) before attempting rollback.
            if let Err(cleanup_err) = self.run_deactivate(app_name, to_deployment, true) {
                warn!(
                    app = app_name,
                    generation = to_deployment.generation,
                    "failed to clean up after failed activation: {cleanup_err:?}"
                );
            }
            // Attempt rollback to the previous generation.
            if let Some(previous) = from {
                let prev_dir = self.generation_dir_unchecked(app_name, previous.generation);
                if prev_dir.exists() && Self::is_complete(&prev_dir) {
                    info!(
                        app = app_name,
                        from = to_deployment.generation,
                        to = previous.generation,
                        "rolling back to previous generation"
                    );
                    if let Err(rollback_err) = self.run_activate(app_name, previous, true) {
                        warn!(
                            app = app_name,
                            generation = previous.generation,
                            "rollback also failed: {rollback_err:?}"
                        );
                        self.write_state(
                            app_name,
                            &AppState::Error(
                                AppStateError::new(
                                    to_deployment.generation,
                                    format!(
                                        "activation failed and rollback to generation {} also failed",
                                        previous.generation
                                    ),
                                )
                                .with_from(Some(previous.generation))
                                .with_from_configuration_revision(
                                    previous.configuration_revision,
                                )
                                .with_to_configuration_revision(
                                    to_deployment.configuration_revision,
                                ),
                            ),
                        )?;
                        return Err(err);
                    }
                    // Rollback succeeded.
                    reportify::bail!(
                        "activation of generation {} failed; successfully rolled back to generation {}: {err:?}",
                        to_deployment.generation,
                        previous.generation
                    );
                }
            }
            // No previous generation to roll back to.
            self.write_state(
                app_name,
                &AppState::Error(
                    AppStateError::new(
                        to_deployment.generation,
                        format!("activation failed: {err:?}"),
                    )
                    .with_from(from.map(|deployment| deployment.generation))
                    .with_from_configuration_revision(
                        from.and_then(|deployment| deployment.configuration_revision),
                    )
                    .with_to_configuration_revision(to_deployment.configuration_revision),
                ),
            )?;
            return Err(err);
        }

        Ok(())
    }

    /// Run the orchestrator's activate operation.
    fn run_activate(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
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
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };

        orchestrator
            .activate(&ctx)
            .whatever("orchestrator activation failed")?;

        Self::mark_activated(&gen_dir, deployment.configuration_revision)?;

        self.write_configuration_revision(app_name, deployment.configuration_revision)?;
        self.write_active_state(app_name, deployment)?;
        info!(
            app = app_name,
            generation = deployment.generation,
            recovery,
            "generation activated"
        );
        Ok(())
    }

    /// Run the orchestrator's deactivate operation for a specific generation.
    fn run_deactivate(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        if !gen_dir.exists() {
            return Ok(());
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
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };

        orchestrator
            .deactivate(&ctx)
            .whatever("orchestrator deactivation failed")?;
        Ok(())
    }

    /// Start the workload of an already-active generation.
    ///
    /// The state transitions to `Starting` before the orchestrator is called and back to
    /// `Active` afterwards, ensuring crash recovery can replay the operation if it is
    /// interrupted.
    /// The caller must hold the [`AppLock`] for this app.
    pub fn start_app(&self, _lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let AppState::Active(AppStateActive {
            generation,
            configuration_revision,
        }) = self.read_state(app_name)?
        else {
            reportify::bail!("app {app_name} has no active generation");
        };
        let deployment = AppDeployment::new(generation, configuration_revision);

        self.write_state(
            app_name,
            &AppState::Starting(
                AppStateStarting::new(generation)
                    .with_configuration_revision(configuration_revision),
            ),
        )?;

        let result = self.run_start(app_name, deployment, false);

        // Always transition back to Active regardless of outcome.
        self.write_active_state(app_name, deployment)?;

        result.whatever("failed to start app workload")?;
        info!(app = app_name, "workload started");
        Ok(())
    }

    /// Stop the workload of an already-active generation without deactivating it.
    ///
    /// The state transitions to `Stopping` before the orchestrator is called and back to
    /// `Active` afterwards, ensuring crash recovery can replay the operation if it is
    /// interrupted.
    /// The caller must hold the [`AppLock`] for this app.
    pub fn stop_app(&self, _lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let AppState::Active(AppStateActive {
            generation,
            configuration_revision,
        }) = self.read_state(app_name)?
        else {
            reportify::bail!("app {app_name} has no active generation");
        };
        let deployment = AppDeployment::new(generation, configuration_revision);

        self.write_state(
            app_name,
            &AppState::Stopping(
                AppStateStopping::new(generation)
                    .with_configuration_revision(configuration_revision),
            ),
        )?;

        let result = self.run_stop(app_name, deployment, false);

        // Always transition back to Active regardless of outcome.
        self.write_active_state(app_name, deployment)?;

        result.whatever("failed to stop app workload")?;
        info!(app = app_name, "workload stopped");
        Ok(())
    }

    /// Run the orchestrator's start operation for a specific generation.
    fn run_start(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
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
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        orchestrator
            .start(&ctx)
            .whatever("orchestrator start failed")
    }

    /// Run the orchestrator's stop operation for a specific generation.
    fn run_stop(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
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
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        orchestrator.stop(&ctx).whatever("orchestrator stop failed")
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
    /// reading logs never waits for a transition.
    pub fn read_logs(&self, app_name: &str, query: &LogQuery) -> AppsResult<Vec<AppLogRecord>> {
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

    /// List generations for a given app.
    pub fn list_generations(&self, app_name: &str) -> AppsResult<Vec<ResolvedGeneration>> {
        validate_app_name(app_name)?;
        self.read_directory_format_version(app_name)?;
        let generations_dir = self.generations_dir(app_name);
        let mut generations = Vec::new();
        if !generations_dir.exists() {
            return Ok(generations);
        }
        let entries =
            fs::read_dir(&generations_dir).whatever("unable to read generations directory")?;
        for entry in entries {
            let entry = entry.whatever("unable to read directory entry")?;
            if let Some(name) = entry.file_name().to_str()
                && let Ok(number) = name.parse::<u64>()
            {
                let gen_dir = entry.path();
                let complete = Self::is_complete(&gen_dir);
                let meta_path = gen_dir.join(".rugix").join("generation.json");
                let meta = if let Ok(content) = fs::read_to_string(&meta_path) {
                    serde_json::from_str::<AppGeneration>(&content).ok()
                } else {
                    None
                };
                let meta = meta.unwrap_or_else(|| AppGeneration::new(number, String::new()));
                generations.push(ResolvedGeneration { meta, complete });
            }
        }
        generations.sort_by_key(|g| g.meta.number);
        Ok(generations)
    }

    /// Get the generation whose component and health declarations are published.
    ///
    /// During switching, the previous generation remains published until activation
    /// succeeds. This matches the `current` symlink, including recovery of older apps.
    pub fn contribution_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        Ok(contribution_generation(&self.read_state(app_name)?))
    }

    /// Get the currently active generation number, if any.
    pub fn current_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        Ok(self
            .current_deployment(app_name)?
            .map(|deployment| deployment.generation))
    }

    /// Find the most recently activated generation (by `lastActivated` timestamp).
    ///
    /// Timestamps are parsed rather than compared as strings, because they carry
    /// fractional seconds only when those are non-zero: `…:05Z` sorts after
    /// `…:05.5Z` lexicographically. Generations activated within the same instant
    /// are ordered by generation number.
    pub fn last_activated_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        let generations = self.list_generations(app_name)?;
        let best = generations
            .iter()
            .filter_map(|generation| {
                let activated = generation
                    .meta
                    .last_activated
                    .as_deref()?
                    .parse::<jiff::Timestamp>()
                    .ok()?;
                Some((activated, generation.meta.number))
            })
            .max();
        Ok(best.map(|(_, number)| number))
    }

    /// Return the desired device-specific configuration revision, if any.
    pub fn desired_configuration_revision(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        self.read_configuration_revision(app_name)
    }

    /// Return the orchestrator declared by a generation.
    pub fn read_orchestrator(&self, app_name: &str, generation: u64) -> AppsResult<String> {
        validate_app_name(app_name)?;
        let manifest = manifest::load(&self.generation_dir_unchecked(app_name, generation))?;
        Ok(manifest.orchestrator.into())
    }

    /// Find the generation that [`Self::rollback`] would activate.
    pub fn rollback_target_generation(&self, app_name: &str) -> AppsResult<u64> {
        Ok(self.rollback_target_deployment(app_name)?.generation)
    }

    /// Find the generation and configuration pair restored by rollback.
    fn rollback_target_deployment(&self, app_name: &str) -> AppsResult<AppDeployment> {
        validate_app_name(app_name)?;
        let Some(current) = self.current_generation(app_name)? else {
            reportify::bail!("no current generation to rollback from");
        };
        let generations = self.list_generations(app_name)?;
        let Some(previous) = generations.iter().rev().find(|generation| {
            generation.meta.number < current
                && generation.meta.last_activated.is_some()
                && generation.complete
        }) else {
            reportify::bail!("no previous complete activated generation to rollback to");
        };
        Ok(AppDeployment::new(
            previous.meta.number,
            previous.meta.configuration_revision,
        ))
    }

    /// Rollback: deactivate the current generation and activate the most recent
    /// previous generation that was successfully activated before.
    /// The caller must hold the [`AppLock`] for this app.
    pub fn rollback(&self, _lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        let Some(current) = self.current_deployment(app_name)? else {
            reportify::bail!("no current generation to rollback from");
        };
        let previous = self.rollback_target_deployment(app_name)?;
        self.resolve_configuration(app_name, previous)?;
        info!(
            app = app_name,
            from = current.generation,
            to = previous.generation,
            "rolling back"
        );
        self.do_switch(app_name, Some(current), Some(previous), false)
    }

    /// Remove a generation directory.
    ///
    /// Removes the complete marker first so that an interrupted removal leaves
    /// the generation in an incomplete state rather than appearing valid. Stored
    /// files remain in the store until its next garbage collection.
    fn remove_generation(&self, app_name: &str, gen_number: u64) -> std::io::Result<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, gen_number);
        let complete_marker = gen_dir.join(".rugix/complete");
        if complete_marker.exists() {
            fs::remove_file(&complete_marker)?;
        }
        fs::remove_dir_all(&gen_dir)
    }

    /// Collect the garbage of the store, releasing stored files of generations that no
    /// longer exist.
    ///
    /// This covers generations and apps removed by Rugix Apps as well as by other
    /// means, for example by a Rugix Ctrl version without the store. The store holds
    /// back writers while deciding which refs to keep, and a generation directory is
    /// created before the refs of its files, so refs of a running installation are
    /// always kept.
    pub fn collect_store_garbage(&self) -> AppsResult<GcSummary> {
        self.store
            .gc(|name| self.is_live_ref(name))
            .whatever("unable to collect store garbage")
    }

    /// Whether a ref may still be in use, which a ref of Rugix Apps is while its
    /// generation directory exists.
    fn is_live_ref(&self, name: &str) -> bool {
        let mut components = name.split('/');
        let (Some("apps"), Some(app_name), Some(generation)) =
            (components.next(), components.next(), components.next())
        else {
            return true;
        };
        generation.parse::<u64>().map_or(true, |generation| {
            self.generation_dir_unchecked(app_name, generation).exists()
        })
    }

    /// Garbage collect old generations.
    ///
    /// Generations that were never activated are removed (they are not valid
    /// rollback targets), except for complete generations installed with
    /// `--no-activate` that are newer than every activated generation, which wait
    /// for their activation. Among previously-activated generations, at most `keep`
    /// of the most recent ones are retained. The currently active generation is never
    /// removed. Stored files of removed generations remain in the store until its
    /// next garbage collection.
    /// The caller must hold the [`AppLock`] for this app.
    pub fn gc(&self, _lock: &AppLock, app_name: &str, keep: usize) -> AppsResult<Vec<u64>> {
        validate_app_name(app_name)?;
        let state = self.read_state(app_name)?;
        let protected_generations = state_deployments(&state)
            .into_iter()
            .map(|deployment| deployment.generation)
            .collect::<HashSet<_>>();
        let mut generations = self.list_generations(app_name)?;
        generations.sort_by_key(|g| g.meta.number);
        let mut removed = Vec::new();

        // An activation of a newer generation supersedes generations installed
        // without activation. Generation numbers only grow, unlike the clock.
        let newest_activated = generations
            .iter()
            .filter(|generation| generation.meta.last_activated.is_some())
            .map(|generation| generation.meta.number)
            .max();
        let is_staged = |generation: &ResolvedGeneration| {
            generation.complete
                && generation.meta.staged == Some(true)
                && newest_activated.is_none_or(|newest| generation.meta.number > newest)
        };

        // Remove all never-activated generations that do not wait for activation.
        for generation in &generations {
            if generation.meta.last_activated.is_none()
                && !is_staged(generation)
                && !protected_generations.contains(&generation.meta.number)
            {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    info!(
                        generation = generation.meta.number,
                        "failed to remove generation: {e}"
                    );
                } else {
                    removed.push(generation.meta.number);
                }
            }
        }

        // Among previously-activated generations, keep the most recent `keep`.
        let activated: Vec<_> = generations
            .iter()
            .filter(|generation| {
                generation.meta.last_activated.is_some()
                    && !protected_generations.contains(&generation.meta.number)
            })
            .collect();
        if activated.len() > keep {
            let to_remove = activated.len() - keep;
            for generation in activated.iter().take(to_remove) {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    info!(
                        generation = generation.meta.number,
                        "failed to remove generation: {e}"
                    );
                } else {
                    removed.push(generation.meta.number);
                }
            }
        }

        self.garbage_collect_configuration_revisions(app_name)?;
        removed.sort();
        Ok(removed)
    }

    /// Remove configuration revisions that cannot be used by desired state or rollback.
    fn garbage_collect_configuration_revisions(&self, app_name: &str) -> AppsResult<()> {
        let configurations_dir = self.configurations_dir(app_name);
        if !configurations_dir.exists() {
            return Ok(());
        }

        let mut retained = HashSet::new();
        retained.extend(self.read_configuration_revision(app_name)?);
        for generation in self.list_generations(app_name)? {
            retained.extend(generation.meta.configuration_revision);
        }
        for deployment in state_deployments(&self.read_state(app_name)?) {
            retained.extend(deployment.configuration_revision);
        }

        for entry in fs::read_dir(&configurations_dir)
            .whatever("unable to read app configurations directory")?
        {
            let entry = entry.whatever("unable to read app configuration entry")?;
            let path = entry.path();
            let Some(revision) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse::<u64>().ok())
                .filter(|_| {
                    path.extension().and_then(|extension| extension.to_str()) == Some("json")
                })
            else {
                continue;
            };
            if !retained.contains(&revision)
                && let Err(error) = fs::remove_file(&path)
            {
                warn!(
                    app = app_name,
                    revision, "failed to remove app configuration revision: {error}"
                );
            }
        }
        Ok(())
    }

    /// Remove an app entirely.
    ///
    /// Stored files remain in the store until its next garbage collection.
    /// The caller must hold the [`AppLock`] for this app.
    pub fn remove_app(&self, lock: &AppLock, app_name: &str) -> AppsResult<()> {
        validate_app_name(app_name)?;
        match self.read_state(app_name)? {
            AppState::Inactive => {}
            AppState::Active(_) | AppState::Starting(_) | AppState::Stopping(_) => {
                self.deactivate(lock, app_name)?;
            }
            state @ (AppState::Switching(_) | AppState::Error(_)) => {
                // An interrupted or failed transition may have left the workload of either
                // deployment running, so both are deactivated even if one fails. If any fails,
                // the files stay so that removal can be retried.
                let mut failure = None;
                for deployment in state_deployments(&state) {
                    if let Err(error) = self.run_deactivate(app_name, deployment, true) {
                        warn!(
                            app = app_name,
                            generation = deployment.generation,
                            "unable to deactivate generation for removal: {error:?}"
                        );
                        failure.get_or_insert(error);
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
                self.write_state(app_name, &AppState::Inactive)?;
            }
        }
        let app_dir = self.app_dir(app_name);
        if app_dir.exists() {
            fs::remove_dir_all(&app_dir).whatever("unable to remove app directory")?;
        }
        info!(app = app_name, "app removed");
        Ok(())
    }

    /// Resolve the active generation and configuration pair from lifecycle state.
    pub fn current_deployment(&self, app_name: &str) -> AppsResult<Option<AppDeployment>> {
        let deployment = match self.read_state(app_name)? {
            AppState::Active(state) => Some(AppDeployment::new(
                state.generation,
                state.configuration_revision,
            )),
            AppState::Starting(state) => Some(AppDeployment::new(
                state.generation,
                state.configuration_revision,
            )),
            AppState::Stopping(state) => Some(AppDeployment::new(
                state.generation,
                state.configuration_revision,
            )),
            _ => None,
        };
        Ok(deployment)
    }

    /// Persist a deployment pair as the active lifecycle state.
    fn write_active_state(&self, app_name: &str, deployment: AppDeployment) -> AppsResult<()> {
        self.write_state(
            app_name,
            &AppState::Active(
                AppStateActive::new(deployment.generation)
                    .with_configuration_revision(deployment.configuration_revision),
            ),
        )
    }

    /// Select the generation whose configuration contract currently applies.
    fn configuration_generation(&self, app_name: &str) -> AppsResult<PathBuf> {
        let deployment = self.current_or_newest_complete_deployment(app_name)?;
        Ok(self.generation_dir_unchecked(app_name, deployment.generation))
    }

    /// Select the current deployment or, without one, the newest complete generation.
    fn current_or_newest_complete_deployment(&self, app_name: &str) -> AppsResult<AppDeployment> {
        if let Some(deployment) = self.current_deployment(app_name)? {
            return Ok(deployment);
        }
        let generation = self
            .list_generations(app_name)?
            .into_iter()
            .rev()
            .find(|generation| generation.complete)
            .ok_or_else(|| reportify::whatever!("app {app_name} has no complete generation"))?;
        Ok(AppDeployment::new(generation.meta.number, None))
    }

    /// Reserve a never-reused device-specific configuration revision number.
    fn allocate_configuration_revision(&self, app_name: &str) -> AppsResult<u64> {
        let configurations_dir = self.configurations_dir(app_name);
        let mut maximum = 0;
        if configurations_dir.exists() {
            for entry in fs::read_dir(&configurations_dir)
                .whatever("unable to read app configurations directory")?
            {
                let entry = entry.whatever("unable to read app configuration entry")?;
                let path = entry.path();
                if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                    continue;
                }
                if let Some(revision) = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(|stem| stem.parse::<u64>().ok())
                {
                    maximum = maximum.max(revision);
                }
            }
        }
        let state = self.read_configuration_state(app_name)?;
        maximum = maximum.max(state.last_allocated_revision.unwrap_or(0));
        let revision = maximum
            .checked_add(1)
            .ok_or_else(|| reportify::whatever!("app configuration revision overflow"))?;
        self.write_configuration_state(
            app_name,
            &state.with_last_allocated_revision(Some(revision)),
        )?;
        Ok(revision)
    }

    /// Load and validate the effective configuration for a deployment pair.
    fn resolve_configuration(
        &self,
        app_name: &str,
        deployment: AppDeployment,
    ) -> AppsResult<configuration::EffectiveConfiguration> {
        let generation_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&generation_dir)?;
        let revision_path = deployment
            .configuration_revision
            .map(|revision| self.configuration_path(app_name, revision));
        configuration::load_effective(
            &generation_dir,
            &manifest,
            deployment.configuration_revision,
            revision_path,
        )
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
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use crate::config::apps::AppGeneration;
    use crate::config::apps::AppState;
    use crate::config::apps::AppStateActive;
    use crate::config::apps::AppStateError;
    use crate::config::apps::AppStateSwitching;
    use std::io::Write;

    use crate::apps::files::GenerationFiles;
    use crate::config::apps::AppsConfig;
    use rugix_common::path::ValidatedRelativePath;
    use rugix_store::DEFAULT_CHUNKER;
    use rugix_store::DEFAULT_HASH_ALGORITHM;
    use rugix_store::Store;

    use super::AppDeployment;
    use super::AppLock;
    use super::AppManager;
    use super::finalize_generation_with;

    fn setup_generation(manager: &AppManager, app: &str, generation: u64, script: &str) {
        let dir = manager.generation_dir(app, generation).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.toml"), "orchestrator = \"generic\"\n").unwrap();
        let orchestrator = dir.join("orchestrator");
        std::fs::write(&orchestrator, script).unwrap();
        std::fs::set_permissions(&orchestrator, std::fs::Permissions::from_mode(0o755)).unwrap();
        manager
            .write_generation_metadata(
                &dir,
                &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned()),
            )
            .unwrap();
        AppManager::mark_complete(&dir).unwrap();
    }

    fn write_configuration(manager: &AppManager, app: &str, revision: u64, content: &str) {
        std::fs::create_dir_all(manager.configurations_dir(app)).unwrap();
        std::fs::write(manager.configuration_path(app, revision), content).unwrap();
    }

    /// Activate a generation the way a caller without an explicit document does.
    fn activate(
        manager: &AppManager,
        lock: &AppLock,
        app: &str,
        generation: u64,
    ) -> super::AppsResult<()> {
        let target = manager.prepare_configuration(lock, app, generation, None)?;
        manager.activate_deployment(lock, app, target)
    }

    /// Declare a configuration schema for an existing generation.
    fn declare_configuration_schema(
        manager: &AppManager,
        app: &str,
        generation: u64,
        schema: &str,
    ) {
        let dir = manager.generation_dir(app, generation).unwrap();
        std::fs::write(dir.join("config.schema.json"), schema).unwrap();
        std::fs::write(
            dir.join("app.toml"),
            "orchestrator = \"generic\"\n[configuration]\nschema = \"config.schema.json\"\n",
        )
        .unwrap();
    }

    /// Publication failure restores prior contributions and retains recoverable state.
    #[test]
    fn failed_link_publication_restores_transition_state() {
        // Root bypasses the directory permissions used to inject this failure.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        for recovering_error in [false, true] {
            let tempdir = tempfile::tempdir().unwrap();
            let manager = AppManager::new(
                tempdir.path().join("apps"),
                Store::new(tempdir.path().join("store")),
                AppsConfig::new(),
            );
            setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
            setup_generation(
                &manager,
                "example",
                2,
                r#"#!/bin/sh
case "$1" in
    activate) chmod 300 "$RUGIX_APP_DIR" ;;
    deactivate) touch "$RUGIX_APP_DIR/cleanup" ;;
esac
"#,
            );
            let lock = manager.lock_app("example").unwrap();
            if recovering_error {
                manager
                    .write_state(
                        "example",
                        &AppState::Error(crate::config::apps::AppStateError::new(2, "failed")),
                    )
                    .unwrap();
            } else {
                activate(&manager, &lock, "example", 1).unwrap();
            }
            let result = if recovering_error {
                manager.recover_app(&lock, "example")
            } else {
                activate(&manager, &lock, "example", 2)
            };
            let app_dir = manager.app_dir("example");
            std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(result.is_err());
            assert!(matches!(
                (recovering_error, manager.read_state("example").unwrap()),
                (true, AppState::Error(_)) | (false, AppState::Switching(_))
            ));
            assert!(!app_dir.join("cleanup").exists());
            let current = app_dir.join("current");
            if recovering_error {
                assert_eq!(
                    std::fs::symlink_metadata(&current).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
            } else {
                assert_eq!(
                    std::fs::read_link(&current).unwrap(),
                    std::path::Path::new("generations/1")
                );
                assert_eq!(manager.contribution_generation("example").unwrap(), Some(1));
            }
            std::fs::write(
                manager
                    .generation_dir("example", 2)
                    .unwrap()
                    .join("orchestrator"),
                "#!/bin/sh\nexit 0\n",
            )
            .unwrap();
            manager.recover_app(&lock, "example").unwrap();
            assert_eq!(
                std::fs::read_link(&current).unwrap(),
                std::path::Path::new("generations/2")
            );
        }
    }

    /// Verifies that locking records the directory format and that Rugix Ctrl refuses to
    /// read or change an app directory with a newer format.
    #[test]
    fn app_directories_with_newer_formats_are_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        drop(manager.lock_app("example").unwrap());
        let format_path = manager.directory_format_path("example");
        assert_eq!(
            std::fs::read_to_string(&format_path).unwrap(),
            "{\n  \"formatVersion\": 1\n}"
        );
        manager.read_state("example").unwrap();

        std::fs::write(&format_path, r#"{"formatVersion": 2}"#).unwrap();
        for result in [
            manager.read_state("example").map(drop),
            manager.lock_app("example").map(drop),
            manager.list_generations("example").map(drop),
        ] {
            let error = result.unwrap_err();
            assert!(format!("{error:?}").contains("directory format version 2"));
        }
    }

    /// Component and health paths retain the old generation until activation completes.
    #[test]
    fn current_generation_link_follows_the_app_lifecycle() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        let script = r#"#!/bin/sh
generation=$(basename "$RUGIX_APP_GENERATION_DIR")
case "$1:$generation" in
    activate:1) [ ! -L "$RUGIX_APP_DIR/current" ] || exit 1 ;;
    activate:2) expected=1 ;;
    *) expected=$generation ;;
esac
if [ -n "$expected" ]; then
    for collection in components health/nodes; do
        [ "$(cat "$RUGIX_APP_DIR/current/.rugix/$collection/example.toml")" = "$expected" ] || exit 1
    done
fi
"#;
        for generation in 1..=2 {
            setup_generation(&manager, "example", generation, script);
            let dir = manager.generation_dir("example", generation).unwrap();
            for collection in ["components", "health/nodes"] {
                let directory = dir.join(".rugix").join(collection);
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(directory.join("example.toml"), generation.to_string()).unwrap();
            }
        }
        let lock = manager.lock_app("example").unwrap();
        let current = manager.app_dir("example").join("current");
        for generation in 1..=2 {
            activate(&manager, &lock, "example", generation).unwrap();
            manager.stop_app(&lock, "example").unwrap();
            manager.start_app(&lock, "example").unwrap();
            for collection in ["components", "health/nodes"] {
                assert_eq!(
                    std::fs::read_to_string(
                        current.join(".rugix").join(collection).join("example.toml")
                    )
                    .unwrap(),
                    generation.to_string()
                );
            }
        }
        manager.deactivate(&lock, "example").unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&current).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// Recovery backfills legacy active state, repairs stale links, and preserves other
    /// files.
    #[test]
    fn recovery_reconciles_current_generation_links() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        let lock = manager.lock_app("example").unwrap();
        std::fs::write(
            manager.state_path("example"),
            serde_json::to_vec(&AppState::Active(AppStateActive::new(1))).unwrap(),
        )
        .unwrap();
        let current = manager.app_dir("example").join("current");
        manager.recover_app(&lock, "example").unwrap();
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("generations/1")
        );
        std::fs::remove_file(&current).unwrap();
        std::os::unix::fs::symlink("generations/999", &current).unwrap();
        manager.recover_app(&lock, "example").unwrap();
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("generations/1")
        );
        std::fs::write(
            manager.state_path("example"),
            serde_json::to_vec(&AppState::Inactive).unwrap(),
        )
        .unwrap();
        manager.recover_app(&lock, "example").unwrap();
        assert!(std::fs::symlink_metadata(&current).is_err());
        std::fs::write(&current, "keep").unwrap();
        assert!(manager.recover_app(&lock, "example").is_err());
        assert_eq!(std::fs::read_to_string(&current).unwrap(), "keep");
    }

    #[test]
    fn invalid_app_names_are_rejected_before_lock_paths_are_created() {
        let tempdir = tempfile::tempdir().unwrap();
        let apps_dir = tempdir.path().join("apps");
        let manager = AppManager::new(
            apps_dir,
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );

        assert!(manager.lock_app("../escape").is_err());
        assert!(manager.generation_dir("../escape", 1).is_err());
        assert!(manager.read_state("../escape").is_err());
        assert!(manager.list_generations("../escape").is_err());
        assert!(manager.current_generation("../escape").is_err());
        assert!(manager.app_status("../escape").is_err());
        assert!(!tempdir.path().join("escape").exists());
    }

    /// Failed activation preserves prior contributions through cleanup and rollback.
    #[test]
    fn failed_activation_returns_error_after_successful_rollback() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(
            &manager,
            "example",
            1,
            r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ]
"#,
        );
        setup_generation(
            &manager,
            "example",
            2,
            r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ] || exit 2
[ "$1" = activate ] && exit 1
exit 0
"#,
        );
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(1)))
            .unwrap();

        let error = manager
            .do_switch(
                "example",
                Some(AppDeployment::new(1, None)),
                Some(AppDeployment::new(2, None)),
                false,
            )
            .unwrap_err();
        assert!(format!("{error:?}").contains("successfully rolled back"));
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive { generation: 1, .. })
        ));
        assert_eq!(
            std::fs::read_link(manager.app_dir("example").join("current")).unwrap(),
            std::path::Path::new("generations/1")
        );
    }

    #[test]
    fn successful_activation_returns_success_and_persists_active_state() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");

        manager
            .do_switch("example", None, Some(AppDeployment::new(1, None)), false)
            .unwrap();
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive { generation: 1, .. })
        ));
    }

    #[test]
    fn failed_activation_and_rollback_persist_error_state() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(
            &manager,
            "example",
            1,
            "#!/bin/sh\n[ \"$1\" = activate ] && [ \"$RUGIX_APP_RECOVERY\" = true ] && exit 1\nexit 0\n",
        );
        setup_generation(
            &manager,
            "example",
            2,
            "#!/bin/sh\n[ \"$1\" = activate ] && exit 1\nexit 0\n",
        );
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(1)))
            .unwrap();

        assert!(
            manager
                .do_switch(
                    "example",
                    Some(AppDeployment::new(1, None)),
                    Some(AppDeployment::new(2, None)),
                    false,
                )
                .is_err()
        );
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Error(_)
        ));
        let current = manager.app_dir("example").join("current");
        assert!(std::fs::symlink_metadata(&current).is_err());
        std::os::unix::fs::symlink("generations/1", &current).unwrap();
        let lock = manager.lock_app("example").unwrap();
        manager.recover_app(&lock, "example").unwrap();
        assert!(std::fs::symlink_metadata(&current).is_err());
    }

    /// Verifies recovery activates the exact generation and configuration revision
    /// requested.
    #[test]
    fn interrupted_switch_is_recovered_to_the_requested_deployment() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        setup_generation(
            &manager,
            "example",
            2,
            r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ]
"#,
        );
        write_configuration(&manager, "example", 1, r#"{"revision":1}"#);
        write_configuration(&manager, "example", 2, r#"{"revision":2}"#);
        manager
            .write_configuration_revision("example", Some(1))
            .unwrap();
        manager
            .write_state(
                "example",
                &AppState::Switching(
                    AppStateSwitching::new()
                        .with_from(Some(1))
                        .with_from_configuration_revision(Some(1))
                        .with_to(Some(2))
                        .with_to_configuration_revision(Some(2)),
                ),
            )
            .unwrap();

        assert_eq!(manager.contribution_generation("example").unwrap(), Some(1));
        let current = manager.app_dir("example").join("current");
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("generations/1")
        );
        std::fs::remove_file(&current).unwrap();
        std::os::unix::fs::symlink("generations/2", &current).unwrap();
        let lock = manager.lock_app("example").unwrap();
        manager.recover_app(&lock, "example").unwrap();
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 2,
                configuration_revision: Some(2),
            })
        ));
        assert_eq!(
            manager.read_configuration("example").unwrap(),
            Some(crate::apps::configuration::parse(r#"{"revision":2}"#).unwrap())
        );
        assert_eq!(
            std::fs::read_link(manager.app_dir("example").join("current")).unwrap(),
            std::path::Path::new("generations/2")
        );
    }

    /// Verifies removal deactivates both deployments of an interrupted switch, even if
    /// the first fails, and keeps the app for a retry if a deactivation fails.
    #[test]
    fn removal_deactivates_the_deployments_of_an_interrupted_switch() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        let log = tempdir.path().join("deactivations");
        let failure = tempdir.path().join("fail");
        let script = format!(
            r#"#!/bin/sh
[ "$1" = deactivate ] || exit 0
generation=$(basename "$RUGIX_APP_GENERATION_DIR")
echo "$generation" >> "{}"
[ "$generation" != 1 ] || [ ! -e "{}" ]
"#,
            log.display(),
            failure.display()
        );
        for generation in 1..=2 {
            setup_generation(&manager, "example", generation, &script);
        }
        manager
            .write_state(
                "example",
                &AppState::Switching(AppStateSwitching::new().with_from(Some(1)).with_to(Some(2))),
            )
            .unwrap();

        let lock = manager.lock_app("example").unwrap();
        std::fs::write(&failure, "").unwrap();
        manager.remove_app(&lock, "example").unwrap_err();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "1\n2\n");
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Switching(_)
        ));

        std::fs::remove_file(&failure).unwrap();
        manager.remove_app(&lock, "example").unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "1\n2\n1\n2\n");
        assert!(!manager.app_dir("example").exists());
    }

    /// Verifies updates use desired configuration and rollback restores the old pairing.
    #[test]
    fn app_update_and_rollback_use_their_expected_configuration_revisions() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
        write_configuration(&manager, "example", 1, r#"{"revision":1}"#);
        write_configuration(&manager, "example", 2, r#"{"revision":2}"#);
        AppManager::mark_activated(&manager.generation_dir("example", 1).unwrap(), Some(1))
            .unwrap();
        manager
            .write_configuration_revision("example", Some(2))
            .unwrap();
        manager
            .write_state(
                "example",
                &AppState::Active(AppStateActive::new(1).with_configuration_revision(Some(1))),
            )
            .unwrap();
        let lock = manager.lock_app("example").unwrap();

        activate(&manager, &lock, "example", 2).unwrap();
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 2,
                configuration_revision: Some(2),
            })
        ));

        let current = manager.app_dir("example").join("current");
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("generations/2")
        );
        manager.rollback(&lock, "example").unwrap();
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("generations/1")
        );
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 1,
                configuration_revision: Some(1),
            })
        ));
        assert_eq!(
            manager.read_configuration_revision("example").unwrap(),
            Some(1)
        );
    }

    /// Verifies configuration set while inactive becomes the next activation's
    /// configuration.
    #[test]
    fn inactive_configuration_is_used_during_the_next_activation() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        let lock = manager.lock_app("example").unwrap();
        let configuration = crate::apps::configuration::parse(r#"{"enabled":true}"#).unwrap();

        assert_eq!(
            manager
                .set_configuration(&lock, "example", &configuration)
                .unwrap(),
            1
        );
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Inactive
        ));

        activate(&manager, &lock, "example", 1).unwrap();
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 1,
                configuration_revision: Some(1),
            })
        ));
    }

    /// Verifies a generation whose schema rejects the carried-forward document can
    /// still be activated with a document supplied for that generation.
    #[test]
    fn activating_a_generation_with_a_stricter_schema_requires_a_matching_document() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
        declare_configuration_schema(
            &manager,
            "example",
            2,
            r#"{"type":"object","required":["endpoint"]}"#,
        );
        write_configuration(&manager, "example", 1, r#"{"url":"https://example.com"}"#);
        manager
            .write_configuration_revision("example", Some(1))
            .unwrap();
        manager
            .write_state(
                "example",
                &AppState::Active(AppStateActive::new(1).with_configuration_revision(Some(1))),
            )
            .unwrap();
        let lock = manager.lock_app("example").unwrap();

        assert!(activate(&manager, &lock, "example", 2).is_err());
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 1,
                configuration_revision: Some(1),
            })
        ));

        let migrated =
            crate::apps::configuration::parse(r#"{"endpoint":"mqtts://example.com"}"#).unwrap();
        let target = manager
            .prepare_configuration(&lock, "example", 2, Some(&migrated))
            .unwrap();
        assert_eq!(target, AppDeployment::new(2, Some(2)));
        manager
            .activate_deployment(&lock, "example", target)
            .unwrap();

        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 2,
                configuration_revision: Some(2),
            })
        ));
        assert_eq!(
            manager.read_configuration("example").unwrap(),
            Some(migrated)
        );
    }

    /// Verifies the most recently activated generation is found even when timestamps
    /// differ only in whether they carry fractional seconds.
    #[test]
    fn the_last_activated_generation_is_ordered_by_instant() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for generation in 1..=3 {
            setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
        }
        // Generation 2 activated half a second after generation 3, but sorts before it
        // as a string, because `Z` is greater than `.`.
        for (generation, activated) in [
            (1, "2026-07-13T00:00:00Z"),
            (3, "2026-07-13T00:00:05Z"),
            (2, "2026-07-13T00:00:05.5Z"),
        ] {
            let dir = manager.generation_dir("example", generation).unwrap();
            manager
                .write_generation_metadata(
                    &dir,
                    &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned())
                        .with_last_activated(Some(activated.to_owned().into())),
                )
                .unwrap();
        }

        assert_eq!(
            manager.last_activated_generation("example").unwrap(),
            Some(2)
        );
    }

    /// Verifies re-applying an active document leaves the workload alone while new
    /// content never reuses a collected revision number.
    #[test]
    fn setting_an_identical_configuration_reuses_its_revision() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(
            &manager,
            "example",
            1,
            "#!/bin/sh\n[ \"$1\" = activate ] && echo x >> \"$RUGIX_APP_DATA_DIR/activations\"\nexit 0\n",
        );
        std::fs::create_dir_all(manager.data_dir("example")).unwrap();
        let activations = manager.data_dir("example").join("activations");
        let count = || {
            std::fs::read_to_string(&activations)
                .unwrap_or_default()
                .lines()
                .count()
        };
        let lock = manager.lock_app("example").unwrap();
        let first = crate::apps::configuration::parse(r#"{"enabled":true}"#).unwrap();
        let second = crate::apps::configuration::parse(r#"{"enabled":false}"#).unwrap();

        activate(&manager, &lock, "example", 1).unwrap();
        assert_eq!(count(), 1);
        assert_eq!(
            manager.set_configuration(&lock, "example", &first).unwrap(),
            1
        );
        assert_eq!(count(), 2);
        assert_eq!(
            manager.set_configuration(&lock, "example", &first).unwrap(),
            1
        );
        assert_eq!(count(), 2);
        assert_eq!(
            manager
                .set_configuration(&lock, "example", &second)
                .unwrap(),
            2
        );
        assert_eq!(count(), 3);

        manager.gc(&lock, "example", 1).unwrap();
        assert!(!manager.configuration_path("example", 1).exists());
        assert_eq!(
            manager.set_configuration(&lock, "example", &first).unwrap(),
            3
        );
    }

    /// Verifies configuration changes cannot overwrite lifecycle recovery intent.
    #[test]
    fn configuration_changes_require_a_stable_lifecycle_state() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        manager
            .write_state(
                "example",
                &AppState::Switching(AppStateSwitching::new().with_to(Some(1))),
            )
            .unwrap();
        let lock = manager.lock_app("example").unwrap();
        let configuration = crate::apps::configuration::parse("{}").unwrap();

        assert!(
            manager
                .set_configuration(&lock, "example", &configuration)
                .is_err()
        );
        assert!(!manager.configurations_dir("example").exists());
    }

    /// Verifies a failed configuration switch restores the last working revision.
    #[test]
    fn failed_configuration_application_restores_the_last_working_revision() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        setup_generation(
            &manager,
            "example",
            1,
            "#!/bin/sh\nif [ \"$1\" = activate ] && grep -q '\"fail\": true' \"$RUGIX_APP_CONFIG_PATH\"; then exit 1; fi\nexit 0\n",
        );
        declare_configuration_schema(
            &manager,
            "example",
            1,
            r#"{"type":"object","properties":{"fail":{"type":"boolean"}},"required":["fail"]}"#,
        );
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(1)))
            .unwrap();
        let lock = manager.lock_app("example").unwrap();

        let working = crate::apps::configuration::parse(r#"{"fail":false}"#).unwrap();
        assert_eq!(
            manager
                .set_configuration(&lock, "example", &working)
                .unwrap(),
            1
        );
        let failing = crate::apps::configuration::parse(r#"{"fail":true}"#).unwrap();
        assert!(
            manager
                .set_configuration(&lock, "example", &failing)
                .is_err()
        );

        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive {
                generation: 1,
                configuration_revision: Some(1),
            })
        ));
        assert_eq!(
            manager.read_configuration("example").unwrap(),
            Some(working.clone())
        );

        manager.gc(&lock, "example", 1).unwrap();
        assert!(!manager.configuration_path("example", 2).exists());
    }

    #[test]
    fn garbage_collection_preserves_current_and_recent_rollback_generation() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for generation in 1..=4 {
            setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
        }
        for generation in 1..=3 {
            AppManager::mark_activated(
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
        }
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(3)))
            .unwrap();

        let lock = manager.lock_app("example").unwrap();
        assert_eq!(manager.gc(&lock, "example", 1).unwrap(), vec![1, 4]);
        assert!(manager.generation_dir("example", 2).unwrap().exists());
        assert!(manager.generation_dir("example", 3).unwrap().exists());
    }

    /// Verifies that garbage collection keeps complete generations installed without
    /// activation until a newer generation is activated.
    #[test]
    fn garbage_collection_keeps_staged_generations_until_superseded() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for generation in 1..=5 {
            setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
        }
        // Generation 2 is staged but superseded by the activation of generation 3.
        // Generation 4 waits for its activation. Generation 5 is a staged
        // installation that was interrupted.
        for generation in [2, 4, 5] {
            let dir = manager.generation_dir("example", generation).unwrap();
            manager
                .write_generation_metadata(
                    &dir,
                    &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned())
                        .with_staged(Some(true)),
                )
                .unwrap();
        }
        std::fs::remove_file(
            manager
                .generation_dir("example", 5)
                .unwrap()
                .join(".rugix/complete"),
        )
        .unwrap();
        for generation in [1, 3] {
            AppManager::mark_activated(
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
        }
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(3)))
            .unwrap();

        let lock = manager.lock_app("example").unwrap();
        assert_eq!(manager.gc(&lock, "example", 0).unwrap(), vec![1, 2, 5]);
        assert!(manager.generation_dir("example", 4).unwrap().exists());

        AppManager::mark_activated(&manager.generation_dir("example", 4).unwrap(), None).unwrap();
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(4)))
            .unwrap();
        assert_eq!(manager.gc(&lock, "example", 0).unwrap(), vec![3]);
    }

    /// Store a file for a generation without creating the generation.
    fn store_file(manager: &AppManager, app: &str, generation: u64) {
        let mut writer = manager
            .store()
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        write!(writer, "{app}/{generation}").unwrap();
        let path = ValidatedRelativePath::new("images/app.tar").unwrap();
        writer
            .commit(&GenerationFiles::file_ref(app, generation, &path))
            .unwrap();
    }

    /// Verifies that garbage collection removes the refs of stored files of removed
    /// and missing generations and apps, so that the store can free their content.
    #[test]
    fn garbage_collection_releases_stored_files_of_removed_generations() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for generation in 1..=3 {
            setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
            AppManager::mark_activated(
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
        }
        manager
            .write_state("example", &AppState::Active(AppStateActive::new(3)))
            .unwrap();
        // Generation 9 and the app `removed` do not exist, as after a removal by a
        // Rugix Ctrl version without the store.
        for (app, generation) in [
            ("example", 1),
            ("example", 3),
            ("example", 9),
            ("removed", 1),
        ] {
            store_file(&manager, app, generation);
        }

        let lock = manager.lock_app("example").unwrap();
        assert_eq!(manager.gc(&lock, "example", 0).unwrap(), vec![1, 2]);
        let summary = manager.collect_store_garbage().unwrap();
        assert_eq!((summary.removed_refs, summary.removed_objects), (3, 3));
        let refs = manager
            .store()
            .list(None)
            .unwrap()
            .into_iter()
            .map(|stored| stored.name)
            .collect::<Vec<_>>();
        assert_eq!(refs, ["apps/example/3/images/app.tar"]);
    }

    /// Verifies that a new generation does not inherit stored files left behind by an
    /// earlier generation with the same number.
    #[test]
    fn new_generations_do_not_inherit_stale_stored_files() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        store_file(&manager, "example", 1);

        let lock = manager.lock_app("example").unwrap();
        let (generation, _) = manager.create_generation(&lock, "example").unwrap();
        assert_eq!(generation, 1);
        assert!(manager.store().list(None).unwrap().is_empty());
    }

    /// Verifies garbage collection retains only revisions required for rollback.
    #[test]
    fn garbage_collection_preserves_only_configuration_revisions_needed_for_rollback() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for generation in 1..=2 {
            setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
        }
        for (generation, revision) in [(1, 1), (2, 2)] {
            AppManager::mark_activated(
                &manager.generation_dir("example", generation).unwrap(),
                Some(revision),
            )
            .unwrap();
        }
        let configurations_dir = manager.configurations_dir("example");
        std::fs::create_dir_all(&configurations_dir).unwrap();
        for revision in 1..=3 {
            std::fs::write(
                manager.configuration_path("example", revision),
                format!("{{\"revision\":{revision}}}"),
            )
            .unwrap();
        }
        manager
            .write_configuration_revision("example", Some(2))
            .unwrap();
        manager
            .write_state(
                "example",
                &AppState::Active(AppStateActive::new(2).with_configuration_revision(Some(2))),
            )
            .unwrap();

        let lock = manager.lock_app("example").unwrap();
        manager.gc(&lock, "example", 1).unwrap();

        assert!(manager.configuration_path("example", 1).exists());
        assert!(manager.configuration_path("example", 2).exists());
        assert!(!manager.configuration_path("example", 3).exists());

        assert_eq!(manager.gc(&lock, "example", 0).unwrap(), vec![1]);
        assert!(!manager.configuration_path("example", 1).exists());
        assert!(manager.configuration_path("example", 2).exists());
    }

    /// Verifies GC preserves both sides of interrupted and failed lifecycle switches.
    #[test]
    fn garbage_collection_preserves_recovery_deployments() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        );
        for (app, state) in [
            (
                "switching",
                AppState::Switching(
                    AppStateSwitching::new()
                        .with_from(Some(1))
                        .with_from_configuration_revision(Some(1))
                        .with_to(Some(2))
                        .with_to_configuration_revision(Some(2)),
                ),
            ),
            (
                "error",
                AppState::Error(
                    AppStateError::new(2, "activation and rollback failed".to_owned())
                        .with_from(Some(1))
                        .with_from_configuration_revision(Some(1))
                        .with_to_configuration_revision(Some(2)),
                ),
            ),
        ] {
            for generation in 1..=3 {
                setup_generation(&manager, app, generation, "#!/bin/sh\nexit 0\n");
                write_configuration(
                    &manager,
                    app,
                    generation,
                    &format!(r#"{{"revision":{generation}}}"#),
                );
            }
            AppManager::mark_activated(&manager.generation_dir(app, 1).unwrap(), Some(1)).unwrap();
            manager.write_configuration_revision(app, Some(1)).unwrap();
            manager.write_state(app, &state).unwrap();

            let lock = manager.lock_app(app).unwrap();
            assert_eq!(manager.gc(&lock, app, 0).unwrap(), vec![3]);
            assert!(manager.generation_dir(app, 1).unwrap().exists());
            assert!(manager.generation_dir(app, 2).unwrap().exists());
            assert!(manager.configuration_path(app, 1).exists());
            assert!(manager.configuration_path(app, 2).exists());
            assert!(!manager.configuration_path(app, 3).exists());
        }
    }

    #[test]
    fn synchronization_failure_prevents_generation_completion() {
        let completed = std::cell::Cell::new(false);
        let result = finalize_generation_with(
            || -> super::AppsResult<()> { reportify::bail!("injected synchronization failure") },
            || {
                completed.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!completed.get());
    }
}
