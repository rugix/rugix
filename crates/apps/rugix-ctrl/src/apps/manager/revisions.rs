//! Device-specific configuration revisions of apps.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_authorization::AppLifecycle;
use rugix_authorization::ConfigurationChange;
use rugix_bundle_core::VerifiedBundle;
use tracing::info;
use tracing::warn;

use super::AppDeployment;
use super::AppLock;
use super::AppManager;
use super::validate_app_name;
use crate::apps::AppsResult;
use crate::apps::configuration;
use crate::apps::manifest;
use crate::schema::apps::AppConfiguration;
use crate::schema::apps::AppConfigurationState;
use crate::schema::apps::AppState;

impl AppManager {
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
        rugix_fs::durable::atomic_write(&self.configuration_state_path(app_name), &content)
            .whatever("unable to write app configuration state")
    }

    /// Read the desired device-specific configuration revision.
    pub(crate) fn read_configuration_revision(&self, app_name: &str) -> AppsResult<Option<u64>> {
        Ok(self.read_configuration_state(app_name)?.revision)
    }

    /// Persist the desired device-specific configuration revision.
    pub(crate) fn write_configuration_revision(
        &self,
        app_name: &str,
        revision: Option<u64>,
    ) -> AppsResult<()> {
        let state = self
            .read_configuration_state(app_name)?
            .with_revision(revision);
        self.write_configuration_state(app_name, &state)
    }

    /// Return the effective application configuration, given the requester's `lifecycle`
    /// permit.
    pub fn read_configuration(
        &self,
        app_name: &str,
        _lifecycle: &AppLifecycle,
    ) -> AppsResult<Option<AppConfiguration>> {
        validate_app_name(app_name)?;
        let generation = self.configuration_generation(app_name)?;
        let manifest = manifest::load(&generation)?;
        let revision = self.read_configuration_revision(app_name)?;
        let revision_path = revision.map(|revision| self.configuration_path(app_name, revision));
        Ok(configuration::load_effective(&generation, &manifest, revision_path)?.value)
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

    /// Store and apply a new device-specific JSON configuration revision, given the
    /// requester's `lifecycle` permit.
    #[tracing::instrument(level = "info", skip_all, fields(app = lock.app()))]
    pub fn set_configuration(
        &self,
        lock: &AppLock,
        value: &AppConfiguration,
        _lifecycle: &AppLifecycle,
    ) -> AppsResult<u64> {
        let app_name = lock.app();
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
    /// A supplied document, which needs the requester's permission to change the
    /// configuration, is validated against the configuration schema declared by
    /// `generation` and stored as a revision. This is what allows a generation that
    /// tightens its schema to be installed together with a document satisfying it,
    /// since [`Self::set_configuration`] can only validate against the generation an
    /// app currently runs. Without a document, the app's desired revision is carried
    /// forward.
    ///
    /// The resulting effective configuration is validated against the generation, so
    /// callers can fail an installation before any workload is stopped.
    #[tracing::instrument(level = "info", skip(self, lock, configuration), fields(app = lock.app()))]
    pub fn prepare_configuration(
        &self,
        lock: &AppLock,
        generation: u64,
        configuration: Option<(&AppConfiguration, ConfigurationChange<'_, VerifiedBundle>)>,
    ) -> AppsResult<AppDeployment> {
        let app_name = lock.app();
        let revision = match configuration {
            Some((configuration, change)) => {
                if !change.permits(app_name) {
                    reportify::bail!(
                        "setting the configuration of app {app_name} is not permitted"
                    );
                }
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
        super::generations::sync_directory(&self.app_dir(app_name))?;
        rugix_fs::durable::atomic_write(&self.configuration_path(app_name, revision), &content)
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

    /// Return the desired device-specific configuration revision, if any.
    pub fn desired_configuration_revision(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        self.read_configuration_revision(app_name)
    }

    /// Select the generation whose configuration contract currently applies.
    fn configuration_generation(&self, app_name: &str) -> AppsResult<PathBuf> {
        let deployment = self.current_or_newest_complete_deployment(app_name)?;
        Ok(self.generation_dir_unchecked(app_name, deployment.generation))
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
    pub(crate) fn resolve_configuration(
        &self,
        app_name: &str,
        deployment: AppDeployment,
    ) -> AppsResult<configuration::EffectiveConfiguration> {
        let generation_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&generation_dir)?;
        let revision_path = deployment
            .configuration_revision
            .map(|revision| self.configuration_path(app_name, revision));
        configuration::load_effective(&generation_dir, &manifest, revision_path)
    }
}
