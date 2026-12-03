//! Persisted lifecycle state of apps.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use reportify::ResultExt;

use crate::apps::AppsResult;
use crate::config::apps::AppState;
use crate::config::apps::AppStateActive;

use super::AppDeployment;
use super::AppManager;
use super::contribution_generation;
use super::validate_app_name;

impl AppManager {
    /// Write the state of an app.
    pub(super) fn write_state(&self, app_name: &str, state: &AppState) -> AppsResult<()> {
        let path = self.state_path(app_name);
        let content =
            serde_json::to_string_pretty(state).whatever("unable to serialize app state")?;
        rugix_fs::fsutils::atomic_write(&path, content.as_bytes())
            .whatever("unable to write app state")?;
        self.sync_current_generation(app_name, state)
    }

    /// Reconcile the derived generation symlink with the durable lifecycle state.
    pub(super) fn sync_current_generation(
        &self,
        app_name: &str,
        state: &AppState,
    ) -> AppsResult<()> {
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
    pub(super) fn write_active_state(
        &self,
        app_name: &str,
        deployment: AppDeployment,
    ) -> AppsResult<()> {
        self.write_state(
            app_name,
            &AppState::Active(
                AppStateActive::new(deployment.generation)
                    .with_configuration_revision(deployment.configuration_revision),
            ),
        )
    }

    /// Select the current deployment or, without one, the newest complete generation.
    pub(super) fn current_or_newest_complete_deployment(
        &self,
        app_name: &str,
    ) -> AppsResult<AppDeployment> {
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
}
