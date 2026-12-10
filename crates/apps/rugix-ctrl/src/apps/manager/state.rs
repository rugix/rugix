//! Persisted lifecycle state of apps.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_fs::durable::ReplaceError;
use tracing::warn;

use super::AppDeployment;
use super::AppManager;
use super::contribution_generation;
use super::floors::record_floor;
use super::validate_app_name;
use crate::apps::AppsResult;
use crate::schema::apps::AppState;
use crate::schema::apps::AppStateActive;

/// Failure to replace the state record of an app.
enum ReplaceFailure {
    /// The record was not replaced and keeps its old content.
    NotReplaced(reportify::Report<crate::apps::AppsError>),
    /// The record was replaced, but the replacement may not survive a crash.
    Unsynced(reportify::Report<crate::apps::AppsError>),
}

impl AppManager {
    /// Write the state of an app.
    pub(crate) fn write_state(&self, app_name: &str, state: &AppState) -> AppsResult<()> {
        match self.replace_state(app_name, state) {
            Ok(()) => {}
            Err(ReplaceFailure::NotReplaced(error) | ReplaceFailure::Unsynced(error)) => {
                return Err(error);
            }
        }
        self.sync_current_generation(app_name, state)
    }

    /// Replace the state record of an app.
    ///
    /// A record that carries the floor of the active generation is replaced only once
    /// the floor is recorded, unless the new record carries the same floor, so that the
    /// floor of a committed activation is never lost.
    fn replace_state(&self, app_name: &str, state: &AppState) -> Result<(), ReplaceFailure> {
        let previous = self
            .read_state(app_name)
            .map_err(ReplaceFailure::NotReplaced)?;
        let outgoing = record_floor(&previous).map_err(ReplaceFailure::NotReplaced)?;
        let incoming = record_floor(state).map_err(ReplaceFailure::NotReplaced)?;
        if let Some(floor) = outgoing
            && incoming.as_ref() != Some(&floor)
        {
            self.complete_floor(app_name)
                .map_err(ReplaceFailure::NotReplaced)?;
        }
        let content = serde_json::to_string_pretty(state)
            .whatever("unable to serialize app state")
            .map_err(ReplaceFailure::NotReplaced)?;
        rugix_fs::durable::atomic_replace(&self.state_path(app_name), content.as_bytes()).map_err(
            |error| match error {
                ReplaceError::NotReplaced(error) => ReplaceFailure::NotReplaced(
                    Err::<(), _>(error)
                        .whatever("unable to write app state")
                        .unwrap_err(),
                ),
                ReplaceError::Unsynced(error) => ReplaceFailure::Unsynced(
                    Err::<(), _>(error)
                        .whatever("unable to synchronize app state")
                        .unwrap_err(),
                ),
            },
        )
    }

    /// Persist `deployment` as active, which commits its activation.
    ///
    /// Once the record is replaced, the activation is committed: a failure to make the
    /// record durable, update the `current` link, or record the floor is logged rather
    /// than returned, so that the caller does not roll back a committed activation.
    /// Recovery and the next state write repair them. Only a failure before the record
    /// is replaced fails the activation.
    pub(crate) fn commit_active_state(
        &self,
        app_name: &str,
        deployment: AppDeployment,
    ) -> AppsResult<()> {
        let state = self.active_state(app_name, deployment)?;
        match self.replace_state(app_name, &state) {
            Ok(()) => {}
            Err(ReplaceFailure::NotReplaced(error)) => return Err(error),
            Err(ReplaceFailure::Unsynced(error)) => {
                // The record may not survive a crash, so its floor is not recorded.
                warn!(
                    app = app_name,
                    generation = deployment.generation,
                    "activation committed, but its state may not be durable, recovery \
                     completes it: {error:?}"
                );
                return Ok(());
            }
        }
        if let Err(error) = self.sync_current_generation(app_name, &state) {
            warn!(
                app = app_name,
                "unable to update current generation link: {error:?}"
            );
        }
        // A failed system trial falls back to Rugix Ctrl releases that drop the floor
        // from the record when they rewrite it, so it is recorded right away.
        match record_floor(&state) {
            Ok(Some(floor)) => {
                if let Err(error) = self.raise_floor(app_name, &floor) {
                    warn!(app = app_name, "unable to record app floor: {error:?}");
                }
            }
            Ok(None) => {}
            Err(error) => warn!(app = app_name, "invalid app floor: {error:?}"),
        }
        Ok(())
    }

    /// Record the floor that the state record of an app carries, once the record is
    /// durable.
    ///
    /// Completes an activation whose record [`Self::commit_active_state`] replaced but
    /// could not make durable, which therefore did not record its floor. Before a record
    /// with a floor is replaced by one without it, this records its floor, so that the
    /// floor is promoted only from a record that survives a crash.
    pub(crate) fn complete_floor(&self, app_name: &str) -> AppsResult<()> {
        let path = self.state_path(app_name);
        let content = match fs::read(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).whatever("unable to read app state"),
        };
        let state: AppState =
            serde_json::from_slice(&content).whatever("unable to parse app state")?;
        let Some(floor) = record_floor(&state)? else {
            return Ok(());
        };
        if !self
            .recorded_floor(app_name)?
            .is_some_and(|recorded| recorded >= floor)
        {
            // Rewriting the record makes it durable, so that the floor is recorded only
            // for an activation that survives a crash.
            rugix_fs::durable::atomic_write(&path, &content)
                .whatever("unable to synchronize app state")?;
        }
        self.raise_floor(app_name, &floor)
    }

    /// Reconcile the derived generation symlink with the durable lifecycle state.
    pub(crate) fn sync_current_generation(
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
    pub(crate) fn write_active_state(
        &self,
        app_name: &str,
        deployment: AppDeployment,
    ) -> AppsResult<()> {
        let state = self.active_state(app_name, deployment)?;
        self.write_state(app_name, &state)
    }

    /// Record naming `deployment` as active, with the floor of its generation.
    fn active_state(&self, app_name: &str, deployment: AppDeployment) -> AppsResult<AppState> {
        Ok(AppState::Active(
            AppStateActive::new(deployment.generation)
                .with_configuration_revision(deployment.configuration_revision)
                .with_version_floor(
                    self.generation_floor(app_name, deployment.generation)?
                        .map(Into::into),
                ),
        ))
    }

    /// Select the current deployment or, without one, the newest complete generation.
    pub(crate) fn current_or_newest_complete_deployment(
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
