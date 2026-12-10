//! Version floors of apps recorded on the device.
//!
//! An app's floor rises when the activation of a generation that declares a higher
//! floor commits. The record that commits the activation, an `Active` app state, carries
//! the floor in the same write. Before any write replaces such a record with one that
//! does not carry the same floor, the floor is recorded in the app's ledger file, which
//! lives next to the apps directory, so that removing the app keeps it and a factory
//! reset clears it. The effective floor is the higher of the ledger and the floor of the
//! current record.
//!
//! This module creates the [`AppFloor`] values that admission decisions take, which
//! `trusted-calls.toml` enforces. Changes here change which versions a
//! device accepts, so it is part of Rugix's audited critical path.

use std::fs;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_admission::AppFloor;
use rugix_admission::component_set::Version;

use super::AppLock;
use super::AppManager;
use super::validate_app_name;
use crate::apps::AppsResult;
use crate::schema::apps::AppState;

impl AppManager {
    /// Ledger file of the floor of `app`.
    fn floor_path(&self, app: &str) -> AppsResult<PathBuf> {
        validate_app_name(app)?;
        Ok(self.apps_dir.with_file_name("app-floors").join(app))
    }

    /// Floor of `app` recorded in its ledger file, if any.
    ///
    /// Fails if the file cannot be read or does not hold a version.
    pub(crate) fn recorded_floor(&self, app: &str) -> AppsResult<Option<Version>> {
        let path = self.floor_path(app)?;
        match fs::read_to_string(&path) {
            Ok(content) => Version::parse(content.trim())
                .map(Some)
                .whatever("invalid recorded app floor"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).whatever("unable to read recorded app floor"),
        }
    }

    /// Durably raise the recorded floor of `app` to `floor`, keeping a higher recorded
    /// floor.
    ///
    /// The caller holds the lock of `app`, which serializes the writes of its ledger.
    pub(crate) fn raise_floor(&self, app: &str, floor: &Version) -> AppsResult<()> {
        self.raise_floor_with(
            app,
            floor,
            |path, content| {
                rugix_fs::durable::atomic_write(path, content)
                    .whatever("unable to record app floor")
            },
            sync_ledger,
        )
    }

    /// Raise the recorded floor of `app` with `write` unless a recorded floor is at least
    /// as high, then make the ledger durable with `sync`.
    pub(super) fn raise_floor_with(
        &self,
        app: &str,
        floor: &Version,
        write: impl FnOnce(&Path, &[u8]) -> AppsResult<()>,
        sync: impl FnOnce(&Path) -> AppsResult<()>,
    ) -> AppsResult<()> {
        let path = self.floor_path(app)?;
        if !self
            .recorded_floor(app)?
            .is_some_and(|recorded| recorded >= *floor)
        {
            write(&path, floor.to_string().as_bytes())?;
        }
        // An earlier write may have replaced the file or created its directory without
        // making them durable.
        sync(&path)
    }

    /// Effective floor of `app`: the higher of its recorded floor and the floor that the
    /// record of its active generation carries.
    pub(crate) fn effective_floor(&self, app: &str) -> AppsResult<Option<Version>> {
        let recorded = self.recorded_floor(app)?;
        let active = record_floor(&self.read_state(app)?)?;
        Ok(recorded.max(active))
    }
}

/// Make the ledger file at `path` and its directory entries durable.
fn sync_ledger(path: &Path) -> AppsResult<()> {
    let ledger = path.parent().expect("ledger files are in a directory");
    for path in [path, ledger, ledger.parent().unwrap_or(Path::new("/"))] {
        fs::File::open(path)
            .and_then(|file| file.sync_all())
            .whatever("unable to synchronize recorded app floor")?;
    }
    Ok(())
}

/// Floor that an app state record carries, which only the records naming an active
/// generation do.
///
/// Fails if the floor is not a version.
pub(crate) fn record_floor(state: &AppState) -> AppsResult<Option<Version>> {
    let floor = match state {
        AppState::Active(state) => state.version_floor.as_deref(),
        AppState::Starting(state) => state.version_floor.as_deref(),
        AppState::Stopping(state) => state.version_floor.as_deref(),
        AppState::Inactive | AppState::Switching(_) | AppState::Error(_) => None,
    };
    floor
        .map(|floor| Version::parse(floor).whatever("invalid app floor in app state"))
        .transpose()
}

/// Floor of the app that `lock` protects for an admission decision.
///
/// This is the only place that creates [`AppFloor`] values, so that decisions always
/// consider the effective floor. The floor borrows `lock`: every change of the floor
/// holds the app's lock, so the floor stays current while the lock is held.
pub(crate) fn load_floor<'lock>(
    manager: &AppManager,
    lock: &'lock AppLock,
) -> AppsResult<AppFloor<'lock>> {
    if !lock.protects(manager) {
        reportify::bail!("the lock does not protect an app of this app manager");
    }
    let app = lock.app();
    let active = manager.current_generation(app)?;
    Ok(app_floor(lock, app, manager.effective_floor(app)?, active))
}

/// Floor of `app` for an admission decision, loaded while holding `lock`.
///
/// Pinned in `trusted-calls.toml`: its body is exactly the restricted call.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn app_floor<'lock>(
    lock: &'lock AppLock,
    app: &str,
    floor: Option<Version>,
    active: Option<u64>,
) -> AppFloor<'lock> {
    AppFloor::loaded(lock, app, floor, active)
}
