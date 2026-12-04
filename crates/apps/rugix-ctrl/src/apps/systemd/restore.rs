//! Restore app systemd units after reboot.

use std::fs;
use std::path::Path;

use reportify::ResultExt;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::apps::AppsResult;
use crate::apps::manager::AppManager;

/// Restore all persisted app units into the systemd runtime directory and start them.
///
/// All units are restored before any is started, so that units can depend on units of
/// other apps.
pub fn restore_units(manager: &AppManager) -> AppsResult<()> {
    let apps = manager.list_apps()?;
    if apps.is_empty() {
        info!("no apps, nothing to restore");
        return Ok(());
    }
    let mut failures = Vec::new();
    let mut restored = Vec::new();
    for app_name in &apps {
        match restore_app_units(manager, app_name) {
            Ok(Some(units)) => restored.push((app_name, units)),
            Ok(None) => {}
            Err(err) => {
                error!(app = app_name, error = ?err, "failed to restore units");
                failures.push(format!("app {app_name:?}: {err:?}"));
            }
        }
    }
    if !restored.is_empty() {
        super::daemon_reload()?;
    }
    for (app_name, units) in restored {
        if let Err(err) = start_app_units(manager, app_name, &units, &mut failures) {
            error!(app = app_name, error = ?err, "failed to start restored units");
            failures.push(format!("app {app_name:?}: {err:?}"));
        }
    }
    if !failures.is_empty() {
        reportify::bail!(
            "one or more app units could not be restored:\n{}",
            failures.join("\n")
        );
    }
    Ok(())
}

/// Units restored for the active generation of an app.
struct RestoredUnits {
    generation: u64,
    names: Vec<String>,
}

/// Copy the persisted units of the active generation of an app to the runtime directory.
fn restore_app_units(manager: &AppManager, app_name: &str) -> AppsResult<Option<RestoredUnits>> {
    let _lock = manager.lock_app(app_name)?;
    // We only restore units of apps who have a current active generation.
    let Some(generation) = manager.current_generation(app_name)? else {
        debug!(app = app_name, "app has no active generation");
        return Ok(None);
    };
    let units_dir = manager
        .generation_dir(app_name, generation)
        .whatever("invalid app name")?
        .join(".rugix/systemd/units");
    if !units_dir.is_dir() {
        debug!(app = app_name, "app has no persisted systemd units");
        return Ok(None);
    }
    let runtime_dir = Path::new(super::RUNTIME_UNITS_DIR);
    let mut names = Vec::new();
    for entry in fs::read_dir(units_dir).whatever("unable to read units directory")? {
        let entry = entry.whatever("unable to read unit entry")?;
        let file_name = entry.file_name();
        // Names starting with a dot are temporary files of an interrupted write.
        let Some(name) = file_name.to_str().filter(|name| !name.starts_with('.')) else {
            warn!(app = app_name, unit = ?file_name, "skipping file among persisted units");
            continue;
        };
        fs::copy(entry.path(), runtime_dir.join(name)).whatever("unable to copy unit file")?;
        names.push(name.to_owned());
        info!(app = app_name, unit = name, "restored app unit");
    }
    Ok((!names.is_empty()).then_some(RestoredUnits { generation, names }))
}

/// Enable and queue the start of restored units, unless the app changed since.
///
/// Holding the app's lock while checking its active generation and queuing the units
/// keeps a concurrent deactivation from retiring the units in between.
fn start_app_units(
    manager: &AppManager,
    app_name: &str,
    units: &RestoredUnits,
    failures: &mut Vec<String>,
) -> AppsResult<()> {
    let _lock = manager.lock_app(app_name)?;
    if manager.current_generation(app_name)? != Some(units.generation) {
        info!(app = app_name, "app changed since its units were restored");
        return Ok(());
    }
    // `enable --runtime` tracks the `is-enabled` state, but does not start the unit.
    // `start --no-block` queues a start job and returns immediately.
    for unit in &units.names {
        if let Err(err) = super::enable_runtime(unit) {
            error!(unit, error = ?err, "failed to enable restored app unit");
            failures.push(format!("unit {unit:?} enable: {err:?}"));
            continue;
        }
        if let Err(err) = super::start_no_block(unit) {
            error!(unit, error = ?err, "failed to queue start for restored app unit");
            failures.push(format!("unit {unit:?} start: {err:?}"));
        } else {
            info!(unit, "queued start for restored app unit");
        }
    }
    Ok(())
}
