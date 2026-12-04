//! State configuration and runtime flags of the state management.

use std::fs;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_store::Store;
use tracing::warn;

use crate::error::CtrlResult;
use crate::flags::clear_flag;
use crate::flags::set_flag_data;
use crate::paths::STATE_MOUNT_POINT;
use crate::paths::STATE_RUNTIME_DIR;
use crate::paths::VAR_DIR;
use crate::schema::state::StateConfig;

/// The default directory with the configurations for state management.
pub const STATE_CONFIG_DIR: &str = "/etc/rugix/state";
pub const STATE_CONFIG_PATH: &str = "/etc/rugix/state.toml";

/// Directory for data that Rugix Ctrl keeps across reboots, such as installed apps.
///
/// Uses the [state mount point](STATE_MOUNT_POINT) when state management is active, so
/// that a factory reset clears the data, and falls back to [`VAR_DIR`] otherwise.
pub fn state_dir() -> &'static Path {
    if Path::new(STATE_MOUNT_POINT).exists() {
        Path::new(STATE_MOUNT_POINT)
    } else {
        Path::new(VAR_DIR)
    }
}

/// Overlay directory of a boot group within the active state profile.
pub fn overlay_dir(group: &str) -> PathBuf {
    Path::new(STATE_MOUNT_POINT).join("overlay").join(group)
}

/// Open the device's content-addressed store, below the [state directory](state_dir).
///
/// Rugix Apps keeps `app-file` payloads that opt into the store there. Installations of
/// system and app bundles use its chunks as local block candidates.
pub fn open_store() -> Store {
    Store::new(state_dir().join("store"))
}

/// Loads the state configuration from the provided directory.
pub fn load_state_config() -> CtrlResult<StateConfig> {
    let mut combined = StateConfig::new();

    match fs::read_to_string(STATE_CONFIG_PATH) {
        Ok(state) => merge(
            &mut combined,
            toml::from_str(&state).whatever("unable to load state config")?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).whatever("unable to read state config"),
    }

    // Files merge in the order of their names, so that the first wins deterministically.
    let mut paths = match fs::read_dir(STATE_CONFIG_DIR) {
        Ok(read_dir) => read_dir
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()
            .whatever("unable to list state config directory")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).whatever("unable to list state config directory"),
    };
    paths.sort();
    for path in paths {
        if path
            .extension()
            .is_some_and(|extension| extension == "toml")
        {
            // A file that cannot be read must not silently drop its settings, such as a
            // persistent overlay, which init would otherwise discard.
            let config = fs::read_to_string(&path)
                .whatever_with(|_| format!("unable to read state config {path:?}"))?;
            let config = toml::from_str(&config)
                .whatever_with(|_| format!("unable to parse state config {path:?}"))?;
            merge(&mut combined, config);
        } else if is_file(&path)? {
            // Earlier versions read any file that holds a valid configuration. Such a file
            // may set a persistent overlay, so one that cannot be read is an error.
            let config = fs::read(&path)
                .whatever_with(|_| format!("unable to read state config {path:?}"))?;
            if let Ok(config) = toml::from_slice(&config) {
                warn!(
                    ?path,
                    "state config without `.toml` extension is deprecated"
                );
                merge(&mut combined, config);
            }
        }
    }
    Ok(combined)
}

/// Whether `path` is a regular file, following symbolic links, which may dangle.
fn is_file(path: &Path) -> CtrlResult<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).whatever_with(|_| format!("unable to inspect {path:?}")),
    }
}

pub(crate) fn create_state_runtime_directory() -> CtrlResult<()> {
    fs::create_dir_all(STATE_RUNTIME_DIR).whatever("unable to create Rugix state runtime directory")
}

pub(crate) fn set_state_flag(name: &str, value: Option<&str>) -> CtrlResult<()> {
    set_flag_data(
        Path::new(STATE_RUNTIME_DIR).join(name),
        value.unwrap_or_default().as_bytes(),
    )
    .whatever("unable to write state flag")
    .field("name", name.to_owned())
}

pub(crate) fn clear_state_flag(name: &str) -> CtrlResult<()> {
    clear_flag(Path::new(STATE_RUNTIME_DIR).join(name))
        .whatever("unable to clear state flag")
        .field("name", name.to_owned())
}

fn merge(target: &mut StateConfig, other: StateConfig) {
    if target.overlay.is_none() {
        target.overlay = other.overlay;
    } else if other.overlay.is_some() {
        warn!("Conflicting overlay options. Will use {:?}", target.overlay);
    }
    if target.overlay_fallback.is_none() {
        target.overlay_fallback = other.overlay_fallback;
    } else if other.overlay_fallback.is_some() {
        warn!(
            "Conflicting overlay fallback options. Will use {:?}",
            target.overlay_fallback
        );
    }
    if let Some(persist) = &mut target.persist {
        if let Some(other) = other.persist {
            persist.extend(other);
        }
    } else {
        target.persist = other.persist;
    }
}
