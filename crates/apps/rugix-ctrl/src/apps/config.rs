//! Loading of the apps configuration and the defaults derived from it.

use std::fs;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;

pub use crate::schema::apps::AppsConfig;

use super::AppsResult;

/// Apps config path.
const APPS_CONFIG_PATH: &str = "/etc/rugix/apps.toml";

/// Load the apps configuration from `/etc/rugix/apps.toml`.
///
/// Returns default values if the file does not exist.
pub fn load_apps_config() -> AppsResult<AppsConfig> {
    let content = match fs::read_to_string(APPS_CONFIG_PATH) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AppsConfig::default());
        }
        Err(error) => return Err(error).whatever("unable to read apps config"),
    };
    toml::from_str(&content).whatever("unable to parse apps config")
}

/// Get the effective service manager name.
///
/// If explicitly configured, use that value. Otherwise, attempt auto-detection
/// by checking for well-known init system indicators. Falls back to `"none"`.
pub fn effective_service_manager(config: &AppsConfig) -> String {
    if let Some(sm) = config.service_manager.as_deref() {
        return sm.to_owned();
    }
    detect_service_manager()
}

/// Auto-detect the service manager by probing the system.
fn detect_service_manager() -> String {
    // systemd: check for the runtime directory it always creates.
    if Path::new(super::systemd::RUNTIME_UNITS_DIR).is_dir() {
        return "systemd".to_owned();
    }
    "none".to_owned()
}

/// Root directory for app data, below the [state directory](crate::state::state_dir).
pub fn apps_dir() -> PathBuf {
    crate::state::state_dir().join("apps")
}

#[cfg(test)]
mod tests {
    use super::AppsConfig;
    use crate::schema::apps::ContainerRuntime;

    #[test]
    fn apps_config_accepts_only_known_container_runtimes() {
        assert!(AppsConfig::default().container_runtime.is_none());
        let parse = |runtime: &str| toml::from_str::<AppsConfig>(runtime);
        assert!(matches!(
            parse("container-runtime = 'docker'")
                .unwrap()
                .container_runtime,
            Some(ContainerRuntime::Docker)
        ));
        assert!(matches!(
            parse("container-runtime = 'podman'")
                .unwrap()
                .container_runtime,
            Some(ContainerRuntime::Podman)
        ));
        assert!(parse("container-runtime = 'unknown'").is_err());
    }
}
