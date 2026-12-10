//! Daemon configuration loading and defaults.

use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use reportify::ResultExt;
use reportify::bail;
use rugix_authorization::Authority;
use rugix_authorization::DaemonPolicy;
use rugix_authorization::Features;

use crate::error::CtrlResult;
use crate::http_source::DEFAULT_RETRY_TIMEOUT;
use crate::schema::daemon::DaemonConfig;
use crate::schema::daemon::DaemonFeatureInfo;
use crate::schema::daemon::DaemonInfo;

const DAEMON_CONFIG_PATH: &str = "/etc/rugix/daemon.toml";
const DEFAULT_SOCKET_PATH: &str = "/run/rugix/ctrl.sock";
const DEFAULT_MAX_CONTROL_FRAME_SIZE: u64 = 8 * 1024 * 1024;
/// Smallest maximum control frame size, leaving room for error messages.
const MIN_MAX_CONTROL_FRAME_SIZE: u64 = 1024;
/// Default time in seconds within which a bundle must be verified.
///
/// The bundle header is small, so this mostly leaves room for network outages that
/// HTTP retries would survive.
const DEFAULT_VERIFICATION_TIMEOUT: u64 = 30 * 60;
/// Default time in seconds within which a client must send some of a streamed bundle.
const DEFAULT_STREAM_IDLE_TIMEOUT: u64 = 5 * 60;
/// Default longest HTTP retry timeout in seconds that clients may request.
///
/// A system update holds the update lock while it retries, so this bounds how long a
/// client can block other updates without making progress.
const DEFAULT_MAX_HTTP_RETRY_TIMEOUT: u64 = 60 * 60;
/// Smallest configurable longest HTTP retry timeout in seconds, so that clients with
/// the default retry timeout are always admitted.
const MIN_MAX_HTTP_RETRY_TIMEOUT: u64 = DEFAULT_RETRY_TIMEOUT.as_secs();
/// Longest configurable timeout in seconds, so that deadlines always fit the clock.
const MAX_TIMEOUT: u64 = 7 * 24 * 60 * 60;

/// Resolved configuration used by daemon clients and the server.
///
/// Only this module creates the daemon's authority, from the loaded configuration.
#[derive(Debug, Clone)]
pub(crate) struct DaemonSettings {
    pub(crate) socket_path: PathBuf,
    pub(crate) socket_group: Option<String>,
    pub(crate) max_control_frame_size: usize,
    pub(crate) verification_timeout: Duration,
    pub(crate) stream_idle_timeout: Duration,
    pub(crate) max_http_retry_timeout: Duration,
    dangerously_insecure: bool,
    features: DaemonFeatureSettings,
    authority: Authority,
}

/// Additional privileged operation families exposed by the daemon.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DaemonFeatureSettings {
    pub(crate) factory_reset: bool,
    pub(crate) system_commit: bool,
    pub(crate) system_reboot: bool,
    pub(crate) app_lifecycle: bool,
}

impl DaemonSettings {
    /// Settings of a test daemon with `dangerously_insecure` and `features`.
    #[cfg(test)]
    pub(crate) fn for_tests(dangerously_insecure: bool, features: DaemonFeatureSettings) -> Self {
        Self {
            socket_path: PathBuf::from("/tmp/rugix-test.sock"),
            socket_group: None,
            max_control_frame_size: 1024 * 1024,
            verification_timeout: Duration::from_secs(DEFAULT_VERIFICATION_TIMEOUT),
            stream_idle_timeout: Duration::from_secs(DEFAULT_STREAM_IDLE_TIMEOUT),
            max_http_retry_timeout: Duration::from_secs(DEFAULT_MAX_HTTP_RETRY_TIMEOUT),
            dangerously_insecure,
            features,
            authority: daemon_authority(dangerously_insecure, features),
        }
    }

    /// Authority of the daemon's clients.
    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }

    pub(crate) fn info(&self) -> DaemonInfo {
        DaemonInfo::new(
            self.dangerously_insecure,
            DaemonFeatureInfo::new(
                self.features.factory_reset,
                self.features.system_commit,
                self.features.system_reboot,
                self.features.app_lifecycle,
            ),
        )
    }
}

pub(crate) fn load_daemon_settings() -> CtrlResult<DaemonSettings> {
    load_daemon_settings_from(Path::new(DAEMON_CONFIG_PATH))
}

fn load_daemon_settings_from(path: &Path) -> CtrlResult<DaemonSettings> {
    let config = match fs::read_to_string(path) {
        Ok(contents) => toml::from_str(&contents)
            .whatever("unable to parse daemon configuration")
            .field("path", path.to_owned())?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => DaemonConfig::default(),
        Err(error) => {
            return Err(error)
                .whatever("unable to read daemon configuration")
                .field("path", path.to_owned());
        }
    };
    resolve_daemon_settings(config)
}

fn resolve_daemon_settings(config: DaemonConfig) -> CtrlResult<DaemonSettings> {
    let max_control_frame_size = config
        .max_control_frame_size
        .unwrap_or(DEFAULT_MAX_CONTROL_FRAME_SIZE);
    if max_control_frame_size < MIN_MAX_CONTROL_FRAME_SIZE {
        bail!(
            "daemon maximum control frame size must be at least {MIN_MAX_CONTROL_FRAME_SIZE} bytes"
        );
    }
    let max_control_frame_size = usize::try_from(max_control_frame_size)
        .whatever("daemon maximum control frame size does not fit this platform")?;
    let socket_path = config
        .socket_path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    // The daemon and its clients may run in different working directories.
    if !socket_path.is_absolute() {
        bail!("daemon socket path {socket_path:?} must be absolute");
    }
    let verification_timeout = timeout_seconds(
        config.verification_timeout,
        DEFAULT_VERIFICATION_TIMEOUT,
        1,
        "verification timeout",
    )?;
    let stream_idle_timeout = timeout_seconds(
        config.stream_idle_timeout,
        DEFAULT_STREAM_IDLE_TIMEOUT,
        1,
        "stream idle timeout",
    )?;
    let max_http_retry_timeout = timeout_seconds(
        config.max_http_retry_timeout,
        DEFAULT_MAX_HTTP_RETRY_TIMEOUT,
        MIN_MAX_HTTP_RETRY_TIMEOUT,
        "maximum HTTP retry timeout",
    )?;
    let features = config.features.unwrap_or_default();
    let dangerously_insecure = config.dangerously_insecure.unwrap_or(false);
    let features = DaemonFeatureSettings {
        factory_reset: features.factory_reset.unwrap_or(false),
        system_commit: features.system_commit.unwrap_or(false),
        system_reboot: features.system_reboot.unwrap_or(false),
        app_lifecycle: features.app_lifecycle.unwrap_or(false),
    };
    Ok(DaemonSettings {
        socket_path,
        socket_group: config.socket_group.map(Into::into),
        max_control_frame_size,
        verification_timeout,
        stream_idle_timeout,
        max_http_retry_timeout,
        dangerously_insecure,
        features,
        authority: daemon_authority(dangerously_insecure, features),
    })
}

/// Authority that the daemon configuration grants to the daemon's clients.
fn daemon_authority(dangerously_insecure: bool, features: DaemonFeatureSettings) -> Authority {
    Authority::daemon(daemon_policy(
        dangerously_insecure,
        Features {
            system_reboot: features.system_reboot,
            factory_reset: features.factory_reset,
            system_commit: features.system_commit,
            app_lifecycle: features.app_lifecycle,
        },
    ))
}

/// Policy that the daemon configuration declares.
///
/// Pinned in `trusted-calls.toml`: its body is exactly the restricted call.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn daemon_policy(dangerously_insecure: bool, features: Features) -> DaemonPolicy {
    DaemonPolicy::from_daemon_configuration(dangerously_insecure, features)
}

/// Duration of a configured number of seconds, from `min` to [`MAX_TIMEOUT`].
fn timeout_seconds(
    seconds: Option<u64>,
    default: u64,
    min: u64,
    name: &str,
) -> CtrlResult<Duration> {
    let seconds = seconds.unwrap_or(default);
    if !(min..=MAX_TIMEOUT).contains(&seconds) {
        bail!("daemon {name} must be between {min} and {MAX_TIMEOUT} seconds");
    }
    Ok(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::resolve_daemon_settings;
    use crate::schema::daemon::DaemonConfig;

    #[test]
    fn privileged_features_and_insecure_options_are_disabled_by_default() {
        let settings = resolve_daemon_settings(DaemonConfig::default()).unwrap();

        assert!(!settings.dangerously_insecure);
        assert!(!settings.features.factory_reset);
        assert!(!settings.features.system_commit);
        assert!(!settings.features.system_reboot);
        assert!(!settings.features.app_lifecycle);
        assert_eq!(settings.verification_timeout, Duration::from_secs(1800));
        assert_eq!(settings.stream_idle_timeout, Duration::from_secs(300));
        assert_eq!(settings.max_http_retry_timeout, Duration::from_secs(3600));
    }

    #[test]
    fn rejects_timeouts_out_of_range() {
        for config in [
            "verification-timeout = 0",
            "stream-idle-timeout = 0",
            "verification-timeout = 604801",
            "stream-idle-timeout = 604801",
            "max-http-retry-timeout = 599",
            "max-http-retry-timeout = 604801",
        ] {
            assert!(resolve_daemon_settings(toml::from_str(config).unwrap()).is_err());
        }
    }

    #[test]
    fn rejects_relative_socket_paths() {
        let config = toml::from_str(r#"socket-path = "rugix.sock""#).unwrap();
        assert!(resolve_daemon_settings(config).is_err());
    }

    #[test]
    fn rejects_tiny_control_frames() {
        let config = toml::from_str("max-control-frame-size = 1023").unwrap();
        assert!(resolve_daemon_settings(config).is_err());
    }

    #[test]
    fn parses_explicit_daemon_capabilities() {
        let config = toml::from_str(
            r#"
                socket-path = "/tmp/rugix.sock"
                max-control-frame-size = 4096
                verification-timeout = 3600
                stream-idle-timeout = 900
                max-http-retry-timeout = 86400
                dangerously-insecure = true

                [features]
                factory-reset = true
                system-commit = true
                system-reboot = true
                app-lifecycle = true
            "#,
        )
        .unwrap();
        let settings = resolve_daemon_settings(config).unwrap();

        assert_eq!(settings.socket_path.to_string_lossy(), "/tmp/rugix.sock");
        assert_eq!(settings.max_control_frame_size, 4096);
        assert_eq!(settings.verification_timeout, Duration::from_secs(3600));
        assert_eq!(settings.stream_idle_timeout, Duration::from_secs(900));
        assert_eq!(settings.max_http_retry_timeout, Duration::from_secs(86400));
        assert!(settings.dangerously_insecure);
        assert!(settings.features.factory_reset);
        assert!(settings.features.system_commit);
        assert!(settings.features.system_reboot);
        assert!(settings.features.app_lifecycle);
    }
}
