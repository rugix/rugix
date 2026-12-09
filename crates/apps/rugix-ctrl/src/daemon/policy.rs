//! Admission policy for operations crossing the privilege boundary.

use std::time::Duration;

use reportify::ResultExt;
use reportify::bail;
use rugix_authorization::Authority;
use rugix_authorization::DaemonPolicy;
use rugix_authorization::Features;

use super::config::DaemonSettings;
use super::protocol::Request;
use crate::bundle::source::InstallSource;
use crate::error::CtrlResult;
use crate::operations::install::install_request;

/// Policy for requests that cross the privilege boundary: the daemon's authority and its
/// resource limits.
#[derive(Debug, Clone)]
pub(crate) struct RequestPolicy {
    authority: Authority,
    max_http_retry_timeout: Duration,
}

/// Largest HTTP fetch settings that clients may request from the daemon, which runs
/// the download with its privileges and memory.
const MAX_HTTP_CONCURRENCY: usize = 16;
const MAX_HTTP_RANGE_SIZE: usize = 16 * 1024 * 1024;
const MAX_HTTP_STALL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_HTTP_BACKOFF: Duration = Duration::from_secs(60);
/// Shortest HTTP backoff that clients may request, so that retries do not hammer an
/// unreachable server for the whole retry timeout.
const MIN_HTTP_BACKOFF: Duration = Duration::from_secs(1);

impl RequestPolicy {
    /// Policy of the daemon with `settings`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon configuration is the source of the daemon policy"
    )]
    pub(crate) fn new(settings: &DaemonSettings) -> Self {
        let features = Features {
            system_reboot: settings.features.system_reboot,
            factory_reset: settings.features.factory_reset,
            system_commit: settings.features.system_commit,
            app_lifecycle: settings.features.app_lifecycle,
        };
        Self {
            authority: Authority::daemon(DaemonPolicy::from_daemon_configuration(
                settings.dangerously_insecure,
                features,
            )),
            max_http_retry_timeout: settings.max_http_retry_timeout,
        }
    }

    /// Authority of the daemon's clients, which operations use to authorize their
    /// effects.
    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Fail if a client requests HTTP fetch settings beyond the daemon's limits.
    fn authorize_install_source(&self, source: &InstallSource) -> CtrlResult<()> {
        let InstallSource::Http { retry, fetch, .. } = source else {
            return Ok(());
        };
        if fetch.concurrency.get() > MAX_HTTP_CONCURRENCY
            || fetch.max_range_size.get() > MAX_HTTP_RANGE_SIZE
            || retry.timeout > self.max_http_retry_timeout
            || fetch.stall_timeout > MAX_HTTP_STALL_TIMEOUT
            || retry.initial_backoff.max(retry.max_backoff) > MAX_HTTP_BACKOFF
            || retry.initial_backoff.min(retry.max_backoff) < MIN_HTTP_BACKOFF
        {
            bail!(
                "HTTP settings exceed the daemon's limits: at most {MAX_HTTP_CONCURRENCY} concurrent requests of 16MiB, a retry timeout of {} seconds, a stall timeout of 600 seconds, and backoffs from 1 to 60 seconds",
                self.max_http_retry_timeout.as_secs()
            );
        }
        Ok(())
    }

    /// Reject requests that the daemon's authority would not authorize, before any of
    /// their effects. The operations authorize their effects again when they happen.
    pub(crate) fn authorize(&self, request: &Request) -> CtrlResult<()> {
        let authority = &self.authority;
        match request {
            Request::QueryInfo => {}
            Request::InstallBundle(operation) => {
                authority
                    .authorize_install(&install_request(&operation.options, &operation.target))
                    .whatever("installation not permitted")?;
                self.authorize_install_source(&operation.source)?;
            }
            Request::FactoryReset(_) => {
                authority
                    .grant_factory_reset()
                    .whatever("factory reset not permitted")?;
            }
            Request::CommitSystem(_) => {
                authority
                    .grant_system_commit()
                    .whatever("system commit not permitted")?;
            }
            Request::RebootSystem(_) => {
                authority
                    .grant_system_reboot()
                    .whatever("system reboot not permitted")?;
            }
            Request::ActivateApp(operation) => {
                authorize_app_lifecycle(authority, operation.skip_compatibility_check)?;
            }
            Request::DeactivateApp(operation) => {
                authorize_app_lifecycle(authority, operation.skip_compatibility_check)?;
            }
            Request::RollbackApp(operation) => {
                authorize_app_lifecycle(authority, operation.skip_compatibility_check)?;
            }
            Request::RemoveApp(operation) => {
                authorize_app_lifecycle(authority, operation.skip_compatibility_check)?;
            }
            Request::StartApp(_)
            | Request::StopApp(_)
            | Request::GarbageCollectApps(_)
            | Request::QueryAppConfiguration(_)
            | Request::QueryAppLogs(_)
            | Request::SetAppConfiguration(_) => authorize_app_lifecycle(authority, false)?,
            Request::QuerySystem(_)
            | Request::CheckComponents(_)
            | Request::ListApps(_)
            | Request::QueryApp(_)
            | Request::QueryAppConfigurationSchema(_) => {}
        }
        Ok(())
    }
}

fn authorize_app_lifecycle(
    authority: &Authority,
    skip_compatibility_check: bool,
) -> CtrlResult<()> {
    authority
        .authorize_app_lifecycle(skip_compatibility_check)
        .whatever("app operation not permitted")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::time::Duration;

    use si_crypto_hashes::HashAlgorithm;
    use si_crypto_hashes::HashDigest;

    use super::RequestPolicy;
    use crate::bundle::source::InstallSource;
    use crate::daemon::config::DaemonFeatureSettings;
    use crate::daemon::config::DaemonSettings;
    use crate::daemon::protocol::Request;
    use crate::http_source::HttpFetchConfig;
    use crate::http_source::RetryConfig;
    use crate::operations::apps::ActivateApp;
    use crate::operations::apps::QueryAppConfiguration;
    use crate::operations::apps::QueryAppConfigurationSchema;
    use crate::operations::apps::SetAppConfiguration;
    use crate::operations::apps::StartApp;
    use crate::operations::install::BundleInstallOptions;
    use crate::operations::install::InstallBundle;
    use crate::operations::install::InstallTarget;
    use crate::operations::install::SystemRebootMode;
    use crate::operations::state::FactoryReset;
    use crate::operations::system::CommitSystem;
    use crate::operations::system::QuerySystem;
    use crate::operations::system::RebootSystem;

    /// Verifies default policy permits safe queries and verified bundle installation.
    #[test]
    fn default_policy_allows_queries_and_secure_installs() {
        let policy = policy(false, DaemonFeatureSettings::default());

        policy
            .authorize(&Request::QuerySystem(QuerySystem))
            .unwrap();
        policy
            .authorize(&Request::QueryAppConfigurationSchema(
                QueryAppConfigurationSchema {
                    name: "example".to_owned(),
                },
            ))
            .unwrap();
        policy
            .authorize(&Request::InstallBundle(app_install(secure_options())))
            .unwrap();
        policy
            .authorize(&Request::InstallBundle(system_install(None)))
            .unwrap();
    }

    /// Verifies each privileged operation family requires its matching feature.
    #[test]
    fn privileged_operation_families_require_their_own_feature() {
        let disabled = policy(false, DaemonFeatureSettings::default());
        assert!(
            disabled
                .authorize(&Request::FactoryReset(FactoryReset {
                    backup: false,
                    backup_name: None,
                }))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::CommitSystem(CommitSystem))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::RebootSystem(RebootSystem { spare: false }))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::StartApp(StartApp {
                    name: "example".to_owned(),
                }))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::QueryAppConfiguration(QueryAppConfiguration {
                    name: "example".to_owned(),
                }))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::SetAppConfiguration(SetAppConfiguration {
                    name: "example".to_owned(),
                    configuration: crate::apps::configuration::parse("{}").unwrap(),
                }))
                .is_err()
        );

        let enabled = policy(
            false,
            DaemonFeatureSettings {
                factory_reset: true,
                system_commit: true,
                system_reboot: true,
                app_lifecycle: true,
            },
        );
        enabled
            .authorize(&Request::FactoryReset(FactoryReset {
                backup: false,
                backup_name: None,
            }))
            .unwrap();
        enabled
            .authorize(&Request::CommitSystem(CommitSystem))
            .unwrap();
        enabled
            .authorize(&Request::RebootSystem(RebootSystem { spare: true }))
            .unwrap();
        enabled
            .authorize(&Request::StartApp(StartApp {
                name: "example".to_owned(),
            }))
            .unwrap();
        enabled
            .authorize(&Request::QueryAppConfiguration(QueryAppConfiguration {
                name: "example".to_owned(),
            }))
            .unwrap();
        enabled
            .authorize(&Request::SetAppConfiguration(SetAppConfiguration {
                name: "example".to_owned(),
                configuration: crate::apps::configuration::parse("{}").unwrap(),
            }))
            .unwrap();
    }

    #[test]
    fn explicit_update_reboots_require_the_reboot_feature_but_defaults_do_not() {
        let disabled = policy(false, DaemonFeatureSettings::default());
        disabled
            .authorize(&Request::InstallBundle(system_install(None)))
            .unwrap();
        assert!(
            disabled
                .authorize(&Request::InstallBundle(system_install(Some(
                    SystemRebootMode::Yes,
                ))))
                .is_err()
        );
        assert!(
            disabled
                .authorize(&Request::InstallBundle(system_install(Some(
                    SystemRebootMode::Deferred,
                ))))
                .is_err()
        );
        disabled
            .authorize(&Request::InstallBundle(system_install(Some(
                SystemRebootMode::No,
            ))))
            .unwrap();

        let enabled = policy(
            false,
            DaemonFeatureSettings {
                system_reboot: true,
                ..DaemonFeatureSettings::default()
            },
        );
        enabled
            .authorize(&Request::InstallBundle(system_install(Some(
                SystemRebootMode::Yes,
            ))))
            .unwrap();
    }

    #[test]
    fn every_install_security_override_requires_dangerously_insecure_mode() {
        let secure_policy = policy(false, DaemonFeatureSettings::default());
        let mut overrides = Vec::new();

        let mut options = secure_options();
        options.bundle_hash = Some(HashDigest::new(HashAlgorithm::Sha256, &[0; 32]).unwrap());
        overrides.push(options);

        let mut options = secure_options();
        options.root_cert = Some(b"certificate".to_vec());
        overrides.push(options);

        let mut options = secure_options();
        options.insecure_skip_bundle_verification = true;
        overrides.push(options);

        let mut options = secure_options();
        options.skip_compatibility_check = true;
        overrides.push(options);

        for options in overrides {
            assert!(
                secure_policy
                    .authorize(&Request::InstallBundle(app_install(options.clone())))
                    .is_err()
            );
            policy(true, DaemonFeatureSettings::default())
                .authorize(&Request::InstallBundle(app_install(options)))
                .unwrap();
        }
    }

    #[test]
    fn app_compatibility_overrides_require_both_lifecycle_and_insecure_features() {
        let operation = || {
            Request::ActivateApp(ActivateApp {
                name: "example".to_owned(),
                generation: Some(1),
                configuration: None,
                skip_compatibility_check: true,
            })
        };
        let lifecycle = DaemonFeatureSettings {
            app_lifecycle: true,
            ..DaemonFeatureSettings::default()
        };

        assert!(policy(false, lifecycle).authorize(&operation()).is_err());
        policy(true, lifecycle).authorize(&operation()).unwrap();
    }

    /// Verifies that supplying an app configuration with an installation requires the
    /// `app-lifecycle` feature, like setting it directly.
    #[test]
    fn install_configuration_requires_app_lifecycle() {
        let options = BundleInstallOptions {
            app_configuration: Some(crate::apps::configuration::parse("{}").unwrap()),
            ..secure_options()
        };
        let request = Request::InstallBundle(app_install(options));
        assert!(
            policy(false, DaemonFeatureSettings::default())
                .authorize(&request)
                .is_err()
        );
        let features = DaemonFeatureSettings {
            app_lifecycle: true,
            ..DaemonFeatureSettings::default()
        };
        policy(false, features).authorize(&request).unwrap();
    }

    /// Verifies that the daemon refuses HTTP settings beyond its limits.
    #[test]
    fn http_settings_are_bounded() {
        let install = |retry: RetryConfig, fetch: HttpFetchConfig| {
            Request::InstallBundle(InstallBundle {
                source: InstallSource::Http {
                    url: "https://example.com/bundle.rugixb".to_owned(),
                    disable_range_queries: false,
                    retry,
                    fetch,
                },
                target: InstallTarget::Apps,
                options: secure_options(),
            })
        };
        let policy = policy(false, DaemonFeatureSettings::default());
        policy
            .authorize(&install(RetryConfig::default(), HttpFetchConfig::default()))
            .unwrap();
        let excessive = [
            (
                RetryConfig::default(),
                HttpFetchConfig {
                    max_range_size: NonZeroUsize::new(1 << 30).unwrap(),
                    ..HttpFetchConfig::default()
                },
            ),
            (
                RetryConfig::default(),
                HttpFetchConfig {
                    concurrency: NonZeroUsize::new(1024).unwrap(),
                    ..HttpFetchConfig::default()
                },
            ),
            (
                RetryConfig {
                    timeout: Duration::from_secs(3601),
                    ..RetryConfig::default()
                },
                HttpFetchConfig::default(),
            ),
            (
                RetryConfig {
                    max_backoff: Duration::from_secs(u64::MAX),
                    ..RetryConfig::default()
                },
                HttpFetchConfig::default(),
            ),
            (
                RetryConfig {
                    initial_backoff: Duration::ZERO,
                    ..RetryConfig::default()
                },
                HttpFetchConfig::default(),
            ),
        ];
        for (retry, fetch) in excessive {
            assert!(policy.authorize(&install(retry, fetch)).is_err());
        }
    }

    fn policy(dangerously_insecure: bool, features: DaemonFeatureSettings) -> RequestPolicy {
        RequestPolicy::new(&DaemonSettings {
            socket_path: PathBuf::from("/tmp/rugix-test.sock"),
            socket_group: None,
            max_control_frame_size: 1024,
            verification_timeout: Duration::from_secs(1800),
            stream_idle_timeout: Duration::from_secs(300),
            max_http_retry_timeout: Duration::from_secs(3600),
            dangerously_insecure,
            features,
        })
    }

    fn secure_options() -> BundleInstallOptions {
        BundleInstallOptions::default()
    }

    fn app_install(options: BundleInstallOptions) -> InstallBundle {
        InstallBundle {
            source: InstallSource::Stream,
            target: InstallTarget::Apps,
            options,
        }
    }

    fn system_install(reboot: Option<SystemRebootMode>) -> InstallBundle {
        InstallBundle {
            source: InstallSource::Stream,
            target: InstallTarget::System {
                reboot,
                keep_overlay: false,
                boot_group: None,
            },
            options: secure_options(),
        }
    }
}
