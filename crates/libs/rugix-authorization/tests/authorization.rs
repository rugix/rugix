//! Authorization: privileged effects need values that only an authority creates, and the
//! daemon's authority grants them only as its policy permits.

#![expect(
    clippy::disallowed_methods,
    reason = "tests create the authorities they check"
)]

use rugix_authorization::Authority;
use rugix_authorization::DaemonPolicy;
use rugix_authorization::Features;
use rugix_authorization::InstallReboot;
use rugix_authorization::InstallRequest;
use rugix_authorization::Target;
use si_crypto_hashes::HashAlgorithm;

fn daemon(dangerously_insecure: bool, features: Features) -> Authority {
    Authority::daemon(DaemonPolicy::from_daemon_configuration(
        dangerously_insecure,
        features,
    ))
}

fn every_feature() -> Features {
    Features {
        system_reboot: true,
        factory_reset: true,
        system_commit: true,
        app_lifecycle: true,
    }
}

/// Requests with each of the overrides an installation may ask for.
fn overriding_requests() -> Vec<InstallRequest<'static>> {
    vec![
        InstallRequest {
            bundle_hash: Some(HashAlgorithm::Sha256.hash(b"header")),
            ..InstallRequest::default()
        },
        InstallRequest {
            root_cert: Some(b"root".as_slice()),
            ..InstallRequest::default()
        },
        InstallRequest {
            skip_verification: true,
            ..InstallRequest::default()
        },
        InstallRequest {
            skip_compatibility_check: true,
            ..InstallRequest::default()
        },
        InstallRequest {
            allow_downgrade: true,
            ..InstallRequest::default()
        },
    ]
}

/// Verifies that the root operator may request every operation and override.
#[test]
fn root_may_request_everything() {
    let root = Authority::root_operator();
    for request in overriding_requests() {
        root.authorize_install(&request).unwrap();
    }
    let authorized = root
        .authorize_install(&InstallRequest {
            skip_compatibility_check: true,
            reboot: Some(InstallReboot::Yes),
            sets_app_configuration: true,
            ..InstallRequest::default()
        })
        .unwrap();
    assert!(authorized.admission_override().is_some());
    assert!(authorized.version_override().is_none());
    let downgrade = root
        .authorize_install(&InstallRequest {
            allow_downgrade: true,
            ..InstallRequest::default()
        })
        .unwrap();
    assert!(downgrade.version_override().is_some());
    assert!(downgrade.admission_override().is_none());
    assert!(
        root.authorize_app_lifecycle(true, false)
            .unwrap()
            .admission_override()
            .is_some()
    );
    root.grant_factory_reset().unwrap();
    root.grant_system_commit().unwrap();
    root.grant_system_reboot().unwrap();
}

/// Verifies that daemon clients get installation overrides only in dangerously insecure
/// mode, even with every feature enabled.
#[test]
fn daemon_overrides_require_dangerously_insecure_mode() {
    let safe = daemon(false, every_feature());
    let insecure = daemon(true, Features::default());
    for request in overriding_requests() {
        assert!(safe.authorize_install(&request).is_err());
        insecure.authorize_install(&request).unwrap();
    }
    let plain = safe.authorize_install(&InstallRequest::default()).unwrap();
    assert!(plain.admission_override().is_none());
    assert!(safe.authorize_app_lifecycle(true, false).is_err());
    assert!(
        daemon(true, every_feature())
            .authorize_app_lifecycle(true, false)
            .is_ok()
    );
    assert!(safe.authorize_app_lifecycle(false, true).is_err());
    let downgrade = daemon(true, every_feature())
        .authorize_app_lifecycle(false, true)
        .unwrap();
    assert!(downgrade.version_override().is_some());
    assert!(downgrade.admission_override().is_none());
}

/// Verifies that each privileged operation family needs its own daemon feature.
#[test]
fn daemon_operations_require_their_features() {
    let none = daemon(true, Features::default());
    assert!(none.grant_factory_reset().is_err());
    assert!(none.grant_system_commit().is_err());
    assert!(none.grant_system_reboot().is_err());
    assert!(none.authorize_app_lifecycle(false, false).is_err());
    let rebooting = InstallRequest {
        reboot: Some(InstallReboot::Deferred),
        ..InstallRequest::default()
    };
    let selecting = InstallRequest {
        reboot: Some(InstallReboot::Set),
        ..InstallRequest::default()
    };
    none.authorize_install(&selecting).unwrap();
    let configuring = InstallRequest {
        sets_app_configuration: true,
        ..InstallRequest::default()
    };
    assert!(none.authorize_install(&rebooting).is_err());
    assert!(none.authorize_install(&configuring).is_err());
    none.authorize_install(&InstallRequest::default()).unwrap();

    let all = daemon(false, every_feature());
    all.grant_factory_reset().unwrap();
    all.grant_system_commit().unwrap();
    all.grant_system_reboot().unwrap();
    all.authorize_app_lifecycle(false, false).unwrap();
    all.authorize_install(&rebooting).unwrap();
    all.authorize_install(&configuring).unwrap();
}

/// Verifies that incremental updates never select a boot group, while full system updates
/// may, and that app updates ignore the requested action.
#[test]
fn incremental_updates_do_not_select_boot_groups() {
    let root = Authority::root_operator();
    for (reboot, incremental) in [
        (None, true),
        (Some(InstallReboot::No), true),
        (Some(InstallReboot::Yes), true),
        (Some(InstallReboot::Set), false),
        (Some(InstallReboot::Deferred), false),
    ] {
        let authorized = root
            .authorize_install(&InstallRequest {
                reboot,
                ..InstallRequest::default()
            })
            .unwrap();
        assert_eq!(
            authorized.check_target(Target::Incremental).is_ok(),
            incremental
        );
        authorized.check_target(Target::System).unwrap();
        authorized.check_target(Target::App("app")).unwrap();
    }
}

/// What a daemon client may need for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    SystemReboot,
    FactoryReset,
    SystemCommit,
    AppLifecycle,
    DangerouslyInsecure,
}

/// An operation that an authority may permit.
type Operation = fn(&Authority) -> bool;

/// Install `request` and report whether it is authorized.
fn install(authority: &Authority, request: InstallRequest<'_>) -> bool {
    authority.authorize_install(&request).is_ok()
}

/// Every operation with what a daemon client needs for it.
fn operations() -> Vec<(&'static str, &'static [Need], Operation)> {
    vec![
        ("install", &[], |a| install(a, InstallRequest::default())),
        ("install without reboot", &[], |a| {
            install(
                a,
                InstallRequest {
                    reboot: Some(InstallReboot::No),
                    ..InstallRequest::default()
                },
            )
        }),
        ("install selecting the boot group", &[], |a| {
            install(
                a,
                InstallRequest {
                    reboot: Some(InstallReboot::Set),
                    ..InstallRequest::default()
                },
            )
        }),
        ("install rebooting", &[Need::SystemReboot], |a| {
            install(
                a,
                InstallRequest {
                    reboot: Some(InstallReboot::Yes),
                    ..InstallRequest::default()
                },
            )
        }),
        ("install with deferred reboot", &[Need::SystemReboot], |a| {
            install(
                a,
                InstallRequest {
                    reboot: Some(InstallReboot::Deferred),
                    ..InstallRequest::default()
                },
            )
        }),
        (
            "install setting the app configuration",
            &[Need::AppLifecycle],
            |a| {
                install(
                    a,
                    InstallRequest {
                        sets_app_configuration: true,
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        (
            "install with a trusted hash",
            &[Need::DangerouslyInsecure],
            |a| {
                install(
                    a,
                    InstallRequest {
                        bundle_hash: Some(HashAlgorithm::Sha256.hash(b"header")),
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        (
            "install with a replacement root",
            &[Need::DangerouslyInsecure],
            |a| {
                install(
                    a,
                    InstallRequest {
                        root_cert: Some(b"root".as_slice()),
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        (
            "install allowing a downgrade",
            &[Need::DangerouslyInsecure],
            |a| {
                install(
                    a,
                    InstallRequest {
                        allow_downgrade: true,
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        (
            "install skipping verification",
            &[Need::DangerouslyInsecure],
            |a| {
                install(
                    a,
                    InstallRequest {
                        skip_verification: true,
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        (
            "install skipping the compatibility check",
            &[Need::DangerouslyInsecure],
            |a| {
                install(
                    a,
                    InstallRequest {
                        skip_compatibility_check: true,
                        ..InstallRequest::default()
                    },
                )
            },
        ),
        ("app lifecycle", &[Need::AppLifecycle], |a| {
            a.authorize_app_lifecycle(false, false).is_ok()
        }),
        (
            "app lifecycle skipping the compatibility check",
            &[Need::AppLifecycle, Need::DangerouslyInsecure],
            |a| a.authorize_app_lifecycle(true, false).is_ok(),
        ),
        (
            "app lifecycle allowing a downgrade",
            &[Need::AppLifecycle, Need::DangerouslyInsecure],
            |a| a.authorize_app_lifecycle(false, true).is_ok(),
        ),
        ("factory reset", &[Need::FactoryReset], |a| {
            a.grant_factory_reset().is_ok()
        }),
        ("system commit", &[Need::SystemCommit], |a| {
            a.grant_system_commit().is_ok()
        }),
        ("system reboot", &[Need::SystemReboot], |a| {
            a.grant_system_reboot().is_ok()
        }),
    ]
}

/// Verifies, for every operation and every combination of daemon features and
/// dangerously insecure mode, that a daemon client may perform the operation exactly if
/// the daemon grants everything it needs, and that root may perform every operation.
#[test]
fn every_operation_requires_exactly_its_daemon_features() {
    let root = Authority::root_operator();
    for combination in 0u8..32 {
        let granted = |need: Need| {
            let bit = match need {
                Need::SystemReboot => 0,
                Need::FactoryReset => 1,
                Need::SystemCommit => 2,
                Need::AppLifecycle => 3,
                Need::DangerouslyInsecure => 4,
            };
            combination & (1 << bit) != 0
        };
        let authority = daemon(
            granted(Need::DangerouslyInsecure),
            Features {
                system_reboot: granted(Need::SystemReboot),
                factory_reset: granted(Need::FactoryReset),
                system_commit: granted(Need::SystemCommit),
                app_lifecycle: granted(Need::AppLifecycle),
            },
        );
        for (name, needs, operation) in operations() {
            let expected = needs.iter().all(|need| granted(*need));
            assert_eq!(
                operation(&authority),
                expected,
                "{name} with granted features {combination:05b}"
            );
            assert!(operation(&root), "{name} as root");
        }
    }
}
