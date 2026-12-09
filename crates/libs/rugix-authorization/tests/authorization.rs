//! Authorization: privileged effects need values that only an authority creates, and the
//! daemon's authority grants them only as its policy permits.

#![expect(
    clippy::disallowed_methods,
    reason = "tests create the authorities they check"
)]

use rugix_admission::Scope;
use rugix_authorization::Authority;
use rugix_authorization::DaemonPolicy;
use rugix_authorization::Features;
use rugix_authorization::InstallReboot;
use rugix_authorization::InstallRequest;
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
    assert!(
        root.authorize_app_lifecycle(true)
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
    assert!(safe.authorize_app_lifecycle(true).is_err());
    assert!(
        daemon(true, every_feature())
            .authorize_app_lifecycle(true)
            .is_ok()
    );
}

/// Verifies that each privileged operation family needs its own daemon feature.
#[test]
fn daemon_operations_require_their_features() {
    let none = daemon(true, Features::default());
    assert!(none.grant_factory_reset().is_err());
    assert!(none.grant_system_commit().is_err());
    assert!(none.grant_system_reboot().is_err());
    assert!(none.authorize_app_lifecycle(false).is_err());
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
    all.authorize_app_lifecycle(false).unwrap();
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
            authorized.check_scope(&Scope::Incremental).is_ok(),
            incremental
        );
        authorized.check_scope(&Scope::System).unwrap();
        authorized.check_scope(&Scope::App("app".into())).unwrap();
    }
}
