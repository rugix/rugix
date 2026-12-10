// Tests of the app manager. They exercise the manager across its topic modules, so they
// live in their own module instead of at the end of one of them.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use rugix_admission::AppChange;
use rugix_fs::path::ValidatedRelativePath;
use rugix_store::DEFAULT_CHUNKER;
use rugix_store::DEFAULT_HASH_ALGORITHM;
use rugix_store::Store;

use super::Activation;
use super::AppDeployment;
use super::AppLock;
use super::AppManager;
use super::finalize_generation_with;
use crate::apps::files::GenerationFiles;
use crate::schema::apps::AppGeneration;
use crate::schema::apps::AppGenerationVersions;
use crate::schema::apps::AppState;
use crate::schema::apps::AppStateActive;
use crate::schema::apps::AppStateError;
use crate::schema::apps::AppStateSwitching;
use crate::schema::apps::AppsConfig;
use crate::trust::app_change_for_tests;
use crate::trust::lifecycle_for_tests;

fn setup_generation(manager: &AppManager, app: &str, generation: u64, script: &str) {
    let dir = manager.generation_dir(app, generation).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.toml"), "orchestrator = \"generic\"\n").unwrap();
    let orchestrator = dir.join("orchestrator");
    std::fs::write(&orchestrator, script).unwrap();
    std::fs::set_permissions(&orchestrator, std::fs::Permissions::from_mode(0o755)).unwrap();
    manager
        .write_generation_metadata(
            &dir,
            &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned()),
        )
        .unwrap();
    AppManager::mark_complete(&dir).unwrap();
}

fn write_configuration(manager: &AppManager, app: &str, revision: u64, content: &str) {
    std::fs::create_dir_all(manager.configurations_dir(app)).unwrap();
    std::fs::write(manager.configuration_path(app, revision), content).unwrap();
}

/// Activate a generation the way a caller without an explicit document does.
fn activate(manager: &AppManager, lock: &AppLock, generation: u64) -> super::AppsResult<()> {
    let target = manager.prepare_configuration(lock, generation, None)?;
    let mut activation = manager.lock_activation(lock)?;
    let admitted =
        app_change_for_tests(&mut activation, lock.app(), AppChange::Activate(generation));
    manager.activate_deployment(
        lock,
        target,
        admitted,
        Activation::operator(&lifecycle_for_tests()),
    )
}

/// Deactivate the app of `lock` with an admitted change.
fn deactivate(manager: &AppManager, lock: &AppLock) -> super::AppsResult<()> {
    let mut activation = manager.lock_activation(lock)?;
    let admitted = app_change_for_tests(&mut activation, lock.app(), AppChange::Deactivate);
    manager.deactivate(lock, admitted, &lifecycle_for_tests())
}

/// Remove the app of `lock` with an admitted deactivation.
fn remove(manager: &AppManager, lock: &AppLock) -> super::AppsResult<()> {
    let mut activation = manager.lock_activation(lock)?;
    let admitted = app_change_for_tests(&mut activation, lock.app(), AppChange::Deactivate);
    manager.remove_app(lock, Some(admitted), &lifecycle_for_tests())
}

/// Roll the app of `lock` back with an admitted activation.
fn rollback(manager: &AppManager, lock: &AppLock) -> super::AppsResult<()> {
    let generation = manager.rollback_target_generation(lock.app())?;
    let mut activation = manager.lock_activation(lock)?;
    let admitted =
        app_change_for_tests(&mut activation, lock.app(), AppChange::Activate(generation));
    manager.rollback(lock, admitted, &lifecycle_for_tests())
}

/// Declare a configuration schema for an existing generation.
fn declare_configuration_schema(manager: &AppManager, app: &str, generation: u64, schema: &str) {
    let dir = manager.generation_dir(app, generation).unwrap();
    std::fs::write(dir.join("config.schema.json"), schema).unwrap();
    std::fs::write(
        dir.join("app.toml"),
        "orchestrator = \"generic\"\n[configuration]\nschema = \"config.schema.json\"\n",
    )
    .unwrap();
}

/// A failure to publish the `current` link after the `Active` record is replaced does not
/// roll back the committed activation, neither of an operator nor of a recovery.
#[test]
fn failed_link_publication_keeps_the_committed_activation() {
    // Root bypasses the directory permissions used to inject this failure.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    for recovering_error in [false, true] {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        )
        .with_locks_dir(tempdir.path().join("app-locks"));
        setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
        setup_generation(
            &manager,
            "example",
            2,
            r#"#!/bin/sh
case "$1" in
activate) chmod 300 "$RUGIX_APP_DIR" ;;
deactivate) touch "$RUGIX_APP_DIR/cleanup" ;;
esac
"#,
        );
        let lock = manager.lock_app("example").unwrap();
        if recovering_error {
            manager
                .write_state(
                    "example",
                    &AppState::Error(crate::schema::apps::AppStateError::new(2, "failed")),
                )
                .unwrap();
        } else {
            activate(&manager, &lock, 1).unwrap();
        }
        let result = if recovering_error {
            manager.recover_app(&lock, &rugix_admission::BundlePolicy::new())
        } else {
            activate(&manager, &lock, 2)
        };
        let app_dir = manager.app_dir("example");
        std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();
        assert!(matches!(
            manager.read_state("example").unwrap(),
            AppState::Active(AppStateActive { generation: 2, .. })
        ));
        assert!(!app_dir.join("cleanup").exists());
        // The link was replaced, and only synchronizing its directory failed.
        assert_eq!(
            std::fs::read_link(app_dir.join("current")).unwrap(),
            std::path::Path::new("generations/2")
        );
    }
}

/// Verifies that locking records the directory format and that Rugix Ctrl refuses to
/// read or change an app directory with a newer format.
#[test]
fn app_directories_with_newer_formats_are_refused() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    std::fs::create_dir_all(manager.app_dir("example")).unwrap();
    drop(manager.lock_app("example").unwrap());
    let format_path = manager.directory_format_path("example");
    assert_eq!(
        std::fs::read_to_string(&format_path).unwrap(),
        "{\n  \"formatVersion\": 1\n}"
    );
    manager.read_state("example").unwrap();

    std::fs::write(&format_path, r#"{"formatVersion": 2}"#).unwrap();
    for result in [
        manager.read_state("example").map(drop),
        manager.lock_app("example").map(drop),
        manager.list_generations("example").map(drop),
    ] {
        let error = result.unwrap_err();
        assert!(format!("{error:?}").contains("directory format version 2"));
    }
}

/// Component and health paths retain the old generation until activation completes.
#[test]
fn current_generation_link_follows_the_app_lifecycle() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    let script = r#"#!/bin/sh
generation=$(basename "$RUGIX_APP_GENERATION_DIR")
case "$1:$generation" in
activate:1) [ ! -L "$RUGIX_APP_DIR/current" ] || exit 1 ;;
activate:2) expected=1 ;;
*) expected=$generation ;;
esac
if [ -n "$expected" ]; then
for collection in components health/nodes; do
    [ "$(cat "$RUGIX_APP_DIR/current/.rugix/$collection/example.toml")" = "$expected" ] || exit 1
done
fi
"#;
    for generation in 1..=2 {
        setup_generation(&manager, "example", generation, script);
        let dir = manager.generation_dir("example", generation).unwrap();
        for collection in ["components", "health/nodes"] {
            let directory = dir.join(".rugix").join(collection);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("example.toml"), generation.to_string()).unwrap();
        }
    }
    let lock = manager.lock_app("example").unwrap();
    let current = manager.app_dir("example").join("current");
    for generation in 1..=2 {
        activate(&manager, &lock, generation).unwrap();
        manager.stop_app(&lock, &lifecycle_for_tests()).unwrap();
        manager.start_app(&lock, &lifecycle_for_tests()).unwrap();
        for collection in ["components", "health/nodes"] {
            assert_eq!(
                std::fs::read_to_string(
                    current.join(".rugix").join(collection).join("example.toml")
                )
                .unwrap(),
                generation.to_string()
            );
        }
    }
    deactivate(&manager, &lock).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&current).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

/// Recovery backfills legacy active state, repairs stale links, and preserves other
/// files.
#[test]
fn recovery_reconciles_current_generation_links() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    let lock = manager.lock_app("example").unwrap();
    std::fs::write(
        manager.state_path("example"),
        serde_json::to_vec(&AppState::Active(AppStateActive::new(1))).unwrap(),
    )
    .unwrap();
    let current = manager.app_dir("example").join("current");
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        std::path::Path::new("generations/1")
    );
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink("generations/999", &current).unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        std::path::Path::new("generations/1")
    );
    std::fs::write(
        manager.state_path("example"),
        serde_json::to_vec(&AppState::Inactive).unwrap(),
    )
    .unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(std::fs::symlink_metadata(&current).is_err());
    std::fs::write(&current, "keep").unwrap();
    assert!(
        manager
            .recover_app(&lock, &rugix_admission::BundlePolicy::new())
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&current).unwrap(), "keep");
}

#[test]
fn invalid_app_names_are_rejected_before_lock_paths_are_created() {
    let tempdir = tempfile::tempdir().unwrap();
    let apps_dir = tempdir.path().join("apps");
    let manager = AppManager::new(
        apps_dir,
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));

    assert!(manager.lock_app("../escape").is_err());
    assert!(manager.generation_dir("../escape", 1).is_err());
    assert!(manager.read_state("../escape").is_err());
    assert!(manager.list_generations("../escape").is_err());
    assert!(manager.current_generation("../escape").is_err());
    assert!(manager.app_status("../escape").is_err());
    assert!(!tempdir.path().join("escape").exists());
}

/// Locking an app that does not exist, as queries do, does not create it.
#[test]
fn locking_missing_apps_creates_no_app() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    drop(manager.lock_app("missing").unwrap());
    assert!(!manager.app_dir("missing").exists());
    assert!(manager.list_apps().unwrap().is_empty());
}

/// Removing an app keeps its lock, so a waiter acquires the same lock afterwards.
#[test]
fn removal_keeps_apps_locked() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    let remover = manager.lock_app("example").unwrap();
    let lock_path = manager.lock_path("example");
    // Earlier versions, which a device may roll back to, list the apps directory.
    assert!(!lock_path.starts_with(tempdir.path().join("apps")));
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| manager.lock_app("example").unwrap());
        // Give the waiter time to open the old lock file and block on it.
        std::thread::sleep(std::time::Duration::from_millis(100));
        remove(&manager, &remover).unwrap();
        assert!(lock_path.exists(), "removal must keep the lock file");
        drop(remover);
        let _waiter = waiter.join().unwrap();
        let file = std::fs::File::open(&lock_path).unwrap();
        assert!(
            nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).is_err(),
            "the waiter must hold the app's lock"
        );
    });
}

/// Failed activation preserves prior contributions through cleanup and rollback.
#[test]
fn failed_activation_returns_error_after_successful_rollback() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(
        &manager,
        "example",
        1,
        r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ]
"#,
    );
    setup_generation(
        &manager,
        "example",
        2,
        r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ] || exit 2
[ "$1" = activate ] && exit 1
exit 0
"#,
    );
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(1)))
        .unwrap();

    let error = manager
        .do_switch(
            "example",
            Some(AppDeployment::new(1, None)),
            Some(AppDeployment::new(2, None)),
            false,
        )
        .unwrap_err();
    assert!(format!("{error:?}").contains("successfully rolled back"));
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive { generation: 1, .. })
    ));
    assert_eq!(
        std::fs::read_link(manager.app_dir("example").join("current")).unwrap(),
        std::path::Path::new("generations/1")
    );
}

#[test]
fn successful_activation_returns_success_and_persists_active_state() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");

    manager
        .do_switch("example", None, Some(AppDeployment::new(1, None)), false)
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive { generation: 1, .. })
    ));
}

#[test]
fn failed_activation_and_rollback_persist_error_state() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(
        &manager,
        "example",
        1,
        "#!/bin/sh\n[ \"$1\" = activate ] && [ \"$RUGIX_APP_RECOVERY\" = true ] && exit 1\nexit 0\n",
    );
    setup_generation(
        &manager,
        "example",
        2,
        "#!/bin/sh\n[ \"$1\" = activate ] && exit 1\nexit 0\n",
    );
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(1)))
        .unwrap();

    assert!(
        manager
            .do_switch(
                "example",
                Some(AppDeployment::new(1, None)),
                Some(AppDeployment::new(2, None)),
                false,
            )
            .is_err()
    );
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Error(_)
    ));
    let current = manager.app_dir("example").join("current");
    assert!(std::fs::symlink_metadata(&current).is_err());
    std::os::unix::fs::symlink("generations/1", &current).unwrap();
    let lock = manager.lock_app("example").unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(std::fs::symlink_metadata(&current).is_err());
}

/// Verifies recovery activates the exact generation and configuration revision
/// requested.
#[test]
fn interrupted_switch_is_recovered_to_the_requested_deployment() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    setup_generation(
        &manager,
        "example",
        2,
        r#"#!/bin/sh
[ "$(readlink "$RUGIX_APP_DIR/current")" = generations/1 ]
"#,
    );
    write_configuration(&manager, "example", 1, r#"{"revision":1}"#);
    write_configuration(&manager, "example", 2, r#"{"revision":2}"#);
    manager
        .write_configuration_revision("example", Some(1))
        .unwrap();
    manager
        .write_state(
            "example",
            &AppState::Switching(
                AppStateSwitching::new()
                    .with_from(Some(1))
                    .with_from_configuration_revision(Some(1))
                    .with_to(Some(2))
                    .with_to_configuration_revision(Some(2)),
            ),
        )
        .unwrap();

    assert_eq!(manager.contribution_generation("example").unwrap(), Some(1));
    let current = manager.app_dir("example").join("current");
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        std::path::Path::new("generations/1")
    );
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink("generations/2", &current).unwrap();
    let lock = manager.lock_app("example").unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 2,
            configuration_revision: Some(2),
            ..
        })
    ));
    assert_eq!(
        manager
            .read_configuration("example", &lifecycle_for_tests())
            .unwrap(),
        Some(crate::apps::configuration::parse(r#"{"revision":2}"#).unwrap())
    );
    assert_eq!(
        std::fs::read_link(manager.app_dir("example").join("current")).unwrap(),
        std::path::Path::new("generations/2")
    );
}

/// Verifies removal deactivates both deployments of an interrupted switch, even if
/// the first fails, and keeps the app for a retry if a deactivation fails.
#[test]
fn removal_deactivates_the_deployments_of_an_interrupted_switch() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    let log = tempdir.path().join("deactivations");
    let failure = tempdir.path().join("fail");
    let script = format!(
        r#"#!/bin/sh
[ "$1" = deactivate ] || exit 0
generation=$(basename "$RUGIX_APP_GENERATION_DIR")
echo "$generation" >> "{}"
[ "$generation" != 1 ] || [ ! -e "{}" ]
"#,
        log.display(),
        failure.display()
    );
    for generation in 1..=2 {
        setup_generation(&manager, "example", generation, &script);
    }
    manager
        .write_state(
            "example",
            &AppState::Switching(AppStateSwitching::new().with_from(Some(1)).with_to(Some(2))),
        )
        .unwrap();

    let lock = manager.lock_app("example").unwrap();
    std::fs::write(&failure, "").unwrap();
    remove(&manager, &lock).unwrap_err();
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "1\n2\n");
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Switching(_)
    ));

    std::fs::remove_file(&failure).unwrap();
    remove(&manager, &lock).unwrap();
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "1\n2\n1\n2\n");
    assert!(!manager.app_dir("example").exists());
}

/// Verifies updates use desired configuration and rollback restores the old pairing.
#[test]
fn app_update_and_rollback_use_their_expected_configuration_revisions() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
    write_configuration(&manager, "example", 1, r#"{"revision":1}"#);
    write_configuration(&manager, "example", 2, r#"{"revision":2}"#);
    manager
        .mark_activated(
            "example",
            &manager.generation_dir("example", 1).unwrap(),
            Some(1),
        )
        .unwrap();
    manager
        .write_configuration_revision("example", Some(2))
        .unwrap();
    manager
        .write_state(
            "example",
            &AppState::Active(AppStateActive::new(1).with_configuration_revision(Some(1))),
        )
        .unwrap();
    let lock = manager.lock_app("example").unwrap();

    activate(&manager, &lock, 2).unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 2,
            configuration_revision: Some(2),
            ..
        })
    ));

    let current = manager.app_dir("example").join("current");
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        std::path::Path::new("generations/2")
    );
    rollback(&manager, &lock).unwrap();
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        std::path::Path::new("generations/1")
    );
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 1,
            configuration_revision: Some(1),
            ..
        })
    ));
    assert_eq!(
        manager.read_configuration_revision("example").unwrap(),
        Some(1)
    );
}

/// Verifies configuration set while inactive becomes the next activation's
/// configuration.
#[test]
fn inactive_configuration_is_used_during_the_next_activation() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    let lock = manager.lock_app("example").unwrap();
    let configuration = crate::apps::configuration::parse(r#"{"enabled":true}"#).unwrap();

    assert_eq!(
        manager
            .set_configuration(&lock, &configuration, &lifecycle_for_tests())
            .unwrap(),
        1
    );
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Inactive
    ));

    activate(&manager, &lock, 1).unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 1,
            configuration_revision: Some(1),
            ..
        })
    ));
}

/// Verifies a generation whose schema rejects the carried-forward document can
/// still be activated with a document supplied for that generation.
#[test]
fn activating_a_generation_with_a_stricter_schema_requires_a_matching_document() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
    declare_configuration_schema(
        &manager,
        "example",
        2,
        r#"{"type":"object","required":["endpoint"]}"#,
    );
    write_configuration(&manager, "example", 1, r#"{"url":"https://example.com"}"#);
    manager
        .write_configuration_revision("example", Some(1))
        .unwrap();
    manager
        .write_state(
            "example",
            &AppState::Active(AppStateActive::new(1).with_configuration_revision(Some(1))),
        )
        .unwrap();
    let lock = manager.lock_app("example").unwrap();

    assert!(activate(&manager, &lock, 2).is_err());
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 1,
            configuration_revision: Some(1),
            ..
        })
    ));

    let migrated =
        crate::apps::configuration::parse(r#"{"endpoint":"mqtts://example.com"}"#).unwrap();
    let target = manager
        .prepare_configuration(
            &lock,
            2,
            Some((&migrated, lifecycle_for_tests().configuration_change())),
        )
        .unwrap();
    assert_eq!(target, AppDeployment::new(2, Some(2)));
    let mut activation = manager.lock_activation(&lock).unwrap();
    let admitted = app_change_for_tests(&mut activation, "example", AppChange::Activate(2));
    manager
        .activate_deployment(
            &lock,
            target,
            admitted,
            Activation::operator(&lifecycle_for_tests()),
        )
        .unwrap();
    drop(activation);

    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 2,
            configuration_revision: Some(2),
            ..
        })
    ));
    assert_eq!(
        manager
            .read_configuration("example", &lifecycle_for_tests())
            .unwrap(),
        Some(migrated)
    );
}

/// Verifies the most recently activated generation is found even when timestamps
/// differ only in whether they carry fractional seconds.
#[test]
fn the_last_activated_generation_is_ordered_by_instant() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for generation in 1..=3 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    // Generation 2 activated half a second after generation 3, but sorts before it
    // as a string, because `Z` is greater than `.`.
    for (generation, activated) in [
        (1, "2026-07-13T00:00:00Z"),
        (3, "2026-07-13T00:00:05Z"),
        (2, "2026-07-13T00:00:05.5Z"),
    ] {
        let dir = manager.generation_dir("example", generation).unwrap();
        manager
            .write_generation_metadata(
                &dir,
                &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned())
                    .with_last_activated(Some(activated.to_owned().into())),
            )
            .unwrap();
    }

    assert_eq!(
        manager.last_activated_generation("example").unwrap(),
        Some(2)
    );
}

/// Verifies re-applying an active document leaves the workload alone while new
/// content never reuses a collected revision number.
#[test]
fn setting_an_identical_configuration_reuses_its_revision() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(
        &manager,
        "example",
        1,
        "#!/bin/sh\n[ \"$1\" = activate ] && echo x >> \"$RUGIX_APP_DATA_DIR/activations\"\nexit 0\n",
    );
    std::fs::create_dir_all(manager.data_dir("example")).unwrap();
    let activations = manager.data_dir("example").join("activations");
    let count = || {
        std::fs::read_to_string(&activations)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let lock = manager.lock_app("example").unwrap();
    let first = crate::apps::configuration::parse(r#"{"enabled":true}"#).unwrap();
    let second = crate::apps::configuration::parse(r#"{"enabled":false}"#).unwrap();

    activate(&manager, &lock, 1).unwrap();
    assert_eq!(count(), 1);
    assert_eq!(
        manager
            .set_configuration(&lock, &first, &lifecycle_for_tests())
            .unwrap(),
        1
    );
    assert_eq!(count(), 2);
    assert_eq!(
        manager
            .set_configuration(&lock, &first, &lifecycle_for_tests())
            .unwrap(),
        1
    );
    assert_eq!(count(), 2);
    assert_eq!(
        manager
            .set_configuration(&lock, &second, &lifecycle_for_tests())
            .unwrap(),
        2
    );
    assert_eq!(count(), 3);

    manager
        .gc(
            &lock,
            1,
            &rugix_admission::BundlePolicy::new(),
            &lifecycle_for_tests(),
        )
        .unwrap();
    assert!(!manager.configuration_path("example", 1).exists());
    assert_eq!(
        manager
            .set_configuration(&lock, &first, &lifecycle_for_tests())
            .unwrap(),
        3
    );
}

/// Verifies configuration changes cannot overwrite lifecycle recovery intent.
#[test]
fn configuration_changes_require_a_stable_lifecycle_state() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    manager
        .write_state(
            "example",
            &AppState::Switching(AppStateSwitching::new().with_to(Some(1))),
        )
        .unwrap();
    let lock = manager.lock_app("example").unwrap();
    let configuration = crate::apps::configuration::parse("{}").unwrap();

    assert!(
        manager
            .set_configuration(&lock, &configuration, &lifecycle_for_tests())
            .is_err()
    );
    assert!(!manager.configurations_dir("example").exists());
}

/// Verifies a failed configuration switch restores the last working revision.
#[test]
fn failed_configuration_application_restores_the_last_working_revision() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(
        &manager,
        "example",
        1,
        "#!/bin/sh\nif [ \"$1\" = activate ] && grep -q '\"fail\": true' \"$RUGIX_APP_CONFIG_PATH\"; then exit 1; fi\nexit 0\n",
    );
    declare_configuration_schema(
        &manager,
        "example",
        1,
        r#"{"type":"object","properties":{"fail":{"type":"boolean"}},"required":["fail"]}"#,
    );
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(1)))
        .unwrap();
    let lock = manager.lock_app("example").unwrap();

    let working = crate::apps::configuration::parse(r#"{"fail":false}"#).unwrap();
    assert_eq!(
        manager
            .set_configuration(&lock, &working, &lifecycle_for_tests())
            .unwrap(),
        1
    );
    let failing = crate::apps::configuration::parse(r#"{"fail":true}"#).unwrap();
    assert!(
        manager
            .set_configuration(&lock, &failing, &lifecycle_for_tests())
            .is_err()
    );

    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 1,
            configuration_revision: Some(1),
            ..
        })
    ));
    assert_eq!(
        manager
            .read_configuration("example", &lifecycle_for_tests())
            .unwrap(),
        Some(working.clone())
    );

    manager
        .gc(
            &lock,
            1,
            &rugix_admission::BundlePolicy::new(),
            &lifecycle_for_tests(),
        )
        .unwrap();
    assert!(!manager.configuration_path("example", 2).exists());
}

#[test]
fn garbage_collection_preserves_current_and_recent_rollback_generation() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for generation in 1..=4 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    for generation in 1..=3 {
        manager
            .mark_activated(
                "example",
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
    }
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(3)))
        .unwrap();

    let lock = manager.lock_app("example").unwrap();
    assert_eq!(
        manager
            .gc(
                &lock,
                1,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![1, 4]
    );
    assert!(manager.generation_dir("example", 2).unwrap().exists());
    assert!(manager.generation_dir("example", 3).unwrap().exists());
}

/// Verifies that garbage collection keeps complete generations installed without
/// activation until a newer generation is activated.
#[test]
fn garbage_collection_keeps_staged_generations_until_superseded() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for generation in 1..=5 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    // Generation 2 is staged but superseded by the activation of generation 3.
    // Generation 4 waits for its activation. Generation 5 is a staged
    // installation that was interrupted.
    for generation in [2, 4, 5] {
        let dir = manager.generation_dir("example", generation).unwrap();
        manager
            .write_generation_metadata(
                &dir,
                &AppGeneration::new(generation, "2026-07-13T00:00:00Z".to_owned())
                    .with_staged(Some(true)),
            )
            .unwrap();
    }
    std::fs::remove_file(
        manager
            .generation_dir("example", 5)
            .unwrap()
            .join(".rugix/complete"),
    )
    .unwrap();
    for generation in [1, 3] {
        manager
            .mark_activated(
                "example",
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
    }
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(3)))
        .unwrap();

    let lock = manager.lock_app("example").unwrap();
    assert_eq!(
        manager
            .gc(
                &lock,
                0,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![1, 2, 5]
    );
    assert!(manager.generation_dir("example", 4).unwrap().exists());

    manager
        .mark_activated(
            "example",
            &manager.generation_dir("example", 4).unwrap(),
            None,
        )
        .unwrap();
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(4)))
        .unwrap();
    assert_eq!(
        manager
            .gc(
                &lock,
                0,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![3]
    );
}

/// Store a file for a generation without creating the generation.
fn store_file(manager: &AppManager, app: &str, generation: u64) {
    let mut writer = manager
        .store()
        .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
        .unwrap();
    write!(writer, "{app}/{generation}").unwrap();
    let path = ValidatedRelativePath::new("images/app.tar").unwrap();
    writer
        .commit(&GenerationFiles::file_ref(app, generation, &path))
        .unwrap();
}

/// Verifies that garbage collection removes the refs of stored files of removed
/// and missing generations and apps, so that the store can free their content.
#[test]
fn garbage_collection_releases_stored_files_of_removed_generations() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for generation in 1..=3 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
        manager
            .mark_activated(
                "example",
                &manager.generation_dir("example", generation).unwrap(),
                None,
            )
            .unwrap();
    }
    manager
        .write_state("example", &AppState::Active(AppStateActive::new(3)))
        .unwrap();
    // Generation 9 and the app `removed` do not exist, as after a removal by a
    // Rugix Ctrl version without the store.
    for (app, generation) in [
        ("example", 1),
        ("example", 3),
        ("example", 9),
        ("removed", 1),
    ] {
        store_file(&manager, app, generation);
    }

    let lock = manager.lock_app("example").unwrap();
    assert_eq!(
        manager
            .gc(
                &lock,
                0,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![1, 2]
    );
    let summary = manager.collect_store_garbage().unwrap();
    assert_eq!((summary.removed_refs, summary.removed_objects), (3, 3));
    let refs = manager
        .store()
        .list(None)
        .unwrap()
        .into_iter()
        .map(|stored| stored.name.as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(refs, ["apps/example/3/images/app.tar"]);
}

/// Verifies that a new generation does not inherit stored files left behind by an
/// earlier generation with the same number.
#[test]
fn new_generations_do_not_inherit_stale_stored_files() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    store_file(&manager, "example", 1);

    let lock = manager.lock_app("example").unwrap();
    let generation = manager.create_generation(&lock).unwrap();
    assert_eq!(generation.number(), 1);
    assert!(manager.store().list(None).unwrap().is_empty());
}

/// Verifies garbage collection retains only revisions required for rollback.
#[test]
fn garbage_collection_preserves_only_configuration_revisions_needed_for_rollback() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for generation in 1..=2 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    for (generation, revision) in [(1, 1), (2, 2)] {
        manager
            .mark_activated(
                "example",
                &manager.generation_dir("example", generation).unwrap(),
                Some(revision),
            )
            .unwrap();
    }
    let configurations_dir = manager.configurations_dir("example");
    std::fs::create_dir_all(&configurations_dir).unwrap();
    for revision in 1..=3 {
        std::fs::write(
            manager.configuration_path("example", revision),
            format!("{{\"revision\":{revision}}}"),
        )
        .unwrap();
    }
    manager
        .write_configuration_revision("example", Some(2))
        .unwrap();
    manager
        .write_state(
            "example",
            &AppState::Active(AppStateActive::new(2).with_configuration_revision(Some(2))),
        )
        .unwrap();

    let lock = manager.lock_app("example").unwrap();
    manager
        .gc(
            &lock,
            1,
            &rugix_admission::BundlePolicy::new(),
            &lifecycle_for_tests(),
        )
        .unwrap();

    assert!(manager.configuration_path("example", 1).exists());
    assert!(manager.configuration_path("example", 2).exists());
    assert!(!manager.configuration_path("example", 3).exists());

    assert_eq!(
        manager
            .gc(
                &lock,
                0,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![1]
    );
    assert!(!manager.configuration_path("example", 1).exists());
    assert!(manager.configuration_path("example", 2).exists());
}

/// Verifies GC preserves both sides of interrupted and failed lifecycle switches.
#[test]
fn garbage_collection_preserves_recovery_deployments() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    for (app, state) in [
        (
            "switching",
            AppState::Switching(
                AppStateSwitching::new()
                    .with_from(Some(1))
                    .with_from_configuration_revision(Some(1))
                    .with_to(Some(2))
                    .with_to_configuration_revision(Some(2)),
            ),
        ),
        (
            "error",
            AppState::Error(
                AppStateError::new(2, "activation and rollback failed".to_owned())
                    .with_from(Some(1))
                    .with_from_configuration_revision(Some(1))
                    .with_to_configuration_revision(Some(2)),
            ),
        ),
    ] {
        for generation in 1..=3 {
            setup_generation(&manager, app, generation, "#!/bin/sh\nexit 0\n");
            write_configuration(
                &manager,
                app,
                generation,
                &format!(r#"{{"revision":{generation}}}"#),
            );
        }
        manager
            .mark_activated(app, &manager.generation_dir(app, 1).unwrap(), Some(1))
            .unwrap();
        manager.write_configuration_revision(app, Some(1)).unwrap();
        manager.write_state(app, &state).unwrap();

        let lock = manager.lock_app(app).unwrap();
        assert_eq!(
            manager
                .gc(
                    &lock,
                    0,
                    &rugix_admission::BundlePolicy::new(),
                    &lifecycle_for_tests()
                )
                .unwrap(),
            vec![3]
        );
        assert!(manager.generation_dir(app, 1).unwrap().exists());
        assert!(manager.generation_dir(app, 2).unwrap().exists());
        assert!(manager.configuration_path(app, 1).exists());
        assert!(manager.configuration_path(app, 2).exists());
        assert!(!manager.configuration_path(app, 3).exists());
    }
}

#[test]
fn synchronization_failure_prevents_generation_completion() {
    let completed = std::cell::Cell::new(false);
    let result = finalize_generation_with(
        || -> super::AppsResult<()> { reportify::bail!("injected synchronization failure") },
        || {
            completed.set(true);
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(!completed.get());
}

/// Recovery leaves an app in the error state rather than activating a generation that
/// claims what another app claimed meanwhile, even if other problems exist already.
#[test]
fn recovery_skips_generations_with_conflicting_components() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    let claim = "[[claims]]\nid = \"network.tcp.8080\"\n";
    for (app, component) in [
        // `client` requires `example`, so the components miss a capability while
        // `example` fails. Only the claim of `other` must block its recovery.
        (
            "example",
            format!("[[provides]]\nid = \"service.example\"\n\n{claim}"),
        ),
        ("other", claim.to_owned()),
        (
            "client",
            "[[requires]]\nid = \"service.example\"\n".to_owned(),
        ),
    ] {
        setup_generation(&manager, app, 1, "#!/bin/sh\nexit 0\n");
        let components = manager
            .generation_dir(app, 1)
            .unwrap()
            .join(".rugix/components");
        std::fs::create_dir_all(&components).unwrap();
        std::fs::write(
            components.join("component.toml"),
            format!("id = \"app.{app}\"\n\n{component}"),
        )
        .unwrap();
    }
    for app in ["other", "client"] {
        let lock = manager.lock_app(app).unwrap();
        activate(&manager, &lock, 1).unwrap();
    }

    let lock = manager.lock_app("example").unwrap();
    manager
        .write_state("example", &AppState::Error(AppStateError::new(1, "failed")))
        .unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Error(_)
    ));

    // Without the conflict, recovery activates the generation.
    let other = manager.lock_app("other").unwrap();
    deactivate(&manager, &other).unwrap();
    drop(other);
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(_)
    ));
}

/// Recovery stops the rejected target of an interrupted switch before rolling back, and
/// keeps naming it in the state until it is stopped.
#[test]
fn recovery_stops_rejected_switch_targets_before_rolling_back() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    setup_generation(
        &manager,
        "example",
        2,
        "#!/bin/sh\n[ \"$1\" = deactivate ] && [ -e \"$RUGIX_APP_DIR/fail\" ] && exit 1\nexit 0\n",
    );
    setup_generation(&manager, "other", 1, "#!/bin/sh\nexit 0\n");
    for (app, generation) in [("example", 2), ("other", 1)] {
        let components = manager
            .generation_dir(app, generation)
            .unwrap()
            .join(".rugix/components");
        std::fs::create_dir_all(&components).unwrap();
        std::fs::write(
            components.join("component.toml"),
            format!("id = \"app.{app}\"\n\n[[claims]]\nid = \"network.tcp.8080\"\n"),
        )
        .unwrap();
    }
    let other = manager.lock_app("other").unwrap();
    activate(&manager, &other, 1).unwrap();
    drop(other);

    let lock = manager.lock_app("example").unwrap();
    let switching =
        AppState::Switching(AppStateSwitching::new().with_from(Some(1)).with_to(Some(2)));
    manager.write_state("example", &switching).unwrap();
    std::fs::write(manager.app_dir("example").join("fail"), "").unwrap();
    assert!(
        manager
            .recover_app(&lock, &rugix_admission::BundlePolicy::new())
            .is_err()
    );
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Switching(state) if state.to == Some(2)
    ));

    std::fs::remove_file(manager.app_dir("example").join("fail")).unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(state) if state.generation == 1
    ));
}

fn test_manager(tempdir: &tempfile::TempDir) -> AppManager {
    AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"))
}

/// Verifies that rollback and garbage collection follow the order of activations rather
/// than generation numbers.
#[test]
fn rollback_and_gc_follow_activation_history() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    for generation in 1..=3 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    let lock = manager.lock_app("example").unwrap();
    for generation in [2, 1, 3] {
        activate(&manager, &lock, generation).unwrap();
    }
    // Generation 1 ran right before generation 3.
    assert_eq!(manager.rollback_target_generation("example").unwrap(), 1);
    assert_eq!(
        manager
            .gc(
                &lock,
                1,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![2]
    );
}

/// Verifies that activation does not replace a state that records deployments whose
/// workloads may run.
#[test]
fn activation_keeps_unresolved_deployments_recorded() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    setup_generation(
        &manager,
        "example",
        1,
        "#!/bin/sh\n[ \"$1\" = deactivate ] && [ -e \"$RUGIX_APP_DIR/fail\" ] && exit 1\nexit 0\n",
    );
    setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
    let lock = manager.lock_app("example").unwrap();

    let switching = AppState::Switching(AppStateSwitching::new().with_from(Some(1)));
    manager.write_state("example", &switching).unwrap();
    assert!(activate(&manager, &lock, 2).is_err());
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Switching(_)
    ));

    // In the error state, both deployments are deactivated before the activation.
    let error = AppState::Error(AppStateError::new(2, "failed").with_from(Some(1)));
    manager.write_state("example", &error).unwrap();
    std::fs::write(manager.app_dir("example").join("fail"), "").unwrap();
    assert!(activate(&manager, &lock, 2).is_err());
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Error(_)
    ));
    std::fs::remove_file(manager.app_dir("example").join("fail")).unwrap();
    activate(&manager, &lock, 2).unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(state) if state.generation == 2
    ));
}

/// Verifies that garbage collection keeps generations whose metadata cannot be read.
#[test]
fn gc_keeps_generations_with_unreadable_metadata() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    for generation in 1..=2 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 2).unwrap();
    let metadata = manager
        .generation_dir("example", 1)
        .unwrap()
        .join(".rugix/generation.json");
    std::fs::write(&metadata, "not json").unwrap();
    assert!(
        manager
            .gc(
                &lock,
                0,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap()
            .is_empty()
    );
    assert!(metadata.exists());
}

/// Verifies that activations by an earlier Rugix Ctrl, which records no activation
/// sequence, keep their place after a downgrade and an upgrade.
#[test]
fn activations_without_sequence_keep_their_order() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    for generation in 1..=4 {
        setup_generation(&manager, "example", generation, "#!/bin/sh\nexit 0\n");
    }
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();

    // An earlier Rugix Ctrl activates generations 2 and 3 without a sequence.
    for generation in [2, 3] {
        let metadata = manager
            .generation_dir("example", generation)
            .unwrap()
            .join(".rugix/generation.json");
        let mut meta: AppGeneration =
            serde_json::from_str(&std::fs::read_to_string(&metadata).unwrap()).unwrap();
        meta.last_activated = Some(jiff::Timestamp::now().to_string().into());
        std::fs::write(&metadata, serde_json::to_string(&meta).unwrap()).unwrap();
        manager
            .write_state(
                "example",
                &AppState::Active(AppStateActive::new(generation)),
            )
            .unwrap();
    }
    assert_eq!(manager.rollback_target_generation("example").unwrap(), 2);

    activate(&manager, &lock, 4).unwrap();
    assert_eq!(manager.rollback_target_generation("example").unwrap(), 3);
    assert_eq!(
        manager
            .gc(
                &lock,
                2,
                &rugix_admission::BundlePolicy::new(),
                &lifecycle_for_tests()
            )
            .unwrap(),
        vec![1]
    );
}

/// Verifies that a generation with another orchestrator does not take over a workload
/// whose deactivation failed, during an update and during recovery.
#[test]
fn other_orchestrators_do_not_take_over_workloads() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        // Without systemd, the `binary` generation fails before it starts anything.
        AppsConfig::new().with_service_manager(Some("none".into())),
    )
    .with_locks_dir(tempdir.path().join("app-locks"));
    setup_generation(
        &manager,
        "example",
        1,
        "#!/bin/sh\n[ \"$1\" = deactivate ] && [ -e \"$RUGIX_APP_DIR/fail\" ] && exit 1\nexit 0\n",
    );
    setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
    let binary = manager.generation_dir("example", 2).unwrap();
    std::fs::write(binary.join("app.toml"), "orchestrator = \"binary\"\n").unwrap();
    std::fs::write(binary.join("systemd.service"), "[Service]\n").unwrap();
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();

    // The update fails and keeps recording generation 1.
    std::fs::write(manager.app_dir("example").join("fail"), "").unwrap();
    assert!(activate(&manager, &lock, 2).is_err());
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Switching(state) if state.from == Some(1) && state.to == Some(2)
    ));

    // Recovering an error state with both generations does not activate generation 2
    // while generation 1 cannot be stopped.
    let error = AppState::Error(AppStateError::new(2, "failed").with_from(Some(1)));
    manager.write_state("example", &error).unwrap();
    std::fs::remove_file(manager.app_dir("example").join("fail")).unwrap();
    std::fs::write(
        manager
            .generation_dir("example", 1)
            .unwrap()
            .join("orchestrator"),
        "#!/bin/sh\n[ \"$1\" = activate ] && exit 1\n[ \"$1\" = deactivate ] && touch \"$RUGIX_APP_DIR/stopped\" && exit 1\nexit 0\n",
    )
    .unwrap();
    manager
        .recover_app(&lock, &rugix_admission::BundlePolicy::new())
        .unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Error(state) if state.from == Some(1) && state.to == 2
    ));
    // Recovery tried to stop generation 1 before activating generation 2.
    assert!(manager.app_dir("example").join("stopped").exists());
}

/// Verifies that the app manager refuses proofs for another app or change before it
/// changes any state.
#[test]
fn mismatched_app_change_proofs_are_refused() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    setup_generation(&manager, "example", 2, "#!/bin/sh\nexit 0\n");
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();
    let state = || format!("{:?}", manager.read_state("example").unwrap());
    let before = state();

    for (app, change) in [
        ("other", AppChange::Activate(2)),
        ("example", AppChange::Activate(1)),
        ("example", AppChange::Deactivate),
    ] {
        let target = manager.prepare_configuration(&lock, 2, None).unwrap();
        let mut activation = manager.lock_activation(&lock).unwrap();
        let admitted = app_change_for_tests(&mut activation, app, change);
        assert!(
            manager
                .activate_deployment(
                    &lock,
                    target,
                    admitted,
                    Activation::operator(&lifecycle_for_tests())
                )
                .is_err()
        );
    }
    let mut activation = manager.lock_activation(&lock).unwrap();
    let admitted = app_change_for_tests(&mut activation, "example", AppChange::Activate(2));
    assert!(
        manager
            .deactivate(&lock, admitted, &lifecycle_for_tests())
            .is_err()
    );
    drop(activation);
    assert_eq!(state(), before);
}

/// Verifies that a proof admitted under one app manager's activation lock does not
/// change the apps of another app manager.
#[test]
fn app_change_proofs_are_bound_to_their_app_manager() {
    let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, second) = (test_manager(&first_dir), test_manager(&second_dir));
    setup_generation(&second, "example", 1, "#!/bin/sh\nexit 0\n");
    let first_lock = first.lock_app("example").unwrap();
    let second_lock = second.lock_app("example").unwrap();
    let target = second.prepare_configuration(&second_lock, 1, None).unwrap();
    let mut activation = first.lock_activation(&first_lock).unwrap();
    let admitted = app_change_for_tests(&mut activation, "example", AppChange::Activate(1));
    assert!(
        second
            .activate_deployment(
                &second_lock,
                target,
                admitted,
                Activation::operator(&lifecycle_for_tests())
            )
            .is_err()
    );
    assert!(matches!(
        second.read_state("example").unwrap(),
        AppState::Inactive
    ));
}

/// Verifies that an installation permits activating and configuring only the app of its
/// app bundle.
#[test]
fn install_permits_cover_only_the_installed_app() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = test_manager(&tempdir);
    setup_generation(&manager, "example", 1, "#!/bin/sh\nexit 0\n");
    let lock = manager.lock_app("example").unwrap();
    let authorized =
        crate::trust::authorized_for_tests(&crate::operations::install::BundleInstallOptions {
            app_configuration: Some(crate::apps::configuration::parse("{}").unwrap()),
            ..Default::default()
        });

    let system = crate::trust::verified_bundle_for_tests();
    assert!(authorized.app_activation(&system).is_none());
    assert!(authorized.configuration_change(&system).is_none());

    let other = crate::trust::verified_app_bundle_for_tests("other");
    let configuration = crate::apps::configuration::parse("{}").unwrap();
    let change = authorized.configuration_change(&other).unwrap();
    assert!(
        manager
            .prepare_configuration(&lock, 1, Some((&configuration, change)))
            .is_err()
    );
    let target = manager.prepare_configuration(&lock, 1, None).unwrap();
    let mut activation = manager.lock_activation(&lock).unwrap();
    let admitted = app_change_for_tests(&mut activation, "example", AppChange::Activate(1));
    assert!(
        authorized
            .app_activation(&other)
            .is_some_and(|permit| !permit.permits("example"))
    );
    // A finalized generation permits activating only itself.
    let example = crate::trust::verified_app_bundle_for_tests("example");
    let pending = manager.create_generation(&lock).unwrap();
    assert_eq!(pending.number(), 2);
    let finalized = manager
        .finalize_generation(&lock, pending, &example)
        .unwrap();
    let permit = finalized.activation(&authorized).unwrap();
    assert!(
        manager
            .activate_deployment(&lock, target, admitted, permit)
            .is_err()
    );
    drop(activation);
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Inactive
    ));

    // Only the first completion of a generation yields an activation permit.
    let pending = manager.create_generation(&lock).unwrap();
    AppManager::mark_complete(pending.dir()).unwrap();
    assert!(
        manager
            .finalize_generation(&lock, pending, &example)
            .is_err()
    );

    assert!(
        authorized
            .app_activation(&example)
            .unwrap()
            .permits("example")
    );
    assert!(
        authorized
            .configuration_change(&example)
            .unwrap()
            .permits("example")
    );
}

/// App manager with its own directories in `tempdir`.
fn temporary_manager(tempdir: &tempfile::TempDir) -> AppManager {
    AppManager::new(
        tempdir.path().join("apps"),
        Store::new(tempdir.path().join("store")),
        AppsConfig::new(),
    )
    .with_locks_dir(tempdir.path().join("app-locks"))
}

/// Set up `generation` of `app` with `version` and `floor`, as an installation from a
/// bundle declaring them records.
fn setup_versioned_generation(
    manager: &AppManager,
    app: &str,
    generation: u64,
    script: &str,
    version: &str,
    floor: Option<&str>,
) {
    setup_generation(manager, app, generation, script);
    let dir = manager.generation_dir(app, generation).unwrap();
    let versions = AppGenerationVersions::new()
        .with_version(Some(version.into()))
        .with_version_floor(floor.map(Into::into));
    std::fs::write(
        dir.join(".rugix/versions.json"),
        serde_json::to_string(&versions).unwrap(),
    )
    .unwrap();
}

fn version(version: &str) -> rugix_admission::component_set::Version {
    rugix_admission::component_set::Version::parse(version).unwrap()
}

/// Verifies that a committed activation records the floor of its generation, that the
/// recorded floor only rises, and that it survives removing the app.
#[test]
fn floors_rise_with_committed_activations_and_survive_removal() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "1.0", None);
    setup_versioned_generation(&manager, "example", 2, "#!/bin/sh\n", "2.0", Some("1.5"));
    let lock = manager.lock_app("example").unwrap();

    activate(&manager, &lock, 1).unwrap();
    assert_eq!(manager.recorded_floor("example").unwrap(), None);
    activate(&manager, &lock, 2).unwrap();
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("1.5"))
    );
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive {
            generation: 2,
            version_floor: Some(floor),
            ..
        }) if floor == "1.5"
    ));

    manager.raise_floor("example", &version("1.2")).unwrap();
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("1.5"))
    );

    remove(&manager, &lock).unwrap();
    assert_eq!(
        manager.effective_floor("example").unwrap(),
        Some(version("1.5"))
    );
}

/// Verifies that the floor of a committed activation counts while only its record
/// carries it, as after a crash before the ledger write, and that it is recorded before
/// a record without it replaces that record.
#[test]
fn outgoing_floors_are_recorded_before_their_record_is_replaced() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "3.0", Some("3.0"));
    let lock = manager.lock_app("example").unwrap();
    std::fs::create_dir_all(manager.app_dir("example").join(".rugix")).unwrap();
    std::fs::write(
        manager.app_dir("example").join(".rugix/state.json"),
        serde_json::to_string(&AppState::Active(
            AppStateActive::new(1).with_version_floor(Some("3.0".into())),
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(manager.recorded_floor("example").unwrap(), None);
    assert_eq!(
        manager.effective_floor("example").unwrap(),
        Some(version("3.0"))
    );

    deactivate(&manager, &lock).unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Inactive
    ));
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("3.0"))
    );
}

/// Verifies that the recorded floor survives a state record written by a Rugix Ctrl
/// release that does not know floors, and that such releases accept records with them.
#[test]
fn floors_survive_state_records_of_older_releases() {
    #[derive(serde::Deserialize)]
    #[serde(tag = "state", rename_all = "lowercase")]
    #[expect(dead_code, reason = "only parsing is checked")]
    enum StateOf151 {
        Active {
            generation: u64,
            configuration_revision: Option<u64>,
        },
    }
    let record = serde_json::to_string(&AppState::Active(
        AppStateActive::new(1).with_version_floor(Some("3.0".into())),
    ))
    .unwrap();
    serde_json::from_str::<StateOf151>(&record).unwrap();

    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "3.0", Some("3.0"));
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();
    std::fs::write(
        manager.app_dir("example").join(".rugix/state.json"),
        r#"{"state": "active", "generation": 1}"#,
    )
    .unwrap();
    assert_eq!(
        manager.effective_floor("example").unwrap(),
        Some(version("3.0"))
    );
}

/// Verifies that the versions of a generation survive Rugix Ctrl releases without
/// versions, which rewrite `generation.json` on activation.
#[test]
fn versions_survive_generation_metadata_of_older_releases() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_generation(&manager, "example", 1, "#!/bin/sh\n");
    let dir = manager.generation_dir("example", 1).unwrap();
    let versions = AppGenerationVersions::new()
        .with_version(Some("2.0".into()))
        .with_version_floor(Some("1.5".into()))
        .with_products(Some(vec!["gateway".into()].into()));
    std::fs::write(
        dir.join(".rugix/versions.json"),
        serde_json::to_string(&versions).unwrap(),
    )
    .unwrap();
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();
    std::fs::write(
        dir.join(".rugix/generation.json"),
        r#"{"number": 1, "createdAt": "2026-07-13T00:00:00Z", "lastActivated": "2026-07-14T00:00:00Z"}"#,
    )
    .unwrap();
    let recorded = manager.generation_versions("example", 1).unwrap();
    assert_eq!(recorded.version(), Some(&version("2.0")));
    assert_eq!(recorded.floor(), Some(&version("1.5")));
    assert_eq!(recorded.products(), ["gateway".to_owned()]);
}

/// Verifies that a generation that fails to activate never records its floor, so that
/// restoring the previous generation stays possible.
#[test]
fn failed_activations_do_not_raise_floors() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "1.0", None);
    setup_versioned_generation(
        &manager,
        "example",
        2,
        "#!/bin/sh\n[ \"$1\" = activate ] && exit 1\nexit 0\n",
        "2.0",
        Some("2.0"),
    );
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();
    assert!(activate(&manager, &lock, 2).is_err());
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive { generation: 1, .. })
    ));
    assert_eq!(manager.effective_floor("example").unwrap(), None);
}

/// Verifies that recovery continues an interrupted switch only to a generation whose
/// version the policy accepts, and otherwise restores the previous generation.
#[test]
fn recovery_restores_the_previous_generation_instead_of_a_refused_one() {
    let policy =
        rugix_admission::BundlePolicy::new().with_minimum_app_version("example", version("2.0"));
    for (target, expected) in [("2.0", 2), ("1.5", 1)] {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = temporary_manager(&tempdir);
        setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "1.0", None);
        setup_versioned_generation(&manager, "example", 2, "#!/bin/sh\n", target, None);
        let lock = manager.lock_app("example").unwrap();
        activate(&manager, &lock, 1).unwrap();
        manager
            .write_state(
                "example",
                &AppState::Switching(AppStateSwitching::new().with_from(Some(1)).with_to(Some(2))),
            )
            .unwrap();
        manager.recover_app(&lock, &policy).unwrap();
        assert!(
            matches!(
                manager.read_state("example").unwrap(),
                AppState::Active(AppStateActive { generation, .. }) if generation == expected
            ),
            "{target}"
        );
    }
}

/// Verifies that recovery records the floor of an activation whose record was replaced
/// but not made durable, in both outcomes of the crash that may follow: if the record
/// survives, recovery records its floor; if the previous record returns, recovery
/// continues the switch, whose commit records the floor.
#[test]
fn recovery_completes_the_floors_of_unsynced_activations() {
    let policy = rugix_admission::BundlePolicy::new();
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "1.0", None);
    setup_versioned_generation(&manager, "example", 2, "#!/bin/sh\n", "2.0", Some("2.0"));
    let lock = manager.lock_app("example").unwrap();
    activate(&manager, &lock, 1).unwrap();
    let state = manager.app_dir("example").join(".rugix/state.json");

    // The record survived, but the floor was not recorded.
    std::fs::write(
        &state,
        serde_json::to_string(&AppState::Active(
            AppStateActive::new(2).with_version_floor(Some("2.0".into())),
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(manager.recorded_floor("example").unwrap(), None);
    manager.recover_app(&lock, &policy).unwrap();
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("2.0"))
    );

    // The previous record returned after a crash.
    std::fs::remove_file(tempdir.path().join("app-floors/example")).unwrap();
    std::fs::write(
        &state,
        serde_json::to_string(&AppState::Switching(
            AppStateSwitching::new().with_from(Some(1)).with_to(Some(2)),
        ))
        .unwrap(),
    )
    .unwrap();
    manager.recover_app(&lock, &policy).unwrap();
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive { generation: 2, .. })
    ));
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("2.0"))
    );
}

/// Verifies that a recorded floor that a failed write left behind is made durable
/// before it is relied on, so that a sync failure after the ledger's rename cannot lose
/// the floor.
#[test]
fn recorded_floors_are_made_durable_before_they_are_relied_on() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    let floor = version("2.0");
    // The ledger is replaced, but its directory cannot be synchronized.
    assert!(
        manager
            .raise_floor_with(
                "example",
                &floor,
                |path, content| {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, content).unwrap();
                    Err(reportify::whatever!("unable to synchronize directory"))
                },
                |_| unreachable!("nothing is recorded yet"),
            )
            .is_err()
    );
    // The retry finds the floor and makes it durable instead of trusting it.
    let mut synced = None;
    manager
        .raise_floor_with(
            "example",
            &floor,
            |_, _| unreachable!("the floor is recorded already"),
            |path| {
                synced = Some(path.to_owned());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(synced, Some(tempdir.path().join("app-floors/example")));
    // A failure to make it durable fails the raise.
    assert!(
        manager
            .raise_floor_with(
                "example",
                &floor,
                |_, _| unreachable!("the floor is recorded already"),
                |_| Err(reportify::whatever!("unable to synchronize file")),
            )
            .is_err()
    );
    manager.raise_floor("example", &floor).unwrap();
    // A new floor is made durable after it is written as well, since an earlier write may
    // have left its directory without a durable entry.
    let mut synced = false;
    manager
        .raise_floor_with(
            "example",
            &version("3.0"),
            |path, content| {
                std::fs::write(path, content).unwrap();
                Ok(())
            },
            |_| {
                synced = true;
                Ok(())
            },
        )
        .unwrap();
    assert!(synced);
}

/// Verifies that the floor of a record is promoted to the ledger only once the record is
/// durable, so that the floor of an activation whose record a crash would lose is never
/// recorded.
#[test]
fn outgoing_floors_are_promoted_only_from_durable_records() {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses the directory permissions used to inject this failure.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "2.0", Some("2.0"));
    let metadata = manager.app_dir("example").join(".rugix");
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::write(
        metadata.join("state.json"),
        serde_json::to_string(&AppState::Active(
            AppStateActive::new(1).with_version_floor(Some("2.0".into())),
        ))
        .unwrap(),
    )
    .unwrap();
    // The record cannot be made durable, so neither the ledger nor the record changes.
    std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = manager.write_state("example", &AppState::Inactive);
    std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(result.is_err());
    assert_eq!(manager.recorded_floor("example").unwrap(), None);
    assert!(matches!(
        manager.read_state("example").unwrap(),
        AppState::Active(AppStateActive { generation: 1, .. })
    ));
    manager.write_state("example", &AppState::Inactive).unwrap();
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("2.0"))
    );
}

/// Verifies that recovery records the floor of an active generation even if it cannot
/// repair the `current` link.
#[test]
fn recovery_records_floors_before_it_repairs_links() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "2.0", Some("2.0"));
    let lock = manager.lock_app("example").unwrap();
    let app_dir = manager.app_dir("example");
    std::fs::write(
        app_dir.join(".rugix/state.json"),
        serde_json::to_string(&AppState::Active(
            AppStateActive::new(1).with_version_floor(Some("2.0".into())),
        ))
        .unwrap(),
    )
    .unwrap();
    // A regular file in place of the link cannot be repaired.
    std::fs::write(app_dir.join("current"), "").unwrap();
    assert!(
        manager
            .recover_app(&lock, &rugix_admission::BundlePolicy::new())
            .is_err()
    );
    assert_eq!(
        manager.recorded_floor("example").unwrap(),
        Some(version("2.0"))
    );
}

/// Verifies that the floor of an app is loaded only with a lock of the same app
/// manager.
#[test]
fn floors_are_loaded_only_under_the_lock_of_their_manager() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    let other_dir = tempfile::tempdir().unwrap();
    let other = temporary_manager(&other_dir);
    let lock = other.lock_app("example").unwrap();
    assert!(super::load_floor(&manager, &lock).is_err());
    let lock = manager.lock_app("example").unwrap();
    assert_eq!(super::load_floor(&manager, &lock).unwrap().app(), "example");
}

/// Verifies that garbage collection removes generations below the floor or the
/// configured minimum, but never the active one.
#[test]
fn garbage_collection_removes_refused_generations() {
    let tempdir = tempfile::tempdir().unwrap();
    let manager = temporary_manager(&tempdir);
    setup_versioned_generation(&manager, "example", 1, "#!/bin/sh\n", "1.0", None);
    setup_versioned_generation(&manager, "example", 2, "#!/bin/sh\n", "2.0", None);
    setup_versioned_generation(&manager, "example", 3, "#!/bin/sh\n", "3.0", Some("2.0"));
    let lock = manager.lock_app("example").unwrap();
    for generation in [1, 2, 3, 1] {
        activate(&manager, &lock, generation).unwrap();
    }
    let removed = manager
        .gc(
            &lock,
            10,
            &rugix_admission::BundlePolicy::new(),
            &lifecycle_for_tests(),
        )
        .unwrap();
    assert!(removed.is_empty(), "{removed:?}");
    activate(&manager, &lock, 3).unwrap();
    let removed = manager
        .gc(
            &lock,
            10,
            &rugix_admission::BundlePolicy::new(),
            &lifecycle_for_tests(),
        )
        .unwrap();
    assert_eq!(removed, [1]);
    let policy =
        rugix_admission::BundlePolicy::new().with_minimum_app_version("example", version("3.0"));
    let removed = manager
        .gc(&lock, 10, &policy, &lifecycle_for_tests())
        .unwrap();
    assert_eq!(removed, [2]);
    assert_eq!(manager.current_generation("example").unwrap(), Some(3));
}
