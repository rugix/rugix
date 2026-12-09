//! Admission: an update is admitted only if the components after it are consistent, if
//! it declares no components and the policy permits that, or if an explicit override
//! skips the check.

#![expect(
    clippy::disallowed_methods,
    reason = "tests choose admission policies and overrides"
)]

use rugix_admission::AdmissionOverride;
use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::AppChange;
use rugix_admission::ComponentSource;
use rugix_admission::Decision;
use rugix_admission::Entry;
use rugix_admission::Installed;
use rugix_admission::Inventory;
use rugix_admission::Origin;
use rugix_admission::Rejected;
use rugix_admission::Scope;
use rugix_admission::admit;
use rugix_admission::admit_app_change;
use rugix_admission::declared_components;
use rugix_admission::needs_installed;
use rugix_component_set::Capability;
use rugix_component_set::CapabilitySelector;
use rugix_component_set::Component;

/// Source of a test component.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    System,
    App(&'static str),
    Local,
    Bundle,
}

impl ComponentSource for Source {
    fn origin(&self) -> Origin<'_> {
        match self {
            Source::System => Origin::System,
            Source::App(app) => Origin::App(app),
            Source::Local | Source::Bundle => Origin::Other,
        }
    }

    fn bundle_file(_path: &str) -> Self {
        Source::Bundle
    }

    fn bundle_root() -> Self {
        Source::Bundle
    }
}

/// Decide with the `installed` components.
fn decide(
    policy: &AdmissionPolicy,
    installed: &Installed<Source>,
    scope: &Scope,
    declared: Option<&[(String, Component)]>,
    skip: Option<&AdmissionOverride>,
) -> Decision<Source> {
    admit(policy, Some(installed), scope, declared, skip).unwrap()
}

/// Device whose system provides `os` 1.0.0 and whose app `web` requires `os` 1.x.
fn installed() -> Installed<Source> {
    let entry = |source, component| Entry { source, component };
    Installed::loaded(Inventory {
        roots: vec![Source::System, Source::App("web"), Source::Local],
        components: vec![
            entry(
                Source::System,
                Component::new("system")
                    .with_provided_capability(Capability::versioned("os", "1.0.0").unwrap()),
            ),
            entry(
                Source::App("web"),
                Component::new("web")
                    .with_requirement(CapabilitySelector::versioned("os", ">=1,<2").unwrap()),
            ),
        ],
    })
}

/// Component file of a system providing `os` with `version`.
fn system(version: &str) -> Vec<(String, Component)> {
    let file = format!("id = \"system\"\n[[provides]]\nid = \"os\"\nversion = \"{version}\"\n");
    declared_components(&[("system.toml", file.as_bytes())]).unwrap()
}

fn policy(require_bundle_components: bool) -> AdmissionPolicy {
    AdmissionPolicy::from_device_configuration(require_bundle_components)
}

/// Verifies that a system update is admitted only if the installed components still
/// find what they require, which is how devices refuse incompatible versions.
#[test]
fn system_updates_must_keep_requirements_satisfied() {
    let installed = installed();
    let compatible = system("1.1.0");
    let admitted = decide(
        &policy(false),
        &installed,
        &Scope::System,
        Some(&compatible),
        None,
    );
    let Ok(Admitted::Compatible(candidate)) = admitted else {
        panic!("a compatible update was rejected");
    };
    assert!(
        candidate
            .components
            .iter()
            .any(|entry| entry.source == Source::Bundle)
    );
    assert!(
        !candidate
            .components
            .iter()
            .any(|entry| entry.source == Source::System)
    );

    let incompatible = system("2.0.0");
    let rejected = decide(
        &policy(false),
        &installed,
        &Scope::System,
        Some(&incompatible),
        None,
    );
    assert!(matches!(rejected, Err(Rejected::Incompatible(_))));
}

/// Verifies that incremental updates replace only the components they declare.
#[test]
fn incremental_updates_replace_declared_components() {
    let installed = installed();
    let declared = declared_components(&[(
        "web.toml",
        b"id = \"web\"\n[[requires]]\nid = \"os\"\nversion = \">=2\"\n".as_slice(),
    )])
    .unwrap();
    let rejected = decide(
        &policy(false),
        &installed,
        &Scope::Incremental,
        Some(&declared),
        None,
    );
    let Err(Rejected::Incompatible(candidate)) = rejected else {
        panic!("an incremental update requiring a missing capability was admitted");
    };
    assert_eq!(candidate.components.len(), 2);
}

/// Verifies that an app update replaces the app's components, also if it declares none.
#[test]
fn app_updates_replace_the_apps_components() {
    let installed = installed();
    let scope = Scope::App("web".to_owned());
    let Ok(Admitted::Compatible(candidate)) =
        decide(&policy(false), &installed, &scope, None, None)
    else {
        panic!("removing an app's requirements was rejected");
    };
    assert!(
        !candidate
            .components
            .iter()
            .any(|entry| entry.source == Source::App("web"))
    );
    assert!(matches!(
        decide(&policy(true), &installed, &scope, None, None),
        Err(Rejected::Undeclared)
    ));
}

/// Verifies that system updates without components are admitted only if the policy
/// permits them, and that the override skips every check.
#[test]
fn undeclared_updates_follow_the_policy_and_overrides_skip_checks() {
    let installed = installed();
    assert!(matches!(
        decide(&policy(false), &installed, &Scope::System, None, None),
        Ok(Admitted::Undeclared)
    ));
    assert!(matches!(
        decide(&policy(true), &installed, &Scope::System, None, None),
        Err(Rejected::Undeclared)
    ));
    let skip = AdmissionOverride::skip_compatibility_check();
    let incompatible = system("2.0.0");
    for (policy, declared) in [(policy(true), None), (policy(false), Some(&incompatible))] {
        assert!(matches!(
            decide(
                &policy,
                &installed,
                &Scope::System,
                declared.map(Vec::as_slice),
                Some(&skip)
            ),
            Ok(Admitted::Skipped)
        ));
    }
}

/// Verifies that declared component files need distinct normalized paths with a known
/// extension and valid content.
#[test]
fn declared_component_files_are_validated() {
    let component = b"id = \"a\"\n".as_slice();
    for path in [
        "",
        "/a.toml",
        "./a.toml",
        "x/../a.toml",
        "x//a.toml",
        "a\\b.toml",
        "a.yaml",
    ] {
        assert!(
            declared_components(&[(path, component)]).is_err(),
            "{path:?}"
        );
    }
    assert!(declared_components(&[("a.toml", component), ("a.toml", component)]).is_err());
    assert!(declared_components(&[("a.toml", b"not toml".as_slice())]).is_err());
    let declared = declared_components(&[
        ("z.json", br#"{"id": "z"}"#.as_slice()),
        ("nested/a.toml", component),
    ])
    .unwrap();
    assert_eq!(
        declared
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["nested/a.toml", "z.json"]
    );
}

/// Verifies that the installed components are needed exactly when the decision depends
/// on them, and that a decision that needs them fails without them.
#[test]
fn installed_components_are_needed_only_for_checks() {
    let skip = AdmissionOverride::skip_compatibility_check();
    let app = Scope::App("web".to_owned());
    assert!(!needs_installed(
        &policy(false),
        &Scope::System,
        false,
        None
    ));
    assert!(!needs_installed(&policy(true), &Scope::System, false, None));
    assert!(!needs_installed(
        &policy(false),
        &Scope::System,
        true,
        Some(&skip)
    ));
    assert!(needs_installed(&policy(false), &Scope::System, true, None));
    assert!(needs_installed(&policy(false), &app, false, None));
    assert!(!needs_installed(&policy(true), &app, false, None));
    assert!(admit::<Source>(&policy(false), None, &app, None, None).is_err());
    assert!(matches!(
        admit::<Source>(&policy(false), None, &Scope::System, None, None),
        Ok(Ok(Admitted::Undeclared))
    ));
}

/// Verifies that app activations and deactivations are admitted only if the components
/// after them are consistent, unless the override skips the check.
#[test]
fn app_changes_must_keep_requirements_satisfied() {
    let installed = installed();
    let guard = ();
    let generation = |version: &str| {
        let file = format!("id = \"system\"\n[[provides]]\nid = \"os\"\nversion = \"{version}\"\n");
        let declared = declared_components(&[("system.toml", file.as_bytes())]).unwrap();
        let components = declared
            .into_iter()
            .map(|(_, component)| Entry {
                source: Source::App("platform"),
                component,
            })
            .collect::<Vec<_>>();
        (Source::App("platform"), components)
    };
    // A generation that declares a component the system declares already is rejected.
    let duplicate = admit_app_change(
        &guard,
        Some(&installed),
        "platform",
        AppChange::Activate(1),
        Some(generation("1.0.0")),
        None,
    )
    .unwrap();
    assert!(duplicate.is_err());

    let admitted = admit_app_change(
        &guard,
        Some(&installed),
        "other",
        AppChange::Deactivate,
        None,
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(admitted.app(), "other");
    assert_eq!(admitted.change(), AppChange::Deactivate);

    let skip = AdmissionOverride::skip_compatibility_check();
    assert!(
        admit_app_change::<_, Source>(
            &guard,
            None,
            "web",
            AppChange::Deactivate,
            None,
            Some(&skip)
        )
        .unwrap()
        .is_ok()
    );
    assert!(
        admit_app_change::<_, Source>(&guard, None, "web", AppChange::Deactivate, None, None)
            .is_err()
    );
    assert!(
        admit_app_change(
            &guard,
            Some(&installed),
            "web",
            AppChange::Activate(2),
            None,
            None
        )
        .is_err()
    );
}
