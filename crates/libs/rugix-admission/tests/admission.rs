//! Admission: an update is admitted only if the components after it are consistent, if
//! it declares no components and the policy permits that, or if an explicit override
//! skips the check.

#![expect(
    clippy::disallowed_methods,
    reason = "tests choose admission policies and create authorities"
)]

use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::AppChange;
use rugix_admission::AppChangeOverrides;
use rugix_admission::AppFloor;
use rugix_admission::BundleVersions;
use rugix_admission::ComponentSource;
use rugix_admission::Decision;
use rugix_admission::Entry;
use rugix_admission::GenerationComponents;
use rugix_admission::Installed;
use rugix_admission::Inventory;
use rugix_admission::Locked;
use rugix_admission::Origin;
use rugix_admission::Rejected;
use rugix_admission::Scope;
use rugix_admission::admit;
use rugix_admission::admit_app_change;
use rugix_admission::declared_components;
use rugix_admission::needs_installed;
use rugix_authorization::AdmissionOverride;
use rugix_authorization::AppLifecycle;
use rugix_authorization::Authority;
use rugix_authorization::Target;
use rugix_component_set::Capability;
use rugix_component_set::CapabilitySelector;
use rugix_component_set::Component;

/// Overrides of app lifecycle changes that root requests.
fn lifecycle(skip_compatibility_check: bool, allow_downgrade: bool) -> AppLifecycle {
    Authority::root_operator()
        .authorize_app_lifecycle(skip_compatibility_check, allow_downgrade)
        .unwrap()
}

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
    let floor = match scope {
        Scope::App(app) => Some(AppFloor::loaded(&(), app, None, None)),
        Scope::System | Scope::Incremental => None,
    };
    admit(
        policy,
        Some(installed),
        floor,
        scope,
        &unversioned(),
        declared,
        skip,
        None,
    )
    .unwrap()
}

/// Versions of a bundle that declares neither a version nor products.
fn unversioned() -> BundleVersions {
    BundleVersions::parse(None, None, &[], false).unwrap()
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
    AdmissionPolicy::from_device_configuration(
        require_bundle_components,
        rugix_admission::BundlePolicy::new(),
    )
}

/// Verifies that each scope maps to the authorization target of the same kind, which
/// authorization decides on.
#[test]
fn scopes_map_to_their_targets() {
    assert_eq!(Scope::System.target(), Target::System);
    assert_eq!(Scope::Incremental.target(), Target::Incremental);
    assert_eq!(Scope::App("web".to_owned()).target(), Target::App("web"));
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
    let lifecycle = lifecycle(true, false);
    let skip = lifecycle.admission_override().unwrap();
    let incompatible = system("2.0.0");
    for (policy, declared) in [(policy(true), None), (policy(false), Some(&incompatible))] {
        assert!(matches!(
            decide(
                &policy,
                &installed,
                &Scope::System,
                declared.map(Vec::as_slice),
                Some(skip)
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
    let lifecycle = lifecycle(true, false);
    let skip = lifecycle.admission_override().unwrap();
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
        Some(skip)
    ));
    assert!(needs_installed(&policy(false), &Scope::System, true, None));
    assert!(needs_installed(&policy(false), &app, false, None));
    assert!(!needs_installed(&policy(true), &app, false, None));
    let none = unversioned();
    let floor = AppFloor::loaded(&(), "web", None, None);
    assert!(
        admit::<Source>(
            &policy(false),
            None,
            Some(floor),
            &app,
            &none,
            None,
            None,
            None
        )
        .is_err()
    );
    assert!(matches!(
        admit::<Source>(
            &policy(false),
            None,
            None,
            &Scope::System,
            &none,
            None,
            None,
            None
        ),
        Ok(Ok(Admitted::Undeclared))
    ));
}

/// Verifies that app activations and deactivations are admitted only if the components
/// after them are consistent, unless the override skips the check, and that activations
/// are checked against the components of the activated generation.
#[test]
fn app_changes_must_keep_requirements_satisfied() {
    fn locked(guard: &mut ()) -> Locked<'_, (), Source> {
        Locked::loaded(
            guard,
            Some(installed().inventory().clone()),
            Some(AppFloor::loaded(&(), "platform", None, None)),
        )
    }
    fn generation(number: u64) -> GenerationComponents<Source> {
        let file = b"id = \"system\"\n".as_slice();
        let components = declared_components(&[("system.toml", file)])
            .unwrap()
            .into_iter()
            .map(|(_, component)| Entry {
                source: Source::App("platform"),
                component,
            })
            .collect::<Vec<_>>();
        GenerationComponents::loaded(
            "platform",
            number,
            Source::App("platform"),
            components,
            unversioned(),
        )
    }
    fn activate(
        guard: &mut (),
        number: u64,
        components: Option<GenerationComponents<Source>>,
    ) -> rugix_admission::AdmissionResult<rugix_admission::AppChangeDecision<'_, (), Source>> {
        admit_app_change(
            locked(guard),
            &policy(false),
            "platform",
            AppChange::Activate(number),
            components,
            AppChangeOverrides::default(),
        )
    }
    // A generation declaring a component that the system declares already is rejected.
    assert!(activate(&mut (), 1, Some(generation(1))).unwrap().is_err());
    // Components of another generation cannot stand in for the activated one.
    assert!(activate(&mut (), 2, Some(generation(1))).is_err());
    assert!(activate(&mut (), 2, None).is_err());

    let mut guard = ();
    let admitted = admit_app_change(
        locked(&mut guard),
        &policy(false),
        "other",
        AppChange::Deactivate,
        None,
        AppChangeOverrides::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(admitted.app(), "other");
    assert_eq!(admitted.change(), AppChange::Deactivate);

    let lifecycle = lifecycle(true, false);
    let skip = lifecycle.admission_override().unwrap();
    let (mut first, mut second) = ((), ());
    let skipped = Locked::<(), Source>::without_components(&mut first);
    let overrides = AppChangeOverrides {
        compatibility: Some(skip),
        version: None,
    };
    assert!(
        admit_app_change(
            skipped,
            &policy(false),
            "web",
            AppChange::Deactivate,
            None,
            overrides
        )
        .unwrap()
        .is_ok()
    );
    let unchecked = Locked::<(), Source>::without_components(&mut second);
    assert!(
        admit_app_change(
            unchecked,
            &policy(false),
            "web",
            AppChange::Deactivate,
            None,
            AppChangeOverrides::default()
        )
        .is_err()
    );
}
