//! Tests for the versions and products that bundles declare.

#![expect(
    clippy::disallowed_methods,
    reason = "tests choose policies and create authorities"
)]

use rugix_admission::AdmissionPolicy;
use rugix_admission::AppChange;
use rugix_admission::AppChangeOverrides;
use rugix_admission::AppChangeRejected;
use rugix_admission::AppFloor;
use rugix_admission::BundlePolicy;
use rugix_admission::BundleVersions;
use rugix_admission::GenerationComponents;
use rugix_admission::Locked;
use rugix_admission::Minimum;
use rugix_admission::MinimumSource;
use rugix_admission::Scope;
use rugix_admission::VersionRejection;
use rugix_admission::admit_app_change;
use rugix_admission::check_versions;
use rugix_admission::component_set::Version;
use rugix_authorization::AppLifecycle;
use rugix_authorization::Authority;
use rugix_authorization::VersionOverride;

/// Overrides of app lifecycle changes that root requests.
fn lifecycle(skip_compatibility_check: bool, allow_downgrade: bool) -> AppLifecycle {
    Authority::root_operator()
        .authorize_app_lifecycle(skip_compatibility_check, allow_downgrade)
        .unwrap()
}

fn parse(
    version: Option<&str>,
    floor: Option<&str>,
    products: &[&str],
    app_bundle: bool,
) -> Result<BundleVersions, String> {
    let products = products
        .iter()
        .map(|product| product.to_string())
        .collect::<Vec<_>>();
    BundleVersions::parse(version, floor, &products, app_bundle)
        .map_err(|error| format!("{error:?}"))
}

/// Verifies that valid declarations are accepted and keep their values.
#[test]
fn valid_declarations_are_accepted() {
    let declared = parse(Some("2.1.0"), Some("2.0.0"), &["gateway", "panel"], true).unwrap();
    assert_eq!(declared.version().unwrap().to_string(), "2.1.0");
    assert_eq!(declared.floor().unwrap().to_string(), "2.0.0");
    assert_eq!(declared.products(), ["gateway", "panel"]);

    let undeclared = parse(None, None, &[], false).unwrap();
    assert!(undeclared.version().is_none());
    assert!(undeclared.floor().is_none());
    assert!(undeclared.products().is_empty());

    // A floor may equal the version, also if only their build metadata differs.
    assert!(parse(Some("2.0.0+build.2"), Some("2.0.0+build.1"), &[], true).is_ok());
}

/// Verifies that each kind of invalid declaration is refused.
#[test]
fn invalid_declarations_are_refused() {
    let invalid = [
        (Some("not a version"), None, &[][..], false),
        (Some("2.0.0"), Some("not a version"), &[], true),
        (None, Some("2.0.0"), &[], true),
        (Some("2.0.0"), Some("2.0.1"), &[], true),
        (Some("2.0.0"), Some("2.0.0-rc.1"), &[], false),
        (None, None, &[""], false),
        (None, None, &["gateway", "gateway"], true),
    ];
    for (version, floor, products, app_bundle) in invalid {
        assert!(
            parse(version, floor, products, app_bundle).is_err(),
            "{version:?} {floor:?} {products:?} {app_bundle}"
        );
    }
}

fn version(version: &str) -> Version {
    Version::parse(version).unwrap()
}

/// Verifies the product rules for every scope: system bundles must list the device's
/// product, app bundles must list it only if they list products or the policy requires
/// products of apps, and the override never skips the check.
#[test]
fn products_are_checked_by_scope() {
    let app = Scope::App("web".to_owned());
    for scope in [Scope::System, Scope::Incremental, app] {
        for (configured, require_app_products) in [
            (None, false),
            (Some("gateway"), false),
            (Some("gateway"), true),
        ] {
            let mut policy = BundlePolicy::new().with_required_app_products(require_app_products);
            if let Some(product) = configured {
                policy = policy.with_product(product);
            }
            for products in [
                &[][..],
                &["gateway"][..],
                &["panel"][..],
                &["panel", "gateway"][..],
            ] {
                let versions = parse(None, None, products, false).unwrap();
                let listed = products.contains(&"gateway");
                let expected = match (configured, &scope) {
                    (None, _) => true,
                    (Some(_), Scope::App(_)) => {
                        listed || (products.is_empty() && !require_app_products)
                    }
                    (Some(_), _) => listed,
                };
                let downgrade = lifecycle(false, true);
                for skip in [None, downgrade.version_override()] {
                    let result = check_versions(&policy, None, &scope, &versions, skip);
                    assert_eq!(
                        result.is_ok(),
                        expected,
                        "{scope:?} {configured:?} {require_app_products} {products:?}"
                    );
                    if !expected {
                        assert!(matches!(
                            result,
                            Err(VersionRejection::ProductMismatch { .. })
                        ));
                    }
                }
            }
        }
    }
}

/// Verifies that the stricter of the configured minimum and the floor applies, that a
/// version must be at least the minimum, that bundles without a version are refused only
/// if a minimum applies, and that the override skips only the comparison.
#[test]
fn versions_are_compared_with_the_stricter_minimum() {
    let policy = BundlePolicy::new()
        .with_minimum_system_version(version("5.2.0"))
        .with_minimum_app_version("web", version("1.4.0"));
    let web = Scope::App("web".to_owned());
    let other = Scope::App("other".to_owned());
    let cases = [
        // (scope, floor, version, expected minimum)
        (
            Scope::System,
            None,
            Some("5.1.9"),
            Some(("5.2.0", MinimumSource::Configured)),
        ),
        (
            Scope::System,
            None,
            Some("5.2.0-rc.1"),
            Some(("5.2.0", MinimumSource::Configured)),
        ),
        (Scope::System, None, Some("5.2.0"), None),
        (Scope::Incremental, None, Some("5.3"), None),
        (
            Scope::Incremental,
            None,
            None,
            Some(("5.2.0", MinimumSource::Configured)),
        ),
        (
            web.clone(),
            None,
            Some("1.3.0"),
            Some(("1.4.0", MinimumSource::Configured)),
        ),
        (
            web.clone(),
            Some("1.2.0"),
            Some("1.3.0"),
            Some(("1.4.0", MinimumSource::Configured)),
        ),
        (
            web.clone(),
            Some("1.6.0"),
            Some("1.5.0"),
            Some(("1.6.0", MinimumSource::Floor)),
        ),
        (web.clone(), Some("1.6.0"), Some("1.6.0"), None),
        (
            web.clone(),
            Some("1.6.0"),
            None,
            Some(("1.6.0", MinimumSource::Floor)),
        ),
        (other.clone(), None, None, None),
        (
            other.clone(),
            Some("2.0"),
            Some("1.9"),
            Some(("2.0", MinimumSource::Floor)),
        ),
    ];
    for (scope, floor, declared, refused) in cases {
        let versions = parse(declared, None, &[], false).unwrap();
        let floor = floor.map(version);
        let result = check_versions(&policy, floor.as_ref(), &scope, &versions, None);
        match refused {
            None => assert_eq!(result, Ok(()), "{scope:?} {floor:?} {declared:?}"),
            Some((minimum, source)) => {
                assert_eq!(
                    result,
                    Err(VersionRejection::BelowMinimum {
                        minimum: Minimum {
                            version: version(minimum),
                            source,
                        },
                        version: declared.map(version),
                    }),
                    "{scope:?} {floor:?} {declared:?}"
                );
                let downgrade = lifecycle(false, true);
                let skip = downgrade.version_override().unwrap();
                assert_eq!(
                    check_versions(&policy, floor.as_ref(), &scope, &versions, Some(skip)),
                    Ok(())
                );
            }
        }
    }
    // Without any minimum, bundles without a version are accepted as before.
    let unversioned = parse(None, None, &[], false).unwrap();
    assert_eq!(
        check_versions(
            &BundlePolicy::new(),
            None,
            &Scope::System,
            &unversioned,
            None
        ),
        Ok(())
    );
}

/// Verifies that activations are checked against the app's floor and the configured
/// minimum, that activating the active generation again and deactivating are never
/// refused for versions, that the override skips only the comparison, and that an
/// activation needs the app's floor.
#[test]
fn app_changes_check_the_activated_generation() {
    let policy = AdmissionPolicy::from_device_configuration(
        false,
        BundlePolicy::new().with_product("gateway"),
    );
    let generation = |number: u64, declared: &str, products: &[&str]| {
        GenerationComponents::<()>::loaded(
            "web",
            number,
            (),
            Vec::new(),
            parse(Some(declared), None, products, true).unwrap(),
        )
    };
    let overrides = lifecycle(true, true);
    let skip = overrides.admission_override().unwrap();
    let downgrade = overrides.version_override().unwrap();
    let decide = |change: AppChange,
                  target: Option<GenerationComponents<()>>,
                  floor: Option<AppFloor<'static>>,
                  version: Option<&VersionOverride>| {
        let mut guard = ();
        admit_app_change(
            Locked::<(), ()>::loaded(&mut guard, None, floor),
            &policy,
            "web",
            change,
            target,
            AppChangeOverrides {
                compatibility: Some(skip),
                version,
            },
        )
        .map(|decision| match decision {
            Ok(_) => Ok(()),
            Err(AppChangeRejected::Version(rejection)) => Err(rejection),
            Err(AppChangeRejected::Incompatible(_)) => panic!("the check is skipped"),
        })
    };
    let floor = || AppFloor::loaded(&(), "web", Some(version("2.0")), Some(1));

    assert_eq!(
        decide(
            AppChange::Activate(2),
            Some(generation(2, "2.1", &[])),
            Some(floor()),
            None
        )
        .unwrap(),
        Ok(())
    );
    assert!(matches!(
        decide(
            AppChange::Activate(3),
            Some(generation(3, "1.9", &[])),
            Some(floor()),
            None
        )
        .unwrap(),
        Err(rejection) if matches!(*rejection, VersionRejection::BelowMinimum { .. })
    ));
    assert_eq!(
        decide(
            AppChange::Activate(3),
            Some(generation(3, "1.9", &[])),
            Some(floor()),
            Some(downgrade)
        )
        .unwrap(),
        Ok(())
    );
    assert!(matches!(
        decide(
            AppChange::Activate(3),
            Some(generation(3, "2.1", &["panel"])),
            Some(floor()),
            Some(downgrade)
        )
        .unwrap(),
        Err(rejection) if matches!(*rejection, VersionRejection::ProductMismatch { .. })
    ));
    // The active generation runs already, so activating it again is not refused.
    assert_eq!(
        decide(
            AppChange::Activate(1),
            Some(generation(1, "1.0", &[])),
            Some(floor()),
            None
        )
        .unwrap(),
        Ok(())
    );
    assert_eq!(
        decide(AppChange::Deactivate, None, None, None).unwrap(),
        Ok(())
    );
    assert!(
        decide(
            AppChange::Activate(2),
            Some(generation(2, "2.1", &[])),
            None,
            None
        )
        .is_err()
    );
    let other = AppFloor::loaded(&(), "db", None, None);
    assert!(
        decide(
            AppChange::Activate(2),
            Some(generation(2, "2.1", &[])),
            Some(other),
            None
        )
        .is_err()
    );
}
