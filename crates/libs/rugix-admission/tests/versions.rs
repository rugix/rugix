//! Tests for the versions and products that bundles declare.

use rugix_admission::BundleVersions;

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
