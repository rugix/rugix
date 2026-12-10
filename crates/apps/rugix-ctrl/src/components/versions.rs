//! Device policy for version and product checks on bundles and app generations.

use std::collections::BTreeMap;

use rugix_bundle::manifest::versions::BundleVersions;
use rugix_bundle_core::Scope;
use rugix_component_set::Version;

/// Device policy for the versions and products of bundles.
///
/// Part of the [`AdmissionPolicy`](crate::AdmissionPolicy), which only the device
/// configuration creates.
#[derive(Debug, Clone, Default)]
pub struct BundlePolicy {
    product: Option<String>,
    minimum_system_version: Option<Version>,
    minimum_app_versions: BTreeMap<String, Version>,
}

impl BundlePolicy {
    /// Policy that accepts bundles of every version and product.
    pub fn new() -> Self {
        Self::default()
    }

    /// Refuse system bundles that do not list `product`, and app bundles that list
    /// products but not `product`.
    pub fn with_product(mut self, product: impl Into<String>) -> Self {
        self.product = Some(product.into());
        self
    }

    /// Refuse system updates below `version`.
    pub fn with_minimum_system_version(mut self, version: Version) -> Self {
        self.minimum_system_version = Some(version);
        self
    }

    /// Refuse versions of `app` below `version`.
    pub fn with_minimum_app_version(mut self, app: impl Into<String>, version: Version) -> Self {
        self.minimum_app_versions.insert(app.into(), version);
        self
    }

    /// Configured product, if any.
    pub fn product(&self) -> Option<&str> {
        self.product.as_deref()
    }

    /// Configured minimum version of system updates, if any.
    pub fn minimum_system_version(&self) -> Option<&Version> {
        self.minimum_system_version.as_ref()
    }

    /// Configured minimum version of `app`, if any.
    pub fn minimum_app_version(&self, app: &str) -> Option<&Version> {
        self.minimum_app_versions.get(app)
    }
}

/// Why a version or product check refused a bundle or generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionRejection {
    /// The bundle is not built for the configured product.
    ProductMismatch {
        /// The configured product.
        product: String,
    },
    /// The version is absent or below the minimum.
    BelowMinimum {
        /// The minimum that applies.
        minimum: Version,
        /// The version, if any.
        version: Option<Version>,
    },
}

impl std::fmt::Display for VersionRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProductMismatch { product } => {
                write!(f, "the bundle is not built for the product {product:?}")
            }
            Self::BelowMinimum { minimum, version } => match version {
                Some(version) => write!(
                    f,
                    "version {version} is below the minimum version {minimum} configured in /etc/rugix/ctrl.toml"
                ),
                None => write!(
                    f,
                    "the bundle declares no version, but the minimum version {minimum} configured in /etc/rugix/ctrl.toml applies"
                ),
            },
        }
    }
}

/// Check the product and minimum version for a bundle or generation.
///
/// The result is true when the override allowed a version below the minimum.
#[expect(
    clippy::result_large_err,
    reason = "rejections are rare and carry the versions that explain them"
)]
pub fn check_versions(
    policy: &BundlePolicy,
    scope: &Scope,
    versions: &BundleVersions,
    version_override: Option<&VersionOverride>,
) -> Result<bool, VersionRejection> {
    if let Some(product) = &policy.product
        && !(versions.products().contains(product)
            || (matches!(scope, Scope::App(_)) && versions.products().is_empty()))
    {
        return Err(VersionRejection::ProductMismatch {
            product: product.clone(),
        });
    }

    let minimum = match scope {
        Scope::System | Scope::Incremental => policy.minimum_system_version(),
        Scope::App(app) => policy.minimum_app_version(app),
    };
    let Some(minimum) = minimum else {
        return Ok(false);
    };
    match versions.version() {
        Some(version) if version >= minimum => Ok(false),
        _ if version_override.is_some() => Ok(true),
        version => Err(VersionRejection::BelowMinimum {
            minimum: minimum.clone(),
            version: version.cloned(),
        }),
    }
}

/// Explicit override that admits a version below the minimum.
#[derive(Debug)]
pub struct VersionOverride {
    _private: (),
}

impl VersionOverride {
    /// Allow a downgrade, as `--insecure-allow-downgrade` requests.
    ///
    /// Rugix Ctrl creates this override only where it converts the options of a request,
    /// which Clippy's `disallowed-methods` lint enforces. It skips only the comparison
    /// with the minimum, never the product check.
    pub fn allow_downgrade() -> Self {
        Self { _private: () }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::disallowed_methods,
        reason = "tests choose the downgrade override"
    )]

    use super::*;
    fn bundle(version: Option<&str>, products: &[&str]) -> BundleVersions {
        BundleVersions::parse(
            version,
            &products
                .iter()
                .map(|product| product.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    /// Invalid versions and empty or repeated product names are refused.
    #[test]
    fn invalid_declarations_are_refused() {
        assert!(BundleVersions::parse(Some("invalid"), &[]).is_err());
        assert!(BundleVersions::parse(None, &[String::new()]).is_err());
        assert!(
            BundleVersions::parse(None, &["gateway".to_owned(), "gateway".to_owned()]).is_err()
        );

        let declared = bundle(Some("2.0-rc.1"), &["gateway", "panel"]);
        assert_eq!(declared.version().unwrap().to_string(), "2.0-rc.1");
        assert_eq!(declared.products(), ["gateway", "panel"]);
    }

    /// System bundles list the configured product and app bundles may omit the list.
    #[test]
    fn products_are_checked_by_scope() {
        let policy = BundlePolicy::new().with_product("gateway");
        let override_ = VersionOverride::allow_downgrade();
        for scope in [
            Scope::System,
            Scope::Incremental,
            Scope::App("web".to_owned()),
        ] {
            let unbound = check_versions(&policy, &scope, &bundle(None, &[]), None);
            assert_eq!(unbound.is_ok(), matches!(scope, Scope::App(_)));
            assert_eq!(
                check_versions(&policy, &scope, &bundle(None, &["panel", "gateway"]), None),
                Ok(false)
            );
            let other = bundle(None, &["panel"]);
            assert_eq!(
                check_versions(&BundlePolicy::new(), &scope, &other, None),
                Ok(false)
            );
            for skip in [None, Some(&override_)] {
                assert_eq!(
                    check_versions(&policy, &scope, &other, skip),
                    Err(VersionRejection::ProductMismatch {
                        product: "gateway".to_owned()
                    })
                );
            }
        }
    }

    /// Each scope uses its configured minimum. The override is only used for versions
    /// below it and for absent versions when a minimum applies.
    #[test]
    fn minimums_are_checked_by_scope() {
        let minimum = Version::parse("2.0").unwrap();
        let policy = BundlePolicy::new()
            .with_minimum_system_version(minimum.clone())
            .with_minimum_app_version("web", minimum.clone());
        let override_ = VersionOverride::allow_downgrade();
        for scope in [
            Scope::System,
            Scope::Incremental,
            Scope::App("web".to_owned()),
        ] {
            for version in [None, Some("1.9"), Some("2.0-rc.1")] {
                let versions = bundle(version, &[]);
                assert_eq!(
                    check_versions(&policy, &scope, &versions, None),
                    Err(VersionRejection::BelowMinimum {
                        minimum: minimum.clone(),
                        version: versions.version().cloned(),
                    })
                );
                assert_eq!(
                    check_versions(&policy, &scope, &versions, Some(&override_)),
                    Ok(true)
                );
            }
            for version in ["2.0", "2.0+build", "2.1"] {
                let versions = bundle(Some(version), &[]);
                for skip in [None, Some(&override_)] {
                    assert_eq!(check_versions(&policy, &scope, &versions, skip), Ok(false));
                }
            }
            assert_eq!(
                check_versions(&BundlePolicy::new(), &scope, &bundle(None, &[]), None),
                Ok(false)
            );
        }
        assert_eq!(
            check_versions(
                &policy,
                &Scope::App("other".to_owned()),
                &bundle(None, &[]),
                None
            ),
            Ok(false)
        );
    }
}
