//! Versions and products that bundles declare, for rollback protection.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use reportify::ResultExt;
use reportify::bail;
use rugix_component_set::Version;

use crate::AdmissionResult;
use crate::admission::Scope;

/// Version, version floor, and products that a bundle declares.
///
/// The version belongs to the bundle's line: the system's for full and incremental
/// updates, its app's for app bundles. Only app bundles may declare a floor, which may
/// not exceed their version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVersions {
    version: Option<Version>,
    floor: Option<Version>,
    products: Vec<String>,
}

impl BundleVersions {
    /// Parse and validate the declarations of a bundle, which is an app bundle if
    /// `app_bundle` is set.
    ///
    /// Fails for versions that do not parse, a floor without a version or above it, a
    /// floor in a system bundle, and empty or repeated products.
    pub fn parse(
        version: Option<&str>,
        floor: Option<&str>,
        products: &[String],
        app_bundle: bool,
    ) -> AdmissionResult<Self> {
        let version = version
            .map(|version| Version::parse(version).whatever("invalid bundle version"))
            .transpose()?;
        let floor = floor
            .map(|floor| Version::parse(floor).whatever("invalid bundle version floor"))
            .transpose()?;
        if let Some(floor) = &floor {
            if !app_bundle {
                bail!("only app bundles may declare a version floor");
            }
            match &version {
                None => bail!("a bundle with a version floor must declare its version"),
                Some(version) if floor > version => {
                    bail!("version floor {floor} is above the bundle's version {version}")
                }
                Some(_) => {}
            }
        }
        for (index, product) in products.iter().enumerate() {
            if product.is_empty() {
                bail!("product names must not be empty");
            }
            if products[..index].contains(product) {
                bail!("product {product:?} is listed more than once");
            }
        }
        Ok(Self {
            version,
            floor,
            products: products.to_vec(),
        })
    }

    /// Version of the bundle, if it declares one.
    pub fn version(&self) -> Option<&Version> {
        self.version.as_ref()
    }

    /// Floor that the bundle declares for its app, if any.
    pub fn floor(&self) -> Option<&Version> {
        self.floor.as_ref()
    }

    /// Products that the bundle is built for.
    pub fn products(&self) -> &[String] {
        &self.products
    }
}

/// Device policy for the versions and products of bundles.
///
/// Part of the [`AdmissionPolicy`](crate::AdmissionPolicy), which only the device
/// configuration creates.
#[derive(Debug, Clone, Default)]
pub struct BundlePolicy {
    product: Option<String>,
    require_app_products: bool,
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

    /// Also refuse app bundles that list no products, if a product is configured.
    pub fn with_required_app_products(mut self, required: bool) -> Self {
        self.require_app_products = required;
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

    /// Whether app bundles must list the configured product.
    pub fn requires_app_products(&self) -> bool {
        self.require_app_products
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

/// Floor of an app recorded on the device, as the device's audited loader found it.
///
/// The floor is the highest floor that a generation of the app declared whose
/// activation committed. It survives removing the app.
///
/// A floor borrows the lock under which it was loaded, so that it cannot outlive that
/// hold of the lock, and each decision consumes one, so that a floor loaded before a
/// change of the app cannot be reused for a later decision.
///
/// ```compile_fail,E0597
/// use rugix_admission::AppFloor;
/// let floor = {
///     let lock = ();
///     AppFloor::loaded(&lock, "app", None, None)
/// };
/// drop(floor);
/// ```
#[derive(Debug)]
pub struct AppFloor<'lock> {
    app: String,
    floor: Option<Version>,
    active: Option<u64>,
    lock: PhantomData<&'lock ()>,
}

impl<'lock> AppFloor<'lock> {
    /// Floor of `app` that the device's loader found while holding `lock`, the lock
    /// that serializes the changes of the app's floor, with the generation that the
    /// app's state names as active, if any.
    ///
    /// Rugix Ctrl creates this value only in its loader of app floors, which Clippy's
    /// `disallowed-methods` lint enforces, so that decisions on an app always consider
    /// its floor.
    pub fn loaded<L>(
        lock: &'lock L,
        app: &str,
        floor: Option<Version>,
        active: Option<u64>,
    ) -> Self {
        let _ = lock;
        Self {
            app: app.to_owned(),
            floor,
            active,
            lock: PhantomData,
        }
    }

    /// App of the floor.
    pub fn app(&self) -> &str {
        &self.app
    }

    /// The floor, if any.
    pub fn floor(&self) -> Option<&Version> {
        self.floor.as_ref()
    }

    /// Generation that the app's state names as active, if any.
    pub fn active(&self) -> Option<u64> {
        self.active
    }
}

/// Floor of the app that `scope` changes, if it is an app.
///
/// Fails if the scope is an app and `floor` is not its floor.
pub(crate) fn app_floor<'floor>(
    scope: &Scope,
    floor: Option<&'floor AppFloor<'_>>,
) -> AdmissionResult<Option<&'floor Version>> {
    match (scope, floor) {
        (Scope::App(app), Some(floor)) if floor.app == *app => Ok(floor.floor()),
        (Scope::App(_), _) => bail!("the decision needs the floor of the app"),
        (Scope::System | Scope::Incremental, _) => Ok(None),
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

/// Where a minimum version comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinimumSource {
    /// The device configuration.
    Configured,
    /// The floor recorded on the device.
    Floor,
}

/// Minimum version that applies to a bundle or generation, with its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minimum {
    /// The minimum version.
    pub version: Version,
    /// Where the minimum comes from.
    pub source: MinimumSource,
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
        minimum: Minimum,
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
            Self::BelowMinimum { minimum, version } => {
                let source = match minimum.source {
                    MinimumSource::Configured => "configured in /etc/rugix/ctrl.toml",
                    MinimumSource::Floor => "recorded on the device",
                };
                match version {
                    Some(version) => write!(
                        f,
                        "version {version} is below the minimum version {} {source}",
                        minimum.version
                    ),
                    None => write!(
                        f,
                        "the bundle declares no version, but the minimum version {} {source} applies",
                        minimum.version
                    ),
                }
            }
        }
    }
}

/// Minimum version that applies to a bundle or generation with `scope`: the stricter of
/// the minimum that `policy` configures and the app's `floor`.
pub fn effective_minimum(
    policy: &BundlePolicy,
    floor: Option<&Version>,
    scope: &Scope,
) -> Option<Minimum> {
    let configured = match scope {
        Scope::System | Scope::Incremental => policy.minimum_system_version.as_ref(),
        Scope::App(app) => policy.minimum_app_versions.get(app),
    };
    let configured = configured.map(|version| Minimum {
        version: version.clone(),
        source: MinimumSource::Configured,
    });
    let floor = floor.map(|version| Minimum {
        version: version.clone(),
        source: MinimumSource::Floor,
    });
    match (configured, floor) {
        (Some(configured), Some(floor)) if floor.version > configured.version => Some(floor),
        (Some(configured), _) => Some(configured),
        (None, floor) => floor,
    }
}

/// Check `versions` of a bundle or generation with `scope` against `policy` and the
/// device `floor` of its app, unless `skip` allows a downgrade.
///
/// The product check applies even with `skip`.
#[expect(
    clippy::result_large_err,
    reason = "rejections are rare and carry the versions that explain them"
)]
pub fn check_versions(
    policy: &BundlePolicy,
    floor: Option<&Version>,
    scope: &Scope,
    versions: &BundleVersions,
    skip: Option<&VersionOverride>,
) -> Result<(), VersionRejection> {
    if let Some(product) = &policy.product {
        let listed = versions.products.contains(product);
        let accepted = match scope {
            Scope::System | Scope::Incremental => listed,
            Scope::App(_) => {
                listed || (versions.products.is_empty() && !policy.require_app_products)
            }
        };
        if !accepted {
            return Err(VersionRejection::ProductMismatch {
                product: product.clone(),
            });
        }
    }
    let Some(minimum) = effective_minimum(policy, floor, scope) else {
        return Ok(());
    };
    if skip.is_some() {
        return Ok(());
    }
    match &versions.version {
        Some(version) if *version >= minimum.version => Ok(()),
        version => Err(VersionRejection::BelowMinimum {
            minimum,
            version: version.clone(),
        }),
    }
}
