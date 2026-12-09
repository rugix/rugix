//! Versions and products that bundles declare, for rollback protection.

use reportify::ResultExt;
use reportify::bail;
use rugix_component_set::Version;

use crate::AdmissionResult;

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
