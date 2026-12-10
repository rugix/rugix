//! Validation of a bundle's declared version and products.

use anyver::Version;
use reportify::ResultExt;
use reportify::bail;

use crate::BundleResult;

/// Version and products declared by a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVersions {
    version: Option<Version>,
    products: Vec<String>,
}

impl BundleVersions {
    /// Parse the bundle's version and reject empty or repeated product names.
    pub fn parse(version: Option<&str>, products: &[String]) -> BundleResult<Self> {
        let version = version
            .map(|version| Version::parse(version).whatever("invalid bundle version"))
            .transpose()?;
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
            products: products.to_vec(),
        })
    }

    /// Version of the bundle, if it declares one.
    pub fn version(&self) -> Option<&Version> {
        self.version.as_ref()
    }

    /// Products that the bundle is built for.
    pub fn products(&self) -> &[String] {
        &self.products
    }
}
