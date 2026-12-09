//! Versions and products of bundles given on the command line.

use rugix_bundle::manifest::BundleManifest;

use crate::args::VersioningArgs;

impl VersioningArgs {
    /// Override the version, floor, and products of `manifest` with those given.
    pub(crate) fn apply(&self, manifest: &mut BundleManifest) {
        if let Some(version) = &self.version {
            manifest.version = Some(version.as_str().into());
        }
        if let Some(floor) = &self.version_floor {
            manifest.version_floor = Some(floor.as_str().into());
        }
        if !self.products.is_empty() {
            manifest.products = Some(
                self.products
                    .iter()
                    .map(|product| product.as_str().into())
                    .collect(),
            );
        }
    }
}
