//! Device policy for admitting bundles and explicit compatibility override.
//!
//! The policy combines two independent checks. The version and product checks of
//! [`crate::versions`] protect a device against authentic bundles that it should not
//! install. The compatibility check of [`crate::components`] catches mistakes and is no
//! protection against an attacker.

use crate::versions::BundlePolicy;

/// Device policy for admitting updates.
#[derive(Debug)]
pub struct AdmissionPolicy {
    require_bundle_components: bool,
    bundles: BundlePolicy,
}

impl AdmissionPolicy {
    /// Policy from the device configuration, with the versions and products that it
    /// accepts.
    pub fn from_device_configuration(
        require_bundle_components: bool,
        bundles: BundlePolicy,
    ) -> Self {
        Self {
            require_bundle_components,
            bundles,
        }
    }

    /// Versions and products that the policy accepts.
    pub fn bundles(&self) -> &BundlePolicy {
        &self.bundles
    }

    /// Whether bundles must declare their components.
    pub fn requires_bundle_components(&self) -> bool {
        self.require_bundle_components
    }
}

/// Explicit override that admits an update without checking its compatibility.
#[derive(Debug)]
pub struct AdmissionOverride {
    _private: (),
}

impl AdmissionOverride {
    /// Skip the compatibility check, as `--skip-compatibility-check` requests.
    ///
    /// Rugix Ctrl creates this override only where it converts the options of a request,
    /// which Clippy's `disallowed-methods` lint enforces.
    pub fn skip_compatibility_check() -> Self {
        Self { _private: () }
    }
}
