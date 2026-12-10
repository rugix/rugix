//! Conversion of the verification options of an installation into core overrides.
//!
//! The options come from the root command line or from a daemon request that the
//! daemon's policy admitted, which requires `dangerously-insecure` for each of them.
//! This is the only place that creates bundle verification overrides, so it is part of
//! Rugix's audited critical path.

use crate::components::admission::AdmissionOverride;
use crate::components::versions::VersionOverride;
use rugix_bundle_core::Overrides;

use super::BundleInstallOptions;

/// Overrides that the verification options of an authorized installation request.
#[expect(
    clippy::disallowed_methods,
    reason = "converts the options of root or of an admitted daemon request"
)]
pub(crate) fn verification_overrides(options: &BundleInstallOptions) -> Overrides {
    let mut overrides = Overrides::none();
    if let Some(hash) = options.bundle_hash {
        overrides = overrides.trust_header_hash(hash);
    }
    if let Some(root_cert) = &options.root_cert {
        overrides = overrides.replace_roots(root_cert.clone());
    }
    if options.insecure_skip_bundle_verification {
        overrides = overrides.skip_verification();
    }
    overrides
}

/// Override that skips the compatibility check, if the options request it.
#[expect(
    clippy::disallowed_methods,
    reason = "converts the options of root or of an admitted daemon request"
)]
pub(crate) fn admission_override(options: &BundleInstallOptions) -> Option<AdmissionOverride> {
    options
        .skip_compatibility_check
        .then(AdmissionOverride::skip_compatibility_check)
}

/// Override that allows a version below the minimum, if the request enables it.
#[expect(
    clippy::disallowed_methods,
    reason = "an authorized request explicitly allows a downgrade"
)]
pub(crate) fn version_override(allow_downgrade: bool) -> Option<VersionOverride> {
    allow_downgrade.then(VersionOverride::allow_downgrade)
}
