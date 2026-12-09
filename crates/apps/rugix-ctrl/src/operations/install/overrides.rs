//! Conversion of the verification options of an installation into core overrides.
//!
//! The options come from the root command line or from a daemon request that the
//! daemon's policy admitted, which requires `dangerously-insecure` for each of them.
//! This is the only place that creates bundle verification overrides, so it is part of
//! Rugix's audited critical path.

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
