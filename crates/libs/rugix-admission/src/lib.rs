//! Admission of Rugix updates by their product, their version, and the compatibility of
//! their components.
//!
//! Bundles declare the version of their line in their authenticated header: the
//! system's for full and incremental updates, their app's for app bundles. A device
//! refuses an update below the minimum version that its configuration sets, and app
//! bundles below the stricter of the configured minimum and the floor recorded for the
//! app. If a minimum applies, bundles without a version are refused. If the device
//! configures a product, system bundles must list it, and app bundles that list
//! products must include it. [`check_versions`] decides this, and an explicit
//! `VersionOverride` of `rugix-authorization` skips only the comparison with the
//! minimum. [`admit`] checks installations, and [`admit_app_change`] checks activations
//! and rollbacks against the versions recorded for the activated generation, except when
//! the generation is already active.
//!
//! Components describe the software on a device: the capabilities it provides, the
//! resources it claims, and the capabilities it requires or conflicts with. An update is
//! admitted only if the components installed after it are consistent, unless an explicit
//! override skips the check. Version constraints between components express
//! compatibility, and they can also refuse downgrades, but explicit bundle versions are
//! the mechanism for rollback protection.
//!
//! This crate decides admission and performs no I/O. Rugix Ctrl loads the installed
//! components into an [`Inventory`] and passes it in, and `rugix-bundle-core` passes the
//! component files of an authenticated bundle.
//!
//! # Trust Boundary
//!
//! The values that decide admission come from constructors that the workspace's
//! `trusted-calls.toml` restricts to audited places, which are reviewed together with
//! this crate:
//!
//! - [`AdmissionPolicy::from_device_configuration`] in Rugix Ctrl's `src/trust.rs`, which
//!   loads the policy from `/etc/rugix/ctrl.toml`.
//! - [`Installed::loaded`], [`Locked::loaded`], and [`GenerationComponents::loaded`] in
//!   Rugix Ctrl's `src/components/installed.rs`, which hands the installed components,
//!   under the app manager's activation lock where required, and the components of an app
//!   generation to admission. Rugix Ctrl's `src/components/mod.rs` loads them from the
//!   component directories and the active app generations.
//! - [`AppFloor::loaded`] in Rugix Ctrl's `src/apps/manager/floors.rs`, which hands the
//!   effective floor of an app to admission: the higher of the floor recorded on the
//!   device and the floor that the record of its active generation carries.
//!
//! Each audited place is a wrapper in Rugix Ctrl whose body is exactly the call. The
//! `trusted_calls` lint in `lints/trusted-calls` reports every other use as an error,
//! and `trusted-calls.toml` pins the callers of each wrapper by a hash of their code, so
//! that a new call or a changed caller requires a change of the policy file.
//!
//! The overrides of the compatibility and version checks are
//! `rugix_authorization::AdmissionOverride` and `rugix_authorization::VersionOverride`.
//! Only `rugix-authorization` can create them, for the installations and app lifecycle
//! changes that the requester may override; this crate takes them as arguments.

#![forbid(unsafe_code)]
#![cfg_attr(
    dylint_lib = "trusted_calls",
    feature(register_tool),
    register_tool(trusted_calls)
)]

use reportify::Report;

mod admission;
mod app_change;
pub mod format;
mod inventory;
pub mod schema;
mod versions;

pub use rugix_component_set as component_set;

pub use self::admission::AdmissionPolicy;
pub use self::admission::Admitted;
pub use self::admission::Decision;
pub use self::admission::Installed;
pub use self::admission::Rejected;
pub use self::admission::Scope;
pub use self::admission::admit;
pub use self::admission::needs_installed;
pub use self::app_change::AppChange;
pub use self::app_change::AppChangeAdmitted;
pub use self::app_change::AppChangeDecision;
pub use self::app_change::AppChangeOverrides;
pub use self::app_change::AppChangeRejected;
pub use self::app_change::GenerationComponents;
pub use self::app_change::Locked;
pub use self::app_change::admit_app_change;
pub use self::inventory::ComponentSource;
pub use self::inventory::Entry;
pub use self::inventory::Inventory;
pub use self::inventory::Origin;
pub use self::inventory::declared_components;
pub use self::versions::AppFloor;
pub use self::versions::BundlePolicy;
pub use self::versions::BundleVersions;
pub use self::versions::Minimum;
pub use self::versions::MinimumSource;
pub use self::versions::VersionRejection;
pub use self::versions::check_versions;
pub use self::versions::effective_minimum;

/// Error of the admission crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionError;

impl reportify::Error for AdmissionError {
    fn message(&self) -> Option<&dyn std::fmt::Display> {
        None
    }
}

impl reportify::Whatever for AdmissionError {
    fn new() -> Self {
        AdmissionError
    }
}

/// Result with [`AdmissionError`] as error type.
pub type AdmissionResult<T> = Result<T, Report<AdmissionError>>;
