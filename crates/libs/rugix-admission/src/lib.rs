//! Admission of Rugix updates by the compatibility of their components.
//!
//! Components describe the software on a device: the capabilities it provides, the
//! resources it claims, and the capabilities it requires or conflicts with. An update is
//! admitted only if the components installed after it are consistent, unless an explicit
//! override skips the check. Version constraints between components are how devices
//! refuse downgrades.
//!
//! This crate decides admission and performs no I/O. Rugix Ctrl loads the installed
//! components into an [`Inventory`] and passes it in, and `rugix-bundle-core` passes the
//! component files of an authenticated bundle.
//!
//! # Trust Boundary
//!
//! The values that decide admission come from constructors that the workspace's
//! `clippy.toml` bans everywhere except in audited places, which are reviewed together
//! with this crate:
//!
//! - [`AdmissionPolicy::from_device_configuration`] in Rugix Ctrl's `src/trust.rs`, which
//!   loads the policy from `/etc/rugix/ctrl.toml`.
//! - [`AdmissionOverride::skip_compatibility_check`] in Rugix Ctrl's
//!   `src/operations/install/overrides.rs`, which converts the compatibility option of
//!   root or of an admitted daemon request, for installations and app lifecycle changes.
//! - [`Installed::loaded`], [`Locked::loaded`], and [`GenerationComponents::loaded`] in
//!   Rugix Ctrl's `src/components/installed.rs`, which hands the installed components,
//!   under the app manager's activation lock where required, and the components of an app
//!   generation to admission. Rugix Ctrl's `src/components/mod.rs` loads them from the
//!   component directories and the active app generations.
//!
//! The workspace lints make the ban an error, and `scripts/check_trusted_calls.py`
//! checks that no other code silences it.

#![forbid(unsafe_code)]

use reportify::Report;

mod admission;
mod app_change;
pub mod format;
mod inventory;
pub mod schema;

pub use rugix_component_set as component_set;

pub use self::admission::AdmissionOverride;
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
pub use self::app_change::GenerationComponents;
pub use self::app_change::Locked;
pub use self::app_change::admit_app_change;
pub use self::inventory::ComponentSource;
pub use self::inventory::Entry;
pub use self::inventory::Inventory;
pub use self::inventory::Origin;
pub use self::inventory::declared_components;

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
