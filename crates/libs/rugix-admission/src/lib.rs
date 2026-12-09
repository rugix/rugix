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

#![forbid(unsafe_code)]

use reportify::Report;

mod admission;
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
