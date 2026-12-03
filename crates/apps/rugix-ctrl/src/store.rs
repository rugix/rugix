//! Content-addressed store of the device.
//!
//! Rugix Apps keeps `app-file` payloads that opt into the store there. Installations
//! of system and app bundles use its chunks as local block candidates.

use rugix_store::Store;

/// Open the store of the device, below the [state directory](crate::state::state_dir).
pub fn open() -> Store {
    Store::new(crate::state::state_dir().join("store"))
}
