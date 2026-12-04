//! Locations of the overlay directories of boot groups.

use std::path::Path;
use std::path::PathBuf;

use crate::system::boot_groups::BootGroup;

/// Get the overlay directory for the given partition set.
pub fn overlay_dir(entry: &BootGroup) -> PathBuf {
    Path::new("/run/rugix/state/overlay").join(entry.name())
}
