//! Boot environments of the bootloaders Rugix supports.
//!
//! - [`grub`] reads and writes GRUB environment blocks.
//! - [`uboot`] reads and writes Rugix's U-Boot environment files.
//! - [`rpi`] controls the Raspberry Pi firmware's one-time boot flag and its
//!   `autoboot.txt`.
//!
//! [`grub::patch_boot_env`] and [`rpi::patch_boot`] point a boot partition at a root
//! filesystem and optionally make Rugix Ctrl the init process. Rugix Bakery uses them
//! when building images, and Rugix Ctrl when installing updates.

#![warn(missing_docs)]

pub mod grub;
pub mod rpi;
pub mod uboot;

reportify::new_whatever_type! {
    /// Error patching the boot configuration of a boot group.
    pub BootPatchError
}

/// Path of Rugix Ctrl, which boot partitions use as init process.
pub(crate) const RUGIX_CTRL_INIT: &str = "/usr/bin/rugix-ctrl";
