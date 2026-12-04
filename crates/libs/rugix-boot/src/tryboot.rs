//! Raspberry Pi tryboot configuration and the one-time boot flag.

use std::io;

use crate::rpi;

/// The autoboot configuration for system `A`.
pub const AUTOBOOT_A: &str = "[all]
tryboot_a_b=1
boot_partition=2
[tryboot]
boot_partition=3";

/// The autoboot configuration for system `B`.
pub const AUTOBOOT_B: &str = "[all]
tryboot_a_b=1
boot_partition=3
[tryboot]
boot_partition=2";

/// Section of an `autoboot.txt` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AutobootSection {
    /// A section other than `[all]` and `[tryboot]`.
    Unknown,
    /// The `[all]` section, which applies to every boot.
    All,
    /// The `[tryboot]` section, which applies to one-time boots.
    Tryboot,
}

/// Request a one-time boot of the spare boot group through the firmware.
pub fn set_spare_flag() -> Result<(), io::Error> {
    // Instead of rebooting with `reboot "0 tryboot"`, we directly set the
    // required flag via Raspberry Pi's firmware interface. By default,
    // `reboot` should not set any reboot flags, hence, our flags wil not
    // be overwritten. Using `reboot "0 tryboot"` requires support by the
    // kernel and a `reboot` binary that actually passes down the flags to
    // the kernel. This cannot be assumed on all systems. In particular, on
    // Alpine Linux, the `reboot`` binary does not pass down flags.
    rpi::set_tryboot_flag(true)?;
    Ok(())
}

/// Clear the request for a one-time boot of the spare boot group, if set.
pub fn clear_spare_flag() -> Result<(), io::Error> {
    if rpi::get_tryboot_flag()? {
        rpi::set_tryboot_flag(false)?;
    }
    Ok(())
}
