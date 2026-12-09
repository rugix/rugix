//! The `rpi-tryboot` boot flow, which uses the Raspberry Pi firmware's tryboot mechanism.

use super::BootSelection;
use rugix_authorization::SystemCommit;
use std::io;

use reportify::ResultExt;
use reportify::bail;
use rugix_boot::rpi;
use rugix_fs::durable::atomic_write;

use super::BootFlow;
use super::BootFlowResult;
use super::rugix::RugixBootFlow;
use super::rugix::Side;
use rugix_bundle_core::VerifiedBundle;

use crate::system::boot_groups::BootGroup;

/// The autoboot configuration for system `A`.
const AUTOBOOT_A: &str = "[all]
tryboot_a_b=1
boot_partition=2
[tryboot]
boot_partition=3";

/// The autoboot configuration for system `B`.
const AUTOBOOT_B: &str = "[all]
tryboot_a_b=1
boot_partition=3
[tryboot]
boot_partition=2";

/// Section of an `autoboot.txt` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AutobootSection {
    /// A section other than `[all]` and `[tryboot]`.
    Unknown,
    /// The `[all]` section, which applies to every boot.
    All,
    /// The `[tryboot]` section, which applies to one-time boots.
    Tryboot,
}

#[derive(Debug)]
pub(crate) struct RpiTryboot {
    pub(crate) inner: RugixBootFlow,
    pub(crate) overwrite_init: bool,
}

impl BootFlow for RpiTryboot {
    fn name(&self) -> &str {
        "rpi-tryboot"
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let autoboot_txt = std::fs::read_to_string(
            self.inner
                .require_config_partition()?
                .path()
                .join("autoboot.txt"),
        )
        .whatever("unable to read `autoboot.txt` from config partition")?;
        let mut section = AutobootSection::Unknown;
        for line in autoboot_txt.lines() {
            if line.starts_with("[all]") {
                section = AutobootSection::All;
            } else if line.starts_with("[tryboot]") {
                section = AutobootSection::Tryboot;
            } else if line.starts_with('[') {
                section = AutobootSection::Unknown;
            } else if section == AutobootSection::All
                && let Some(("boot_partition", partition)) = line
                    .split_once('=')
                    .map(|(key, value)| (key.trim(), value.trim()))
                && matches!(partition, "2" | "3")
            {
                return self.inner.group_from_boot_partition(partition);
            }
        }
        bail!("unable to determine partition set from `autoboot.txt`");
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        if self
            .inner
            .should_set_spare(&self.default_boot_group()?, group)?
        {
            set_spare_flag().whatever("unable to set tryboot flag")?;
        } else {
            clear_spare_flag().whatever("unable to clear tryboot flag")?;
        }
        Ok(())
    }

    fn cancel_try_next(&self) -> BootFlowResult<()> {
        self.set_try_next(
            &self.default_boot_group()?,
            BootSelection::restore_default(),
        )
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        let autoboot = match self.inner.side(active)? {
            Side::A => AUTOBOOT_A,
            Side::B => AUTOBOOT_B,
        };
        config_partition
            .ensure_writable(|| {
                atomic_write(
                    &config_partition.path().join("autoboot.txt"),
                    autoboot.as_bytes(),
                )
                .whatever("unable to replace autoboot file")
            })
            .whatever("unable to make config partition mountable")?
    }

    fn post_install(&self, group: &BootGroup, _bundle: &VerifiedBundle) -> BootFlowResult<()> {
        self.inner.patch_rpi_boot(group, self.overwrite_init)
    }
}

/// Request a one-time boot of the spare boot group through the firmware.
fn set_spare_flag() -> io::Result<()> {
    // Instead of rebooting with `reboot "0 tryboot"`, we directly set the required flag
    // through the firmware interface. By default, `reboot` sets no reboot flags, so our
    // flag is not overwritten. Using `reboot "0 tryboot"` requires support by the kernel
    // and a `reboot` binary that passes the flags to the kernel, which not all systems
    // have. In particular, Alpine Linux's `reboot` does not.
    rpi::set_tryboot_flag(true)
}

/// Clear the request for a one-time boot of the spare boot group, if set.
fn clear_spare_flag() -> io::Result<()> {
    if rpi::get_tryboot_flag()? {
        rpi::set_tryboot_flag(false)?;
    }
    Ok(())
}
