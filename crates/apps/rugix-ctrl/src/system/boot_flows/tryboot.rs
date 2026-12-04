//! The `rpi-tryboot` boot flow, which uses the Raspberry Pi firmware's tryboot mechanism.

use std::fs::File;
use std::io;
use std::io::Write;

use reportify::ResultExt;
use reportify::bail;
use rugix_boot::rpi;

use super::BootFlow;
use super::BootFlowResult;
use super::rugix::RugixBootFlow;
use super::rugix::RugixGroup;
use super::rugix::rugix_group;
use super::rugix::rugix_group_from_boot_partition;
use super::rugix::rugix_should_set_spare;
use super::rugix::tryboot_uboot_post_install;
use crate::system::System;
use crate::system::boot_groups::BootGroupIdx;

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
    fn set_try_next(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        if rugix_should_set_spare(&self.inner, self.get_default(system)?, entry)? {
            set_spare_flag().whatever("unable to set tryboot flag")?;
        } else {
            clear_spare_flag().whatever("unable to clear tryboot flag")?;
        }
        Ok(())
    }

    fn commit(&self, system: &System) -> BootFlowResult<()> {
        let active = system
            .require_active_boot_entry()
            .whatever("unable to commit Raspberry Pi tryboot flow")?;
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        config_partition
            .ensure_writable(|| {
                let autoboot_new_path = config_partition.path().join("autoboot.txt.new");
                let mut autoboot_new = File::create(&autoboot_new_path)
                    .whatever("unable to create new autoboot file")?;
                autoboot_new
                    .write_all(
                        match rugix_group(&self.inner, active)? {
                            RugixGroup::A => AUTOBOOT_A,
                            RugixGroup::B => AUTOBOOT_B,
                        }
                        .as_bytes(),
                    )
                    .whatever("unable to write autoboot file")?;
                autoboot_new
                    .flush()
                    .whatever("unable to flush autoboot file")?;
                autoboot_new
                    .sync_all()
                    .whatever("unable to synchronize autoboot file")?;
                drop(autoboot_new);
                std::fs::rename(
                    autoboot_new_path,
                    config_partition.path().join("autoboot.txt"),
                )
                .whatever("unable to rename autoboot file")?;
                Ok(())
            })
            .whatever("unable to make config partition mountable")?
    }

    fn get_default(&self, system: &System) -> BootFlowResult<BootGroupIdx> {
        let autoboot_txt = std::fs::read_to_string(
            system
                .require_config_partition()
                .whatever("unable to get config partition")?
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
            } else if line.starts_with("boot_partition=2") && section == AutobootSection::All {
                return rugix_group_from_boot_partition(&self.inner, "2");
            } else if line.starts_with("boot_partition=3") && section == AutobootSection::All {
                return rugix_group_from_boot_partition(&self.inner, "3");
            }
        }
        bail!("unable to determine partition set from `autoboot.txt`");
    }

    fn post_install(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        tryboot_uboot_post_install(&self.inner, system, entry, self.overwrite_init)
    }

    fn name(&self) -> &str {
        "rpi-tryboot"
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
