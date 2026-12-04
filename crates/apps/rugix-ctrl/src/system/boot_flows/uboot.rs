//! The U-Boot boot flows: `rpi-uboot` for Raspberry Pi and the generic `uboot`.

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_boot::uboot::UBootEnv;
use rugix_fs::durable::atomic_write;

use super::BootFlow;
use super::BootFlowError;
use super::BootFlowResult;
use super::fwenv::load_vars;
use super::fwenv::set_vars;
use super::rugix::RugixBootFlow;
use super::rugix::rugix_boot_partition;
use super::rugix::rugix_group_from_boot_partition;
use super::rugix::rugix_should_set_spare;
use super::rugix::tryboot_uboot_post_install;
use crate::system::System;
use crate::system::boot_groups::BootGroupIdx;

#[derive(Debug)]
pub(crate) struct RpiUboot {
    pub(crate) inner: RugixBootFlow,
    pub(crate) overwrite_init: bool,
}

impl BootFlow for RpiUboot {
    fn cancel_try_next(&self, system: &crate::system::System) -> super::BootFlowResult<()> {
        let default = self.get_default(system)?;
        self.set_try_next(system, default)
    }

    fn set_try_next(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        if rugix_should_set_spare(&self.inner, self.get_default(system)?, entry)? {
            set_spare_flag(system)?;
        } else {
            clear_spare_flag(system)?;
        }
        Ok(())
    }

    fn commit(&self, system: &System) -> BootFlowResult<()> {
        let active = system
            .require_active_boot_entry()
            .whatever("unable to commit Raspberry Pi U-Boot flow")?;
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        config_partition
            .ensure_writable(|| {
                let mut bootpart_env = UBootEnv::new();
                bootpart_env.set("bootpart", rugix_boot_partition(&self.inner, active)?);
                let bytes = bootpart_env
                    .to_bytes()
                    .whatever("unable to encode uboot environment")?;
                atomic_write(
                    &config_partition.path().join("bootpart.default.env"),
                    &bytes,
                )
                .whatever("unable to replace uboot environment")
            })
            .whatever("unable to make config partition writable")?
    }

    fn get_default(&self, system: &System) -> BootFlowResult<BootGroupIdx> {
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        let bootpart_env = UBootEnv::load(config_partition.path().join("bootpart.default.env"))
            .whatever("unable to load uboot environment")?;
        let Some(bootpart) = bootpart_env.get("bootpart") else {
            bail!("invalid bootpart environment");
        };
        rugix_group_from_boot_partition(&self.inner, bootpart)
    }

    fn post_install(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        tryboot_uboot_post_install(&self.inner, system, entry, self.overwrite_init)
    }

    fn name(&self) -> &str {
        "rpi-uboot"
    }
}

#[derive(Debug)]
pub(crate) struct Uboot {
    pub(crate) inner: RugixBootFlow,
}

impl BootFlow for Uboot {
    fn cancel_try_next(&self, system: &crate::system::System) -> super::BootFlowResult<()> {
        let default = self.get_default(system)?;
        self.set_try_next(system, default)
    }

    fn set_try_next(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        config_partition
            .ensure_writable(|| {
                let mut boot_env = hashbrown::HashMap::new();
                if rugix_should_set_spare(&self.inner, self.get_default(system)?, entry)? {
                    boot_env.insert("rugix_boot_spare".to_owned(), "1".to_owned());
                } else {
                    boot_env.insert("rugix_boot_spare".to_owned(), "0".to_owned());
                }
                set_vars(&boot_env)?;
                Ok(())
            })
            .whatever("unable to make config partition writable")?
    }

    fn commit(&self, system: &System) -> BootFlowResult<()> {
        let active = system
            .require_active_boot_entry()
            .whatever("unable to commit U-Boot flow")?;
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        config_partition
            .ensure_writable(|| {
                let mut boot_env = hashbrown::HashMap::new();
                boot_env.insert(
                    "rugix_bootpart".to_owned(),
                    rugix_boot_partition(&self.inner, active)?.to_owned(),
                );
                set_vars(&boot_env)?;
                Ok(())
            })
            .whatever("unable to make config partition writable")?
    }

    fn get_default(&self, _: &System) -> BootFlowResult<BootGroupIdx> {
        let boot_env = load_vars()?;
        let Some(bootpart) = boot_env.get("rugix_bootpart").map(|v| v.trim()) else {
            bail!("Rugix boot partition is not set");
        };
        rugix_group_from_boot_partition(&self.inner, bootpart)
    }

    fn name(&self) -> &str {
        "uboot"
    }
}

fn set_spare_flag(system: &System) -> Result<(), Report<BootFlowError>> {
    let mut boot_spare_env = UBootEnv::new();
    boot_spare_env.set("boot_spare", "1");
    let config_partition = system
        .require_config_partition()
        .whatever("unable to get config partition")?;
    config_partition
        .ensure_writable(|| -> Result<(), Report<BootFlowError>> {
            // It is safe to directly write to the file here. If the file is corrupt,
            // the system will simply boot from the default partition set.
            boot_spare_env
                .save(config_partition.path().join("boot_spare.env"))
                .whatever("unable to save uboot environment")?;
            Ok(())
        })
        .whatever("unable to make config partition writable")??;
    Ok(())
}

fn clear_spare_flag(system: &System) -> Result<(), Report<BootFlowError>> {
    let mut boot_spare_env = UBootEnv::new();
    boot_spare_env.set("boot_spare", "0");
    let config_partition = system
        .require_config_partition()
        .whatever("unable to get config partition")?;
    config_partition
        .ensure_writable(|| -> Result<(), Report<BootFlowError>> {
            // It is safe to directly write to the file here. If the file is corrupt,
            // the system will simply boot from the default partition set.
            boot_spare_env
                .save(config_partition.path().join("boot_spare.env"))
                .whatever("unable to save uboot environment")?;
            Ok(())
        })
        .whatever("unable to make config partition writable")??;
    Ok(())
}
