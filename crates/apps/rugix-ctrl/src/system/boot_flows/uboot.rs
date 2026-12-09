//! The U-Boot boot flows: `rpi-uboot` for Raspberry Pi and the generic `uboot`.

use super::BootSelection;
use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_authorization::SystemCommit;
use rugix_boot::uboot::UBootEnv;
use rugix_fs::durable::atomic_write;

use super::BootFlow;
use super::BootFlowError;
use super::BootFlowResult;
use super::fwenv::load_vars;
use super::fwenv::set_vars;
use super::rugix::RugixBootFlow;
use crate::system::ConfigPartition;
use rugix_bundle_core::VerifiedBundle;

use crate::system::boot_groups::BootGroup;

#[derive(Debug)]
pub(crate) struct RpiUboot {
    pub(crate) inner: RugixBootFlow,
    pub(crate) overwrite_init: bool,
}

impl BootFlow for RpiUboot {
    fn name(&self) -> &str {
        "rpi-uboot"
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let config_partition = self.inner.require_config_partition()?;
        let bootpart_env = UBootEnv::load(config_partition.path().join("bootpart.default.env"))
            .whatever("unable to load uboot environment")?;
        let Some(bootpart) = bootpart_env.get("bootpart") else {
            bail!("invalid bootpart environment");
        };
        self.inner.group_from_boot_partition(bootpart)
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        let spare = self
            .inner
            .should_set_spare(&self.default_boot_group()?, group)?;
        save_spare_flag(config_partition, spare)
    }

    fn cancel_try_next(&self) -> BootFlowResult<()> {
        self.set_try_next(
            &self.default_boot_group()?,
            BootSelection::restore_default(),
        )
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        let bootpart = self.inner.boot_partition(active)?;
        config_partition
            .ensure_writable(|| {
                let mut bootpart_env = UBootEnv::new();
                bootpart_env.set("bootpart", bootpart);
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

    fn post_install(&self, group: &BootGroup, _bundle: &VerifiedBundle) -> BootFlowResult<()> {
        self.inner.patch_rpi_boot(group, self.overwrite_init)
    }
}

#[derive(Debug)]
pub(crate) struct Uboot {
    pub(crate) inner: RugixBootFlow,
}

impl BootFlow for Uboot {
    fn name(&self) -> &str {
        "uboot"
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let boot_env = load_vars()?;
        let Some(bootpart) = boot_env.get("rugix_bootpart").map(|v| v.trim()) else {
            bail!("Rugix boot partition is not set");
        };
        self.inner.group_from_boot_partition(bootpart)
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        let spare = self
            .inner
            .should_set_spare(&self.default_boot_group()?, group)?;
        config_partition
            .ensure_writable(|| {
                let mut boot_env = hashbrown::HashMap::new();
                boot_env.insert(
                    "rugix_boot_spare".to_owned(),
                    if spare { "1" } else { "0" }.to_owned(),
                );
                set_vars(&boot_env)
            })
            .whatever("unable to make config partition writable")?
    }

    fn cancel_try_next(&self) -> BootFlowResult<()> {
        self.set_try_next(
            &self.default_boot_group()?,
            BootSelection::restore_default(),
        )
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        let bootpart = self.inner.boot_partition(active)?;
        config_partition
            .ensure_writable(|| {
                let mut boot_env = hashbrown::HashMap::new();
                boot_env.insert("rugix_bootpart".to_owned(), bootpart.to_owned());
                set_vars(&boot_env)
            })
            .whatever("unable to make config partition writable")?
    }
}

/// Request or cancel a one-time boot of the spare boot group.
fn save_spare_flag(config_partition: &ConfigPartition, spare: bool) -> BootFlowResult<()> {
    let mut boot_spare_env = UBootEnv::new();
    boot_spare_env.set("boot_spare", if spare { "1" } else { "0" });
    config_partition
        .ensure_writable(|| -> Result<(), Report<BootFlowError>> {
            // It is safe to directly write to the file here. If the file is corrupt,
            // the system will simply boot from the default partition set.
            boot_spare_env
                .save(config_partition.path().join("boot_spare.env"))
                .whatever("unable to save uboot environment")
        })
        .whatever("unable to make config partition writable")?
}
