//! The `grub` boot flow for EFI systems booting with GRUB.

use super::BootSelection;
use rugix_authorization::SystemCommit;
use std::collections::HashMap;

use reportify::Report;
use reportify::ResultExt;
use rugix_boot::grub::DEFAULT_BOOTPART;
use rugix_boot::grub::GrubEnvError;
use rugix_boot::grub::RUGIX_BOOT_SPARE;
use rugix_boot::grub::RUGIX_BOOTPART;
use rugix_boot::grub::envblk_encode;
use rugix_boot::grub::load_redundant_env;
use rugix_boot::grub::patch_boot_env;
use rugix_boot::grub::save_redundant_env;
use rugix_fs::mount::Mounted;
use tempfile::tempdir;
use tracing::info;

use super::BootFlow;
use super::BootFlowResult;
use super::rugix::RugixBootFlow;
use crate::system::ConfigPartition;
use rugix_bundle_core::VerifiedBundle;

use crate::system::boot_groups::BootGroup;

#[derive(Debug)]
pub(crate) struct GrubEfi {
    pub(crate) inner: RugixBootFlow,
    pub(crate) overwrite_init: bool,
}

impl BootFlow for GrubEfi {
    fn name(&self) -> &str {
        "grub"
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let config_partition = self.inner.require_config_partition()?;
        let bootpart_env = load_redundant_env(config_partition.path())
            .whatever("unable to load Grub environment")?;
        let bootpart = bootpart_env
            .get(RUGIX_BOOTPART)
            .map_or(DEFAULT_BOOTPART, String::as_str);
        self.inner.group_from_boot_partition(bootpart)
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        let config_partition = self.inner.require_config_partition()?;
        if self
            .inner
            .should_set_spare(&self.default_boot_group()?, group)?
        {
            set_spare_flag(config_partition).whatever("unable to set spare flag")?;
        } else {
            clear_spare_flag(config_partition).whatever("unable to clear spare flag")?;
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
        let mut envblk = HashMap::new();
        envblk.insert(
            RUGIX_BOOTPART.to_owned(),
            self.inner.boot_partition(active)?.to_owned(),
        );
        let config_partition = self.inner.require_config_partition()?;
        config_partition
            .ensure_writable(|| {
                save_redundant_env(config_partition.path(), &envblk)
                    .whatever("unable to write Grub environment")
            })
            .whatever("unable to make config partition mountable")?
    }

    fn post_install(&self, group: &BootGroup, _bundle: &VerifiedBundle) -> BootFlowResult<()> {
        let Some(boot_slot) = self.inner.boot_slot(group)? else {
            // Boot slot is not defined; nothing to do.
            return Ok(());
        };
        let temp_dir_spare = tempdir().whatever("unable to create temporary directory")?;
        let temp_dir_spare = temp_dir_spare.path();
        let boot_device = boot_slot
            .require_available_block()
            .whatever("spare boot slot is not available")?;
        let _mounted_boot = Mounted::mount(boot_device, temp_dir_spare)
            .whatever("unable to mount boot partition")?;
        let root = self.inner.system_root(group)?;
        patch_boot_env(temp_dir_spare, root, self.overwrite_init)
            .whatever("failed to patch Grub environment")?;
        Ok(())
    }
}

fn set_spare_flag(config_partition: &ConfigPartition) -> Result<(), Report<GrubEnvError>> {
    info!("setting spare flag for Grub boot flow");
    let mut envblk = HashMap::new();
    envblk.insert(RUGIX_BOOT_SPARE.to_owned(), "true".to_owned());
    let envblk = envblk_encode(&envblk).whatever("unable to encode Grub environment")?;
    config_partition
        .ensure_writable(|| -> Result<(), Report<GrubEnvError>> {
            // It is safe to directly write to the file here. If the file is corrupt,
            // the system will simply boot from the default partition set. We still
            // need to use `rugpi` here to not break existing systems.
            write_in_place(
                &config_partition.path().join("rugpi/boot_spare.grubenv"),
                envblk.as_bytes(),
            )
            .whatever("unable to write Grub environment")?;
            Ok(())
        })
        .whatever("unable to make config partition writable")??;
    Ok(())
}

fn clear_spare_flag(config_partition: &ConfigPartition) -> Result<(), Report<GrubEnvError>> {
    info!("clearing spare flag for Grub boot flow");
    let mut envblk = HashMap::new();
    envblk.insert(RUGIX_BOOT_SPARE.to_owned(), "false".to_owned());
    let envblk = envblk_encode(&envblk).whatever("unable to encode Grub environment")?;
    config_partition
        .ensure_writable(|| -> Result<(), Report<GrubEnvError>> {
            // It is safe to directly write to the file here. If the file is corrupt,
            // the system will simply boot from the default partition set.
            write_in_place(
                &config_partition.path().join("rugpi/boot_spare.grubenv"),
                envblk.as_bytes(),
            )
            .whatever("unable to write Grub environment")?;
            Ok(())
        })
        .whatever("unable to make config partition writable")??;
    Ok(())
}

/// Write a file in place and synchronize it, so that the write is durable even if the
/// config partition stays writable.
fn write_in_place(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}
