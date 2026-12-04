//! The `grub` boot flow for EFI systems booting with GRUB.

use std::collections::HashMap;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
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
use super::rugix::RugixGroup;
use super::rugix::rugix_boot_partition;
use super::rugix::rugix_group;
use super::rugix::rugix_group_from_boot_partition;
use super::rugix::rugix_should_set_spare;
use super::rugix::system_slot_root;
use crate::system::System;
use crate::system::boot_groups::BootGroupIdx;
use crate::system::slots::SlotKind;

#[derive(Debug)]
pub(crate) struct GrubEfi {
    pub(crate) inner: RugixBootFlow,
    pub(crate) overwrite_init: bool,
}

impl BootFlow for GrubEfi {
    fn cancel_try_next(&self, system: &crate::system::System) -> super::BootFlowResult<()> {
        let default = self.get_default(system)?;
        self.set_try_next(system, default)
    }

    fn set_try_next(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        if rugix_should_set_spare(&self.inner, self.get_default(system)?, entry)? {
            set_spare_flag(system).whatever("unable to set spare flag")?;
        } else {
            clear_spare_flag(system).whatever("unable to clear spare flag")?;
        }
        Ok(())
    }

    fn get_default(&self, system: &System) -> BootFlowResult<BootGroupIdx> {
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        let bootpart_env = load_redundant_env(config_partition.path())
            .whatever("unable to load Grub environment")?;
        let bootpart = bootpart_env
            .get(RUGIX_BOOTPART)
            .map_or(DEFAULT_BOOTPART, String::as_str);
        rugix_group_from_boot_partition(&self.inner, bootpart)
    }

    fn commit(&self, system: &System) -> BootFlowResult<()> {
        let active = system
            .require_active_boot_entry()
            .whatever("unable to commit GRUB flow")?;
        let mut envblk = HashMap::new();
        envblk.insert(
            RUGIX_BOOTPART.to_owned(),
            rugix_boot_partition(&self.inner, active)?.to_owned(),
        );
        let config_partition = system
            .require_config_partition()
            .whatever("unable to get config partition")?;
        config_partition
            .ensure_writable(|| {
                save_redundant_env(config_partition.path(), &envblk)
                    .whatever("unable to write Grub environment")
            })
            .whatever("unable to make config partition mountable")?
    }

    fn post_install(&self, system: &System, entry: BootGroupIdx) -> BootFlowResult<()> {
        let temp_dir_spare = tempdir().whatever("unable to create temporary directory")?;
        let temp_dir_spare = temp_dir_spare.path();
        let group = rugix_group(&self.inner, entry)?;
        let (Some(boot_slot), system_slot) = (match group {
            RugixGroup::A => (self.inner.boot_a, self.inner.system_a),
            RugixGroup::B => (self.inner.boot_b, self.inner.system_b),
        }) else {
            // Boot slot is not defined; nothing to do.
            return Ok(());
        };
        let boot_slot = &system.slots()[boot_slot];
        let SlotKind::Block(_) = boot_slot.kind() else {
            bail!("boot slot must be of type `block`")
        };
        let boot_device = boot_slot
            .require_available_block()
            .whatever("spare boot slot is not available")?;
        let _mounted_boot = Mounted::mount(boot_device, temp_dir_spare)
            .whatever("unable to mount boot partition")?;
        let root = system_slot_root(system, system_slot)?;
        patch_boot_env(temp_dir_spare, root, self.overwrite_init)
            .whatever("failed to patch Grub environment")?;
        Ok(())
    }

    fn name(&self) -> &str {
        "grub"
    }
}

fn set_spare_flag(system: &System) -> Result<(), Report<GrubEnvError>> {
    info!("setting spare flag for Grub boot flow");
    let mut envblk = HashMap::new();
    envblk.insert(RUGIX_BOOT_SPARE.to_owned(), "true".to_owned());
    let envblk = envblk_encode(&envblk).whatever("unable to encode Grub environment")?;
    let config_partition = system
        .require_config_partition()
        .whatever("unable to get config partition")?;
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

fn clear_spare_flag(system: &System) -> Result<(), Report<GrubEnvError>> {
    info!("clearing spare flag for Grub boot flow");
    let mut envblk = HashMap::new();
    envblk.insert(RUGIX_BOOT_SPARE.to_owned(), "false".to_owned());
    let envblk = envblk_encode(&envblk).whatever("unable to encode Grub environment")?;
    let config_partition = system
        .require_config_partition()
        .whatever("unable to get config partition")?;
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
