//! The A/B layout shared by Rugix's own boot flows: two boot groups, each with a system
//! slot and an optional boot slot, selected by boot partition 2 or 3.

use std::sync::Arc;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_boot::rpi::patch_boot;
use rugix_disk::DiskId;
use rugix_disk::PartitionTable;
use rugix_fs::mount::Mounted;
use tempfile::tempdir;
use xscript::Run;

use super::BootFlowContext;
use super::BootFlowResult;
use crate::system::ConfigPartition;
use crate::system::boot_groups::BootGroup;
use crate::system::root::SystemRoot;
use crate::system::slots::Slot;
use crate::system::slots::SlotKind;

/// What Rugix's own boot flows share: the A/B boot groups and the parts of the system
/// they write to.
#[derive(Debug)]
pub(crate) struct RugixBootFlow {
    a: BootGroup,
    b: BootGroup,
    config_partition: Option<Arc<ConfigPartition>>,
    root: Option<Arc<SystemRoot>>,
}

/// Side of Rugix's A/B layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    /// The first side, booted from boot partition 2.
    A,
    /// The second side, booted from boot partition 3.
    B,
}

impl RugixBootFlow {
    /// Use the system's two boot groups, which must each have a `system` slot.
    pub(crate) fn new(context: &BootFlowContext<'_>) -> BootFlowResult<Self> {
        let [a, b] = context.boot_groups else {
            bail!("Rugix boot flows require exactly two boot groups");
        };
        for group in [a, b] {
            if group.slot("system").is_none() {
                bail!("boot group {:?} has no system slot", group.name());
            }
        }
        Ok(Self {
            a: a.clone(),
            b: b.clone(),
            config_partition: context.config_partition.clone(),
            root: context.root.clone(),
        })
    }

    pub(crate) fn require_config_partition(&self) -> BootFlowResult<&ConfigPartition> {
        match &self.config_partition {
            Some(config_partition) => Ok(config_partition),
            None => bail!("config partition is required"),
        }
    }

    /// Side of the given boot group.
    pub(crate) fn side(&self, group: &BootGroup) -> BootFlowResult<Side> {
        if *group == self.a {
            Ok(Side::A)
        } else if *group == self.b {
            Ok(Side::B)
        } else {
            bail!("boot group does not belong to the Rugix boot flow")
        }
    }

    /// The boot flow's own handle of the given boot group, whose slots it writes to.
    fn own_group(&self, group: &BootGroup) -> BootFlowResult<&BootGroup> {
        match self.side(group)? {
            Side::A => Ok(&self.a),
            Side::B => Ok(&self.b),
        }
    }

    /// Boot group booted from the given boot partition.
    pub(crate) fn group_from_boot_partition(
        &self,
        boot_partition: &str,
    ) -> BootFlowResult<BootGroup> {
        match boot_partition {
            "2" => Ok(self.a.clone()),
            "3" => Ok(self.b.clone()),
            _ => bail!("invalid default boot partition {boot_partition:?}"),
        }
    }

    /// Boot partition of the given boot group.
    pub(crate) fn boot_partition(&self, group: &BootGroup) -> BootFlowResult<&'static str> {
        match self.side(group)? {
            Side::A => Ok("2"),
            Side::B => Ok("3"),
        }
    }

    /// Whether booting `requested` instead of `default` needs a one-time spare boot.
    pub(crate) fn should_set_spare(
        &self,
        default: &BootGroup,
        requested: &BootGroup,
    ) -> BootFlowResult<bool> {
        self.side(default)?;
        self.side(requested)?;
        Ok(requested != default)
    }

    /// Boot slot of the given boot group, if it has one, which must be a block slot.
    pub(crate) fn boot_slot(&self, group: &BootGroup) -> BootFlowResult<Option<&Slot>> {
        let Some(boot_slot) = self.own_group(group)?.slot("boot") else {
            return Ok(None);
        };
        let SlotKind::Block(_) = boot_slot.kind() else {
            bail!("boot slot must be of type `block`")
        };
        Ok(Some(boot_slot))
    }

    /// Root device for the kernel command line, `PARTUUID=...`, of the system slot of
    /// the given boot group.
    ///
    /// The slot must be a partition on the system's root disk.
    pub(crate) fn system_root(&self, group: &BootGroup) -> BootFlowResult<String> {
        let group = self.own_group(group)?;
        let Some(slot) = group.slot("system") else {
            bail!("boot group {:?} has no system slot", group.name());
        };
        let device = slot
            .require_available_block()
            .whatever("system slot is not available")?;
        let Some(root) = &self.root else {
            bail!("no parent block device");
        };
        let Some(table) = &root.table else {
            bail!("no partition table");
        };
        let parent = device
            .find_parent()
            .whatever("unable to determine the disk of the system slot")?;
        let number = device
            .is_partition()
            .whatever("unable to inspect the system slot")?;
        let (Some(number), Some(parent)) = (number, parent) else {
            bail!("system slot {:?} is not a partition", slot.name());
        };
        if parent != root.device {
            bail!("system slot {:?} is not on the root disk", slot.name());
        }
        partition_root(table, number)
    }

    /// Point the boot partition of the given boot group at its system slot, unless it
    /// boots an image of its own, as the Raspberry Pi and U-Boot flows do.
    pub(crate) fn patch_rpi_boot(
        &self,
        group: &BootGroup,
        overwrite_init: bool,
    ) -> BootFlowResult<()> {
        let Some(boot_slot) = self.boot_slot(group)? else {
            // Boot slot is not defined; nothing to do.
            return Ok(());
        };
        let temp_dir_spare = tempdir().whatever("unable to create temporary directory")?;
        let temp_dir_spare = temp_dir_spare.path();
        let boot_device = boot_slot
            .require_available_block()
            .whatever("spare boot slot is not available")?;
        let _mounted_boot = Mounted::mount_with_options(boot_device, temp_dir_spare, "ro")
            .whatever("unable to mount boot device")?;
        if temp_dir_spare.join("boot.img").is_file() {
            return Ok(());
        }
        let root = self.system_root(group)?;
        xscript::run!(["mount", "-o", "remount,rw", temp_dir_spare])
            .whatever("unable to make boot partition writable")?;
        patch_boot(temp_dir_spare, root, overwrite_init)
            .whatever("failed to patch boot partition")?;
        Ok(())
    }
}

/// Root device for the kernel command line, `PARTUUID=...`, of the partition with the
/// given number.
pub(crate) fn partition_root(table: &PartitionTable, number: u32) -> BootFlowResult<String> {
    match table.disk_id {
        DiskId::Mbr(disk_id) => Ok(format!("PARTUUID={:08x}-{number:02x}", disk_id.into_raw())),
        DiskId::Gpt(_) => {
            let partition = table
                .partitions
                .iter()
                .find(|partition| u32::from(partition.number) == number)
                .ok_or_else(|| {
                    Report::whatever(format!("partition table has no partition {number}"))
                })?;
            let partition_id = partition.gpt_id.ok_or_else(|| {
                Report::whatever(format!("partition {number} does not have a GPT identifier"))
            })?;
            Ok(format!(
                "PARTUUID={}",
                partition_id.to_hex_str(rugix_disk::gpt::Case::Lower)
            ))
        }
        _ => bail!("unsupported partition table"),
    }
}
