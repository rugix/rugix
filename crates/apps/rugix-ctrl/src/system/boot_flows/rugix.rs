//! The A/B layout shared by Rugix's own boot flows: two boot groups, each with a system
//! slot and an optional boot slot, selected by boot partition 2 or 3.

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_boot::rpi::patch_boot;
use rugix_disk::DiskId;
use rugix_disk::PartitionTable;
use rugix_fs::mount::Mounted;
use tempfile::tempdir;
use xscript::Run;

use super::BootFlowResult;
use crate::system::System;
use crate::system::boot_groups::BootGroupIdx;
use crate::system::boot_groups::BootGroups;
use crate::system::slots::SlotIdx;
use crate::system::slots::SlotKind;

pub(crate) fn rugix_boot_flow(boot_entries: &BootGroups) -> BootFlowResult<RugixBootFlow> {
    let mut entries = boot_entries.iter();
    let Some((entry_a_idx, entry_a)) = entries.next() else {
        bail!("invalid number of entries");
    };
    let Some((entry_b_idx, entry_b)) = entries.next() else {
        bail!("invalid number of entries");
    };
    if entries.next().is_some() {
        bail!("Rugix boot flows require exactly two boot groups");
    }
    let boot_a = entry_a.get_slot("boot");
    let boot_b = entry_b.get_slot("boot");
    let Some(system_a) = entry_a.get_slot("system") else {
        bail!("unable to get A system slot");
    };
    let Some(system_b) = entry_b.get_slot("system") else {
        bail!("unable to get B system slot");
    };
    Ok(RugixBootFlow {
        entry_a: entry_a_idx,
        entry_b: entry_b_idx,
        boot_a,
        boot_b,
        system_a,
        system_b,
    })
}

#[derive(Debug)]
pub(crate) struct RugixBootFlow {
    pub(crate) entry_a: BootGroupIdx,
    pub(crate) entry_b: BootGroupIdx,
    pub(crate) boot_a: Option<SlotIdx>,
    pub(crate) boot_b: Option<SlotIdx>,
    pub(crate) system_a: SlotIdx,
    pub(crate) system_b: SlotIdx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RugixGroup {
    /// The first boot group.
    A,
    /// The second boot group.
    B,
}

pub(crate) fn rugix_group(
    inner: &RugixBootFlow,
    entry: BootGroupIdx,
) -> BootFlowResult<RugixGroup> {
    if entry == inner.entry_a {
        Ok(RugixGroup::A)
    } else if entry == inner.entry_b {
        Ok(RugixGroup::B)
    } else {
        bail!("boot group does not belong to the Rugix boot flow")
    }
}

pub(crate) fn rugix_group_from_boot_partition(
    inner: &RugixBootFlow,
    boot_partition: &str,
) -> BootFlowResult<BootGroupIdx> {
    match boot_partition {
        "2" => Ok(inner.entry_a),
        "3" => Ok(inner.entry_b),
        _ => bail!("invalid default boot partition {boot_partition:?}"),
    }
}

pub(crate) fn rugix_boot_partition(
    inner: &RugixBootFlow,
    entry: BootGroupIdx,
) -> BootFlowResult<&'static str> {
    match rugix_group(inner, entry)? {
        RugixGroup::A => Ok("2"),
        RugixGroup::B => Ok("3"),
    }
}

pub(crate) fn rugix_should_set_spare(
    inner: &RugixBootFlow,
    default: BootGroupIdx,
    requested: BootGroupIdx,
) -> BootFlowResult<bool> {
    let _ = rugix_group(inner, default)?;
    let _ = rugix_group(inner, requested)?;
    Ok(requested != default)
}

/// Root device for the kernel command line, `PARTUUID=...`, of the partition behind a
/// system slot.
///
/// The partition must be on the system's root disk.
pub(crate) fn system_slot_root(system: &System, slot: SlotIdx) -> BootFlowResult<String> {
    let slot = &system.slots()[slot];
    let device = slot
        .require_available_block()
        .whatever("system slot is not available")?;
    let Some(root) = &system.root else {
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

pub(crate) fn tryboot_uboot_post_install(
    inner: &RugixBootFlow,
    system: &System,
    entry: BootGroupIdx,
    overwrite_init: bool,
) -> BootFlowResult<()> {
    let temp_dir_spare = tempdir().whatever("unable to create temporary directory")?;
    let temp_dir_spare = temp_dir_spare.path();
    let group = rugix_group(inner, entry)?;
    let (Some(boot_slot), system_slot) = (match group {
        RugixGroup::A => (inner.boot_a, inner.system_a),
        RugixGroup::B => (inner.boot_b, inner.system_b),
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
    let _mounted_boot = Mounted::mount_with_options(boot_device, temp_dir_spare, "ro")
        .whatever("unable to mount boot device")?;
    if temp_dir_spare.join("boot.img").is_file() {
        return Ok(());
    }
    let root = system_slot_root(system, system_slot)?;
    xscript::run!(["mount", "-o", "remount,rw", temp_dir_spare])
        .whatever("unable to make boot partition writable")?;
    patch_boot(temp_dir_spare, root, overwrite_init).whatever("failed to patch boot partition")?;
    Ok(())
}
