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

/// Root device of a GPT partition for the kernel command line, `PARTUUID=<uuid>`.
pub(crate) fn gpt_partition_root(
    table: &PartitionTable,
    partition_index: usize,
) -> BootFlowResult<String> {
    let partition = table.partitions.get(partition_index).ok_or_else(|| {
        Report::whatever(format!(
            "partition table does not contain partition index {partition_index}"
        ))
    })?;
    let partition_id = partition.gpt_id.ok_or_else(|| {
        Report::whatever(format!(
            "partition {} does not have a GPT identifier",
            partition.number
        ))
    })?;
    Ok(format!(
        "PARTUUID={}",
        partition_id.to_hex_str(rugix_disk::gpt::Case::Lower)
    ))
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
    let _system_slot = &system.slots()[system_slot];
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
    let Some(root) = &system.root else {
        bail!("no parent block device");
    };
    let Some(table) = &root.table else {
        bail!("no partition table");
    };
    let root = if let DiskId::Mbr(disk_id) = table.disk_id {
        let disk_id = format!("{:08x}", disk_id.into_raw());
        match group {
            RugixGroup::A => format!("PARTUUID={disk_id}-05"),
            RugixGroup::B => format!("PARTUUID={disk_id}-06"),
        }
    } else {
        let table =
            PartitionTable::read(&root.device).whatever("unable to read partition table")?;
        // Use partitions 4 (index 3) and 5 (index 4).
        let partition_index = match group {
            RugixGroup::A => 3,
            RugixGroup::B => 4,
        };
        gpt_partition_root(&table, partition_index)?
    };
    xscript::run!(["mount", "-o", "remount,rw", temp_dir_spare])
        .whatever("unable to make boot partition writable")?;
    patch_boot(temp_dir_spare, root, overwrite_init).whatever("failed to patch boot partition")?;
    Ok(())
}
