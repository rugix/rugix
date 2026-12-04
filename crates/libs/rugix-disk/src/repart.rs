//! Utilities for repartitioning disks.

use byte_calc::NumBlocks;
use byte_calc::NumBytes;
use reportify::Report;
use reportify::bail;
use serde::Deserialize;
use tracing::debug;

use super::PartitionTable;
use super::PartitionTableType;
use crate::DiskError;
use crate::Partition;
use crate::PartitionType;
use crate::gpt::gpt_types;
use crate::mbr::mbr_types;

/// Partition schema.
#[derive(Debug, Clone, Deserialize)]
pub struct PartitionSchema {
    /// Type of the partition table.
    #[serde(rename = "type")]
    pub ty: PartitionTableType,
    /// Partitions in the order of the table.
    pub partitions: Vec<SchemaPartition>,
}

/// Partition of a schema.
#[derive(Debug, Clone, Deserialize)]
pub struct SchemaPartition {
    /// Name of the partition, for GPT.
    pub name: Option<String>,
    /// Size of the partition, or the remaining space if absent.
    #[serde(default, deserialize_with = "crate::deserialize_size")]
    pub size: Option<NumBytes>,
    /// Type of the partition, or a Linux partition if absent.
    #[serde(rename = "type")]
    pub ty: Option<PartitionType>,
}

/// Repartition the given table based on the provided schema.
///
/// Currently, the algorithm is very simple and matches up partitions based on their
/// index in the schema and partition table.
pub fn repart(
    old_table: &PartitionTable,
    schema: &PartitionSchema,
) -> Result<Option<PartitionTable>, Report<DiskError>> {
    if old_table.ty() != schema.ty {
        bail!(
            "partition table types do not match ({} != {})",
            old_table.ty(),
            schema.ty
        );
    }
    let default_partition_ty = match schema.ty {
        PartitionTableType::Gpt => gpt_types::LINUX,
        PartitionTableType::Mbr => mbr_types::LINUX,
    };
    let align = NumBlocks::new(2048);
    let mut new_table = old_table.clone();
    let mut next_start = old_table.first_usable_block().align_ceil(align);
    let mut last_usable = old_table.last_usable_block();
    let mut in_extended = false;
    let mut has_changed = false;
    for (idx, partition) in schema.partitions.iter().enumerate() {
        debug!(partition = idx + 1, %next_start, %last_usable, "placing partition");
        if in_extended {
            // We need to leave some space for the EBR.
            next_start += NumBlocks::new(63);
        }
        let mut start = next_start;
        let mut size = partition.size.map(|size| old_table.bytes_to_blocks(size));
        let old = old_table.partitions.get(idx);
        let old_next = old_table.partitions.get(idx + 1);
        let ty = partition.ty.unwrap_or(default_partition_ty);
        if let Some(old) = old {
            start = old.start;
            if old.ty != ty {
                bail!(
                    "partition types of partition {} do not match ({} != {})",
                    idx + 1,
                    old.ty,
                    ty
                )
            }
            size = size.map(|size| size.max(old.size));
        } else {
            // If we are not using the old offset, align partition.
            start = start.align_ceil(align);
        }
        // Compute available space.
        let available = if ty.is_extended() {
            // We need to add one block as the last block is still usable.
            last_usable - start + NumBlocks::new(1)
        } else if let Some(old_next) = old_next {
            if in_extended {
                // We need to account for the EBR.
                (old_next.start - start - NumBlocks::new(63)).align_floor(align)
            } else {
                old_next.start - start
            }
        } else {
            if start >= last_usable {
                bail!("insufficient space, cannot add partition {}", idx + 1);
            }
            // We need to add one block as the last block is still usable.
            last_usable - start + NumBlocks::new(1)
        };
        let mut size = size.unwrap_or(available).min(available);
        debug!(%start, %available, %size, "placed partition");
        if let Some(new) = new_table.partitions.get_mut(idx) {
            size = size.max(new.size);
            if new.size != size {
                has_changed = true;
            }
            new.size = size;
            if schema.ty == PartitionTableType::Gpt
                && let Some(name) = &partition.name
                && new.name.as_ref() != Some(name)
            {
                has_changed = true;
                new.name = Some(name.clone());
            }
        } else {
            has_changed = true;
            new_table.partitions.push(Partition {
                number: (idx + 1) as u8,
                start,
                size,
                ty,
                name: if schema.ty == PartitionTableType::Gpt {
                    partition.name.clone()
                } else {
                    None
                },
                gpt_id: None,
                gpt_attrs: None,
                bootable: false,
            })
        }
        if ty.is_extended() {
            last_usable = start + size - NumBlocks::new(1);
            in_extended = true;
            next_start = start;
        } else {
            next_start = start + size;
        }
    }
    if has_changed {
        check_new_table(old_table, &new_table)?;
        Ok(Some(new_table))
    } else {
        Ok(None)
    }
}

/// Perform a sanity check of the new partition table.
///
/// The conditions checked here should always be ensured by the repartitioning algorithm.
/// Nevertheless, we check it them here explicitly to catch bugs that otherwise would mess
/// up the partition table leading to potential data loss.
///
/// Arguably the checks here should panic as they correspond to internal invariants. We
/// return errors instead such that they are handled gracefully.
fn check_new_table(
    old_table: &PartitionTable,
    new_table: &PartitionTable,
) -> Result<(), Report<DiskError>> {
    // We first validate the new table ensuring that no partitions overlap.
    new_table.validate()?;
    if old_table.disk_id != new_table.disk_id {
        bail!("BUG: Partition table id must not be changed.");
    }
    if old_table.ty() != new_table.ty() {
        bail!("BUG: Types of old and new partition table must be the same.");
    }
    if old_table.partitions.len() > new_table.partitions.len() {
        bail!("BUG: Partitions must not be deleted.");
    }
    for (old, new) in old_table.partitions.iter().zip(new_table.partitions.iter()) {
        if old.ty != new.ty {
            bail!("BUG: Types of old and new partition must be the same.");
        }
        if old.start != new.start {
            bail!("BUG: Old and new partition must start at the same offset.");
        }
        if old.size > new.size {
            bail!("BUG: New partition must not be smaller than old partition.");
        }
        if old.gpt_id != new.gpt_id {
            bail!("BUG: GPT UUID of partition must not be changed.");
        }
        if old.gpt_attrs != new.gpt_attrs {
            bail!("BUG: GPT attributes of partition must not be changed.");
        }
        if old.bootable != new.bootable {
            bail!("BUG: Bootable flag of partition must not be changed.");
        }
    }
    Ok(())
}
