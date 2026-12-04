//! Partition tables of disks and disk images.
//!
//! [`PartitionTable`] describes an MBR or GPT partition table. It is read from devices
//! and images with `sfdisk` and written back with [`PartitionTable::write`]. [`repart`]
//! adapts an existing table to a [`repart::PartitionSchema`], and [`stream`] reads
//! partition tables from image streams without seeking. [`img_extract`] extracts
//! partitions from images.

#![warn(missing_docs)]

#[cfg(target_os = "linux")]
use std::path::Path;

use rand::RngExt;
use reportify::Report;
use reportify::bail;
use serde::Deserialize;
use serde::Serialize;

use byte_calc::NumBlocks;
use byte_calc::NumBytes;

use self::gpt::GUID_STRING_LENGTH;
use self::gpt::Guid;
use crate::ascii_numbers::Case;

#[cfg(target_os = "linux")]
pub mod blkdev;
#[cfg(target_os = "linux")]
pub mod blkpg;
pub mod gpt;
#[cfg(target_os = "linux")]
pub mod img_extract;
pub mod mbr;
pub mod repart;
pub mod stream;

mod ascii_numbers;
mod const_helpers;

#[cfg(target_os = "linux")]
mod sfdisk;

reportify::new_whatever_type! {
    /// Error reading, writing, or modifying a disk.
    pub DiskError
}

/// Default size of blocks.
pub const DEFAULT_BLOCK_SIZE: u64 = 512;

/// Unique identifier of a disk.
///
/// The disk ID also includes the type of the partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiskId {
    /// Unique identifier of an MBR disk.
    Mbr(mbr::MbrId),
    /// Unique identifier of a GPT disk.
    Gpt(gpt::Guid),
}

impl DiskId {
    /// Random MBR disk ID.
    pub fn random_mbr() -> Self {
        Self::Mbr(mbr::MbrId::new(rand::rng().random()))
    }

    /// Random GPT disk GUID.
    pub fn random_gpt() -> Self {
        Self::Gpt(gpt::Guid::from_random_bytes(rand::rng().random()))
    }
}

impl std::fmt::Display for DiskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskId::Mbr(id) => id.fmt(f),
            DiskId::Gpt(id) => id.fmt(f),
        }
    }
}

/// Partition table.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PartitionTable {
    /// Disk ID.
    pub disk_id: DiskId,
    /// Size of the disk.
    pub disk_size: NumBlocks,
    /// Block size of the disk.
    pub block_size: NumBytes,
    /// First usable block recorded in a GPT header.
    pub gpt_first_usable: Option<NumBlocks>,
    /// Number of entries in a non-default GPT partition-entry array.
    pub gpt_table_length: Option<u64>,
    /// Partitions of the disk.
    pub partitions: Vec<Partition>,
}

impl PartitionTable {
    /// Create an empty partition table with the given ID.
    pub fn new(id: DiskId, size: NumBlocks) -> Self {
        Self {
            disk_id: id,
            disk_size: size,
            block_size: NumBytes::new(DEFAULT_BLOCK_SIZE),
            gpt_first_usable: None,
            gpt_table_length: None,
            partitions: Vec::new(),
        }
    }

    /// Read the partition table from a device or image.
    #[cfg(target_os = "linux")]
    pub fn read(dev: impl AsRef<Path>) -> Result<Self, Report<DiskError>> {
        sfdisk::sfdisk_read(dev.as_ref())
    }

    /// The size of the disk in bytes.
    pub fn size(&self) -> NumBytes {
        NumBytes::new(self.block_size.get() * self.disk_size.get())
    }

    /// The type of the partition table.
    pub fn ty(&self) -> PartitionTableType {
        match self.disk_id {
            DiskId::Mbr(_) => PartitionTableType::Mbr,
            DiskId::Gpt(_) => PartitionTableType::Gpt,
        }
    }

    /// Returns whether the table is a GUID partition table.
    pub fn is_gpt(&self) -> bool {
        matches!(self.disk_id, DiskId::Gpt(_))
    }

    /// Returns whether the table is an MBR partition table.
    pub fn is_mbr(&self) -> bool {
        matches!(self.disk_id, DiskId::Mbr(_))
    }

    /// Convert blocks to bytes.
    pub fn blocks_to_bytes(&self, blocks: NumBlocks) -> NumBytes {
        NumBytes::new(blocks.get() * self.block_size.get())
    }

    /// Convert bytes to blocks.
    pub fn bytes_to_blocks(&self, bytes: NumBytes) -> NumBlocks {
        NumBlocks::new(bytes.get().div_ceil(self.block_size.get()))
    }

    /// The first usable block.
    pub fn first_usable_block(&self) -> NumBlocks {
        match self.disk_id {
            // MBR disks keep the same blocks free as GPT disks with the default table.
            DiskId::Mbr(_) => gpt::GPT_TABLE_BLOCKS + NumBlocks::new(1),
            DiskId::Gpt(_) => self
                .gpt_first_usable
                .unwrap_or(self.gpt_table_blocks() + NumBlocks::new(1)),
        }
    }

    /// The last usable block.
    ///
    /// For GPT disks, this is derived from the current device size rather than
    /// the header's recorded end, which may be stale after an image is enlarged.
    pub fn last_usable_block(&self) -> NumBlocks {
        match self.disk_id {
            DiskId::Mbr(_) => (self.disk_size.saturating_sub(NumBlocks::new(1)))
                .min(NumBlocks::new(u32::MAX.into())),
            DiskId::Gpt(_) => self
                .disk_size
                .saturating_sub(self.gpt_table_blocks())
                .saturating_sub(NumBlocks::new(1)),
        }
    }

    /// Number of blocks occupied by one GPT header and its partition-entry array.
    fn gpt_table_blocks(&self) -> NumBlocks {
        let table_length = self
            .gpt_table_length
            .unwrap_or(gpt::GPT_DEFAULT_TABLE_LENGTH);
        let table_bytes = table_length.saturating_mul(gpt::GPT_PARTITION_ENTRY_SIZE);
        let block_size = self.block_size.get();
        if block_size == 0 {
            return gpt::GPT_TABLE_BLOCKS;
        }
        NumBlocks::new(table_bytes.div_ceil(block_size).saturating_add(1))
    }

    /// Write the partition table to a device or image.
    #[cfg(target_os = "linux")]
    pub fn write(&self, dev: impl AsRef<Path>) -> Result<(), Report<DiskError>> {
        // Make sure that we never write an invalid partition table.
        self.validate()?;
        sfdisk::sfdisk_write(self, dev.as_ref())
    }

    /// Validate the partition table.
    ///
    /// This function checks the following criteria:
    /// - Partitions are sorted based on their number and starting block.
    /// - Partitions do not overlap except for the extended MBR partition, which contains
    ///   the logical partitions with consecutive numbers starting at 5.
    /// - Partitions are within the usable range of the disk, and logical partitions
    ///   within the extended partition.
    pub fn validate(&self) -> Result<(), Report<DiskError>> {
        // Exclusive end of the range the next partition must lie in.
        let mut end = self.last_usable_block() + NumBlocks::new(1);
        let mut next_free = self.first_usable_block();
        let mut next_number = 1u16;
        let mut in_extended = false;
        for partition in &self.partitions {
            if in_extended {
                // We need space for the EBR.
                next_free += NumBlocks::new(1);
            }
            if partition.start < next_free {
                bail!(
                    "invalid starting block of partition ({} < {next_free})",
                    partition.start
                )
            }
            let number = u16::from(partition.number);
            if number < next_number {
                bail!("invalid partition number ({number} < {next_number})");
            }
            if in_extended && number != next_number {
                // Logical partitions must be consecutively numbered.
                bail!("invalid number of logical partition ({number} != {next_number})")
            }
            let Some(partition_end) = partition.start.checked_add(partition.size) else {
                bail!("partition {number} ends beyond the largest block number");
            };
            if partition_end > end {
                bail!(
                    "partition {number} extends beyond the usable range ({partition_end} > {end})"
                );
            }
            if partition.ty.is_extended() {
                if number > 4 {
                    bail!("invalid number of extended partition ({number})")
                }
                next_number = 5;
                next_free = partition.start + NumBlocks::new(63);
                end = partition_end;
                in_extended = true;
            } else {
                next_number = number + 1;
                next_free = partition_end;
            }
        }
        Ok(())
    }
}

/// Partition of a disk.
#[derive(Clone, Debug)]
pub struct Partition {
    /// Number of the partition.
    pub number: u8,
    /// Start sector of the partition.
    pub start: NumBlocks,
    /// Size of the partition.
    pub size: NumBlocks,
    /// Type of the partition.
    pub ty: PartitionType,
    /// Optional GPT name of the partition.
    pub name: Option<String>,
    /// Optional unique identifier of the partition.
    pub gpt_id: Option<gpt::Guid>,
    /// Optional GPT partition attributes.
    pub gpt_attrs: Option<String>,
    /// Whether the partition has its bootable flag set.
    pub bootable: bool,
}

impl Partition {
    /// The end of the partition.
    pub fn end(&self) -> NumBlocks {
        self.start + self.size
    }
}

/// Partition type.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum PartitionType {
    /// MBR partition type.
    Mbr(u8),
    /// GPT partition type.
    Gpt(gpt::Guid),
}

impl PartitionType {
    /// Type of partition table that the partition type belongs to.
    pub fn table_type(&self) -> PartitionTableType {
        match self {
            PartitionType::Mbr(_) => PartitionTableType::Mbr,
            PartitionType::Gpt(_) => PartitionTableType::Gpt,
        }
    }

    /// Whether the type marks an unused partition entry.
    pub fn is_free(&self) -> bool {
        match self {
            PartitionType::Mbr(ty) => *ty == 0x00,
            PartitionType::Gpt(guid) => guid.is_zero(),
        }
    }

    /// Whether the type marks an extended MBR partition, which holds logical partitions.
    pub fn is_extended(&self) -> bool {
        match self {
            PartitionType::Mbr(id) => matches!(id, 0x05 | 0x0F),
            PartitionType::Gpt(_) => false,
        }
    }
}

impl<'de> serde::Deserialize<'de> for PartitionType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let string = String::deserialize(deserializer)?;
        if string.len() == GUID_STRING_LENGTH {
            Ok(Self::Gpt(Guid::from_hex_str(&string).map_err(|_| {
                <D::Error as serde::de::Error>::invalid_value(
                    serde::de::Unexpected::Str(&string),
                    &"a partition type",
                )
            })?))
        } else {
            Ok(Self::Mbr(u8::from_str_radix(&string, 16).map_err(
                |_| {
                    <D::Error as serde::de::Error>::invalid_value(
                        serde::de::Unexpected::Str(&string),
                        &"a partition type",
                    )
                },
            )?))
        }
    }
}

impl Serialize for PartitionType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            PartitionType::Mbr(part) => serializer.serialize_str(&format!("{part:02x}")),
            PartitionType::Gpt(guid) => serializer.serialize_str(&guid.to_hex_str(Case::Upper)),
        }
    }
}

impl std::fmt::Display for PartitionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PartitionType::Mbr(id) => f.write_fmt(format_args!("{:02x}", *id)),
            PartitionType::Gpt(id) => id.fmt(f),
        }
    }
}

impl std::fmt::Debug for PartitionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mbr(id) => f.write_fmt(format_args!("Mbr(0x{id:02x})")),
            Self::Gpt(id) => f.write_fmt(format_args!("Gpt({id})")),
        }
    }
}

/// Type of a partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PartitionTableType {
    /// GUID partition table.
    Gpt,
    /// Master boot record.
    #[default]
    Mbr,
}

impl PartitionTableType {
    /// Whether the table is an MBR.
    pub fn is_mbr(self) -> bool {
        matches!(self, Self::Mbr)
    }

    /// Whether the table is a GPT.
    pub fn is_gpt(self) -> bool {
        matches!(self, Self::Gpt)
    }
}

impl std::fmt::Display for PartitionTableType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PartitionTableType::Gpt => f.write_str("gpt"),
            PartitionTableType::Mbr => f.write_str("mbr"),
        }
    }
}

/// Deserialize an optional size, such as `512M` for 512 MiB.
///
/// Accepts the sizes that [`NumBytes::parse_str`] accepts. Units without `i`, such as
/// `M`, are binary.
pub fn deserialize_size<'de, D>(deserializer: D) -> Result<Option<NumBytes>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(string) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    NumBytes::parse_str(&string).map(Some).map_err(|_| {
        <D::Error as serde::de::Error>::invalid_value(
            serde::de::Unexpected::Str(&string),
            &"a size",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that sizes in partition schemas keep their binary units.
    #[test]
    fn schema_sizes_are_binary() {
        #[derive(Deserialize)]
        struct Size {
            #[serde(deserialize_with = "deserialize_size")]
            size: Option<NumBytes>,
        }
        for (input, expected) in [
            ("512M", 512 << 20),
            ("4K", 4096),
            ("2G", 2 << 30),
            ("100", 100),
        ] {
            let size: Size = serde_json::from_str(&format!(r#"{{"size": "{input}"}}"#)).unwrap();
            assert_eq!(size.size, Some(NumBytes::new(expected)), "{input}");
        }
        assert!(serde_json::from_str::<Size>(r#"{"size": "M"}"#).is_err());
    }

    fn partition(number: u8, start: u64, size: u64, ty: PartitionType) -> Partition {
        Partition {
            number,
            start: NumBlocks::new(start),
            size: NumBlocks::new(size),
            ty,
            name: None,
            gpt_id: None,
            gpt_attrs: None,
            bootable: false,
        }
    }

    fn mbr_table(partitions: Vec<Partition>) -> PartitionTable {
        let mut table =
            PartitionTable::new(DiskId::Mbr(mbr::MbrId::new(1)), NumBlocks::new(10_000));
        table.partitions = partitions;
        table
    }

    /// Verifies that logical partitions must lie within an extended partition that lies
    /// within the disk.
    #[test]
    fn partitions_must_lie_within_their_container() {
        let linux = PartitionType::Mbr(0x83);
        let extended = PartitionType::Mbr(0x05);
        let valid = mbr_table(vec![
            partition(1, 2048, 1000, linux),
            partition(2, 4096, 4000, extended),
            partition(5, 4160, 100, linux),
            partition(6, 4261, 3835, linux),
        ]);
        valid.validate().unwrap();

        let beyond_disk = mbr_table(vec![partition(2, 4096, 10_000, extended)]);
        assert!(beyond_disk.validate().is_err());

        let beyond_extended = mbr_table(vec![
            partition(2, 4096, 4000, extended),
            partition(5, 4160, 3937, linux),
        ]);
        assert!(beyond_extended.validate().is_err());
    }

    /// Verifies that the highest partition number is accepted without overflowing.
    #[test]
    fn partition_number_255_is_valid() {
        let mut table = PartitionTable::new(
            DiskId::Gpt(Guid::from_random_bytes([0; 16])),
            NumBlocks::new(10_000),
        );
        table.partitions = vec![partition(255, 2048, 100, PartitionType::Mbr(0x83))];
        table.validate().unwrap();
    }

    #[test]
    fn gpt_last_usable_tracks_disk_size() {
        let mut table = PartitionTable::new(
            DiskId::Gpt(Guid::from_random_bytes([0; 16])),
            NumBlocks::new(8192),
        );
        table.block_size = NumBytes::new(4096);
        table.gpt_table_length = Some(256);

        assert_eq!(table.last_usable_block(), NumBlocks::new(8182));

        table.disk_size = NumBlocks::new(16384);
        assert_eq!(table.last_usable_block(), NumBlocks::new(16374));
    }
}
