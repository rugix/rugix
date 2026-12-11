//! Partition layouts that bootstrapping applies to the root device.

use byte_calc::NumBytes;
use rugix_disk::PartitionTableType;
use rugix_disk::gpt::gpt_types;
use rugix_disk::mbr::mbr_types;
use rugix_disk::repart::PartitionSchema;
use rugix_disk::repart::SchemaPartition;

use crate::schema::bootstrapping::SystemLayoutConfig;

/// Translate a layout for the existing table type, or skip layouts of type `none`.
pub(crate) fn partition_schema(
    layout: &SystemLayoutConfig,
    ty: PartitionTableType,
) -> Option<PartitionSchema> {
    match layout {
        SystemLayoutConfig::Mbr(layout) | SystemLayoutConfig::Gpt(layout) => {
            Some(PartitionSchema {
                ty,
                partitions: layout
                    .partitions
                    .iter()
                    .map(|partition| SchemaPartition {
                        name: partition.name.clone().map(Into::into),
                        size: partition.size.map(|size| *size),
                        ty: partition.ty.map(|value| value.0),
                    })
                    .collect(),
            })
        }
        SystemLayoutConfig::Default(layout) => Some(match ty {
            PartitionTableType::Gpt => generic_efi_partition_schema(*layout.system_size),
            PartitionTableType::Mbr => generic_mbr_partition_schema(*layout.system_size),
        }),
        SystemLayoutConfig::None => None,
    }
}

/// Default MBR layout: three boot partitions and, in an extended partition, two
/// system partitions of the given size and a data partition with the remaining space.
pub(crate) fn generic_mbr_partition_schema(system_size: NumBytes) -> PartitionSchema {
    PartitionSchema {
        ty: PartitionTableType::Mbr,
        partitions: vec![
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(256)),
                ty: Some(mbr_types::FAT32_LBA),
            },
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(128)),
                ty: Some(mbr_types::FAT32_LBA),
            },
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(128)),
                ty: Some(mbr_types::FAT32_LBA),
            },
            SchemaPartition {
                name: None,
                size: None,
                ty: Some(mbr_types::EXTENDED),
            },
            SchemaPartition {
                name: None,
                size: Some(system_size),
                ty: Some(mbr_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: Some(system_size),
                ty: Some(mbr_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: None,
                ty: Some(mbr_types::LINUX),
            },
        ],
    }
}

/// Default GPT layout: an EFI partition, two boot partitions, two system partitions of
/// the given size, and a data partition with the remaining space.
pub(crate) fn generic_efi_partition_schema(system_size: NumBytes) -> PartitionSchema {
    PartitionSchema {
        ty: PartitionTableType::Gpt,
        partitions: vec![
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(256)),
                ty: Some(gpt_types::EFI),
            },
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(256)),
                ty: Some(gpt_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: Some(NumBytes::mebibytes(256)),
                ty: Some(gpt_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: Some(system_size),
                ty: Some(gpt_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: Some(system_size),
                ty: Some(gpt_types::LINUX),
            },
            SchemaPartition {
                name: None,
                size: None,
                ty: Some(gpt_types::LINUX),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBlocks;
    use byte_calc::NumBytes;
    use rugix_disk::DiskId;
    use rugix_disk::Partition;
    use rugix_disk::PartitionTable;
    use rugix_disk::gpt::Guid;
    use rugix_disk::gpt::gpt_types;
    use rugix_disk::mbr::MbrId;
    use rugix_disk::mbr::mbr_types;
    use rugix_disk::repart::repart;

    use super::generic_efi_partition_schema;
    use super::generic_mbr_partition_schema;

    /// The default MBR layout preserves the first system partition's start and adds
    /// the second system partition and data partition inside the extended partition.
    #[test]
    fn default_mbr_layout_places_system_and_data_in_extended_partition() {
        let mut old_table = PartitionTable::new(
            DiskId::Mbr(MbrId::new(0x123456)),
            // 16 GiB in 512-byte blocks, within the 2 TiB that MBR can address.
            NumBlocks::new(32 * 1024 * 1024),
        );
        for (number, (start, size)) in [(2048, 524288), (526336, 262144), (788480, 26144)]
            .into_iter()
            .enumerate()
        {
            old_table.partitions.push(Partition {
                number: (1 + number).try_into().unwrap(),
                start: NumBlocks::new(start),
                size: NumBlocks::new(size),
                ty: mbr_types::FAT32_LBA,
                name: None,
                gpt_id: None,
                gpt_attrs: None,
                bootable: false,
            })
        }
        old_table.partitions.push(Partition {
            number: 4,
            start: NumBlocks::new(1050624),
            size: old_table.disk_size - NumBlocks::new(1050624),
            ty: mbr_types::EXTENDED,
            name: None,
            gpt_id: None,
            gpt_attrs: None,
            bootable: false,
        });
        old_table.partitions.push(Partition {
            number: 5,
            start: NumBlocks::new(1052672),
            size: NumBlocks::new(2016836),
            ty: mbr_types::LINUX,
            name: None,
            gpt_id: None,
            gpt_attrs: None,
            bootable: false,
        });
        old_table.validate().unwrap();
        let new_table = repart(
            &old_table,
            &generic_mbr_partition_schema(NumBytes::gibibytes(4)),
        )
        .unwrap()
        .unwrap();
        new_table.validate().unwrap();
        let [_, _, _, extended, system_a, system_b, data] = new_table.partitions.as_slice() else {
            panic!("expected three boot partitions and four extended layout entries");
        };
        assert_eq!(extended.ty, mbr_types::EXTENDED);
        assert_eq!(system_a.start, old_table.partitions[4].start);
        for (number, partition) in [(5, system_a), (6, system_b), (7, data)] {
            assert_eq!(partition.number, number);
            assert_eq!(partition.ty, mbr_types::LINUX);
            assert!(partition.start >= extended.start && partition.end() <= extended.end());
        }
        let system_blocks = NumBlocks::new(4 * 1024 * 1024 * 1024 / 512);
        assert_eq!(system_a.size, system_blocks);
        assert_eq!(system_b.size, system_blocks);
        assert_eq!(data.end(), extended.end());
    }

    /// Verifies that a typical GPT image is repartitioned into the default layout and
    /// keeps the names and attributes of existing partitions.
    #[test]
    fn test_repart_gpt() {
        let mut old_table = PartitionTable::new(
            DiskId::Gpt(Guid::from_random_bytes([0x42; 16])),
            NumBlocks::new(6 * 1024 * 1024 * 1024),
        );
        for (number, (start, size)) in [(2048, 524288), (526336, 262144), (788480, 26144)]
            .into_iter()
            .enumerate()
        {
            old_table.partitions.push(Partition {
                number: (1 + number).try_into().unwrap(),
                start: NumBlocks::new(start),
                size: NumBlocks::new(size),
                ty: if number == 0 {
                    gpt_types::EFI
                } else {
                    gpt_types::LINUX
                },
                name: None,
                gpt_id: None,
                gpt_attrs: None,
                bootable: false,
            })
        }
        old_table.partitions.push(Partition {
            number: 4,
            start: NumBlocks::new(1050624),
            size: NumBlocks::new(2016836),
            ty: gpt_types::LINUX,
            name: None,
            gpt_id: None,
            gpt_attrs: None,
            bootable: false,
        });
        old_table.partitions[0].gpt_attrs = Some("GUID:63".to_owned());
        old_table.partitions[0].bootable = true;
        old_table.validate().unwrap();
        let mut schema = generic_efi_partition_schema(NumBytes::gibibytes(4));
        schema.partitions[0].name = Some("efi-system".to_owned());
        schema.partitions[4].name = Some("system-b".to_owned());
        let new_table = repart(&old_table, &schema).unwrap().unwrap();
        assert_eq!(new_table.partitions[0].name.as_deref(), Some("efi-system"));
        assert_eq!(new_table.partitions[4].name.as_deref(), Some("system-b"));
        assert_eq!(
            new_table.partitions[0].gpt_attrs.as_deref(),
            Some("GUID:63")
        );
        assert!(new_table.partitions[0].bootable);
    }
}
