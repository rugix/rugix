//! Boot flows for atomic system updates.

use std::fmt::Debug;

use custom::CustomBootFlow;
use reportify::Report;
use reportify::ResultExt;
use reportify::bail;

use super::ConfigPartition;
use super::System;
use super::boot_groups::BootGroupIdx;
use super::boot_groups::BootGroups;

use self::grub_efi::GrubEfi;
use self::rugix::rugix_boot_flow;
use self::tryboot::RpiTryboot;
use self::uboot::RpiUboot;
use self::uboot::Uboot;
pub use crate::schema::system::BootFlowCapabilities;
use crate::schema::system::BootFlowConfig;
use crate::system::boot_flows::mender::MenderGrub;
use crate::system::boot_flows::mender::MenderUboot;
use crate::system::boot_flows::rauc::RaucGrub;
use crate::system::boot_flows::rauc::RaucUboot;

pub mod custom;
mod fwenv;
mod grub_efi;
pub mod mender;
pub mod rauc;
mod rugix;
pub mod systemd_boot;
mod tryboot;
mod uboot;

reportify::new_whatever_type! {
    pub BootFlowError
}

pub type BootFlowResult<T> = Result<T, Report<BootFlowError>>;

/// Implementation of a boot flow.
pub trait BootFlow: Debug {
    /// Whether a boot flow is configured for the system.
    fn is_configured(&self) -> bool {
        true
    }

    /// Name of the boot flow.
    fn name(&self) -> &str;

    /// Capabilities supported by the boot flow.
    fn capabilities(&self) -> BootFlowCapabilities {
        BootFlowCapabilities::default()
    }

    /// Set the boot group to try on the next boot.
    ///
    /// If booting fails, the bootloader should fallback to the previous default.
    ///
    /// Note that this function may change the default boot group.
    fn set_try_next(&self, system: &System, group: BootGroupIdx) -> BootFlowResult<()>;

    /// Cancel a trial that [`set_try_next`](Self::set_try_next) scheduled, so that the
    /// next boot uses the default boot group again.
    ///
    /// Rugix Ctrl calls this before it overwrites the slots of a boot group, so that a
    /// power cut cannot boot a partially written group. The default implementation
    /// does nothing. That suffices for boot flows whose trial makes the tried group the
    /// default, as with RAUC, because Rugix Ctrl refuses to install an update until
    /// the running group is the default again.
    #[allow(unused_variables)]
    fn cancel_try_next(&self, system: &System) -> BootFlowResult<()> {
        Ok(())
    }

    /// Get the default boot group.
    fn get_default(&self, system: &System) -> BootFlowResult<BootGroupIdx>;

    /// Make the active boot group the default.
    fn commit(&self, system: &System) -> BootFlowResult<()>;

    /// Called prior to installing an update to the given boot group.
    #[allow(unused_variables)]
    fn pre_install(&self, system: &System, group: BootGroupIdx) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called after installing an update to the given boot group.
    #[allow(unused_variables)]
    fn post_install(&self, system: &System, group: BootGroupIdx) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called to mark the given boot group as *good*.
    #[allow(unused_variables)]
    fn mark_good(&self, system: &System, group: BootGroupIdx) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called to mark the given boot group as *bad*.
    #[allow(unused_variables)]
    fn mark_bad(&self, system: &System, group: BootGroupIdx) -> BootFlowResult<()> {
        Ok(())
    }

    /// Determine which boot group is currently running.
    ///
    /// Unlike [`get_default`](Self::get_default) (which reflects what will boot *next
    /// time* and can change at runtime), this reflects what actually booted *this time*.
    ///
    /// Returns `None` to fall back to block device matching.
    #[allow(unused_variables)]
    fn get_active(&self, boot_entries: &BootGroups) -> BootFlowResult<Option<BootGroupIdx>> {
        Ok(None)
    }

    /// Reboot the system.
    ///
    /// The default implementation performs a software-level Linux reboot.
    #[allow(unused_variables)]
    fn reboot(&self, system: &System) -> BootFlowResult<()> {
        crate::system::process::reboot().whatever("unable to reboot system")
    }
}

/// Placeholder used on systems without atomic system updates.
#[derive(Debug)]
struct NoBootFlow;

impl BootFlow for NoBootFlow {
    fn is_configured(&self) -> bool {
        false
    }

    fn name(&self) -> &str {
        "none"
    }

    fn set_try_next(&self, _system: &System, _group: BootGroupIdx) -> BootFlowResult<()> {
        bail!("no boot flow is configured")
    }

    fn get_default(&self, _system: &System) -> BootFlowResult<BootGroupIdx> {
        bail!("no boot flow is configured")
    }

    fn commit(&self, _system: &System) -> BootFlowResult<()> {
        bail!("no boot flow is configured")
    }
}

pub fn from_config(
    config: Option<&BootFlowConfig>,
    config_partition: Option<&ConfigPartition>,
    boot_entries: &BootGroups,
) -> BootFlowResult<Box<dyn BootFlow>> {
    if let Some(config) = config {
        return Ok(match config {
            BootFlowConfig::RpiTryboot(config) => Box::new(RpiTryboot {
                inner: rugix_boot_flow(boot_entries)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::RpiUboot(config) => Box::new(RpiUboot {
                inner: rugix_boot_flow(boot_entries)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::Uboot => Box::new(Uboot {
                inner: rugix_boot_flow(boot_entries)?,
            }),
            BootFlowConfig::Grub(config) => Box::new(GrubEfi {
                inner: rugix_boot_flow(boot_entries)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::SystemdBoot(config) => Box::new(systemd_boot::SystemdBootFlow::new(
                boot_entries,
                &config.entries,
            )?),
            BootFlowConfig::Custom(custom_boot_flow_config) => Box::new(CustomBootFlow {
                controller: custom_boot_flow_config.controller.clone().into(),
            }),
            BootFlowConfig::MenderGrub(config) => Box::new(MenderGrub::new(boot_entries, config)?),
            BootFlowConfig::MenderUboot(config) => {
                Box::new(MenderUboot::new(boot_entries, config)?)
            }
            BootFlowConfig::RaucUboot(config) => Box::new(RaucUboot::new(boot_entries, config)?),
            BootFlowConfig::RaucGrub(config) => Box::new(RaucGrub::new(boot_entries, config)?),
        });
    }
    let Some(config_partition) = config_partition else {
        return Ok(Box::new(NoBootFlow));
    };
    if config_partition.path().join("autoboot.txt").exists() {
        Ok(Box::new(RpiTryboot {
            inner: rugix_boot_flow(boot_entries)?,
            overwrite_init: true,
        }))
    } else if config_partition
        .path()
        .join("bootpart.default.env")
        .exists()
    {
        Ok(Box::new(RpiUboot {
            inner: rugix_boot_flow(boot_entries)?,
            overwrite_init: true,
        }))
    } else if config_partition
        .path()
        .join("rugpi/primary.grubenv")
        .exists()
        && config_partition.path().join("EFI").is_dir()
    {
        Ok(Box::new(GrubEfi {
            inner: rugix_boot_flow(boot_entries)?,
            overwrite_init: true,
        }))
    } else {
        Ok(Box::new(NoBootFlow))
    }
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBlocks;
    use rugix_disk::DiskId;
    use rugix_disk::Partition;
    use rugix_disk::PartitionTable;
    use rugix_disk::PartitionType;
    use rugix_disk::gpt::Guid;

    use super::from_config;
    use super::rugix::partition_root;
    use super::rugix::rugix_boot_flow;
    use super::rugix::rugix_boot_partition;
    use super::rugix::rugix_group_from_boot_partition;
    use super::rugix::rugix_should_set_spare;
    use crate::schema::system::BootFlowConfig;
    use crate::schema::system::BootGroupConfig;
    use crate::schema::system::FileSlotConfig;
    use crate::schema::system::PartitionConfig;
    use crate::schema::system::RpiBootFlowConfig;
    use crate::schema::system::SlotConfig;
    use crate::system::ConfigPartition;
    use crate::system::boot_groups::BootGroups;
    use crate::system::slots::SystemSlots;

    fn test_groups(count: usize) -> (SystemSlots, BootGroups) {
        let slot_config = (0..count)
            .map(|index| {
                (
                    format!("system-{index}"),
                    SlotConfig::File(FileSlotConfig {
                        path: format!("/tmp/system-{index}").into(),
                        immutable: Some(true),
                    }),
                )
            })
            .map(|(key, value)| (sidex::types::Str::from(key), value))
            .collect::<sidex::types::Map<_, _>>();
        let slots = SystemSlots::from_config(None, Some(&slot_config)).unwrap();
        let group_config = (0..count)
            .map(|index| {
                (
                    format!("group-{index}"),
                    BootGroupConfig {
                        slots: [("system".to_owned(), format!("system-{index}"))]
                            .into_iter()
                            .map(|(key, value)| (key.into(), value.into()))
                            .collect(),
                    },
                )
            })
            .map(|(key, value)| (sidex::types::Str::from(key), value))
            .collect::<sidex::types::Map<_, _>>();
        let groups = BootGroups::from_config(&slots, Some(&group_config)).unwrap();
        (slots, groups)
    }

    #[test]
    fn rugix_flows_require_exactly_two_groups() {
        let (_, one) = test_groups(1);
        let (_, two) = test_groups(2);
        let (_, three) = test_groups(3);
        assert!(rugix_boot_flow(&one).is_err());
        assert!(rugix_boot_flow(&two).is_ok());
        assert!(rugix_boot_flow(&three).is_err());
    }

    #[test]
    fn absent_boot_flow_is_not_an_error() {
        let (_, groups) = test_groups(1);
        let flow = from_config(None, None, &groups).unwrap();
        assert!(!flow.is_configured());

        let directory = tempfile::tempdir().unwrap();
        let partition = ConfigPartition::from_config(
            &PartitionConfig::new().with_path(Some(directory.path().display().to_string().into())),
        )
        .unwrap();
        let flow = from_config(None, Some(&partition), &groups).unwrap();
        assert!(!flow.is_configured());
    }

    #[test]
    fn invalid_explicit_boot_flow_is_still_an_error() {
        let (_, groups) = test_groups(1);
        assert!(
            from_config(
                Some(&BootFlowConfig::RpiTryboot(RpiBootFlowConfig::new())),
                None,
                &groups
            )
            .is_err()
        );
    }

    #[test]
    fn rugix_state_mapping_covers_stable_trial_commit_rollback_and_invalid_states() {
        let (_, groups) = test_groups(2);
        let inner = rugix_boot_flow(&groups).unwrap();
        let mut entries = groups.iter();
        let a = entries.next().unwrap().0;
        let b = entries.next().unwrap().0;

        assert!(!rugix_should_set_spare(&inner, a, a).unwrap());
        assert!(rugix_should_set_spare(&inner, a, b).unwrap());
        assert!(!rugix_should_set_spare(&inner, b, b).unwrap());
        assert!(rugix_should_set_spare(&inner, b, a).unwrap());
        assert_eq!(rugix_group_from_boot_partition(&inner, "2").unwrap(), a);
        assert_eq!(rugix_group_from_boot_partition(&inner, "3").unwrap(), b);
        assert_eq!(rugix_boot_partition(&inner, a).unwrap(), "2");
        assert_eq!(rugix_boot_partition(&inner, b).unwrap(), "3");
        assert!(rugix_group_from_boot_partition(&inner, "4").is_err());

        let (_, three_groups) = test_groups(3);
        let invalid = three_groups.iter().nth(2).unwrap().0;
        assert!(rugix_should_set_spare(&inner, a, invalid).is_err());
        assert!(rugix_boot_partition(&inner, invalid).is_err());
    }

    #[test]
    fn missing_gpt_root_partition_metadata_returns_errors() {
        let mut table =
            PartitionTable::new(DiskId::Gpt(Guid::from_bytes([0; 16])), NumBlocks::new(1024));
        assert!(partition_root(&table, 1).is_err());
        table.partitions.push(Partition {
            number: 1,
            start: NumBlocks::new(1),
            size: NumBlocks::new(1),
            ty: PartitionType::Gpt(Guid::from_bytes([0; 16])),
            name: None,
            gpt_id: None,
            gpt_attrs: None,
            bootable: false,
        });
        assert!(partition_root(&table, 1).is_err());
    }

    /// Verifies that roots name GPT partitions by their UUID, found by partition number,
    /// and MBR partitions by disk ID and number.
    #[test]
    fn partition_roots_name_partition_uuids() {
        let mut table =
            PartitionTable::new(DiskId::Gpt(Guid::from_bytes([0; 16])), NumBlocks::new(1024));
        table.partitions.push(Partition {
            number: 1,
            start: NumBlocks::new(1),
            size: NumBlocks::new(1),
            ty: PartitionType::Gpt(Guid::from_bytes([0; 16])),
            name: None,
            gpt_id: Some(Guid::from_bytes([0xab; 16])),
            gpt_attrs: None,
            bootable: false,
        });
        assert_eq!(
            partition_root(&table, 1).unwrap(),
            "PARTUUID=abababab-abab-abab-abab-abababababab"
        );
        assert!(partition_root(&table, 2).is_err());
        let table = PartitionTable::new(
            DiskId::Mbr(rugix_disk::mbr::MbrId::new(0x1234abcd)),
            NumBlocks::new(1024),
        );
        assert_eq!(partition_root(&table, 5).unwrap(), "PARTUUID=1234abcd-05");
        assert_eq!(partition_root(&table, 10).unwrap(), "PARTUUID=1234abcd-0a");
    }
}
