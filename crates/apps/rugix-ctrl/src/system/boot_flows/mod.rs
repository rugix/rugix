//! Boot flows for atomic system updates.

use std::fmt::Debug;
use std::marker::PhantomData;
use std::sync::Arc;

use custom::CustomBootFlow;
use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_admission::Scope;
use rugix_authorization::FactoryReset;
use rugix_authorization::InstallReboot;
use rugix_authorization::PostInstall;
use rugix_authorization::SystemCommit;
use rugix_authorization::SystemReboot;
use rugix_bundle_core::VerifiedBundle;

use super::ConfigPartition;
use super::boot_groups::BootGroup;
use super::root::SystemRoot;

use self::grub_efi::GrubEfi;
use self::rugix::RugixBootFlow;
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

/// Why a boot group may be selected for the next boot.
///
/// Its constructors take the evidence: a bundle installed to the group, or an operator's
/// permit. Boot flows select their default group again with a private constructor.
#[derive(Debug, Clone, Copy)]
pub struct BootSelection<'a> {
    _evidence: PhantomData<&'a ()>,
}

impl<'a> BootSelection<'a> {
    /// The group was installed by an update whose authorized `post_install` action
    /// selects it.
    ///
    /// Fails for app bundles, which do not install boot groups, and unless the action
    /// selects the group now.
    pub fn installed(post_install: &'a PostInstall<'_, VerifiedBundle>) -> BootFlowResult<Self> {
        if matches!(post_install.bundle().scope(), Scope::App(_)) {
            bail!("app bundles do not select boot groups");
        }
        if !post_install.selects_boot_group()
            || !matches!(
                post_install.action(),
                InstallReboot::Yes | InstallReboot::Set
            )
        {
            bail!("the installation does not select its boot group");
        }
        Ok(Self {
            _evidence: PhantomData,
        })
    }

    /// An operator with `permit` selects the group.
    pub fn operator(_permit: &'a SystemReboot) -> Self {
        Self {
            _evidence: PhantomData,
        }
    }

    /// A boot flow selects its default group again to cancel a trial.
    ///
    /// Only for cancelling a trial: the selected group must be the default group.
    fn restore_default() -> Self {
        Self {
            _evidence: PhantomData,
        }
    }
}

/// Why the system may reboot.
///
/// Its constructors take the evidence: an operator's permit, a factory reset permit, or
/// an installation whose authorized action is a reboot.
#[derive(Debug, Clone, Copy)]
pub struct RebootReason<'a> {
    _evidence: PhantomData<&'a ()>,
}

impl<'a> RebootReason<'a> {
    /// An operator with `permit` reboots the system.
    pub fn operator(_permit: &'a SystemReboot) -> Self {
        Self {
            _evidence: PhantomData,
        }
    }

    /// A factory reset with `permit` reboots to apply the reset.
    pub fn factory_reset(_permit: &'a FactoryReset) -> Self {
        Self {
            _evidence: PhantomData,
        }
    }

    /// The system reboots after an update whose authorized `post_install` action is a
    /// reboot.
    ///
    /// Fails for app bundles, which do not change the system, and unless the action
    /// reboots.
    pub fn installed(post_install: &'a PostInstall<'_, VerifiedBundle>) -> BootFlowResult<Self> {
        if matches!(post_install.bundle().scope(), Scope::App(_)) {
            bail!("app bundles do not reboot the system");
        }
        if post_install.action() != InstallReboot::Yes {
            bail!("the installation does not reboot");
        }
        Ok(Self {
            _evidence: PhantomData,
        })
    }
}

/// Implementation of a boot flow.
///
/// A boot flow receives everything it needs from the system when it is created, see
/// [`BootFlowContext`].
pub trait BootFlow: Debug + Send + Sync {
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

    /// Boot group that the running system booted from, if the boot flow knows it.
    ///
    /// Unlike [`default_boot_group`](Self::default_boot_group), which reflects what
    /// boots *next time* and can change at runtime, this reflects what booted *this
    /// time*. Returns `None` to fall back to matching block devices.
    fn active_boot_group(&self) -> BootFlowResult<Option<BootGroup>> {
        Ok(None)
    }

    /// Boot group that boots next unless a trial is scheduled.
    fn default_boot_group(&self) -> BootFlowResult<BootGroup>;

    /// Set the boot group to try on the next boot.
    ///
    /// If booting fails, the bootloader should fall back to the previous default.
    /// `selection` shows why the group may be selected: it was installed from a verified
    /// bundle, or an authorized operator selects it.
    ///
    /// Note that this function may change the default boot group.
    fn set_try_next(&self, group: &BootGroup, selection: BootSelection<'_>) -> BootFlowResult<()>;

    /// Cancel a trial that [`set_try_next`](Self::set_try_next) scheduled, so that the
    /// next boot uses the default boot group again.
    ///
    /// Rugix Ctrl calls this before it overwrites the slots of a boot group, so that a
    /// power cut cannot boot a partially written group. The default implementation
    /// does nothing. That suffices for boot flows whose trial makes the tried group the
    /// default, as with RAUC, because Rugix Ctrl refuses to install an update until
    /// the running group is the default again.
    fn cancel_try_next(&self) -> BootFlowResult<()> {
        Ok(())
    }

    /// Make the active boot group the default, with an operator's `permit`.
    fn commit(&self, active: &BootGroup, permit: &SystemCommit) -> BootFlowResult<()>;

    /// Called prior to installing an update to the given boot group.
    #[allow(unused_variables)]
    fn pre_install(&self, group: &BootGroup) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called after installing `bundle` to the given boot group.
    ///
    /// Requiring the [`VerifiedBundle`] keeps the boot configuration of a group from
    /// being prepared for content that was not completely verified.
    #[allow(unused_variables)]
    fn post_install(&self, group: &BootGroup, bundle: &VerifiedBundle) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called to mark the given boot group as *good*.
    #[allow(unused_variables)]
    fn mark_good(&self, group: &BootGroup) -> BootFlowResult<()> {
        Ok(())
    }

    /// Called to mark the given boot group as *bad*, given the active boot group.
    #[allow(unused_variables)]
    fn mark_bad(&self, group: &BootGroup, active: Option<&BootGroup>) -> BootFlowResult<()> {
        Ok(())
    }

    /// Reboot the system.
    ///
    /// The default implementation performs a software-level Linux reboot.
    fn reboot(&self, reason: RebootReason<'_>) -> BootFlowResult<()> {
        crate::system::process::reboot(reason).whatever("unable to reboot system")
    }
}

/// What boot flows may use of the system, given to them when they are created.
pub struct BootFlowContext<'s> {
    /// Boot groups of the system, with their slots.
    pub boot_groups: &'s [BootGroup],
    /// Config partition, shared with the system, so that both count its writers.
    pub config_partition: Option<Arc<ConfigPartition>>,
    /// Disk of the running system, which boot flows use to name its partitions.
    pub root: Option<Arc<SystemRoot>>,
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

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        bail!("no boot flow is configured")
    }

    fn set_try_next(
        &self,
        _group: &BootGroup,
        _selection: BootSelection<'_>,
    ) -> BootFlowResult<()> {
        bail!("no boot flow is configured")
    }

    fn commit(&self, _active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        bail!("no boot flow is configured")
    }
}

pub fn from_config(
    config: Option<&BootFlowConfig>,
    context: BootFlowContext<'_>,
) -> BootFlowResult<Box<dyn BootFlow>> {
    if let Some(config) = config {
        return Ok(match config {
            BootFlowConfig::RpiTryboot(config) => Box::new(RpiTryboot {
                inner: RugixBootFlow::new(&context)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::RpiUboot(config) => Box::new(RpiUboot {
                inner: RugixBootFlow::new(&context)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::Uboot => Box::new(Uboot {
                inner: RugixBootFlow::new(&context)?,
            }),
            BootFlowConfig::Grub(config) => Box::new(GrubEfi {
                inner: RugixBootFlow::new(&context)?,
                overwrite_init: config.overwrite_init.unwrap_or(true),
            }),
            BootFlowConfig::SystemdBoot(config) => Box::new(systemd_boot::SystemdBootFlow::new(
                context.boot_groups,
                &config.entries,
            )?),
            BootFlowConfig::Custom(custom_boot_flow_config) => Box::new(CustomBootFlow {
                controller: custom_boot_flow_config.controller.clone().into(),
                boot_groups: context.boot_groups.to_vec(),
            }),
            BootFlowConfig::MenderGrub(config) => Box::new(MenderGrub::new(&context, config)?),
            BootFlowConfig::MenderUboot(config) => Box::new(MenderUboot::new(&context, config)?),
            BootFlowConfig::RaucUboot(config) => {
                Box::new(RaucUboot::new(context.boot_groups, config)?)
            }
            BootFlowConfig::RaucGrub(config) => {
                Box::new(RaucGrub::new(context.boot_groups, config)?)
            }
        });
    }
    let Some(config_partition) = &context.config_partition else {
        return Ok(Box::new(NoBootFlow));
    };
    let path = config_partition.path();
    if path.join("autoboot.txt").exists() {
        Ok(Box::new(RpiTryboot {
            inner: RugixBootFlow::new(&context)?,
            overwrite_init: true,
        }))
    } else if path.join("bootpart.default.env").exists() {
        Ok(Box::new(RpiUboot {
            inner: RugixBootFlow::new(&context)?,
            overwrite_init: true,
        }))
    } else if path.join("rugpi/primary.grubenv").exists() && path.join("EFI").is_dir() {
        Ok(Box::new(GrubEfi {
            inner: RugixBootFlow::new(&context)?,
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

    use std::sync::Arc;

    use super::BootFlowContext;
    use super::from_config;
    use super::rugix::RugixBootFlow;
    use super::rugix::Side;
    use super::rugix::partition_root;
    use crate::schema::system::BootFlowConfig;
    use crate::schema::system::PartitionConfig;
    use crate::schema::system::RpiBootFlowConfig;
    use crate::system::ConfigPartition;
    use crate::system::System;
    use crate::system::test_system;

    /// System with the given number of boot groups, each with a system slot.
    fn test_groups(count: usize) -> System {
        let mut config = String::new();
        for index in 0..count {
            config.push_str(&format!(
                "[slots.system-{index}]\ntype = \"file\"\npath = \"/tmp/system-{index}\"\n\
                 [boot-groups.group-{index}]\nslots = {{ system = \"system-{index}\" }}\n"
            ));
        }
        test_system(&config, None)
    }

    fn context(system: &System) -> BootFlowContext<'_> {
        BootFlowContext {
            boot_groups: system.boot_groups(),
            config_partition: None,
            root: None,
        }
    }

    #[test]
    fn rugix_flows_require_exactly_two_groups() {
        for (count, valid) in [(1, false), (2, true), (3, false)] {
            let system = test_groups(count);
            assert_eq!(RugixBootFlow::new(&context(&system)).is_ok(), valid);
        }
    }

    #[test]
    fn absent_boot_flow_is_not_an_error() {
        let system = test_groups(1);
        assert!(!from_config(None, context(&system)).unwrap().is_configured());

        let directory = tempfile::tempdir().unwrap();
        let partition = ConfigPartition::from_config(
            &PartitionConfig::new().with_path(Some(directory.path().display().to_string().into())),
        )
        .unwrap();
        let flow = from_config(
            None,
            BootFlowContext {
                config_partition: Some(Arc::new(partition)),
                ..context(&system)
            },
        )
        .unwrap();
        assert!(!flow.is_configured());
    }

    #[test]
    fn invalid_explicit_boot_flow_is_still_an_error() {
        let system = test_groups(1);
        assert!(
            from_config(
                Some(&BootFlowConfig::RpiTryboot(RpiBootFlowConfig::new())),
                context(&system),
            )
            .is_err()
        );
    }

    #[test]
    fn rugix_state_mapping_covers_stable_trial_commit_rollback_and_invalid_states() {
        let system = test_groups(2);
        let flow = RugixBootFlow::new(&context(&system)).unwrap();
        let [a, b] = system.boot_groups() else {
            unreachable!()
        };

        assert!(!flow.should_set_spare(a, a).unwrap());
        assert!(flow.should_set_spare(a, b).unwrap());
        assert!(!flow.should_set_spare(b, b).unwrap());
        assert!(flow.should_set_spare(b, a).unwrap());
        assert_eq!(flow.side(a).unwrap(), Side::A);
        assert_eq!(flow.side(b).unwrap(), Side::B);
        assert_eq!(flow.group_from_boot_partition("2").unwrap(), *a);
        assert_eq!(flow.group_from_boot_partition("3").unwrap(), *b);
        assert_eq!(flow.boot_partition(a).unwrap(), "2");
        assert_eq!(flow.boot_partition(b).unwrap(), "3");
        assert!(flow.group_from_boot_partition("4").is_err());

        let three = test_groups(3);
        let invalid = &three.boot_groups()[2];
        assert!(flow.should_set_spare(a, invalid).is_err());
        assert!(flow.boot_partition(invalid).is_err());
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

    /// Verifies that an installation selects or reboots into its boot group only as its
    /// authorized action says.
    #[test]
    fn installation_evidence_follows_the_authorized_action() {
        use rugix_authorization::InstallReboot;
        use rugix_authorization::InstallRequest;

        let bundle = crate::trust::verified_bundle_for_tests();
        let root = crate::trust::root_operator_for_tests();
        for (reboot, selects, reboots, defers) in [
            (None, true, true, false),
            (Some(InstallReboot::No), false, false, false),
            (Some(InstallReboot::Set), true, false, false),
            (Some(InstallReboot::Yes), true, true, false),
            (Some(InstallReboot::Deferred), false, false, true),
        ] {
            let authorized = root
                .authorize_install(&InstallRequest {
                    reboot,
                    ..InstallRequest::default()
                })
                .unwrap();
            let post_install = authorized.post_install(&bundle).unwrap();
            assert_eq!(
                super::BootSelection::installed(&post_install).is_ok(),
                selects
            );
            assert_eq!(
                super::RebootReason::installed(&post_install).is_ok(),
                reboots
            );
            if !defers {
                // Refused before the marker is written.
                assert!(
                    crate::system::deferred_reboot::set_deferred_reboot_target("b", &post_install)
                        .is_err()
                );
            }
        }
    }

    /// Verifies that an incremental update never selects a boot group: it reboots into
    /// the active one if requested and refuses a requested boot group selection.
    #[test]
    fn incremental_updates_do_not_select_boot_groups() {
        use rugix_authorization::InstallReboot;
        use rugix_authorization::InstallRequest;

        let bundle = crate::trust::verified_incremental_bundle_for_tests();
        let root = crate::trust::root_operator_for_tests();
        for (reboot, reboots) in [
            (None, Some(false)),
            (Some(InstallReboot::No), Some(false)),
            (Some(InstallReboot::Yes), Some(true)),
            (Some(InstallReboot::Set), None),
            (Some(InstallReboot::Deferred), None),
        ] {
            let authorized = root
                .authorize_install(&InstallRequest {
                    reboot,
                    ..InstallRequest::default()
                })
                .unwrap();
            let Some(reboots) = reboots else {
                assert!(authorized.post_install(&bundle).is_err());
                continue;
            };
            let post_install = authorized.post_install(&bundle).unwrap();
            assert!(!post_install.selects_boot_group());
            assert!(super::BootSelection::installed(&post_install).is_err());
            assert_eq!(
                super::RebootReason::installed(&post_install).is_ok(),
                reboots
            );
            assert!(
                crate::system::deferred_reboot::set_deferred_reboot_target("b", &post_install)
                    .is_err()
            );
        }
    }
}
