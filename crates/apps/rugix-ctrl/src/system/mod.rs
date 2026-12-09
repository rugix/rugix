//! The system Rugix Ctrl manages: its configuration, slots, boot groups, boot flow, and
//! the state Rugix Ctrl keeps about them.
//!
//! [`System::initialize`] resolves the system from its configuration and the running
//! root filesystem.

use std::collections::HashSet;
use std::sync::Arc;

use boot_flows::BootFlow;
use boot_flows::BootFlowContext;
use boot_flows::RebootReason;
use boot_groups::BootGroup;
use boot_groups::boot_groups_from_config;
use config::load_system_config;
use partitions::ConfigPartition;
use reportify::Report;
use reportify::ResultExt;
use root::SystemRoot;
use root::find_system_device;
use rugix_authorization::SystemCommit;
use rugix_disk::blkdev::BlockDevice;
use slots::Slot;
use slots::SlotKind;
use slots::slots_from_config;
use tracing::error;
use tracing::warn;

use crate::error::CtrlResult;
use crate::schema::system::PartitionConfig;
use crate::schema::system::SystemConfig;

pub mod boot_flows;
pub mod boot_groups;
pub mod config;
pub mod data_partition;
pub mod deferred_reboot;
pub mod info;
pub mod mkfs;
pub mod partitions;
pub mod process;
pub mod root;
pub mod slots;

/// The system Rugix Ctrl manages, as it was when Rugix Ctrl observed it.
///
/// Its slots, boot groups, and active boot group do not change. The default boot group
/// is the boot flow's live state, which operations such as committing change.
pub struct System {
    config: SystemConfig,
    root: Option<Arc<SystemRoot>>,
    config_partition: Option<Arc<ConfigPartition>>,
    slots: Vec<Slot>,
    boot_groups: Vec<BootGroup>,
    active_boot_group: Option<BootGroup>,
    boot_flow: Box<dyn BootFlow>,
}

/// What Rugix Ctrl observes about the running system, as opposed to its configuration.
#[derive(Debug, Default)]
pub struct Environment {
    /// Device that holds the running system's root filesystem.
    system_device: Option<BlockDevice>,
    /// Disk of the system device and its partition table.
    root: Option<SystemRoot>,
    /// Boot group named by `rugix.boot_group=` on the kernel command line.
    cmdline_boot_group: Option<String>,
}

impl Environment {
    /// Observe the running system.
    pub fn observe() -> Self {
        let system_device = find_system_device();
        let root = system_device
            .as_ref()
            .and_then(SystemRoot::from_system_device);
        Self {
            system_device,
            root,
            cmdline_boot_group: cmdline_boot_group(),
        }
    }
}

impl System {
    /// Read the configuration and observe the running system.
    pub fn initialize() -> CtrlResult<Self> {
        Self::new(load_system_config()?, Environment::observe())
    }

    /// Build the system from its configuration and what was observed about it.
    pub fn new(config: SystemConfig, environment: Environment) -> CtrlResult<Self> {
        let root = environment.root.map(Arc::new);
        let config_partition = ConfigPartition::from_config(
            config
                .config_partition
                .as_ref()
                .unwrap_or(&PartitionConfig::new()),
        )
        .map(Arc::new);
        let slots = slots_from_config(root.as_deref(), config.slots.as_ref())?;
        let boot_groups = boot_groups_from_config(&slots, config.boot_groups.as_ref())?;
        let boot_flow = boot_flows::from_config(
            config.boot_flow.as_ref(),
            BootFlowContext {
                boot_groups: &boot_groups,
                config_partition: config_partition.clone(),
                root: root.clone(),
            },
        )
        .whatever("unable to create boot flow from config")?;
        let active_boot_group = active_boot_group(
            &boot_groups,
            environment.cmdline_boot_group.as_deref(),
            &*boot_flow,
            environment.system_device.as_ref(),
        )?;
        if active_boot_group.is_none() {
            warn!("unable to determine active boot group");
        }
        Ok(Self {
            config,
            root,
            config_partition,
            slots,
            boot_groups,
            active_boot_group,
            boot_flow,
        })
    }

    pub fn config(&self) -> &SystemConfig {
        &self.config
    }

    /// Disk of the running system and its partition table, if known.
    pub fn root(&self) -> Option<&SystemRoot> {
        self.root.as_deref()
    }

    pub fn config_partition(&self) -> Option<&ConfigPartition> {
        self.config_partition.as_deref()
    }

    pub fn require_config_partition(&self) -> CtrlResult<&ConfigPartition> {
        self.config_partition()
            .ok_or_else(|| Report::whatever("config partition is required"))
    }

    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// Slot with the given name.
    pub fn slot(&self, name: &str) -> Option<&Slot> {
        self.slots.iter().find(|slot| slot.name() == name)
    }

    pub fn boot_groups(&self) -> &[BootGroup] {
        &self.boot_groups
    }

    /// Boot group with the given name.
    pub fn boot_group(&self, name: &str) -> Option<&BootGroup> {
        self.boot_groups.iter().find(|group| group.name() == name)
    }

    /// Boot group that the running system booted from, if known.
    pub fn active_boot_group(&self) -> Option<&BootGroup> {
        self.active_boot_group.as_ref()
    }

    /// Return the active boot group or an error when it could not be detected.
    pub fn require_active_boot_group(&self) -> CtrlResult<&BootGroup> {
        require_active_boot_group(self.active_boot_group())
    }

    /// Whether the slot belongs to the running system.
    pub fn is_active(&self, slot: &Slot) -> bool {
        slot.is_available()
            && self
                .active_boot_group
                .as_ref()
                .is_some_and(|group| group.contains(slot))
    }

    /// Boot group that boots next unless a trial is scheduled.
    pub fn default_boot_group(&self) -> CtrlResult<BootGroup> {
        self.boot_flow
            .default_boot_group()
            .whatever("unable to determine default boot group")
    }

    /// First boot group that is not the default.
    pub fn spare_boot_group(&self) -> CtrlResult<Option<&BootGroup>> {
        let default = self.default_boot_group()?;
        Ok(self.boot_groups.iter().find(|group| **group != default))
    }

    pub fn needs_commit(&self) -> CtrlResult<bool> {
        Ok(self.active_boot_group() != Some(&self.default_boot_group()?))
    }

    pub fn boot_flow(&self) -> &dyn BootFlow {
        &*self.boot_flow
    }

    pub fn has_boot_flow(&self) -> bool {
        self.boot_flow.is_configured()
    }

    /// Make the active boot group the default, with an operator's `permit`.
    pub fn commit(&self, permit: &SystemCommit) -> CtrlResult<()> {
        let active = self.require_active_boot_group()?;
        self.boot_flow
            .commit(active, permit)
            .whatever("unable to commit to active boot group")
    }

    /// Reboot the system via the configured boot flow for `reason`.
    pub fn reboot(&self, reason: RebootReason<'_>) -> CtrlResult<()> {
        self.boot_flow
            .reboot(reason)
            .whatever("unable to reboot system")
    }
}

fn require_active_boot_group(active: Option<&BootGroup>) -> CtrlResult<&BootGroup> {
    active.ok_or_else(|| Report::whatever("unable to determine the active boot group"))
}

/// Determine the boot group that the running system booted from: by the kernel
/// command line, then by the boot flow, then by the device of the running system.
fn active_boot_group(
    boot_groups: &[BootGroup],
    cmdline_boot_group: Option<&str>,
    boot_flow: &dyn BootFlow,
    system_device: Option<&BlockDevice>,
) -> CtrlResult<Option<BootGroup>> {
    if let Some(name) = cmdline_boot_group {
        match boot_groups.iter().find(|group| group.name() == name) {
            Some(group) => return Ok(Some(group.clone())),
            None => error!("rugix.boot_group={name} does not match any boot group"),
        }
    }
    if let Some(group) = boot_flow
        .active_boot_group()
        .whatever("unable to determine active boot group from boot flow")?
    {
        return Ok(Some(group));
    }
    Ok(active_boot_group_from_block_devices(
        boot_groups,
        system_device,
    ))
}

/// Match the mounted system device and its backing devices to one unambiguous boot group.
fn active_boot_group_from_block_devices(
    boot_groups: &[BootGroup],
    system_device: Option<&BlockDevice>,
) -> Option<BootGroup> {
    let system_device = system_device?;
    let mut system_devices = HashSet::from([system_device.clone()]);
    match system_device.find_backing_devices() {
        Ok(backing_devices) => system_devices.extend(backing_devices),
        Err(error) => {
            warn!("unable to determine devices backing the system device: {error}");
        }
    }

    let matching = boot_groups
        .iter()
        .filter(|group| {
            group.slots().any(|(_, slot)| {
                let SlotKind::Block(block) = slot.kind() else {
                    return false;
                };
                block
                    .device()
                    .is_some_and(|device| system_devices.contains(device))
            })
        })
        .collect::<Vec<_>>();

    match matching.as_slice() {
        [group] => Some((*group).clone()),
        [] => None,
        groups => {
            let names = groups.iter().map(|group| group.name()).collect::<Vec<_>>();
            warn!(?names, "multiple boot groups match the system device");
            None
        }
    }
}

/// Boot group named by `rugix.boot_group=<name>` on the kernel command line.
fn cmdline_boot_group() -> Option<String> {
    let cmdline = match std::fs::read_to_string("/proc/cmdline") {
        Ok(cmdline) => cmdline,
        Err(err) => {
            warn!("unable to read /proc/cmdline: {err}");
            return None;
        }
    };
    cmdline
        .split_whitespace()
        .find_map(|param| param.strip_prefix("rugix.boot_group="))
        .map(str::to_owned)
}

/// Build a system from a configuration in TOML, booted from the given boot group, as
/// tests need it.
///
/// Unless the configuration declares one, the system has no config partition, so that
/// tests do not depend on the host's.
#[cfg(test)]
pub(crate) fn test_system(config: &str, active: Option<&str>) -> System {
    let mut config: SystemConfig =
        toml::from_str(config).expect("test system configuration must be valid");
    config
        .config_partition
        .get_or_insert_with(|| PartitionConfig::new().with_disabled(Some(true)));
    System::new(
        config,
        Environment {
            cmdline_boot_group: active.map(str::to_owned),
            ..Environment::default()
        },
    )
    .expect("test system must be valid")
}

#[cfg(test)]
mod tests {
    use super::require_active_boot_group;

    #[test]
    fn requiring_an_unknown_active_boot_group_returns_an_error() {
        let error = require_active_boot_group(None).unwrap_err();
        assert!(format!("{error:?}").contains("unable to determine the active boot group"));
    }
}
