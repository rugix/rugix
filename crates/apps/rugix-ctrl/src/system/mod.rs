//! The system Rugix Ctrl manages: its configuration, slots, boot groups, boot flow, and
//! the state Rugix Ctrl keeps about them.
//!
//! [`System::initialize`] resolves the system from its configuration and the running
//! root filesystem.

use std::collections::HashSet;

use boot_flows::BootFlow;
use boot_groups::BootGroup;
use boot_groups::BootGroupIdx;
use boot_groups::BootGroups;
use config::load_system_config;
use partitions::ConfigPartition;
use reportify::Report;
use reportify::ResultExt;
use root::SystemRoot;
use root::find_system_device;
use rugix_disk::blkdev::BlockDevice;
use slots::SlotKind;
use slots::SystemSlots;
use tracing::error;
use tracing::warn;

use crate::config::system::PartitionConfig;
use crate::config::system::SystemConfig;
use crate::error::SystemResult;

pub mod boot_flows;
pub mod boot_groups;
pub mod config;
pub mod data_partition;
pub mod flags;
pub mod info;
pub mod overlay;
pub mod partitions;
pub mod paths;
pub mod payload_db;
pub mod process;
pub mod root;
pub mod slot_state;
pub mod slots;

pub struct System {
    pub config: SystemConfig,
    pub root: Option<SystemRoot>,

    slots: SystemSlots,
    boot_entries: BootGroups,
    active_boot_entry: Option<BootGroupIdx>,
    boot_flow: Box<dyn BootFlow>,
    config_partition: Option<ConfigPartition>,
}

impl System {
    pub fn initialize() -> SystemResult<Self> {
        let system_config = load_system_config()?;
        let system_device = find_system_device();
        let system_root = system_device
            .as_ref()
            .and_then(SystemRoot::from_system_device);

        let config_partition = ConfigPartition::from_config(
            system_config
                .config_partition
                .as_ref()
                .unwrap_or(&PartitionConfig::new()),
        );
        let slots = SystemSlots::from_config(system_root.as_ref(), system_config.slots.as_ref())?;
        let boot_entries = BootGroups::from_config(&slots, system_config.boot_groups.as_ref())?;
        // Create boot flow before determining the active group so that the
        // boot flow can provide this information (e.g., via EFI variables).
        let boot_flow = boot_flows::from_config(
            system_config.boot_flow.as_ref(),
            config_partition.as_ref(),
            &boot_entries,
        )
        .whatever("unable to create boot flow from config")?;
        // Determine the active boot group. Check the kernel cmdline first
        // (rugix.boot_group=<name>), then ask the boot flow, then match the mounted
        // system device and its backing devices against the configured block slots.
        let mut active_boot_entry = get_active_from_cmdline(&boot_entries);
        if active_boot_entry.is_none() {
            active_boot_entry = boot_flow
                .get_active(&boot_entries)
                .whatever("unable to determine active boot group from boot flow")?;
        }
        if active_boot_entry.is_none() {
            active_boot_entry =
                get_active_from_block_devices(&boot_entries, &slots, system_device.as_ref());
        }
        // Mark all slots in the active group as active.
        if let Some(active_idx) = active_boot_entry {
            let entry = &boot_entries[active_idx];
            entry.mark_active();
            for (_, slot) in entry.slots() {
                slots[slot].mark_active();
            }
        }
        if active_boot_entry.is_none() {
            warn!("unable to determine active boot group");
        }
        Ok(Self {
            config: system_config,
            root: system_root,
            slots,
            boot_entries,
            active_boot_entry,
            boot_flow,
            config_partition,
        })
    }

    pub fn root(&self) -> &Option<SystemRoot> {
        &self.root
    }

    pub fn config(&self) -> &SystemConfig {
        &self.config
    }

    pub fn slots(&self) -> &SystemSlots {
        &self.slots
    }

    pub fn boot_entries(&self) -> &BootGroups {
        &self.boot_entries
    }

    pub fn active_boot_entry(&self) -> Option<BootGroupIdx> {
        self.active_boot_entry
    }

    /// Return the active boot group or an error when it could not be detected.
    pub fn require_active_boot_entry(&self) -> SystemResult<BootGroupIdx> {
        require_active_boot_entry(self.active_boot_entry)
    }

    /// First entry that is not the default.
    pub fn spare_entry(&self) -> SystemResult<Option<(BootGroupIdx, &BootGroup)>> {
        let default = self
            .boot_flow
            .get_default(self)
            .whatever("unable to determine default boot group")?;
        Ok(self.boot_entries().iter().find(|(idx, _)| *idx != default))
    }

    pub fn needs_commit(&self) -> SystemResult<bool> {
        Ok(self.active_boot_entry
            != Some(
                self.boot_flow
                    .get_default(self)
                    .whatever("unable to determine default boot group")?,
            ))
    }

    pub fn boot_flow(&self) -> &dyn BootFlow {
        &*self.boot_flow
    }

    pub fn has_boot_flow(&self) -> bool {
        self.boot_flow.is_configured()
    }

    pub fn config_partition(&self) -> Option<&ConfigPartition> {
        self.config_partition.as_ref()
    }

    pub fn require_config_partition(&self) -> SystemResult<&ConfigPartition> {
        self.config_partition()
            .ok_or_else(|| Report::whatever("config partition is required"))
    }

    pub fn commit(&self) -> SystemResult<()> {
        self.boot_flow
            .commit(self)
            .whatever("unable to commit to active boot group")
    }

    /// Reboot the system via the configured boot flow.
    pub fn reboot(&self) -> SystemResult<()> {
        self.boot_flow
            .reboot(self)
            .whatever("unable to reboot system")
    }

    #[cfg(test)]
    pub(crate) fn for_boot_flow_test(
        slots: SystemSlots,
        boot_entries: BootGroups,
        active_boot_entry: Option<BootGroupIdx>,
        boot_flow: Box<dyn BootFlow>,
    ) -> Self {
        Self {
            config: SystemConfig::default(),
            root: None,
            slots,
            boot_entries,
            active_boot_entry,
            boot_flow,
            config_partition: None,
        }
    }
}

fn require_active_boot_entry(active: Option<BootGroupIdx>) -> SystemResult<BootGroupIdx> {
    active.ok_or_else(|| Report::whatever("unable to determine the active boot group"))
}

/// Match the mounted system device and its backing devices to one unambiguous boot group.
fn get_active_from_block_devices(
    boot_entries: &BootGroups,
    slots: &SystemSlots,
    system_device: Option<&BlockDevice>,
) -> Option<BootGroupIdx> {
    let system_device = system_device?;
    let mut system_devices = HashSet::from([system_device.clone()]);
    match system_device.find_backing_devices() {
        Ok(backing_devices) => system_devices.extend(backing_devices),
        Err(error) => {
            warn!("unable to determine devices backing the system device: {error}");
        }
    }

    let matching_entries = boot_entries
        .iter()
        .filter(|(_, entry)| {
            entry.slots().any(|(_, slot)| {
                let SlotKind::Block(raw) = slots[slot].kind() else {
                    return false;
                };
                raw.device()
                    .is_some_and(|device| system_devices.contains(device))
            })
        })
        .collect::<Vec<_>>();

    match matching_entries.as_slice() {
        [(idx, _)] => Some(*idx),
        [] => None,
        entries => {
            let names = entries
                .iter()
                .map(|(_, entry)| entry.name())
                .collect::<Vec<_>>();
            warn!(?names, "multiple boot groups match the system device");
            None
        }
    }
}

/// Read `rugix.boot_group=<name>` from the kernel cmdline and resolve
/// it to a boot group index.
fn get_active_from_cmdline(boot_entries: &BootGroups) -> Option<BootGroupIdx> {
    let cmdline = match std::fs::read_to_string("/proc/cmdline") {
        Ok(cmdline) => cmdline,
        Err(err) => {
            warn!("unable to read /proc/cmdline: {err}");
            return None;
        }
    };
    for param in cmdline.split_whitespace() {
        if let Some(group_name) = param.strip_prefix("rugix.boot_group=") {
            for (idx, entry) in boot_entries.iter() {
                if entry.name() == group_name {
                    return Some(idx);
                }
            }
            error!("rugix.boot_group={group_name} does not match any boot group");
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::require_active_boot_entry;

    #[test]
    fn requiring_an_unknown_active_boot_group_returns_an_error() {
        let error = require_active_boot_entry(None).unwrap_err();
        assert!(format!("{error:?}").contains("unable to determine the active boot group"));
    }
}
