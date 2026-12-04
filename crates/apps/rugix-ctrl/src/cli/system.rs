//! Commands inspecting and managing the system, its slots, and its boot flow.

use std::fs::File;
use std::io::Read;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_disk::blkdev::BlockDevice;
use rugix_disk::blkdev::find_block_device;
use rugix_fs::mount::is_mount_point;
use tracing::debug;
use tracing::info;

use crate::config::output::BlockDeviceInfo;
use crate::error::SystemResult;
use crate::operations::system::CheckComponents;
use crate::operations::system::CommitSystem;
use crate::operations::system::QuerySystem;
use crate::operations::system::RebootSystem;
use crate::system::System;
use crate::system::flags::DEFERRED_SPARE_REBOOT_FLAG;
use crate::system::flags::clear_flag;
use crate::system::flags::set_flag;
use crate::system::payload_db::{self};
use crate::system::slots::SlotKind;

use super::*;

/// Run a `system` subcommand.
pub(super) fn run(sys_cmd: &SystemCommand) -> SystemResult<()> {
    match sys_cmd {
        SystemCommand::Info { json } => {
            let output = execute_operation(QuerySystem, ())?;
            rugix_cli::json::print_json(&output, *json)
                .whatever("unable to write system info to stdout")?;
        }
        SystemCommand::Commit => {
            execute_operation(CommitSystem, ())?;
        }
        SystemCommand::Reboot { spare } => {
            execute_operation(RebootSystem { spare: *spare }, ())?;
        }
    };
    Ok(())
}

/// Run a `components` subcommand.
pub(super) fn run_components(cmd: &ComponentsCommand) -> SystemResult<()> {
    match cmd {
        ComponentsCommand::List => {
            let components = crate::components::InstalledComponents::load()?;
            let output = components.output();
            rugix_cli::json::print_json(&output, false)
                .whatever("unable to write component list to stdout")?;
        }
        ComponentsCommand::Info { component } => {
            let components = crate::components::InstalledComponents::load()?;
            let output = components.output_for_component(component)?;
            rugix_cli::json::print_json(&output, false)
                .whatever("unable to write component info to stdout")?;
        }
        ComponentsCommand::Check => {
            let check = execute_operation(CheckComponents, ()).and_then(|output| {
                let consistent = output.consistent;
                rugix_cli::json::print_json(&output, false)
                    .whatever("unable to write component check report to stdout")?;
                Ok(consistent)
            });
            match check {
                Ok(true) => {}
                Ok(false) => std::process::exit(1),
                Err(report) => {
                    eprintln!("{report:?}");
                    std::process::exit(2);
                }
            }
        }
    };
    Ok(())
}

/// Run a `unstable` subcommand.
pub(super) fn run_unstable(command: &UnstableCommand) -> SystemResult<()> {
    match command {
        UnstableCommand::SetDeferredSpareReboot { value } => match value {
            Boolean::True => set_flag(DEFERRED_SPARE_REBOOT_FLAG)?,
            Boolean::False => clear_flag(DEFERRED_SPARE_REBOOT_FLAG)?,
        },
        UnstableCommand::PrintSystemInfo => {
            let system = System::initialize()?;
            eprintln!("Config:");
            eprintln!("{:#?}", system.config());
            eprintln!("Root:");
            eprintln!("{:#?}", system.root());
            eprintln!("Slots:");
            for (_, slot) in system.slots().iter() {
                eprintln!("{:#?}", slot)
            }
            eprintln!("Boot Entries");
            eprintln!("{:#?}", system.boot_entries());
        }
    };
    Ok(())
}

/// Run a `slots` subcommand.
pub(super) fn run_slots(slots_command: &SlotsCommand) -> SystemResult<()> {
    match slots_command {
        SlotsCommand::Inspect { slot } => {
            let indices = payload_db::get_stored_indices(slot)?;
            #[derive(serde::Serialize)]
            struct SlotInspectOutput<'a> {
                indices: &'a [payload_db::StoredBlockIndex],
            }
            rugix_cli::json::print_json(&SlotInspectOutput { indices: &indices }, false)
                .whatever("unable to write slot info to stdout")?;
        }
        SlotsCommand::CreateIndex {
            slot,
            chunker: chunker_algorithm,
            hash_algorithm,
        } => {
            let system = System::initialize()?;
            let Some((_, slot)) = system.slots().find_by_name(slot) else {
                bail!("slot {slot} not found")
            };
            match slot.kind() {
                SlotKind::Block(_) => {
                    let device = slot.require_available_block()?;
                    payload_db::add_index(
                        slot.name(),
                        device.path(),
                        chunker_algorithm,
                        hash_algorithm,
                    )?;
                }
                SlotKind::File { path } => {
                    payload_db::add_index(slot.name(), path, chunker_algorithm, hash_algorithm)?;
                }
                SlotKind::Custom { .. } => {
                    bail!("cannot create indices on custom slots");
                }
            }
        }
        SlotsCommand::Verify { slot } => {
            let system = System::initialize()?;
            let Some((_, slot)) = system.slots().find_by_name(slot) else {
                bail!("slot {slot} not found")
            };
            let Some(slot_state) = payload_db::get_stored_state(slot.name())? else {
                bail!("no stored state for slot {}", slot.name());
            };
            if !slot.is_immutable() {
                bail!("slot {} is not immutable, cannot verify", slot.name());
            }
            let Some((_, hash)) = &slot_state.hashes.iter().next() else {
                bail!("no hashes stored for slot {}", slot.name());
            };
            let mut hasher = hash.algorithm().hasher();
            let mut file = match slot.kind() {
                SlotKind::Block(_) => {
                    let device = slot.require_available_block()?;
                    File::open(device).whatever("error opening block device")?
                }
                SlotKind::File { path } => File::open(path).whatever("error opening file")?,
                SlotKind::Custom { .. } => {
                    bail!("cannot create indices on custom slots");
                }
            };
            info!(expected_hash = %hash, slot_name = slot.name(), size = slot_state.size.map(|s| s.get()), "verifying slot");
            let mut buffer = [0; 4096];
            let mut remaining = slot_state.size.map(|s| s.get()).unwrap_or(u64::MAX);
            let mut bytes_hashed = 0;
            while remaining > 0 {
                let read = file.read(&mut buffer).whatever("error reading slot file")?;
                if read == 0 {
                    break;
                }
                let chunk = &buffer[..(read as u64).min(remaining) as usize];
                hasher.update(chunk);
                bytes_hashed += chunk.len() as u64;
                remaining = remaining.saturating_sub(read as u64);
            }
            debug!("hashed {} bytes from slot {}", bytes_hashed, slot.name());
            let found = hasher.finalize();
            if found != **hash {
                bail!(
                    "hash mismatch for slot {}: expected {}, found {}",
                    slot.name(),
                    hash,
                    found
                );
            }
            info!(slot_name = slot.name(), "slot verified successfully");
        }
    };
    Ok(())
}

/// Run a `boot` subcommand.
pub(super) fn run_boot(cmd: &BootCommand) -> SystemResult<()> {
    match cmd {
        BootCommand::MarkGood { group } => {
            let system = System::initialize()?;
            let boot_group = resolve_mark_good_group(
                system.boot_entries(),
                system.active_boot_entry(),
                group.as_deref(),
            )?;
            info!(
                "marking boot group {} as good",
                system.boot_entries()[boot_group].name()
            );
            system
                .boot_flow()
                .mark_good(&system, boot_group)
                .whatever("unable to mark boot group as good")?;
        }
        BootCommand::MarkBad { group } => {
            let system = System::initialize()?;
            let Some((group, _)) = system.boot_entries().find_by_name(group) else {
                bail!("unable to find boot group {group}")
            };
            info!(
                "marking boot group {} as bad",
                system.boot_entries()[group].name()
            );
            system
                .boot_flow()
                .mark_bad(&system, group)
                .whatever("unable to mark boot group as bad")?;
        }
    };
    Ok(())
}

/// Run a `utils` subcommand.
pub(super) fn run_utils(cmd: &UtilsCommand) -> SystemResult<()> {
    match cmd {
        UtilsCommand::FindBlockDevice { path } => {
            let Some(device) = find_block_device(path).whatever("error finding block device")?
            else {
                bail!("unable to find block device");
            };
            rugix_cli::json::print_json(
                &BlockDeviceInfo {
                    device: device.path().to_string_lossy().into_owned().into(),
                    parent: (device
                        .find_parent()
                        .ok()
                        .flatten()
                        .map(|parent| parent.path().to_string_lossy().into_owned()))
                    .map(Into::into),
                    partition: device.is_partition().ok().flatten(),
                },
                false,
            )
            .whatever("unable to write block device info to stdout")?;
        }
        UtilsCommand::IsMountPoint { path } => {
            rugix_cli::json::print_json(&is_mount_point(path), false)
                .whatever("unable to write mount point info to stdout")?;
        }
        UtilsCommand::ResolvePartition { disk, partition } => {
            let system = System::initialize()?;
            let disk = if let Some(disk) = disk {
                BlockDevice::new(disk).whatever("unable to open disk")?
            } else {
                system
                    .root()
                    .as_ref()
                    .ok_or_else(|| whatever!("unable to determine the system root device"))?
                    .device
                    .clone()
            };
            let Some(device) = disk
                .get_partition(*partition)
                .whatever("unable to get partition")?
            else {
                bail!("partition not found");
            };
            rugix_cli::json::print_json(
                &BlockDeviceInfo {
                    device: device.path().to_string_lossy().into_owned().into(),
                    parent: (device
                        .find_parent()
                        .ok()
                        .flatten()
                        .map(|parent| parent.path().to_string_lossy().into_owned()))
                    .map(Into::into),
                    partition: device.is_partition().ok().flatten(),
                },
                false,
            )
            .whatever("unable to write partition info to stdout")?;
        }
    };
    Ok(())
}
