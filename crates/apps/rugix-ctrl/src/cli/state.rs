//! Commands managing the state and data partition.

use std::fs;

use reportify::ResultExt;
use reportify::bail;

use crate::cli::args::Boolean;
use crate::cli::args::DataCommand;
use crate::cli::args::OverlayCommand;
use crate::cli::args::StateCommand;
use crate::cli::exec::execute_operation;
use crate::error::SystemResult;
use crate::operations::state::FactoryReset;
use crate::state::clear_state_flag;
use crate::state::create_state_runtime_directory;
use crate::state::set_state_flag;
use crate::system::System;
use crate::system::process::lock_update;
use crate::system::process::reboot;

/// Run a `state` subcommand.
pub(crate) fn run(state_cmd: &StateCommand) -> SystemResult<()> {
    match state_cmd {
        StateCommand::Reset {
            backup,
            backup_name,
        } => {
            execute_operation(
                FactoryReset {
                    backup: *backup,
                    backup_name: backup_name.clone(),
                },
                (),
            )?;
        }
        StateCommand::Overlay(overlay_cmd) => match overlay_cmd {
            OverlayCommand::ForcePersist { persist } => match persist {
                Boolean::True => {
                    create_state_runtime_directory()?;
                    set_state_flag("force-persist-overlay", None)?;
                }
                Boolean::False => {
                    clear_state_flag("force-persist-overlay")?;
                }
            },
        },
    };
    Ok(())
}

/// Run a `data` subcommand.
pub(crate) fn run_data(cmd: &DataCommand) -> SystemResult<()> {
    match cmd {
        DataCommand::Wipe { yes, no_reboot } => {
            run_data_wipe(*yes, *no_reboot)?;
        }
    };
    Ok(())
}

/// Wipe the data partition by writing a `wipe-data` marker on the config
/// partition and rebooting. Pre-init runs the actual erase + reformat
/// before mounting; we can't safely do it here because the data
/// partition is currently mounted.
fn run_data_wipe(yes: bool, no_reboot: bool) -> SystemResult<()> {
    let _update_lock = lock_update()?;

    if !yes {
        eprintln!(
            "Refusing to wipe the data partition without `--yes`. \
             This is destructive: all state profiles, app data, and metadata \
             on the data partition will be lost."
        );
        bail!("`--yes` required");
    }

    let system = System::initialize()?;
    let config_partition = system.require_config_partition()?;
    config_partition
        .ensure_writable(|| -> SystemResult<()> {
            let rugix_dir = config_partition.path().join(".rugix");
            fs::create_dir_all(&rugix_dir).whatever("unable to create `.rugix` directory")?;
            fs::write(rugix_dir.join("wipe-data"), "")
                .whatever("unable to write `wipe-data` marker")?;
            Ok(())
        })
        .whatever("unable to make config partition writable for `data wipe`")??;

    if !no_reboot {
        reboot()?;
    }
    Ok(())
}
