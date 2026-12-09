//! Commands managing the state and data partition.

use reportify::ResultExt;
use reportify::bail;

use crate::cli::args::Boolean;
use crate::cli::args::DataCommand;
use crate::cli::args::OverlayCommand;
use crate::cli::args::StateCommand;
use crate::cli::exec::execute_operation;
use crate::cli::exec::root_operator;
use crate::error::CtrlResult;
use crate::operations::state::FactoryReset;
use crate::state::clear_state_flag;
use crate::state::create_state_runtime_directory;
use crate::state::set_state_flag;
use crate::system::System;
use crate::system::boot_flows::RebootReason;
use crate::system::process::lock_update;
use crate::system::process::reboot;

/// Run a `state` subcommand.
pub(crate) fn run(state_cmd: &StateCommand) -> CtrlResult<()> {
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
pub(crate) fn run_data(cmd: &DataCommand) -> CtrlResult<()> {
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
fn run_data_wipe(yes: bool, no_reboot: bool) -> CtrlResult<()> {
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
        .ensure_writable(|| -> CtrlResult<()> {
            // Setting the flag creates its directory durably.
            let rugix_dir = config_partition.path().join(".rugix");
            crate::flags::set_flag(rugix_dir.join("wipe-data"))
                .whatever("unable to write `wipe-data` marker")?;
            Ok(())
        })
        .whatever("unable to make config partition writable for `data wipe`")??;

    if !no_reboot {
        let permit = root_operator()
            .grant_system_reboot()
            .whatever("reboot not permitted")?;
        reboot(RebootReason::operator(&permit))?;
    }
    Ok(())
}
