//! Commands managing the state and data partition.

use crate::operations::state::FactoryReset;
use crate::state::clear_state_flag;
use crate::state::create_state_runtime_directory;
use crate::state::set_state_flag;
use crate::system::SystemResult;

use super::*;

/// Run a `state` subcommand.
pub(super) fn run(state_cmd: &StateCommand) -> SystemResult<()> {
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
pub(super) fn run_data(cmd: &DataCommand) -> SystemResult<()> {
    match cmd {
        DataCommand::Wipe { yes, no_reboot } => {
            run_data_wipe(*yes, *no_reboot)?;
        }
    };
    Ok(())
}
