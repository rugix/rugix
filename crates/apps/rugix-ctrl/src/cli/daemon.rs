//! Commands of the privileged daemon.

use crate::daemon::client::DaemonClient;
use crate::system::SystemResult;
use reportify::ResultExt;

use super::*;

/// Run a `daemon` subcommand.
pub(super) fn run(command: Option<&DaemonCommand>) -> SystemResult<()> {
    match command {
        Some(DaemonCommand::Info { json }) => {
            let info = DaemonClient::new(crate::daemon::load_daemon_settings()?).query_info()?;
            rugix_cli::json::print_json(&info, *json)
                .whatever("unable to write daemon information to stdout")?;
        }
        None => crate::daemon::run()?,
    };
    Ok(())
}
