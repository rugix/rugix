//! Command line interface of Rugix Ctrl.
//!
//! Commands that the daemon serves run as [operations](crate::operations), locally when
//! privileged and otherwise through the daemon. Commands that only root may run and
//! that the daemon does not serve, such as managing slots, the boot flow, the state
//! overlay, and wiping the data partition, call the system directly.

use clap::CommandFactory;
use clap::Parser;
use clap_complete::Generator;
use reportify::ResultExt;

use crate::cli::args::Args;
use crate::cli::args::BundleCommand;
use crate::cli::args::Command;
use crate::cli::source::read_key_envelopes;
use crate::cli::source::resolve_cli_bundle_source;
use crate::error::CtrlResult;

mod apps;
mod args;
mod daemon;
mod exec;
mod source;
mod state;
mod store;
mod system;
mod update;

pub fn main() -> CtrlResult<()> {
    let _logging = si_observability::Initializer::new("RUGIX")
        .stderr_writer(rugix_cli::StderrWriter::new)
        .init();
    rugix_cli::init();

    let args = Args::parse();
    match &args.command {
        Command::Completions { shell } => {
            let mut command = Args::command().bin_name("rugix-ctrl");
            command.build();
            shell
                .try_generate(&command, &mut std::io::stdout().lock())
                .whatever("failed to write shell completions")?;
        }
        Command::State(state_cmd) => state::run(state_cmd)?,
        Command::Update(update_cmd) => update::run(update_cmd)?,
        Command::Bundle(BundleCommand::Inspect {
            bundle,
            json,
            key_envelopes,
            http,
        }) => {
            let (source, input) = resolve_cli_bundle_source(bundle, http, "unable to open bundle")?;
            let output =
                crate::bundle::inspect(source, input, &read_key_envelopes(key_envelopes)?)?;
            rugix_cli::json::print_json(&output, *json)
                .whatever("unable to write bundle inspection to stdout")?;
        }
        Command::System(sys_cmd) => system::run(sys_cmd)?,
        Command::Components(cmd) => system::run_components(cmd)?,
        Command::Store(command) => store::run(command)?,
        Command::Data(cmd) => state::run_data(cmd)?,
        Command::Unstable(command) => system::run_unstable(command)?,
        Command::Slots(slots_command) => system::run_slots(slots_command)?,
        Command::Boot(cmd) => system::run_boot(cmd)?,
        Command::Utils(cmd) => system::run_utils(cmd)?,
        Command::Daemon { command } => daemon::run(command.as_ref())?,
        Command::Apps(cmd) => apps::run(cmd)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::args::AppsCommand;
    use super::args::Args;
    use super::args::BundleCommand;
    use super::args::Command;
    use super::args::UpdateCommand;

    /// Inspection and both install commands share HTTP defaults, parse overrides,
    /// and reject invalid sizes and zero values before opening a source.
    #[test]
    fn http_fetch_flags_accept_units_and_reject_zero() {
        for (command, subcommand) in [
            ("update", "install"),
            ("apps", "install"),
            ("bundle", "inspect"),
        ] {
            let arguments = [
                "rugix-ctrl",
                command,
                subcommand,
                "https://example.invalid/bundle",
            ];
            for (extra, expected) in [
                (Vec::new(), (60, 1024 * 1024, 4, false, 600, None, 1, 30)),
                (
                    vec![
                        "--http-stall-timeout",
                        "120",
                        "--http-max-range-size",
                        "256KiB",
                        "--http-concurrency",
                        "2",
                        "--disable-range-queries",
                        "--http-retry-timeout",
                        "60",
                        "--http-max-retries",
                        "3",
                        "--http-retry-initial-backoff",
                        "2",
                        "--http-retry-max-backoff",
                        "10",
                    ],
                    (120, 256 * 1024, 2, true, 60, Some(3), 2, 10),
                ),
            ] {
                let parsed = Args::try_parse_from(arguments.into_iter().chain(extra)).unwrap();
                let http = match parsed.command {
                    Command::Update(UpdateCommand::Install { http, .. })
                    | Command::Apps(AppsCommand::Install { http, .. })
                    | Command::Bundle(BundleCommand::Inspect { http, .. }) => http,
                    _ => panic!("expected bundle command"),
                };
                let actual = (
                    http.http_stall_timeout.get(),
                    http.http_max_range_size.get(),
                    http.http_concurrency.get(),
                    http.disable_range_queries,
                    http.http_retry_timeout,
                    http.http_max_retries,
                    http.http_retry_initial_backoff,
                    http.http_retry_max_backoff,
                );
                assert_eq!(actual, expected);
            }
            for flag in [
                "--http-stall-timeout",
                "--http-max-range-size",
                "--http-concurrency",
            ] {
                assert!(Args::try_parse_from(arguments.into_iter().chain([flag, "0"])).is_err());
            }
            assert!(
                Args::try_parse_from(
                    arguments
                        .into_iter()
                        .chain(["--http-max-range-size", "18446744073709551615B"])
                )
                .is_err()
            );
        }
    }
}
