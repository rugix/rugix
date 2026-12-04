//! Definition of the command line interface (CLI).

use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::io::{self};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use clap::Parser;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_cli::StatusSegment;
use rugix_cli::widgets::ProgressBar;
use rugix_cli::widgets::ProgressSpinner;
use rugix_cli::widgets::Widget;
use tracing::warn;

use crate::config::events::AppActivationResultEvent;
use crate::config::events::CompatibilityCheckSkippedEvent;
use crate::config::events::Event;
use crate::config::events::UpdateProgressEvent;
use crate::config::load_ctrl_config;
use crate::config::output::AppLogRecord;
use crate::daemon::DaemonOperation;
use crate::daemon::client::DaemonClient;
use crate::error::SystemResult;
use crate::http_source::HttpFetchConfig;
use crate::http_source::RetryConfig;
use crate::operations::EventSink;
use crate::operations::NoEvent;
use crate::operations::Operation;
use crate::operations::apps::AppLifecycleEvent;
use crate::operations::install::BundleInput;
use crate::operations::install::BundleInstallEvent;
use crate::operations::install::InstallSource;
use crate::operations::install::ProgressCursors;
use crate::operations::install::SystemRebootMode;
use crate::operations::local::LocalExecutor;
use crate::system::System;
use crate::system::boot_groups::BootGroupIdx;
use crate::system::process::lock_update;
use crate::system::process::reboot;

mod apps;
mod args;
mod daemon;
mod state;
mod store;
mod system;
mod update;

pub(crate) use args::*;

pub fn main() -> SystemResult<()> {
    let _logging = si_observability::Initializer::new("RUGIX")
        .stderr_writer(rugix_cli::StderrWriter::new)
        .init();
    rugix_cli::CliBuilder::new().init();

    let args = Args::parse();
    match &args.command {
        Command::State(state_cmd) => state::run(state_cmd)?,
        Command::Update(update_cmd) => update::run(update_cmd)?,
        Command::Bundle(BundleCommand::Inspect { bundle, json, http }) => {
            let (source, input) = resolve_cli_bundle_source(bundle, http, "unable to open bundle")?;
            let output = crate::bundle::inspect(source, input)?;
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

/// Resolve file, stdin, or HTTP input using the shared CLI source controls.
fn resolve_cli_bundle_source(
    bundle: &str,
    http: &HttpOptions,
    file_error_context: &'static str,
) -> SystemResult<(InstallSource, BundleInput)> {
    if bundle.starts_with("http") {
        Ok((
            InstallSource::Http {
                url: bundle.to_owned(),
                disable_range_queries: http.disable_range_queries,
                retry: RetryConfig {
                    max_retries: http.http_max_retries,
                    initial_backoff: Duration::from_secs(http.http_retry_initial_backoff),
                    max_backoff: Duration::from_secs(http.http_retry_max_backoff),
                },
                fetch: HttpFetchConfig {
                    stall_timeout: Duration::from_secs(http.http_stall_timeout.get()),
                    max_range_size: http.http_max_range_size,
                    concurrency: http.http_concurrency,
                },
            },
            BundleInput::None,
        ))
    } else if bundle == "-" {
        Ok((
            InstallSource::Stream,
            BundleInput::Stream(Box::new(io::stdin())),
        ))
    } else {
        let input = File::open(bundle).whatever(file_error_context)?;
        Ok((
            InstallSource::Stream,
            BundleInput::Seekable(Box::new(input)),
        ))
    }
}

fn read_explicit_root_certificate(path: Option<&Path>) -> SystemResult<Option<Vec<u8>>> {
    path.map(|path| fs::read(path).whatever("unable to read root certificate"))
        .transpose()
}

/// Read and parse an application configuration document.
fn read_app_configuration(path: &Path) -> SystemResult<crate::config::apps::AppConfiguration> {
    let content = fs::read_to_string(path).whatever("unable to read app configuration file")?;
    crate::apps::configuration::parse(&content).whatever("unable to parse app configuration")
}

/// Print log records as text or as JSON objects, one per line.
///
/// A record spans several lines of text if its message does.
fn print_log_records(records: &[AppLogRecord], json: bool) -> io::Result<()> {
    if json {
        return records
            .iter()
            .try_for_each(|record| rugix_cli::json::print_json(record, true));
    }
    let mut stdout = io::stdout().lock();
    for record in records {
        crate::apps::logs::write_text(&mut stdout, record)?;
    }
    stdout.flush()
}

/// Resolve an optional generation argument, defaulting to the active generation.
fn resolve_cli_generation(
    manager: &crate::apps::manager::AppManager,
    app: &str,
    generation: Option<u64>,
) -> SystemResult<u64> {
    match generation {
        Some(generation) => Ok(generation),
        None => manager
            .current_generation(app)
            .whatever("unable to read app state")?
            .ok_or_else(|| whatever!("no active generation for app {app}")),
    }
}

pub(crate) fn load_cli_app_manager() -> SystemResult<crate::apps::manager::AppManager> {
    let config = crate::apps::config::load_apps_config().whatever("unable to load apps config")?;
    Ok(crate::apps::manager::AppManager::new(
        crate::apps::config::apps_dir(),
        crate::store::open(),
        config,
    ))
}

fn execute_operation<O>(operation: O, input: O::Input) -> SystemResult<O::Output>
where
    O: Operation + DaemonOperation,
    O::Input: Send,
    CliOperationEventSink: EventSink<O::Event>,
{
    let mut events = CliOperationEventSink::default();
    if crate::daemon::is_privileged() {
        let config = load_ctrl_config()?;
        LocalExecutor::new(&config).execute(operation, input, &mut events)
    } else {
        DaemonClient::new(crate::daemon::load_daemon_settings()?).execute(
            operation,
            input,
            &mut events,
        )
    }
}

fn system_reboot_mode(reboot: &UpdateRebootType) -> SystemRebootMode {
    match reboot {
        UpdateRebootType::Yes => SystemRebootMode::Yes,
        UpdateRebootType::No => SystemRebootMode::No,
        UpdateRebootType::Set => SystemRebootMode::Set,
        UpdateRebootType::Deferred => SystemRebootMode::Deferred,
    }
}

fn resolve_mark_good_group(
    groups: &crate::system::boot_groups::BootGroups,
    active: Option<BootGroupIdx>,
    requested: Option<&str>,
) -> SystemResult<BootGroupIdx> {
    if let Some(requested) = requested {
        return groups
            .find_by_name(requested)
            .map(|(index, _)| index)
            .ok_or_else(|| whatever!("unable to find boot group {requested}"));
    }
    active.ok_or_else(|| whatever!("unable to determine the active boot group"))
}

pub struct UpdateState {
    bytes_read: u64,
    bytes_total: u64,
}

pub struct UpdateStatus {
    state: Mutex<UpdateState>,
}

impl StatusSegment for UpdateStatus {
    fn draw(&self, ctx: &mut rugix_cli::DrawCtx) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.bytes_total > 0 {
            ProgressBar::new(state.bytes_read, state.bytes_total).draw(ctx);
        } else {
            ProgressSpinner::new().draw(ctx);
        }
    }
}

#[derive(Default)]
struct CliOperationEventSink {
    update_status: Option<rugix_cli::StatusSegmentRef<UpdateStatus>>,
    progress_cursors: ProgressCursors,
}

impl CliOperationEventSink {
    fn ensure_update_status(&mut self) -> &rugix_cli::StatusSegmentRef<UpdateStatus> {
        self.update_status.get_or_insert_with(|| {
            rugix_cli::add_status(UpdateStatus {
                state: Mutex::new(UpdateState {
                    bytes_read: 0,
                    bytes_total: 0,
                }),
            })
        })
    }
}

impl EventSink<NoEvent> for CliOperationEventSink {
    fn emit(&mut self, event: NoEvent) {
        match event {}
    }
}

impl EventSink<BundleInstallEvent> for CliOperationEventSink {
    fn emit(&mut self, event: BundleInstallEvent) {
        match &event {
            BundleInstallEvent::Started => {
                self.ensure_update_status();
            }
            BundleInstallEvent::UpdateProgress {
                progress,
                bytes_read,
                bytes_total,
            } => {
                {
                    let update_status = self.ensure_update_status();
                    let mut update_state = update_status
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    update_state.bytes_read = *bytes_read;
                    update_state.bytes_total = *bytes_total;
                }
                if !rugix_cli::stdout_is_piped()
                    || !self.progress_cursors.should_emit_json(*progress)
                {
                    return;
                }
                self.progress_cursors.mark_json_emitted(*progress);
            }
            BundleInstallEvent::CompatibilityCheckSkipped { .. } => {
                if !rugix_cli::stdout_is_piped() {
                    return;
                }
            }
            BundleInstallEvent::CompatibilityCheckFailed { report } => {
                if let Err(error) = rugix_cli::json::print_json(report, false) {
                    warn!(%error, "unable to write component compatibility report");
                }
                return;
            }
        }

        let Some(event) = operation_event_as_cli_event(&event) else {
            return;
        };
        let result = serde_json::to_vec(&event)
            .map_err(io::Error::other)
            .and_then(|mut bytes| {
                bytes.push(b'\n');
                std::io::stdout().write_all(&bytes)
            });
        if let Err(error) = result {
            warn!(%error, "unable to emit operation event");
        }
    }
}

impl EventSink<AppLifecycleEvent> for CliOperationEventSink {
    fn emit(&mut self, event: AppLifecycleEvent) {
        match event {
            AppLifecycleEvent::ActivationCompleted {
                app,
                generation,
                outcome,
            } => {
                if !rugix_cli::stdout_is_piped() {
                    return;
                }
                let event = Event::AppActivationResult(AppActivationResultEvent {
                    app: app.into(),
                    generation,
                    outcome: outcome.into(),
                });
                let result = serde_json::to_vec(&event)
                    .map_err(io::Error::other)
                    .and_then(|mut bytes| {
                        bytes.push(b'\n');
                        std::io::stdout().write_all(&bytes)
                    });
                if let Err(error) = result {
                    warn!(%error, "unable to emit app activation JSON event");
                }
            }
            AppLifecycleEvent::CompatibilityCheckFailed { report } => {
                if let Err(error) = rugix_cli::json::print_json(&report, false) {
                    warn!(%error, "unable to write component compatibility report");
                }
            }
        }
    }
}

fn operation_event_as_cli_event(event: &BundleInstallEvent) -> Option<Event> {
    match event {
        BundleInstallEvent::Started => None,
        BundleInstallEvent::UpdateProgress { progress, .. } => {
            Some(Event::UpdateProgress(UpdateProgressEvent {
                progress: *progress,
            }))
        }
        BundleInstallEvent::CompatibilityCheckSkipped { scope, reason } => Some(
            Event::CompatibilityCheckSkipped(CompatibilityCheckSkippedEvent {
                scope: scope.clone().into(),
                reason: reason.clone().into(),
            }),
        ),
        BundleInstallEvent::CompatibilityCheckFailed { .. } => None,
    }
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

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::config::system::BootGroupConfig;
    use crate::config::system::FileSlotConfig;
    use crate::config::system::SlotConfig;
    use crate::operations::install::BundleInstallEvent;
    use crate::system::boot_groups::BootGroups;
    use crate::system::slots::SystemSlots;

    use super::AppsCommand;
    use super::Args;
    use super::BundleCommand;
    use super::Command;
    use super::UpdateCommand;
    use super::operation_event_as_cli_event;
    use super::resolve_mark_good_group;

    fn file_slots(names: &[&str]) -> SystemSlots {
        let config = names
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    SlotConfig::File(FileSlotConfig {
                        path: format!("/tmp/{name}").into(),
                        immutable: Some(true),
                    }),
                )
            })
            .map(|(key, value)| (sidex::types::Str::from(key), value))
            .collect::<sidex::types::Map<_, _>>();
        SystemSlots::from_config(None, Some(&config)).unwrap()
    }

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
                (Vec::new(), (60, 1024 * 1024, 4, false, 5, 1, 30)),
                (
                    vec![
                        "--http-stall-timeout",
                        "120",
                        "--http-max-range-size",
                        "256KiB",
                        "--http-concurrency",
                        "2",
                        "--disable-range-queries",
                        "--http-max-retries",
                        "3",
                        "--http-retry-initial-backoff",
                        "2",
                        "--http-retry-max-backoff",
                        "10",
                    ],
                    (120, 256 * 1024, 2, true, 3, 2, 10),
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

    #[test]
    fn mark_good_without_a_known_active_group_returns_a_command_error() {
        let slots = file_slots(&["system"]);
        let groups_config = [(
            "a".to_owned(),
            BootGroupConfig {
                slots: sidex::types::Map::new(),
            },
        )]
        .into_iter()
        .map(|(key, value)| (sidex::types::Str::from(key), value))
        .collect::<sidex::types::Map<_, _>>();
        let groups = BootGroups::from_config(&slots, Some(&groups_config)).unwrap();

        let error = resolve_mark_good_group(&groups, None, None).unwrap_err();
        assert!(format!("{error:?}").contains("unable to determine the active boot group"));
        assert!(resolve_mark_good_group(&groups, None, Some("missing")).is_err());
    }

    #[test]
    fn compatibility_skip_events_preserve_scope_and_reason() {
        let event = operation_event_as_cli_event(&BundleInstallEvent::CompatibilityCheckSkipped {
            scope: "system".to_owned(),
            reason: "explicit bypass".to_owned(),
        })
        .unwrap();
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["event"], "CompatibilityCheckSkipped");
        assert_eq!(json["scope"], "system");
        assert_eq!(json["reason"], "explicit bypass");
    }
}
