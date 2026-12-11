//! Execution of operations, locally or through the daemon, with progress output.

use std::io::Write;
use std::io::{self};
use std::sync::Mutex;

use rugix_cli::StatusSegment;
use rugix_cli::widgets::ProgressBar;
use rugix_cli::widgets::ProgressSpinner;
use rugix_cli::widgets::Widget;
use tracing::warn;

use crate::daemon::DaemonOperation;
use crate::daemon::client::DaemonClient;
use crate::error::CtrlResult;
use crate::operations::EventSink;
use crate::operations::NoEvent;
use crate::operations::Operation;
use crate::operations::apps::AppLifecycleEvent;
use crate::operations::install::BundleInstallEvent;
use crate::operations::install::ProgressCursors;
use crate::operations::local::LocalExecutor;
use crate::schema::events::AppActivationResultEvent;
use crate::schema::events::CompatibilityCheckSkippedEvent;
use crate::schema::events::Event;
use crate::schema::events::UpdateProgressEvent;
use crate::schema::events::VersionCheckSkippedEvent;
use crate::trust::DeviceConfiguration;

pub(crate) fn execute_operation<O>(operation: O, input: O::Input) -> CtrlResult<O::Output>
where
    O: Operation + DaemonOperation,
    O::Input: Send + 'static,
    CliOperationEventSink: EventSink<O::Event>,
{
    execute_operation_with(operation, input, &mut CliOperationEventSink::default())
}

/// Execute an operation, locally or through the daemon, with the given event sink.
pub(crate) fn execute_operation_with<O>(
    operation: O,
    input: O::Input,
    events: &mut dyn EventSink<O::Event>,
) -> CtrlResult<O::Output>
where
    O: Operation + DaemonOperation,
    O::Input: Send + 'static,
{
    if crate::daemon::is_privileged() {
        let device = DeviceConfiguration::load()?;
        LocalExecutor::new(&device).execute(operation, input, events)
    } else {
        DaemonClient::new(crate::daemon::load_daemon_settings()?).execute(operation, input, events)
    }
}

struct UpdateState {
    bytes_read: u64,
    bytes_total: u64,
}

struct UpdateStatus {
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
pub(crate) struct CliOperationEventSink {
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
                if rugix_cli::stdout_is_terminal()
                    || !self.progress_cursors.should_emit_json(*progress)
                {
                    return;
                }
                self.progress_cursors.mark_json_emitted(*progress);
            }
            BundleInstallEvent::CompatibilityCheckSkipped { .. }
            | BundleInstallEvent::VersionCheckSkipped { .. } => {
                if rugix_cli::stdout_is_terminal() {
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
                if rugix_cli::stdout_is_terminal() {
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
            AppLifecycleEvent::VersionCheckSkipped => {
                warn!(scope = "app", "skipping version check");
                self.emit(BundleInstallEvent::VersionCheckSkipped {
                    scope: "app".to_owned(),
                    reason: "explicit --insecure-allow-downgrade option".to_owned(),
                });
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
        BundleInstallEvent::VersionCheckSkipped { scope, reason } => {
            Some(Event::VersionCheckSkipped(VersionCheckSkippedEvent {
                scope: scope.clone().into(),
                reason: reason.clone().into(),
            }))
        }
        BundleInstallEvent::CompatibilityCheckFailed { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::operations::install::BundleInstallEvent;

    use super::operation_event_as_cli_event;

    /// Compatibility skip events retain the scope and reason in CLI output.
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
