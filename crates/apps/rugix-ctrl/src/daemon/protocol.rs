//! Private wire protocol for typed Rugix Ctrl operations.

use std::io;
use std::io::Read;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use reportify::ResultExt;
use reportify::bail;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bundle::source::BundleInput;
use crate::error::CtrlResult;
use crate::operations::Operation;
use crate::operations::apps::ActivateApp;
use crate::operations::apps::DeactivateApp;
use crate::operations::apps::GarbageCollectApps;
use crate::operations::apps::ListApps;
use crate::operations::apps::QueryApp;
use crate::operations::apps::QueryAppConfiguration;
use crate::operations::apps::QueryAppConfigurationSchema;
use crate::operations::apps::QueryAppLogs;
use crate::operations::apps::RemoveApp;
use crate::operations::apps::RollbackApp;
use crate::operations::apps::SetAppConfiguration;
use crate::operations::apps::StartApp;
use crate::operations::apps::StopApp;
use crate::operations::install::InstallBundle;
use crate::operations::state::FactoryReset;
use crate::operations::system::CheckComponents;
use crate::operations::system::CommitSystem;
use crate::operations::system::QuerySystem;
use crate::operations::system::RebootSystem;

const MAGIC: [u8; 4] = *b"RGXD";
/// Version of the protocol, which changes with any incompatible change.
///
/// Version 2 delivers app log records as events. Version 3 removes the option to install
/// payloads without a block index. Version 4 adds the option to allow downgrades and the
/// event that reports it.
const VERSION: u16 = 4;

/// An operation supported by the private daemon protocol.
pub(crate) trait DaemonOperation: Operation {
    /// Convert the operation into its tagged wire representation.
    fn into_request(self) -> Request;

    /// Send the operation input after the serialized request.
    fn send_input(input: Self::Input, socket: &mut UnixStream) -> io::Result<()>;
}

/// Operations understood by this daemon protocol version.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "operation", content = "parameters", rename_all = "kebab-case")]
#[expect(
    clippy::large_enum_variant,
    reason = "a connection carries a single request, so its size does not matter"
)]
pub(crate) enum Request {
    QueryInfo,
    InstallBundle(InstallBundle),
    QuerySystem(QuerySystem),
    CheckComponents(CheckComponents),
    ListApps(ListApps),
    QueryApp(QueryApp),
    QueryAppConfiguration(QueryAppConfiguration),
    QueryAppConfigurationSchema(QueryAppConfigurationSchema),
    QueryAppLogs(QueryAppLogs),
    SetAppConfiguration(SetAppConfiguration),
    FactoryReset(FactoryReset),
    CommitSystem(CommitSystem),
    RebootSystem(RebootSystem),
    ActivateApp(ActivateApp),
    DeactivateApp(DeactivateApp),
    StartApp(StartApp),
    StopApp(StopApp),
    RollbackApp(RollbackApp),
    RemoveApp(RemoveApp),
    GarbageCollectApps(GarbageCollectApps),
}

impl Request {
    /// Name of the operation, as encoded on the wire.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Request::QueryInfo => "query-info",
            Request::InstallBundle(_) => "install-bundle",
            Request::QuerySystem(_) => "query-system",
            Request::CheckComponents(_) => "check-components",
            Request::ListApps(_) => "list-apps",
            Request::QueryApp(_) => "query-app",
            Request::QueryAppConfiguration(_) => "query-app-configuration",
            Request::QueryAppConfigurationSchema(_) => "query-app-configuration-schema",
            Request::QueryAppLogs(_) => "query-app-logs",
            Request::SetAppConfiguration(_) => "set-app-configuration",
            Request::FactoryReset(_) => "factory-reset",
            Request::CommitSystem(_) => "commit-system",
            Request::RebootSystem(_) => "reboot-system",
            Request::ActivateApp(_) => "activate-app",
            Request::DeactivateApp(_) => "deactivate-app",
            Request::StartApp(_) => "start-app",
            Request::StopApp(_) => "stop-app",
            Request::RollbackApp(_) => "rollback-app",
            Request::RemoveApp(_) => "remove-app",
            Request::GarbageCollectApps(_) => "garbage-collect-apps",
        }
    }
}

pub(crate) enum Response {
    Event(Vec<u8>),
    Output(Vec<u8>),
    OperationError(String),
    ProtocolError(String),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ErrorKind {
    Operation,
    Protocol,
}

pub(crate) fn write_request(socket: &mut UnixStream, request: Request) -> CtrlResult<()> {
    let payload = serde_json::to_vec(&request).whatever("unable to encode daemon request")?;
    let payload_len =
        u32::try_from(payload.len()).whatever("daemon request exceeds the protocol size limit")?;
    socket
        .write_all(&MAGIC)
        .whatever("unable to write daemon protocol magic")?;
    socket
        .write_all(&VERSION.to_be_bytes())
        .whatever("unable to write daemon protocol version")?;
    socket
        .write_all(&payload_len.to_be_bytes())
        .whatever("unable to write daemon request size")?;
    socket
        .write_all(&payload)
        .whatever("unable to write daemon request")
}

pub(crate) fn read_request(
    socket: &mut impl Read,
    max_control_frame_size: usize,
) -> CtrlResult<Request> {
    let mut magic = [0; 4];
    socket
        .read_exact(&mut magic)
        .whatever("unable to read daemon protocol magic")?;
    if magic != MAGIC {
        bail!("invalid daemon protocol magic");
    }
    let mut version = [0; 2];
    socket
        .read_exact(&mut version)
        .whatever("unable to read daemon protocol version")?;
    let version = u16::from_be_bytes(version);
    if version != VERSION {
        bail!("unsupported daemon protocol version {version}");
    }
    let payload = read_sized_payload(socket, max_control_frame_size, "request")?;
    serde_json::from_slice(&payload).whatever("unable to decode daemon request")
}

/// Write an event, which must fit a frame of at most `max_frame_size` bytes.
pub(crate) fn write_event<E: Serialize>(
    socket: &mut UnixStream,
    max_frame_size: usize,
    event: &E,
) -> CtrlResult<()> {
    let payload = to_json_bounded(event, max_frame_size, "daemon event")?;
    write_frame(socket, FrameKind::Event, &payload)
}

/// Size of the frames that an output larger than one frame spans.
const OUTPUT_PART_SIZE: usize = 1024 * 1024;

/// Maximum size of an output that spans several frames.
const MAX_OUTPUT_SIZE: usize = 256 * 1024 * 1024;

/// Write the output of an operation, in parts of at most [`OUTPUT_PART_SIZE`] and
/// `max_frame_size` bytes, so that no frame exceeds a client's frame size limit.
///
/// Fails before writing anything if the output exceeds [`MAX_OUTPUT_SIZE`].
pub(crate) fn write_output<O: Serialize>(
    socket: &mut UnixStream,
    max_frame_size: usize,
    output: &O,
) -> CtrlResult<()> {
    let payload = to_json_bounded(output, MAX_OUTPUT_SIZE, "daemon output")?;
    let part_size = OUTPUT_PART_SIZE.min(max_frame_size).max(1);
    let mut parts = payload.chunks(part_size).peekable();
    while let Some(part) = parts.next() {
        let kind = if parts.peek().is_some() {
            FrameKind::OutputPart
        } else {
            FrameKind::Output
        };
        write_frame(socket, kind, part)?;
    }
    Ok(())
}

/// Write an error, cutting its message to fit a frame of at most `max_frame_size` bytes.
pub(crate) fn write_error(
    socket: &mut UnixStream,
    max_frame_size: usize,
    kind: ErrorKind,
    mut message: String,
) -> CtrlResult<()> {
    let kind = match kind {
        ErrorKind::Operation => FrameKind::OperationError,
        ErrorKind::Protocol => FrameKind::ProtocolError,
    };
    loop {
        let payload = serde_json::to_vec(&WireError {
            message: message.clone(),
        })
        .whatever("unable to encode daemon error")?;
        if payload.len() <= max_frame_size || message.is_empty() {
            return write_frame(socket, kind, &payload);
        }
        // Removing as many bytes as the payload exceeds the limit removes at least as
        // many encoded bytes.
        let mut end = message.len().saturating_sub(payload.len() - max_frame_size);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
}

pub(crate) fn read_response(
    socket: &mut UnixStream,
    max_control_frame_size: usize,
) -> CtrlResult<Response> {
    let mut output = Vec::new();
    loop {
        let mut kind = [0];
        socket
            .read_exact(&mut kind)
            .whatever("unable to read daemon response kind")?;
        let kind = FrameKind::try_from(kind[0])?;
        let payload = read_sized_payload(socket, max_control_frame_size, "response")?;
        match kind {
            FrameKind::OutputPart | FrameKind::Output => {
                if output.len() + payload.len() > MAX_OUTPUT_SIZE {
                    bail!("daemon output exceeds {MAX_OUTPUT_SIZE} bytes");
                }
                output.extend_from_slice(&payload);
                if matches!(kind, FrameKind::Output) {
                    return Ok(Response::Output(output));
                }
            }
            _ if !output.is_empty() => {
                bail!("daemon interrupted an output that spans several frames")
            }
            kind => return decode_frame(kind, payload),
        }
    }
}

/// Decode a response frame other than an output.
fn decode_frame(kind: FrameKind, payload: Vec<u8>) -> CtrlResult<Response> {
    match kind {
        FrameKind::Event => Ok(Response::Event(payload)),
        FrameKind::Output | FrameKind::OutputPart => unreachable!("outputs are read by the caller"),
        FrameKind::OperationError | FrameKind::ProtocolError => {
            let error: WireError =
                serde_json::from_slice(&payload).whatever("unable to decode daemon error")?;
            Ok(match kind {
                FrameKind::OperationError => Response::OperationError(error.message),
                FrameKind::ProtocolError => Response::ProtocolError(error.message),
                _ => unreachable!(),
            })
        }
    }
}

pub(crate) fn decode_response<T: DeserializeOwned>(
    payload: &[u8],
    description: &str,
) -> CtrlResult<T> {
    serde_json::from_slice(payload).whatever(description.to_owned())
}

/// Encode `value` as JSON, failing once it exceeds `limit` bytes rather than allocating
/// more.
fn to_json_bounded<T: Serialize>(
    value: &T,
    limit: usize,
    description: &str,
) -> CtrlResult<Vec<u8>> {
    struct Bounded {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for Bounded {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.bytes.len() + data.len() > self.limit {
                return Err(io::Error::other("size limit exceeded"));
            }
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Bounded {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut writer, value)
        .whatever_with(|_| format!("{description} exceeds {limit} bytes or cannot be encoded"))?;
    Ok(writer.bytes)
}

fn write_frame(socket: &mut UnixStream, kind: FrameKind, payload: &[u8]) -> CtrlResult<()> {
    let payload_len =
        u32::try_from(payload.len()).whatever("daemon response exceeds the protocol size limit")?;
    socket
        .write_all(&[kind as u8])
        .whatever("unable to write daemon response kind")?;
    socket
        .write_all(&payload_len.to_be_bytes())
        .whatever("unable to write daemon response size")?;
    socket
        .write_all(payload)
        .whatever("unable to write daemon response")
}

fn read_sized_payload(
    socket: &mut impl Read,
    max_control_frame_size: usize,
    frame_description: &str,
) -> CtrlResult<Vec<u8>> {
    let mut payload_len = [0; 4];
    socket
        .read_exact(&mut payload_len)
        .whatever(format!("unable to read daemon {frame_description} size"))?;
    let payload_len = u32::from_be_bytes(payload_len) as usize;
    if payload_len > max_control_frame_size {
        bail!(
            "daemon {frame_description} exceeds the configured control frame size ({payload_len} > {max_control_frame_size})"
        );
    }
    let mut payload = vec![0; payload_len];
    socket
        .read_exact(&mut payload)
        .whatever(format!("unable to read daemon {frame_description}"))?;
    Ok(payload)
}

#[derive(Debug, Serialize, Deserialize)]
struct WireError {
    message: String,
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
enum FrameKind {
    Event = 1,
    Output = 2,
    OperationError = 3,
    ProtocolError = 4,
    /// A part of the output, which the following frames continue up to an `Output`.
    OutputPart = 5,
}

impl TryFrom<u8> for FrameKind {
    type Error = reportify::Report<crate::error::CtrlError>;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Event),
            2 => Ok(Self::Output),
            3 => Ok(Self::OperationError),
            4 => Ok(Self::ProtocolError),
            5 => Ok(Self::OutputPart),
            _ => bail!("unknown daemon response kind {value}"),
        }
    }
}

fn send_no_input(_input: (), _socket: &mut UnixStream) -> io::Result<()> {
    Ok(())
}

macro_rules! impl_no_input_daemon_operation {
    ($operation:ty, $variant:ident) => {
        impl DaemonOperation for $operation {
            fn into_request(self) -> Request {
                Request::$variant(self)
            }

            fn send_input(input: Self::Input, socket: &mut UnixStream) -> io::Result<()> {
                send_no_input(input, socket)
            }
        }
    };
}

impl DaemonOperation for InstallBundle {
    fn into_request(self) -> Request {
        Request::InstallBundle(self)
    }

    fn send_input(input: Self::Input, socket: &mut UnixStream) -> io::Result<()> {
        match input {
            BundleInput::None => Ok(()),
            BundleInput::Stream(mut input) => io::copy(&mut input, socket).map(|_| ()),
            BundleInput::Seekable(mut input) => io::copy(&mut input, socket).map(|_| ()),
        }
    }
}

impl_no_input_daemon_operation!(QuerySystem, QuerySystem);
impl_no_input_daemon_operation!(CheckComponents, CheckComponents);
impl_no_input_daemon_operation!(ListApps, ListApps);
impl_no_input_daemon_operation!(QueryApp, QueryApp);
impl_no_input_daemon_operation!(QueryAppConfiguration, QueryAppConfiguration);
impl_no_input_daemon_operation!(QueryAppConfigurationSchema, QueryAppConfigurationSchema);
impl_no_input_daemon_operation!(QueryAppLogs, QueryAppLogs);
impl_no_input_daemon_operation!(SetAppConfiguration, SetAppConfiguration);
impl_no_input_daemon_operation!(FactoryReset, FactoryReset);
impl_no_input_daemon_operation!(CommitSystem, CommitSystem);
impl_no_input_daemon_operation!(RebootSystem, RebootSystem);
impl_no_input_daemon_operation!(ActivateApp, ActivateApp);
impl_no_input_daemon_operation!(DeactivateApp, DeactivateApp);
impl_no_input_daemon_operation!(StartApp, StartApp);
impl_no_input_daemon_operation!(StopApp, StopApp);
impl_no_input_daemon_operation!(RollbackApp, RollbackApp);
impl_no_input_daemon_operation!(RemoveApp, RemoveApp);
impl_no_input_daemon_operation!(GarbageCollectApps, GarbageCollectApps);

pub(crate) fn finish_input(socket: &UnixStream) -> io::Result<()> {
    socket.shutdown(Shutdown::Write)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::num::NonZeroUsize;
    use std::os::unix::net::UnixStream;

    use crate::apps::logs::LogQuery;
    use crate::bundle::source::InstallSource;
    use crate::operations::apps::ActivateApp;
    use crate::operations::apps::DeactivateApp;
    use crate::operations::apps::GarbageCollectApps;
    use crate::operations::apps::ListApps;
    use crate::operations::apps::QueryApp;
    use crate::operations::apps::QueryAppConfiguration;
    use crate::operations::apps::QueryAppConfigurationSchema;
    use crate::operations::apps::QueryAppLogs;
    use crate::operations::apps::RemoveApp;
    use crate::operations::apps::RollbackApp;
    use crate::operations::apps::SetAppConfiguration;
    use crate::operations::apps::StartApp;
    use crate::operations::apps::StopApp;
    use crate::operations::install::BundleInstallOptions;
    use crate::operations::install::InstallBundle;
    use crate::operations::install::InstallTarget;
    use crate::operations::install::SystemRebootMode;
    use crate::operations::state::FactoryReset;
    use crate::operations::system::CheckComponents;
    use crate::operations::system::CommitSystem;
    use crate::operations::system::RebootSystem;

    use super::Request;
    use super::VERSION;
    use super::read_request;
    use super::write_request;
    use crate::operations::apps::AppLifecycleEvent;
    use crate::operations::install::BundleInstallEvent;
    use crate::operations::system::QuerySystem;

    #[test]
    fn request_reader_rejects_payloads_before_allocating_beyond_the_limit() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(b"RGXD").unwrap();
        client.write_all(&VERSION.to_be_bytes()).unwrap();
        client.write_all(&4096u32.to_be_bytes()).unwrap();

        let error = read_request(&mut server, 1024).unwrap_err();

        assert!(format!("{error:?}").contains("4096 > 1024"));
    }

    /// Verifies that errors fit the frame size limit, cutting their message.
    #[test]
    fn errors_fit_the_frame_size_limit() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        super::write_error(
            &mut server,
            64,
            super::ErrorKind::Operation,
            "é".repeat(100),
        )
        .unwrap();
        let super::Response::OperationError(message) =
            super::read_response(&mut client, 64).unwrap()
        else {
            panic!("expected an operation error");
        };
        assert!(!message.is_empty() && message.chars().all(|c| c == 'é'));
    }

    /// Verifies that an output larger than a frame spans several frames.
    #[test]
    fn large_outputs_span_several_frames() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let output = "x".repeat(3 * super::OUTPUT_PART_SIZE);
        let writer = {
            let output = output.clone();
            std::thread::spawn(move || {
                super::write_output(&mut server, 2 * super::OUTPUT_PART_SIZE, &output).unwrap()
            })
        };
        let super::Response::Output(payload) =
            super::read_response(&mut client, 2 * super::OUTPUT_PART_SIZE).unwrap()
        else {
            panic!("expected an output");
        };
        writer.join().unwrap();
        assert_eq!(serde_json::from_slice::<String>(&payload).unwrap(), output);
    }

    #[test]
    fn typed_requests_round_trip_through_the_protocol_header() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_request(&mut client, Request::QuerySystem(QuerySystem)).unwrap();

        assert!(matches!(
            read_request(&mut server, 1024).unwrap(),
            Request::QuerySystem(QuerySystem)
        ));
    }

    /// One request of each kind, with every optional field set where possible.
    fn sample_requests() -> Vec<Request> {
        let configuration = crate::apps::configuration::parse(r#"{"port": 8080}"#).unwrap();
        let name = || "example".to_owned();
        vec![
            Request::QueryInfo,
            Request::InstallBundle(InstallBundle {
                source: InstallSource::Http {
                    url: "https://example.com/bundle.rugixb".to_owned(),
                    disable_range_queries: true,
                    retry: Default::default(),
                    fetch: Default::default(),
                },
                target: InstallTarget::System {
                    reboot: Some(SystemRebootMode::Deferred),
                    keep_overlay: true,
                    boot_group: Some("b".to_owned()),
                },
                options: BundleInstallOptions {
                    bundle_hash: Some(
                        "sha256_dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
                            .parse()
                            .unwrap(),
                    ),
                    root_cert: Some(b"certificate".to_vec()),
                    allow_downgrade: true,
                    app_configuration: Some(configuration.clone()),
                    ..Default::default()
                },
            }),
            Request::InstallBundle(InstallBundle {
                source: InstallSource::Stream,
                target: InstallTarget::Apps,
                options: Default::default(),
            }),
            Request::QuerySystem(crate::operations::system::QuerySystem),
            Request::CheckComponents(CheckComponents),
            Request::ListApps(ListApps),
            Request::QueryApp(QueryApp { name: name() }),
            Request::QueryAppConfiguration(QueryAppConfiguration { name: name() }),
            Request::QueryAppConfigurationSchema(QueryAppConfigurationSchema { name: name() }),
            Request::QueryAppLogs(QueryAppLogs {
                name: name(),
                query: LogQuery {
                    lines: NonZeroUsize::new(10).unwrap(),
                    since: Some("2026-01-01T00:00:00Z".parse().unwrap()),
                    until: None,
                },
            }),
            Request::SetAppConfiguration(SetAppConfiguration {
                name: name(),
                configuration: configuration.clone(),
            }),
            Request::FactoryReset(FactoryReset {
                backup: true,
                backup_name: Some("backup".to_owned()),
            }),
            Request::CommitSystem(CommitSystem),
            Request::RebootSystem(RebootSystem { spare: true }),
            Request::ActivateApp(ActivateApp {
                name: name(),
                generation: Some(3),
                configuration: Some(configuration),
                skip_compatibility_check: true,
                allow_downgrade: true,
            }),
            Request::DeactivateApp(DeactivateApp {
                name: name(),
                skip_compatibility_check: false,
            }),
            Request::StartApp(StartApp { name: name() }),
            Request::StopApp(StopApp { name: name() }),
            Request::RollbackApp(RollbackApp {
                name: name(),
                skip_compatibility_check: false,
                allow_downgrade: false,
            }),
            Request::RemoveApp(RemoveApp {
                name: name(),
                skip_compatibility_check: true,
            }),
            Request::GarbageCollectApps(GarbageCollectApps {
                name: None,
                keep: 2,
            }),
        ]
    }

    /// Verifies that requests encode exactly as recorded for this protocol version.
    ///
    /// The CLI and a daemon started before an update may run different Rugix Ctrl
    /// versions. A change to this fixture breaks them unless `VERSION` changes too. Run
    /// with `RUGIX_UPDATE_FIXTURES=1` to record a deliberate change.
    #[test]
    fn requests_match_the_recorded_wire_format() {
        let encoded = check_fixture("requests", &sample_requests());
        let decoded: Vec<Request> = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.len(), sample_requests().len());
    }

    /// Events have no schema of their own, unlike outputs, so a fixture pins them.
    #[test]
    fn events_match_the_recorded_wire_format() {
        let events = [
            serde_json::to_value(BundleInstallEvent::Started).unwrap(),
            serde_json::to_value(BundleInstallEvent::UpdateProgress {
                progress: 0.5,
                bytes_read: 512,
                bytes_total: 1024,
            })
            .unwrap(),
            serde_json::to_value(BundleInstallEvent::CompatibilityCheckSkipped {
                scope: "system".to_owned(),
                reason: "no components".to_owned(),
            })
            .unwrap(),
            serde_json::to_value(BundleInstallEvent::VersionCheckSkipped {
                scope: "app".to_owned(),
                reason: "explicit override".to_owned(),
            })
            .unwrap(),
            serde_json::to_value(AppLifecycleEvent::VersionCheckSkipped).unwrap(),
            serde_json::to_value(AppLifecycleEvent::ActivationCompleted {
                app: "example".to_owned(),
                generation: 3,
                outcome: "succeeded".to_owned(),
            })
            .unwrap(),
        ];
        check_fixture("events", &events);
    }

    /// Compare the JSON encoding of `value` with the recorded fixture `name`.
    ///
    /// Set `RUGIX_UPDATE_FIXTURES` to record the fixture instead.
    fn check_fixture<T: serde::Serialize>(name: &str, value: &T) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/daemon-{name}-v{VERSION}.json"));
        let encoded = serde_json::to_string_pretty(value).unwrap() + "\n";
        if std::env::var_os("RUGIX_UPDATE_FIXTURES").is_some() {
            std::fs::write(&path, &encoded).unwrap();
        }
        assert_eq!(encoded, std::fs::read_to_string(&path).unwrap());
        encoded
    }
}
