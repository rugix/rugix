//! Unix socket server for privileged operation execution.

use std::fs;
use std::io::Read;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use reportify::render::ColorMode;
use reportify::render::RenderOptions;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::config::DaemonSettings;
use super::policy::AdmissionPolicy;
use super::protocol::ErrorKind;
use super::protocol::Request;
use super::protocol::read_request;
use super::protocol::write_error;
use super::protocol::write_event;
use super::protocol::write_output;
use crate::config::config::Config;
use crate::config::daemon::DaemonInfo;
use crate::config::load_ctrl_config;
use crate::operations::EventSink;
use crate::operations::Executor;
use crate::operations::Operation;
use crate::operations::install::BundleInput;
use crate::operations::install::InstallSource;
use crate::operations::local::LocalExecutor;
use crate::system::SystemError;
use crate::system::SystemResult;

/// Connections handled at the same time. Further clients are turned away.
const MAX_CONNECTIONS: usize = 16;

/// Time a client has to send its complete request after connecting.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Time the daemon waits for a client to send more of a streamed bundle or to accept
/// more output.
///
/// Operations themselves have no deadline, as streamed bundle installations may take
/// arbitrarily long while they make progress.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Time the daemon waits for a rejected client to accept the rejection.
const REJECTION_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) fn serve(settings: DaemonSettings) -> SystemResult<()> {
    prepare_socket(&settings.socket_path)?;
    let listener = UnixListener::bind(&settings.socket_path)
        .whatever("unable to bind daemon socket")
        .field("socket", settings.socket_path.clone())?;
    fs::set_permissions(&settings.socket_path, fs::Permissions::from_mode(0o660))
        .whatever("unable to set daemon socket permissions")
        .field("socket", settings.socket_path.clone())?;
    let _socket_guard = SocketGuard::new(settings.socket_path.clone());
    let config = Arc::new(load_ctrl_config()?);
    let policy = AdmissionPolicy::new(&settings);
    let daemon_info = settings.info();
    info!(socket = %settings.socket_path.display(), "Rugix Ctrl daemon listening");

    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let (mut socket, _) = listener
            .accept()
            .whatever("unable to accept daemon connection")?;
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            warn!("rejecting daemon connection: too many active connections");
            if let Err(error) = socket.set_write_timeout(Some(REJECTION_TIMEOUT)) {
                warn!(error = ?error, "unable to bound busy daemon response");
                continue;
            }
            if let Err(error) = write_error(
                &mut socket,
                ErrorKind::Protocol,
                "daemon is busy, try again later".to_owned(),
            ) {
                warn!(error = ?error, "unable to report busy daemon");
            }
            continue;
        }
        let connection = ActiveConnection(active.clone());
        let config = config.clone();
        let policy = policy.clone();
        let daemon_info = daemon_info.clone();
        let max_control_frame_size = settings.max_control_frame_size;
        std::thread::spawn(move || {
            let _connection = connection;
            if let Err(error) = handle_connection(
                socket,
                &config,
                &policy,
                &daemon_info,
                max_control_frame_size,
            ) {
                warn!(error = ?error, "daemon connection failed");
            }
        });
    }
}

fn handle_connection(
    mut socket: UnixStream,
    config: &Config,
    policy: &AdmissionPolicy,
    daemon_info: &DaemonInfo,
    max_control_frame_size: usize,
) -> SystemResult<()> {
    socket
        .set_write_timeout(Some(IDLE_TIMEOUT))
        .whatever("unable to set daemon write timeout")?;
    let request = match read_request(
        &mut DeadlineReader::new(&socket, REQUEST_TIMEOUT),
        max_control_frame_size,
    ) {
        Ok(request) => request,
        Err(error) => {
            if let Err(write_error) =
                write_error(&mut socket, ErrorKind::Protocol, client_message(&error))
            {
                warn!(error = ?write_error, "unable to report daemon protocol error");
            }
            return Err(error);
        }
    };
    socket
        .set_read_timeout(Some(IDLE_TIMEOUT))
        .whatever("unable to set daemon read timeout")?;
    if let Err(error) = policy.authorize(&request) {
        write_error(&mut socket, ErrorKind::Operation, client_message(&error))?;
        return Ok(());
    }
    dispatch(request, socket, config, daemon_info)
}

fn dispatch(
    request: Request,
    mut socket: UnixStream,
    config: &Config,
    daemon_info: &DaemonInfo,
) -> SystemResult<()> {
    let executor = LocalExecutor::new(config);
    match request {
        Request::QueryInfo => write_output(&mut socket, daemon_info),
        Request::InstallBundle(operation) => {
            let input = match &operation.source {
                InstallSource::Stream => BundleInput::Stream(Box::new(
                    socket
                        .try_clone()
                        .whatever("unable to prepare daemon bundle input")?,
                )),
                InstallSource::Http { .. } => BundleInput::None,
            };
            execute_operation(&executor, operation, input, &mut socket)
        }
        Request::QuerySystem(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::CheckComponents(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::ListApps(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::QueryApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::QueryAppConfiguration(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::QueryAppConfigurationSchema(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::QueryAppLogs(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::SetAppConfiguration(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::FactoryReset(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::CommitSystem(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::RebootSystem(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::ActivateApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::DeactivateApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
        Request::StartApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::StopApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::RollbackApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::RemoveApp(operation) => execute_operation(&executor, operation, (), &mut socket),
        Request::GarbageCollectApps(operation) => {
            execute_operation(&executor, operation, (), &mut socket)
        }
    }
}

fn execute_operation<O: Operation>(
    executor: &LocalExecutor<'_>,
    operation: O,
    input: O::Input,
    socket: &mut UnixStream,
) -> SystemResult<()> {
    let mut events = SocketEventSink::new(socket);
    let result = executor.execute(operation, input, &mut events);
    events.finish()?;
    match result {
        Ok(output) => write_output(socket, &output),
        Err(error) => {
            error!(error = ?error, "daemon operation failed");
            write_error(socket, ErrorKind::Operation, client_message(&error))
        }
    }
}

/// Render an error for a client.
///
/// Clients may be less privileged than the daemon, so the rendering leaves out source
/// locations and backtraces.
fn client_message(error: &Report<SystemError>) -> String {
    error.render(
        RenderOptions::new()
            .ascii()
            .compact()
            .color(ColorMode::Never),
    )
}

/// Reader of a socket that fails once a deadline has passed.
///
/// A socket's read timeout bounds each read. This reader bounds all reads together, so
/// a client cannot hold a connection by sending a byte now and then.
struct DeadlineReader<'socket> {
    socket: &'socket UnixStream,
    deadline: Instant,
}

impl<'socket> DeadlineReader<'socket> {
    fn new(socket: &'socket UnixStream, timeout: Duration) -> Self {
        Self {
            socket,
            deadline: Instant::now() + timeout,
        }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timed_out = || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "client did not send its request in time",
            )
        };
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        self.socket.set_read_timeout(Some(remaining))?;
        match (&mut &*self.socket).read(buf) {
            // Reads that exceed the socket's timeout fail with `WouldBlock` on Unix.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Err(timed_out())
            }
            result => result,
        }
    }
}

fn prepare_socket(socket_path: &Path) -> SystemResult<()> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| reportify::whatever!("daemon socket path has no parent directory"))?;
    fs::create_dir_all(parent)
        .whatever("unable to create daemon socket directory")
        .field("path", parent.to_owned())?;
    let metadata = match fs::symlink_metadata(socket_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .whatever("unable to inspect daemon socket path")
                .field("socket", socket_path.to_owned());
        }
    };
    if !metadata.file_type().is_socket() {
        bail!(
            "refusing to replace non-socket daemon path {}",
            socket_path.display()
        );
    }
    match UnixStream::connect(socket_path) {
        Ok(_) => bail!("daemon socket {} is already in use", socket_path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            fs::remove_file(socket_path)
                .whatever("unable to remove stale daemon socket")
                .field("socket", socket_path.to_owned())
        }
        Err(error) => Err(error)
            .whatever("unable to check existing daemon socket")
            .field("socket", socket_path.to_owned()),
    }
}

struct SocketEventSink<'a> {
    socket: &'a mut UnixStream,
    error: Option<Report<SystemError>>,
}

impl<'a> SocketEventSink<'a> {
    fn new(socket: &'a mut UnixStream) -> Self {
        Self {
            socket,
            error: None,
        }
    }

    fn finish(self) -> SystemResult<()> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl<E: serde::Serialize> EventSink<E> for SocketEventSink<'_> {
    fn emit(&mut self, event: E) {
        if self.error.is_none() {
            self.error = write_event(self.socket, &event).err();
        }
    }
}

struct SocketGuard {
    path: std::path::PathBuf,
}

impl SocketGuard {
    fn new(path: std::path::PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            warn!(path = %self.path.display(), %error, "unable to remove daemon socket");
        }
    }
}

/// Counts a connection as active until dropped.
struct ActiveConnection(Arc<AtomicUsize>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::Duration;
    use std::time::Instant;

    use indexmap::IndexMap;

    use super::DeadlineReader;
    use super::client_message;
    use super::handle_connection;
    use crate::config::config::Config;
    use crate::config::output::AppListEntryOutput;
    use crate::daemon::config::DaemonFeatureSettings;
    use crate::daemon::config::DaemonSettings;
    use crate::daemon::policy::AdmissionPolicy;
    use crate::daemon::protocol::Request;
    use crate::daemon::protocol::Response;
    use crate::daemon::protocol::decode_response;
    use crate::daemon::protocol::read_response;
    use crate::daemon::protocol::write_request;
    use crate::operations::apps::ListApps;

    #[test]
    fn typed_query_round_trips_through_daemon_dispatch_and_local_execution() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let settings = DaemonSettings {
            socket_path: PathBuf::from("/tmp/rugix-test.sock"),
            max_control_frame_size: 1024 * 1024,
            dangerously_insecure: false,
            features: DaemonFeatureSettings::default(),
        };
        let policy = AdmissionPolicy::new(&settings);
        let config = Config::default();

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                handle_connection(
                    server,
                    &config,
                    &policy,
                    &settings.info(),
                    settings.max_control_frame_size,
                )
                .unwrap();
            });
            write_request(&mut client, Request::ListApps(ListApps)).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let Response::Output(payload) =
                read_response(&mut client, settings.max_control_frame_size).unwrap()
            else {
                panic!("expected daemon output");
            };
            let _: IndexMap<String, AppListEntryOutput> =
                decode_response(&payload, "unable to decode app list").unwrap();
            server.join().unwrap();
        });
    }

    #[test]
    fn requests_trickled_byte_by_byte_hit_the_deadline() {
        let (mut client, server) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                // Stops once the reader gives up and closes its end.
                while client.write_all(&[0]).is_ok() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let start = Instant::now();
            let mut reader = DeadlineReader::new(&server, Duration::from_millis(200));
            let error = reader.read_exact(&mut [0; 1024]).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            assert!(start.elapsed() < Duration::from_secs(5));
            drop(server);
        });
    }

    #[test]
    fn client_messages_leave_out_source_locations() {
        let error = reportify::Report::<crate::system::SystemError>::whatever("operation failed");
        let message = client_message(&error);
        assert!(message.contains("operation failed"));
        assert!(!message.contains(file!()), "{message}");
    }
}
