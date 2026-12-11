//! Unix socket server for privileged operation execution.

use std::fs;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use nix::poll::PollFd;
use nix::poll::PollFlags;
use nix::poll::PollTimeout;
use nix::poll::poll;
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
use crate::bundle::source::BundleInput;
use crate::bundle::source::InstallSource;
use crate::bundle::source::VerificationDeadline;
use crate::error::CtrlError;
use crate::error::CtrlResult;
use crate::http_source::Cancellation;
use crate::operations::EventSink;
use crate::operations::Operation;
use crate::operations::local::LocalExecutor;
use crate::schema::daemon::DaemonInfo;
use crate::trust::DeviceConfiguration;

/// Connections handled at the same time. Further clients are turned away.
const MAX_CONNECTIONS: usize = 16;

/// Time a client has to send its complete request after connecting.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Time the daemon waits for a client to accept more output.
///
/// Operations themselves have no deadline, as installations may take arbitrarily long
/// while they make progress.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Time the daemon waits for a rejected client to accept the rejection.
const REJECTION_TIMEOUT: Duration = Duration::from_secs(1);

/// Bytes a client must send of a streamed bundle within each stream idle timeout.
///
/// Installing a system update holds the update lock while its payloads stream in, so a
/// client must not hold it by sending a byte now and then.
const MIN_STREAM_PROGRESS: u64 = 64 * 1024;

pub(crate) fn serve(settings: DaemonSettings) -> CtrlResult<()> {
    prepare_socket(&settings.socket_path)?;
    // The socket must not be accessible beyond its owner before its mode is set, which
    // clients that connect in between would keep.
    let umask = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o177));
    let listener = UnixListener::bind(&settings.socket_path);
    nix::sys::stat::umask(umask);
    let listener = listener
        .whatever("unable to bind daemon socket")
        .field("socket", settings.socket_path.clone())?;
    if let Some(group) = &settings.socket_group {
        let group = nix::unistd::Group::from_name(group)
            .whatever("unable to look up daemon socket group")?
            .ok_or_else(|| reportify::whatever!("daemon socket group {group:?} does not exist"))?;
        nix::unistd::chown(&settings.socket_path, None, Some(group.gid))
            .whatever("unable to set daemon socket group")
            .field("socket", settings.socket_path.clone())?;
    }
    fs::set_permissions(&settings.socket_path, fs::Permissions::from_mode(0o660))
        .whatever("unable to set daemon socket permissions")
        .field("socket", settings.socket_path.clone())?;
    let _socket_guard = SocketGuard::new(settings.socket_path.clone());
    DeviceConfiguration::load()?;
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
                settings.max_control_frame_size,
                ErrorKind::Protocol,
                "daemon is busy, try again later".to_owned(),
            ) {
                warn!(error = ?error, "unable to report busy daemon");
            }
            continue;
        }
        let connection = ActiveConnection(active.clone());
        let policy = policy.clone();
        let daemon_info = daemon_info.clone();
        let limits = ConnectionLimits::new(&settings);
        std::thread::spawn(move || {
            let _connection = connection;
            if let Err(error) = handle_connection(
                socket,
                &DeviceConfiguration::load,
                &policy,
                &daemon_info,
                limits,
            ) {
                warn!(error = ?error, "daemon connection failed");
            }
        });
    }
}

fn handle_connection(
    mut socket: UnixStream,
    load_device: &dyn Fn() -> CtrlResult<DeviceConfiguration>,
    policy: &AdmissionPolicy,
    daemon_info: &DaemonInfo,
    limits: ConnectionLimits,
) -> CtrlResult<()> {
    let max_control_frame_size = limits.max_frame_size;
    socket
        .set_write_timeout(Some(IDLE_TIMEOUT))
        .whatever("unable to set daemon write timeout")?;
    let request = match read_request(
        &mut DeadlineReader::new(&socket, REQUEST_TIMEOUT),
        max_control_frame_size,
    ) {
        Ok(request) => request,
        Err(error) => {
            if let Err(write_error) = write_error(
                &mut socket,
                max_control_frame_size,
                ErrorKind::Protocol,
                client_message(&error),
            ) {
                warn!(error = ?write_error, "unable to report daemon protocol error");
            }
            return Err(error);
        }
    };
    socket
        .set_read_timeout(Some(limits.stream_idle_timeout))
        .whatever("unable to set daemon read timeout")?;
    // Record who requests what across the privilege boundary.
    let peer = nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::PeerCredentials)
        .whatever("unable to read daemon client credentials")?;
    let operation = request.name();
    if let Err(error) = policy.authorize(&request) {
        warn!(
            uid = peer.uid(),
            gid = peer.gid(),
            pid = peer.pid(),
            operation,
            "denied daemon request"
        );
        write_error(
            &mut socket,
            max_control_frame_size,
            ErrorKind::Operation,
            client_message(&error),
        )?;
        return Ok(());
    }
    info!(
        uid = peer.uid(),
        gid = peer.gid(),
        pid = peer.pid(),
        operation,
        "admitted daemon request"
    );
    let device = match load_device() {
        Ok(device) => device,
        Err(error) => {
            write_error(
                &mut socket,
                max_control_frame_size,
                ErrorKind::Operation,
                "unable to load the Rugix Ctrl configuration".to_owned(),
            )?;
            return Err(error);
        }
    };
    dispatch(request, socket, &device, daemon_info, limits)
}

/// Limits of one connection, taken from the daemon's settings.
#[derive(Debug, Clone, Copy)]
struct ConnectionLimits {
    max_frame_size: usize,
    verification_timeout: Duration,
    stream_idle_timeout: Duration,
}

impl ConnectionLimits {
    fn new(settings: &DaemonSettings) -> Self {
        Self {
            max_frame_size: settings.max_control_frame_size,
            verification_timeout: settings.verification_timeout,
            stream_idle_timeout: settings.stream_idle_timeout,
        }
    }
}

fn dispatch(
    request: Request,
    mut socket: UnixStream,
    device: &DeviceConfiguration,
    daemon_info: &DaemonInfo,
    limits: ConnectionLimits,
) -> CtrlResult<()> {
    let max_frame_size = limits.max_frame_size;
    let executor = LocalExecutor::new(device);
    match request {
        Request::QueryInfo => write_output(&mut socket, max_frame_size, daemon_info),
        Request::InstallBundle(operation) => {
            let deadline = VerificationDeadline::after(Some(limits.verification_timeout));
            // An HTTP download would otherwise continue, and may hold the update lock,
            // after its client is gone.
            let cancellation = Arc::new(Cancellation::default());
            let _watch = DisconnectWatch::spawn(&socket, Arc::clone(&cancellation))?;
            let input = match &operation.source {
                InstallSource::Stream => BundleInput::Stream(Box::new(ProgressReader::new(
                    socket
                        .try_clone()
                        .whatever("unable to prepare daemon bundle input")?,
                    deadline.clone(),
                    limits.stream_idle_timeout,
                ))),
                InstallSource::Http { .. } => BundleInput::None,
            };
            let executor = executor
                .with_verification_deadline(deadline)
                .with_cancellation(cancellation);
            execute_operation(&executor, operation, input, &mut socket, max_frame_size)
        }
        Request::QuerySystem(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::CheckComponents(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::ListApps(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::QueryApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::QueryAppConfiguration(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::QueryAppConfigurationSchema(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::QueryAppLogs(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::SetAppConfiguration(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::FactoryReset(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::CommitSystem(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::RebootSystem(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::ActivateApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::DeactivateApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::StartApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::StopApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::RollbackApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::RemoveApp(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
        Request::GarbageCollectApps(operation) => {
            execute_operation(&executor, operation, (), &mut socket, max_frame_size)
        }
    }
}

fn execute_operation<O: Operation>(
    executor: &LocalExecutor<'_>,
    operation: O,
    input: O::Input,
    socket: &mut UnixStream,
    max_frame_size: usize,
) -> CtrlResult<()> {
    let mut events = SocketEventSink::new(socket, max_frame_size);
    let result = executor.execute(operation, input, &mut events);
    // An event that cannot be encoded leaves the socket usable, so the client learns why
    // the operation's events stopped.
    if let Err(error) = events.finish() {
        error!(error = ?error, "unable to send daemon event");
        return write_error(
            socket,
            max_frame_size,
            ErrorKind::Operation,
            client_message(&error),
        );
    }
    match result {
        Ok(output) => match write_output(socket, max_frame_size, &output) {
            Ok(()) => Ok(()),
            Err(error) => {
                error!(error = ?error, "unable to send daemon output");
                write_error(
                    socket,
                    max_frame_size,
                    ErrorKind::Operation,
                    client_message(&error),
                )
            }
        },
        Err(error) => {
            error!(error = ?error, "daemon operation failed");
            write_error(
                socket,
                max_frame_size,
                ErrorKind::Operation,
                client_message(&error),
            )
        }
    }
}

/// Render an error for a client.
///
/// Clients may be less privileged than the daemon, so the rendering leaves out source
/// locations and backtraces.
fn client_message(error: &Report<CtrlError>) -> String {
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

/// Cancels an operation once its client closes the connection.
///
/// Only a closed connection counts: clients shut down their sending side once they
/// have sent their request and input, but keep receiving the operation's output.
struct DisconnectWatch {
    done: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DisconnectWatch {
    /// Interval at which the watch checks whether its operation has ended.
    const POLL_INTERVAL: u16 = 250;

    fn spawn(socket: &UnixStream, cancellation: Arc<Cancellation>) -> CtrlResult<Self> {
        let socket = socket
            .try_clone()
            .whatever("unable to watch daemon connection")?;
        let done = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let done = Arc::clone(&done);
            move || {
                while !done.load(Ordering::Relaxed) {
                    let mut fds = [PollFd::new(socket.as_fd(), PollFlags::empty())];
                    let closed = match poll(&mut fds, PollTimeout::from(Self::POLL_INTERVAL)) {
                        Ok(_) => fds[0].revents().is_some_and(|events| {
                            events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR)
                        }),
                        Err(nix::errno::Errno::EINTR) => false,
                        Err(_) => true,
                    };
                    if closed {
                        warn!("daemon client disconnected, canceling its operation");
                        cancellation.cancel();
                        return;
                    }
                }
            }
        });
        Ok(Self {
            done,
            thread: Some(thread),
        })
    }
}

impl Drop for DisconnectWatch {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Reader of a streamed bundle that fails unless the client sends at least
/// [`MIN_STREAM_PROGRESS`] bytes within each `idle_timeout` of waiting for it.
///
/// Only time spent waiting in reads counts, so that the daemon's own work between
/// reads, such as waiting for a lock, does not count against the client.
///
/// Until the bundle is verified, reads also end at its verification deadline.
struct ProgressReader {
    socket: UnixStream,
    deadline: VerificationDeadline,
    idle_timeout: Duration,
    window_waited: Duration,
    window_bytes: u64,
}

impl ProgressReader {
    fn new(socket: UnixStream, deadline: VerificationDeadline, idle_timeout: Duration) -> Self {
        Self {
            socket,
            deadline,
            idle_timeout,
            window_waited: Duration::ZERO,
            window_bytes: 0,
        }
    }
}

impl Read for ProgressReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timeout = match self.deadline.remaining() {
            Some(remaining) if remaining.is_zero() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "bundle was not verified in time",
                ));
            }
            Some(remaining) => remaining.min(self.idle_timeout),
            None => self.idle_timeout,
        };
        self.socket.set_read_timeout(Some(timeout))?;
        let started = Instant::now();
        let count = self.socket.read(buf)?;
        self.window_waited += started.elapsed();
        self.window_bytes += count as u64;
        if self.window_waited >= self.idle_timeout {
            // The end of the stream needs no further progress.
            if self.window_bytes < MIN_STREAM_PROGRESS && count > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "client sends the bundle too slowly",
                ));
            }
            self.window_waited = Duration::ZERO;
            self.window_bytes = 0;
        }
        Ok(count)
    }
}

/// Fail unless only the daemon's user or root can change which socket `directory`
/// leads to.
///
/// Resolves the path one component at a time. Every directory on the way, including
/// those that symbolic links pass through, must belong to the daemon's user or root and
/// must not be writable by its group or others, unless its sticky bit keeps others from
/// replacing the entries they do not own, as for `/tmp`. Symbolic links must belong to
/// the daemon's user or root. The directory itself must belong to the daemon's user and
/// must not be writable by its group or others.
fn check_socket_directory(directory: &Path) -> CtrlResult<()> {
    use std::ffi::OsString;
    use std::path::Component;

    /// Symbolic links followed at most, as Linux does.
    const MAX_LINKS: usize = 40;

    let euid = nix::unistd::geteuid().as_raw();
    let untrusted = |path: &Path| -> CtrlResult<()> {
        bail!(
            "daemon socket directory {} is not trusted, because users other than the daemon's could change {}",
            directory.display(),
            path.display()
        )
    };
    let metadata = |path: &Path| {
        fs::symlink_metadata(path)
            .whatever("unable to inspect daemon socket directory")
            .field("path", path.to_owned())
    };
    let given = std::path::absolute(directory)
        .whatever("unable to resolve daemon socket directory")
        .field("path", directory.to_owned())?;
    // Components as owned strings, with the root as `/`, so that link targets can be
    // spliced in.
    let segments = |path: &Path| -> Vec<OsString> {
        path.components()
            .map(|component| match component {
                Component::RootDir | Component::Prefix(_) => OsString::from("/"),
                component => component.as_os_str().to_owned(),
            })
            .collect()
    };
    let mut pending = std::collections::VecDeque::from(segments(&given));
    let mut current = PathBuf::new();
    let mut links = 0;
    while let Some(segment) = pending.pop_front() {
        let next = match segment.to_str() {
            Some("/") => PathBuf::from("/"),
            Some(".") => continue,
            Some("..") => {
                current.pop();
                continue;
            }
            _ => current.join(&segment),
        };
        let entry = metadata(&next)?;
        if entry.file_type().is_symlink() {
            if entry.uid() != euid && entry.uid() != 0 {
                return untrusted(&next);
            }
            links += 1;
            if links > MAX_LINKS {
                bail!(
                    "too many symbolic links in daemon socket directory {}",
                    directory.display()
                );
            }
            let target = fs::read_link(&next)
                .whatever("unable to read daemon socket directory link")
                .field("path", next.clone())?;
            // A relative target continues from the directory that contains the link.
            for segment in segments(&target).into_iter().rev() {
                pending.push_front(segment);
            }
            continue;
        }
        if !entry.is_dir() {
            bail!(
                "daemon socket directory {} is not a directory",
                next.display()
            );
        }
        if (entry.uid() != euid && entry.uid() != 0)
            || (entry.mode() & 0o022 != 0 && entry.mode() & 0o1000 == 0)
        {
            return untrusted(&next);
        }
        current = next;
    }
    let entry = metadata(&current)?;
    if entry.uid() != euid || entry.mode() & 0o022 != 0 {
        return untrusted(&current);
    }
    Ok(())
}

fn prepare_socket(socket_path: &Path) -> CtrlResult<()> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| reportify::whatever!("daemon socket path has no parent directory"))?;
    fs::create_dir_all(parent)
        .whatever("unable to create daemon socket directory")
        .field("path", parent.to_owned())?;
    check_socket_directory(parent)?;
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
    max_frame_size: usize,
    error: Option<Report<CtrlError>>,
}

impl<'a> SocketEventSink<'a> {
    fn new(socket: &'a mut UnixStream, max_frame_size: usize) -> Self {
        Self {
            socket,
            max_frame_size,
            error: None,
        }
    }

    fn finish(self) -> CtrlResult<()> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl<E: serde::Serialize> EventSink<E> for SocketEventSink<'_> {
    fn emit(&mut self, event: E) {
        if self.error.is_none() {
            self.error = write_event(self.socket, self.max_frame_size, &event).err();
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
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::Instant;

    use indexmap::IndexMap;

    use super::ConnectionLimits;
    use super::DeadlineReader;
    use super::DisconnectWatch;
    use super::ProgressReader;
    use super::check_socket_directory;
    use super::client_message;
    use super::handle_connection;
    use crate::bundle::source::VerificationDeadline;
    use crate::daemon::config::DaemonFeatureSettings;
    use crate::daemon::config::DaemonSettings;
    use crate::daemon::policy::AdmissionPolicy;
    use crate::daemon::protocol::Request;
    use crate::daemon::protocol::Response;
    use crate::daemon::protocol::decode_response;
    use crate::daemon::protocol::read_response;
    use crate::daemon::protocol::write_request;
    use crate::http_source::Cancellation;
    use crate::operations::apps::ListApps;
    use crate::schema::config::Config;
    use crate::schema::output::AppListEntryOutput;

    /// Verifies that a socket directory that others can change is refused.
    #[test]
    fn socket_directories_must_be_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_socket_directory(&directory).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_socket_directory(&directory).is_err());

        // A writable ancestor without the sticky bit lets others replace the directory.
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_socket_directory(&directory).is_err());
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        check_socket_directory(&directory).unwrap();

        // A link in a directory that others can change may later lead elsewhere.
        let untrusted = root.path().join("untrusted");
        std::fs::create_dir(&untrusted).unwrap();
        std::fs::set_permissions(&untrusted, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink(&directory, untrusted.join("link")).unwrap();
        assert!(check_socket_directory(&untrusted.join("link")).is_err());

        // A trusted start and destination do not help if a link passes through a
        // directory that others can change.
        let trusted = root.path().join("trusted");
        std::fs::create_dir(&trusted).unwrap();
        std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(untrusted.join("hop"), trusted.join("start")).unwrap();
        std::os::unix::fs::symlink(&directory, untrusted.join("hop")).unwrap();
        assert!(check_socket_directory(&trusted.join("start")).is_err());
        std::os::unix::fs::symlink(&directory, trusted.join("direct")).unwrap();
        check_socket_directory(&trusted.join("direct")).unwrap();
    }

    /// Verifies that closing a connection cancels its operation, unlike shutting down
    /// only the client's sending side.
    #[test]
    fn closed_connections_cancel_their_operation() {
        let (client, server) = UnixStream::pair().unwrap();
        let cancellation = Arc::new(Cancellation::default());
        let _watch = DisconnectWatch::spawn(&server, Arc::clone(&cancellation)).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(600));
        assert!(!cancellation.is_canceled());
        drop(client);
        let started = Instant::now();
        while !cancellation.is_canceled() {
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Verifies that reading a streamed bundle ends at its verification deadline.
    #[test]
    fn stream_reads_end_at_the_verification_deadline() {
        let (_client, server) = UnixStream::pair().unwrap();
        let deadline = VerificationDeadline::after(Some(Duration::from_millis(100)));
        let started = Instant::now();
        assert!(
            ProgressReader::new(server, deadline, Duration::from_secs(300))
                .read(&mut [0; 8])
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A framed app query reaches daemon dispatch and returns a decodable app list.
    #[test]
    fn typed_query_round_trips_through_daemon_dispatch_and_local_execution() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let settings = DaemonSettings {
            socket_path: PathBuf::from("/tmp/rugix-test.sock"),
            socket_group: None,
            max_control_frame_size: 1024 * 1024,
            verification_timeout: Duration::from_secs(1800),
            stream_idle_timeout: Duration::from_secs(300),
            max_http_retry_timeout: Duration::from_secs(3600),
            dangerously_insecure: false,
            features: DaemonFeatureSettings::default(),
        };
        let policy = AdmissionPolicy::new(&settings);

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                handle_connection(
                    server,
                    &|| {
                        Ok(crate::trust::DeviceConfiguration::for_tests(
                            Config::default(),
                        ))
                    },
                    &policy,
                    &settings.info(),
                    ConnectionLimits::new(&settings),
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

    /// A partial daemon request times out even if bytes continue to arrive.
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

    /// Daemon error responses include the failure message without source locations.
    #[test]
    fn client_messages_leave_out_source_locations() {
        let error = reportify::Report::<crate::error::CtrlError>::whatever("operation failed");
        let message = client_message(&error);
        assert!(message.contains("operation failed"));
        assert!(!message.contains(file!()), "{message}");
    }
}
