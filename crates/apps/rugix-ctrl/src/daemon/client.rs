//! Typed client for the privileged operation daemon.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use reportify::ResultExt;
use reportify::bail;

use super::config::DaemonSettings;
use super::protocol::DaemonOperation;
use super::protocol::Request;
use super::protocol::Response;
use super::protocol::decode_response;
use super::protocol::finish_input;
use super::protocol::read_response;
use super::protocol::write_request;
use crate::error::CtrlResult;
use crate::operations::EventSink;
use crate::operations::Operation;
use crate::schema::daemon::DaemonInfo;

/// Executes typed operations through the privileged daemon.
pub(crate) struct DaemonClient {
    settings: DaemonSettings,
}

impl DaemonClient {
    pub(crate) fn new(settings: DaemonSettings) -> Self {
        Self { settings }
    }

    pub(crate) fn execute<O: Operation + DaemonOperation>(
        &self,
        operation: O,
        input: O::Input,
        events: &mut dyn EventSink<O::Event>,
    ) -> CtrlResult<O::Output>
    where
        O::Input: Send + 'static,
    {
        let mut socket = self.connect()?;
        write_request(&mut socket, operation.into_request())?;
        let mut input_socket = socket
            .try_clone()
            .whatever("unable to prepare daemon input stream")?;
        let input_task = std::thread::spawn(move || {
            let result = O::send_input(input, &mut input_socket);
            let shutdown_result = finish_input(&input_socket);
            result.and(shutdown_result)
        });
        let output =
            receive_response::<O>(&mut socket, self.settings.max_control_frame_size, events);
        if output.is_err() {
            // The input task may block reading its input, for example an idle pipe, so it
            // is left behind, as the operation failed anyway.
            let _ = socket.shutdown(Shutdown::Both);
            return output;
        }
        input_task
            .join()
            .map_err(|_| reportify::whatever!("daemon input task panicked"))?
            .whatever("unable to send daemon operation input")?;
        output
    }

    pub(crate) fn query_info(&self) -> CtrlResult<DaemonInfo> {
        let mut socket = self.connect()?;
        write_request(&mut socket, Request::QueryInfo)?;
        finish_input(&socket).whatever("unable to finish daemon information request")?;
        match read_response(&mut socket, self.settings.max_control_frame_size)? {
            Response::Event(_) => {
                bail!("privileged Rugix Ctrl daemon sent an unexpected information event")
            }
            Response::Output(payload) => {
                decode_response(&payload, "unable to decode privileged daemon information")
            }
            Response::OperationError(message) => bail!("{message}"),
            Response::ProtocolError(message) => {
                bail!("privileged Rugix Ctrl daemon protocol error: {message}")
            }
        }
    }

    /// Connects to the daemon, refusing peers that may not act as the daemon.
    ///
    /// Only root and the caller itself may act as the daemon, so that no other user can
    /// receive requests, such as configurations, by serving the socket.
    fn connect(&self) -> CtrlResult<UnixStream> {
        let socket = UnixStream::connect(&self.settings.socket_path)
            .whatever("unable to connect to the privileged Rugix Ctrl daemon")
            .field("socket", self.settings.socket_path.clone())?;
        let peer =
            nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::PeerCredentials)
                .whatever("unable to identify the privileged Rugix Ctrl daemon")?;
        if !is_trusted_daemon_user(peer.uid(), nix::unistd::geteuid().as_raw()) {
            bail!(
                "privileged Rugix Ctrl daemon socket {:?} is served by user {}, which is neither root nor the caller",
                self.settings.socket_path,
                peer.uid()
            );
        }
        Ok(socket)
    }
}

/// Checks whether a process of the given user may act as the daemon.
fn is_trusted_daemon_user(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == own_uid
}

fn receive_response<O: Operation>(
    socket: &mut UnixStream,
    max_control_frame_size: usize,
    events: &mut dyn EventSink<O::Event>,
) -> CtrlResult<O::Output> {
    loop {
        match read_response(socket, max_control_frame_size)? {
            Response::Event(payload) => {
                events.emit(decode_response(&payload, "unable to decode daemon event")?);
            }
            Response::Output(payload) => {
                return decode_response(&payload, "unable to decode daemon operation output");
            }
            Response::OperationError(message) => bail!("{message}"),
            Response::ProtocolError(message) => {
                bail!("privileged Rugix Ctrl daemon protocol error: {message}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::DaemonClient;
    use super::is_trusted_daemon_user;
    use crate::bundle::source::BundleInput;
    use crate::bundle::source::InstallSource;
    use crate::daemon::config::DaemonFeatureSettings;
    use crate::daemon::config::DaemonSettings;
    use crate::daemon::protocol::ErrorKind;
    use crate::daemon::protocol::read_request;
    use crate::daemon::protocol::write_error;
    use crate::operations::install::BundleInstallOptions;
    use crate::operations::install::InstallBundle;
    use crate::operations::install::InstallTarget;

    /// Verifies that only root and the caller itself may act as the daemon.
    #[test]
    fn only_root_and_the_caller_may_act_as_the_daemon() {
        assert!(is_trusted_daemon_user(0, 1000));
        assert!(is_trusted_daemon_user(1000, 1000));
        assert!(!is_trusted_daemon_user(1001, 1000));
    }

    /// Verifies that a rejected installation returns although its input stays open.
    #[test]
    fn rejections_do_not_wait_for_idle_input() {
        let directory = tempfile::tempdir().unwrap();
        let socket_path: PathBuf = directory.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_request(&mut socket, 1024 * 1024).unwrap();
            write_error(
                &mut socket,
                1024,
                ErrorKind::Operation,
                "rejected".to_owned(),
            )
            .unwrap();
        });
        // The writer stays open, so reading the input blocks until the test drops it.
        let (reader, writer) = std::io::pipe().unwrap();
        let client = DaemonClient::new(DaemonSettings {
            socket_path,
            socket_group: None,
            max_control_frame_size: 1024 * 1024,
            verification_timeout: Duration::from_secs(1800),
            stream_idle_timeout: Duration::from_secs(300),
            max_http_retry_timeout: Duration::from_secs(3600),
            dangerously_insecure: false,
            features: DaemonFeatureSettings::default(),
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = client.execute(
                InstallBundle {
                    source: InstallSource::Stream,
                    target: InstallTarget::Apps,
                    options: BundleInstallOptions::default(),
                },
                BundleInput::Stream(Box::new(reader)),
                &mut |_| {},
            );
            sender.send(result.is_err()).unwrap();
        });
        let rejected = receiver.recv_timeout(Duration::from_secs(5));
        // Closing the input ends a blocked client if the test failed.
        drop(writer);
        assert_eq!(rejected, Ok(true));
        server.join().unwrap();
    }
}
