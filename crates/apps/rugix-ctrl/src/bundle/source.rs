//! Bundle sources: forward streams, seekable files, and HTTP.
//!
//! Installation and inspection open bundles the same way through
//! [`with_bundle_source`].

use std::io::Read;
use std::io::Seek;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::ReaderOptions;
use serde::Deserialize;
use serde::Serialize;

use crate::error::CtrlResult;
use crate::http_source::Cancellation;
use crate::http_source::DownloadStats;
use crate::http_source::HttpFetchConfig;
use crate::http_source::HttpSource;
use crate::http_source::RangeQueryStrategy;
use crate::http_source::RetryConfig;

/// Source of a bundle installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InstallSource {
    /// Read the bundle from the operation input stream.
    Stream,
    /// Fetch the bundle over HTTP.
    Http {
        url: String,
        disable_range_queries: bool,
        retry: RetryConfig,
        #[serde(default)]
        fetch: HttpFetchConfig,
    },
}

/// Bundle data supplied alongside an install operation.
pub enum BundleInput {
    /// The bundle source does not require a data stream.
    None,
    /// A sequential input stream, such as standard input or a socket.
    Stream(Box<dyn Read + Send>),
    /// A seekable input stream, such as a local file.
    Seekable(Box<dyn ReadSeek + Send>),
}

/// A readable and seekable operation input.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

/// Output of a bundle operation and the statistics of its HTTP download, if any.
pub(crate) struct BundleSourceResult<T> {
    pub(crate) output: T,
    pub(crate) download_stats: Option<DownloadStats>,
}

/// Deadline for verifying a bundle, after which reading it fails until it is settled.
///
/// The daemon sets one, so that bundles that are not verified in time cannot occupy it.
#[derive(Clone, Default)]
pub(crate) struct VerificationDeadline {
    state: Option<Arc<DeadlineState>>,
}

struct DeadlineState {
    deadline: Instant,
    settled: Mutex<bool>,
    changed: Condvar,
}

impl VerificationDeadline {
    /// Deadline `timeout` from now, or none, also if the clock cannot represent it.
    pub(crate) fn after(timeout: Option<Duration>) -> Self {
        Self {
            state: timeout
                .and_then(|timeout| Instant::now().checked_add(timeout))
                .map(|deadline| {
                    Arc::new(DeadlineState {
                        deadline,
                        settled: Mutex::new(false),
                        changed: Condvar::new(),
                    })
                }),
        }
    }

    /// Lift the deadline for a verified bundle, unless it has passed already.
    pub(crate) fn settle_verified(&self) -> CtrlResult<()> {
        if self.has_expired() {
            bail!("bundle was not verified in time");
        }
        self.settle();
        Ok(())
    }

    /// Time left until the deadline, unless there is none or it is settled.
    pub(crate) fn remaining(&self) -> Option<Duration> {
        let state = self.state.as_ref()?;
        let settled = *state
            .settled
            .lock()
            .expect("deadline lock only guards a boolean");
        (!settled).then(|| state.deadline.saturating_duration_since(Instant::now()))
    }

    /// Lift the deadline, once the bundle is verified or the operation is over.
    pub(crate) fn settle(&self) {
        if let Some(state) = &self.state {
            *state
                .settled
                .lock()
                .expect("deadline lock only guards a boolean") = true;
            state.changed.notify_all();
        }
    }

    fn has_expired(&self) -> bool {
        self.state.as_ref().is_some_and(|state| {
            !*state
                .settled
                .lock()
                .expect("deadline lock only guards a boolean")
                && Instant::now() >= state.deadline
        })
    }

    /// Call `expire` once the deadline passes without being settled.
    fn on_expiry(&self, expire: impl FnOnce() + Send + 'static) {
        let Some(state) = self.state.clone() else {
            return;
        };
        std::thread::spawn(move || {
            let settled = state
                .settled
                .lock()
                .expect("deadline lock only guards a boolean");
            let timeout = state.deadline.saturating_duration_since(Instant::now());
            let (settled, _) = state
                .changed
                .wait_timeout_while(settled, timeout, |settled| !*settled)
                .expect("deadline lock only guards a boolean");
            if !*settled {
                expire();
            }
        });
    }
}

/// Stream input that fails once its deadline passes.
struct DeadlineInput {
    input: Box<dyn Read + Send>,
    deadline: VerificationDeadline,
}

impl Read for DeadlineInput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.deadline.has_expired() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "bundle was not verified in time",
            ));
        }
        self.input.read(buf)
    }
}

/// Settles a deadline when the operation ends, so that its watcher stops.
struct SettleOnDrop<'d>(&'d VerificationDeadline);

impl Drop for SettleOnDrop<'_> {
    fn drop(&mut self) {
        self.0.settle();
    }
}

/// Open the shared file, stream, or HTTP input for a bundle operation.
///
/// Reading a streamed bundle fails, and an HTTP download is canceled, once `deadline`
/// passes unless the caller settles it before. Canceling `cancellation` also ends an
/// HTTP download, including its waits between retries.
pub(crate) fn with_bundle_source<T>(
    source: InstallSource,
    input: BundleInput,
    deadline: &VerificationDeadline,
    cancellation: &Arc<Cancellation>,
    install: impl FnOnce(BundleSource, Option<NumBytes>, ReaderOptions) -> CtrlResult<T>,
) -> CtrlResult<BundleSourceResult<T>> {
    let _settle = SettleOnDrop(deadline);
    match source {
        InstallSource::Stream => {
            let output = match input {
                BundleInput::None => bail!("bundle input stream is required"),
                BundleInput::Stream(input) => install(
                    BundleSource::StreamSource(Box::new(DeadlineInput {
                        input,
                        deadline: deadline.clone(),
                    })),
                    None,
                    ReaderOptions::default(),
                )?,
                BundleInput::Seekable(input) => {
                    let source = BundleSource::from_seekable(input)
                        .whatever("unable to open seekable bundle input")?;
                    install(source, None, ReaderOptions::default())?
                }
            };
            Ok(BundleSourceResult {
                output,
                download_stats: None,
            })
        }
        InstallSource::Http {
            url,
            disable_range_queries,
            retry,
            fetch,
        } => {
            if !matches!(input, BundleInput::None) {
                bail!("HTTP bundle source does not accept an input stream");
            }
            let range_query_strategy = if disable_range_queries {
                RangeQueryStrategy::Disabled
            } else {
                RangeQueryStrategy::Dynamic
            };
            // The deadline covers the first request too, which opening the source sends.
            deadline.on_expiry({
                let cancellation = Arc::clone(cancellation);
                move || cancellation.cancel()
            });
            let cancellation = Arc::clone(cancellation);
            let source =
                HttpSource::new_cancelable(&url, range_query_strategy, retry, &fetch, cancellation)
                    .whatever("unable to create HTTP source")?;
            let (input, tracker) = source.into_parts();
            let output = install(input, tracker.size_hint(), fetch.reader_options())?;
            Ok(BundleSourceResult {
                output,
                download_stats: Some(tracker.get_download_stats()),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::DeadlineInput;
    use super::VerificationDeadline;

    /// Verifies that a deadline beyond the clock's range is no deadline.
    #[test]
    fn unrepresentable_deadlines_never_expire() {
        let deadline = VerificationDeadline::after(Some(Duration::MAX));
        assert!(!deadline.has_expired());
        assert_eq!(deadline.remaining(), None);
    }

    /// Verifies that reading fails once the deadline has passed unless it is settled.
    #[test]
    fn stream_input_fails_after_an_unsettled_deadline() {
        let read = |deadline: &VerificationDeadline| {
            DeadlineInput {
                input: Box::new(&b"bundle"[..]),
                deadline: deadline.clone(),
            }
            .read(&mut [0; 8])
        };
        let expired = VerificationDeadline::after(Some(Duration::ZERO));
        assert!(read(&expired).is_err());
        assert!(expired.settle_verified().is_err());
        expired.settle();
        assert!(read(&expired).is_ok());
        assert!(read(&VerificationDeadline::default()).is_ok());
    }

    /// Verifies that expiry runs only for a deadline that is not settled in time.
    #[test]
    fn expiry_runs_only_without_settling() {
        let (sender, receiver) = mpsc::channel();
        VerificationDeadline::after(Some(Duration::from_millis(10)))
            .on_expiry(move || sender.send(()).unwrap());
        receiver.recv_timeout(Duration::from_secs(5)).unwrap();

        let (sender, receiver) = mpsc::channel();
        let settled = VerificationDeadline::after(Some(Duration::from_millis(100)));
        settled.on_expiry(move || sender.send(()).unwrap());
        settled.settle();
        assert!(receiver.recv_timeout(Duration::from_millis(500)).is_err());
    }
}
