//! Bundle sources: forward streams, seekable files, and HTTP.
//!
//! Installation and inspection open bundles the same way through
//! [`with_bundle_source`].

use std::io::Read;
use std::io::Seek;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::ReaderOptions;
use serde::Deserialize;
use serde::Serialize;

use crate::error::SystemResult;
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

/// Open the shared file, stream, or HTTP input for a bundle operation.
pub(crate) fn with_bundle_source<T>(
    source: InstallSource,
    input: BundleInput,
    install: impl FnOnce(BundleSource, Option<NumBytes>, ReaderOptions) -> SystemResult<T>,
) -> SystemResult<BundleSourceResult<T>> {
    match source {
        InstallSource::Stream => {
            let output = match input {
                BundleInput::None => bail!("bundle input stream is required"),
                BundleInput::Stream(input) => install(
                    BundleSource::StreamSource(input),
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
            let (input, tracker) = HttpSource::new(&url, range_query_strategy, retry, &fetch)
                .whatever("unable to create HTTP source")?
                .into_parts();
            let output = install(input, tracker.size_hint(), fetch.reader_options())?;
            Ok(BundleSourceResult {
                output,
                download_stats: Some(tracker.get_download_stats()),
            })
        }
    }
}
