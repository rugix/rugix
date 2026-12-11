//! Bundle sources, root certificates, and key envelopes given on the command line.

use std::fs;
use std::fs::File;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use reportify::ResultExt;
use rugix_bundle::encryption::envelope::read_key_envelope_file;

use crate::bundle::source::BundleInput;
use crate::bundle::source::InstallSource;
use crate::cli::args::HttpOptions;
use crate::error::CtrlResult;
use crate::http_source::HttpFetchConfig;
use crate::http_source::RetryConfig;

/// Resolve file, stdin, or HTTP input using the shared CLI source controls.
pub(crate) fn resolve_cli_bundle_source(
    bundle: &str,
    http: &HttpOptions,
    file_error_context: &'static str,
) -> CtrlResult<(InstallSource, BundleInput)> {
    if bundle.starts_with("http://") || bundle.starts_with("https://") {
        Ok((
            InstallSource::Http {
                url: bundle.to_owned(),
                disable_range_queries: http.disable_range_queries,
                retry: RetryConfig {
                    timeout: Duration::from_secs(http.http_retry_timeout),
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

pub(crate) fn read_explicit_root_certificate(path: Option<&Path>) -> CtrlResult<Option<Vec<u8>>> {
    path.map(|path| fs::read(path).whatever("unable to read root certificate"))
        .transpose()
}

/// Read key envelope files given on the command line.
pub(crate) fn read_key_envelopes(paths: &[PathBuf]) -> CtrlResult<Vec<Vec<u8>>> {
    paths
        .iter()
        .map(|path| read_key_envelope_file(path).whatever("unable to read key envelope"))
        .collect()
}
