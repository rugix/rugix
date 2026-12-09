#![forbid(unsafe_code)]
// `define_tags!` recurses once per bundle format tag.
#![recursion_limit = "256"]

//! Create, inspect, and consume Rugix update bundles.
//!
//! A bundle contains a header, optional signatures, and an ordered sequence of
//! payloads. Payloads can use compression, deduplication, and locally stored blocks
//! to reduce download size.
//!
//! - [`reader`] consumes bundles from owned range sources or forward streams. Its
//!   documentation explains the fetch pipeline, verification, and failure handling.
//! - [`builder`] packs a manifest directory into a bundle.
//! - [`manifest`] defines and validates bundle manifests.
//! - [`format`](mod@format) exposes encoded metadata and STLV operations for inspection
//!   tools.
//! - [`block_encoding`] builds encoded payloads and block indices.
//! - [`compression`] compresses and decompresses blocks with bounded memory.
//! - [`encryption`] encrypts bundles and wraps their content keys in key envelopes.
//! - [`signature`] creates and checks bundle signatures.
//! - [`schema`] contains the types generated from the Sidex schemas.
//! - [`xdelta`] integrates Xdelta compression and decompression.
//!
//! [`bundle_hash`] computes the hash that identifies a bundle and that its signatures
//! sign.

#![warn(missing_docs)]

use std::io::BufReader;
use std::io::BufWriter;
use std::io::Write;
use std::path::Path;

use byte_calc::NumBytes;
use format::StoredBundleHeader;
use reader::expect_start;
use reader::read_into_vec;
use reportify::Report;
use reportify::ResultExt;
use rugix_fs::durable::atomic_file;
use si_crypto_hashes::HashDigest;

use crate::format::stlv::SeekReader;

pub mod block_encoding;
pub mod builder;
pub mod compression;
pub mod encryption;
pub mod format;
pub mod manifest;
mod metadata;
pub mod reader;
pub mod schema;
pub mod signature;
pub mod xdelta;

/// Start sequence of an update bundle.
pub const BUNDLE_MAGIC: &[u8] = &[
    0x6b, 0x50, 0x74, 0x1c, 0x40, // Start bundle.
    0x49, 0xaf, 0x64, 0x33, 0x40, // Start bundle header.
];

/// Kind of failure of a bundle operation.
///
/// Most failures, such as malformed bundles and I/O errors, are of kind
/// [`BundleError::Other`]. Callers that react to specific kinds, for example by fetching
/// a corrupted download again, use [`BundleError::of`] to find the most specific kind of
/// a report, including its causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleError {
    /// Content does not match the hash that the bundle declares for it.
    Integrity,
    /// A size or resource limit was exceeded.
    Limit,
    /// Any other failure.
    Other,
}

impl BundleError {
    /// Most specific kind of the report or of its causes.
    pub fn of(report: &Report<BundleError>) -> BundleError {
        let mut kind = *report.error();
        let mut cause = report.context().cause();
        while kind == BundleError::Other
            && let Some(report) = cause
        {
            if let Some(error) = report.downcast_error::<BundleError>() {
                kind = *error;
            }
            cause = report.context().cause();
        }
        kind
    }

    /// Create a report of this kind with the given message.
    pub(crate) fn report(self, message: impl reportify::IntoText) -> Report<BundleError> {
        Report::new(self).message(message)
    }
}

impl reportify::Error for BundleError {
    fn message(&self) -> Option<&dyn std::fmt::Display> {
        None
    }
}

impl reportify::Whatever for BundleError {
    fn new() -> Self {
        BundleError::Other
    }
}

/// Result with [`BundleError`] as error type.
pub type BundleResult<T> = Result<T, Report<BundleError>>;

pub(crate) const BUNDLE_HEADER_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(128);
// We need a large limit here as the payload header may contain a block index.
pub(crate) const PAYLOAD_HEADER_SIZE_LIMIT: NumBytes = NumBytes::mebibytes(32);

/// Smallest limit for the size of an encoded or decoded payload block.
///
/// Bounds the memory a single block needs before its hash has been checked. See
/// [`block_size_limit`] for the limit of a given chunker.
pub const BLOCK_SIZE_LIMIT: NumBytes = NumBytes::mebibytes(64);

/// Largest encoded or decoded block of a payload divided with `chunker`.
///
/// This is [`BLOCK_SIZE_LIMIT`] unless the chunker produces larger blocks, as Casync
/// chunkers with an average block size above 16 MiB do. Then it is the chunker's largest
/// block plus what compression may add to it, so that every block a valid chunker
/// produces is accepted. The largest limit, for `casync-65535`, is about 257 MiB.
pub fn block_size_limit(chunker: &rugix_chunker::ChunkerAlgorithm) -> NumBytes {
    let largest = chunker.max_block_size();
    BLOCK_SIZE_LIMIT.max(largest + largest / 1024 + NumBytes::kibibytes(64))
}

// Signature metadata is attacker-controlled and must have a bounded parsing cost.
pub(crate) const SIGNATURES_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(256);

/// Compute the encoded header hash using the algorithm declared by the bundle.
pub fn bundle_hash(bundle: &Path) -> BundleResult<HashDigest> {
    let bundle_file =
        BufReader::new(std::fs::File::open(bundle).whatever("unable to open bundle file")?);
    let mut source = SeekReader::new(bundle_file)?;
    let _ = expect_start(&mut source, format::tags::BUNDLE)?;
    let mut header_bytes = Vec::new();
    let start = reader::skip_until_start(&mut source, format::tags::BUNDLE_HEADER)?;
    read_into_vec(
        &mut source,
        &mut header_bytes,
        start,
        BUNDLE_HEADER_SIZE_LIMIT,
    )?;
    let hash_algorithm = StoredBundleHeader::decode(&header_bytes)?.hash_algorithm();
    Ok(hash_algorithm.hash(&header_bytes))
}

/// Write a bundle to `dst`, replacing it atomically and durably once `write` succeeds.
///
/// If `write` fails, `dst` keeps its previous content.
pub(crate) fn atomic_output<T>(
    dst: &Path,
    write: impl FnOnce(&mut dyn Write) -> BundleResult<T>,
) -> BundleResult<T> {
    let mut file = atomic_file(dst).whatever("unable to create temporary bundle file")?;
    let result = {
        let mut writer = BufWriter::new(&mut file);
        let result = write(&mut writer)?;
        writer.flush().whatever("unable to flush bundle output")?;
        result
    };
    file.commit()
        .whatever("unable to install completed bundle")?;
    Ok(result)
}

/// Whether the existing file `input` and `output` are the same file, also through
/// symbolic or hard links.
///
/// A missing `output` is a different file.
pub fn paths_refer_to_same_file(input: &Path, output: &Path) -> BundleResult<bool> {
    use std::os::unix::fs::MetadataExt;
    let input = std::fs::metadata(input)
        .whatever("unable to inspect input file")
        .field_debug("path", input)?;
    match std::fs::metadata(output) {
        Ok(output) => Ok(input.dev() == output.dev() && input.ino() == output.ino()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).whatever("unable to inspect output file"),
    }
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBytes;

    use super::BLOCK_SIZE_LIMIT;
    use super::atomic_output;
    use super::block_size_limit;
    use super::paths_refer_to_same_file;
    use crate::BundleResult;

    /// Verifies that every valid chunker's blocks, compressed or not, fit the limit.
    #[test]
    fn block_size_limits_admit_every_valid_chunker() {
        for chunker in [
            "fixed-64",
            "fixed-65535",
            "casync-64",
            "casync-16384",
            "casync-65535",
        ] {
            let chunker = chunker.parse().unwrap();
            let limit = block_size_limit(&chunker);
            assert!(limit >= BLOCK_SIZE_LIMIT, "{chunker}");
            let largest = chunker.max_block_size();
            assert!(limit > largest + NumBytes::kibibytes(16), "{chunker}");
        }
        let largest = block_size_limit(&"casync-65535".parse().unwrap());
        assert!(largest < NumBytes::mebibytes(258));
    }

    #[test]
    fn failed_atomic_output_preserves_existing_file() {
        let tempdir = tempfile::tempdir().unwrap();
        let output = tempdir.path().join("bundle.rugixb");
        std::fs::write(&output, b"existing").unwrap();

        let result = atomic_output(&output, |writer| -> BundleResult<()> {
            writer.write_all(b"partial").unwrap();
            reportify::bail!("injected output failure")
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing");
        assert!(paths_refer_to_same_file(&output, &output).unwrap());
    }

    #[test]
    fn failed_atomic_output_rename_preserves_existing_destination() {
        let tempdir = tempfile::tempdir().unwrap();
        let output = tempdir.path().join("existing-directory");
        std::fs::create_dir(&output).unwrap();

        let result = atomic_output(&output, |writer| -> BundleResult<()> {
            writer.write_all(b"complete bundle bytes").unwrap();
            Ok(())
        });

        assert!(result.is_err());
        assert!(output.is_dir());
        assert_eq!(std::fs::read_dir(tempdir.path()).unwrap().count(), 1);
    }
}
