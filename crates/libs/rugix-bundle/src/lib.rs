#![forbid(unsafe_code)]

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
//! - [`signature`] checks bundle signatures against trust roots.
//! - [`xdelta`] integrates Xdelta compression and decompression.
//!
//! [`bundle_hash`], [`signed_metadata`], and [`add_bundle_signature`] support external
//! signing workflows.

#![warn(missing_docs)]

use std::io::BufReader;
use std::io::BufWriter;
use std::io::Write;
use std::path::Path;

use byte_calc::NumBytes;
use format::BundleHeader;
use format::decode::decode_slice;
use reader::expect_start;
use reader::read_into_vec;
use reportify::Report;
use reportify::ResultExt;
use rugix_fs::durable::atomic_file;
use si_crypto_hashes::HashDigest;

use crate::format::Bytes;
use crate::format::SignedMetadata;
use crate::format::stlv::SeekReader;
use crate::format::stlv::write_segment_start;
use crate::reader::read_optional_metadata;

pub mod block_encoding;
pub mod builder;
pub mod compression;
pub mod format;
pub mod manifest;
pub mod reader;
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

const BUNDLE_HEADER_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(128);
// We need a large limit here as the payload header may contain a block index.
const PAYLOAD_HEADER_SIZE_LIMIT: NumBytes = NumBytes::mebibytes(32);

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
const SIGNATURES_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(256);
/// Maximum DER-encoded CMS message size accepted in a bundle signature section.
pub const MAX_CMS_SIGNATURE_SIZE: usize = 16 * 1024;
const MAX_CMS_SIGNATURES: usize = 16;

/// Compute the encoded header hash using the algorithm declared by the bundle.
pub fn bundle_hash(bundle: &Path) -> BundleResult<HashDigest> {
    let bundle_file =
        BufReader::new(std::fs::File::open(bundle).whatever("unable to open bundle file")?);
    let mut source = SeekReader::new(bundle_file)?;
    let _ = expect_start(&mut source, format::tags::BUNDLE)?;
    let mut header_bytes = Vec::new();
    let start = expect_start(&mut source, format::tags::BUNDLE_HEADER)?;
    read_into_vec(
        &mut source,
        &mut header_bytes,
        start,
        BUNDLE_HEADER_SIZE_LIMIT,
    )?;
    let bundle_header = decode_slice::<BundleHeader>(&header_bytes)?;
    let hash_algorithm = bundle_header.hash_algorithm;
    Ok(hash_algorithm.hash(&header_bytes))
}

/// Encode the header hash as the metadata to be signed by an external signer.
pub fn signed_metadata(bundle: &Path) -> BundleResult<Vec<u8>> {
    let hash = bundle_hash(bundle)?;
    let metadata = SignedMetadata { header_hash: hash };
    Ok(format::encode::to_vec(
        &metadata,
        format::tags::SIGNED_METADATA,
    ))
}

/// Check that an externally produced CMS signature signs the header of `bundle`.
///
/// This does not verify the signature itself or its certificates, which
/// [`signature::check_signatures`] does. Run it before [`add_bundle_signature`] to catch
/// a signature of the wrong bundle.
pub fn check_signed_bundle(bundle: &Path, signature: &[u8]) -> BundleResult<()> {
    if signature.len() > MAX_CMS_SIGNATURE_SIZE {
        return Err(BundleError::Limit.report("CMS signature exceeds the 16 KiB size limit"));
    }
    let inspection = rugix_pki::inspect_cms(signature).whatever("invalid CMS signature")?;
    let Some(content) = inspection.content else {
        reportify::bail!("CMS signature has no signed content");
    };
    let metadata = decode_slice::<SignedMetadata>(&content)?;
    if metadata.header_hash != bundle_hash(bundle)? {
        reportify::bail!("signature does not sign this bundle");
    }
    Ok(())
}

/// Append an externally produced CMS signature and atomically write a bundle copy.
///
/// The input and output must refer to different files. Existing signatures and
/// encoded payloads are preserved; this function stores the supplied signature without
/// checking it. See [`check_signed_bundle`].
pub fn add_bundle_signature(bundle: &Path, signature: Vec<u8>, out: &Path) -> BundleResult<()> {
    if paths_refer_to_same_file(bundle, out)? {
        reportify::bail!("input and output bundle must be different files");
    }
    let bundle_file =
        BufReader::new(std::fs::File::open(bundle).whatever("unable to open bundle file")?);
    let mut source = SeekReader::new(bundle_file)?;
    let _ = expect_start(&mut source, format::tags::BUNDLE)?;
    // Copy the header as is.
    let mut header_bytes = Vec::new();
    let start = expect_start(&mut source, format::tags::BUNDLE_HEADER)?;
    read_into_vec(
        &mut source,
        &mut header_bytes,
        start,
        BUNDLE_HEADER_SIZE_LIMIT,
    )?;
    // Read existing signatures.
    let mut signatures = read_optional_metadata(&mut source)?.unwrap_or_default();
    signatures.cms_signatures.push(Bytes { raw: signature });
    validate_signatures(&signatures)?;
    let signature_bytes = format::encode::to_vec(&signatures, format::tags::SIGNATURES);
    if signature_bytes.len() as u64 > SIGNATURES_SIZE_LIMIT.get() {
        return Err(BundleError::Limit.report("signature section exceeds the 256 KiB size limit"));
    }
    atomic_output(out, |bundle_file| {
        write_segment_start(bundle_file, format::tags::BUNDLE)
            .whatever("unable to write bundle root")?;
        bundle_file
            .write_all(&header_bytes)
            .whatever("unable to write bundle header")?;
        bundle_file
            .write_all(&signature_bytes)
            .whatever("unable to write signatures")?;
        // At this point, we are in the payloads section in the source file.
        write_segment_start(bundle_file, format::tags::PAYLOADS)
            .whatever("unable to write payload section")?;
        // Closing tags are copied as well.
        std::io::copy(&mut source.into_inner(), bundle_file)
            .whatever("unable to copy bundle data")?;
        Ok(())
    })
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

pub(crate) fn paths_refer_to_same_file(input: &Path, output: &Path) -> BundleResult<bool> {
    if input == output {
        return Ok(true);
    }
    let input = std::fs::canonicalize(input).whatever("unable to resolve input bundle path")?;
    match std::fs::canonicalize(output) {
        Ok(output) => Ok(input == output),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).whatever("unable to resolve output bundle path"),
    }
}

/// Bound per-signature parsing work and the number of cryptographic attempts.
fn validate_signatures(signatures: &format::Signatures) -> BundleResult<()> {
    if signatures.cms_signatures.len() > MAX_CMS_SIGNATURES {
        return Err(BundleError::Limit.report("bundle exceeds the 16 CMS signature limit"));
    }
    if signatures
        .cms_signatures
        .iter()
        .any(|signature| signature.raw.len() > MAX_CMS_SIGNATURE_SIZE)
    {
        return Err(BundleError::Limit.report("CMS signature exceeds the 16 KiB size limit"));
    }
    Ok(())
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
