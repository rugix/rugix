#![forbid(unsafe_code)]

//! Create, inspect, and consume Rugix update bundles.
//!
//! A bundle contains a header, optional signatures, and an ordered sequence of
//! payloads. Payloads can use compression, deduplication, and locally stored blocks
//! to reduce download size.
//!
//! The format, authentication, and decryption of bundles belong to the trusted core,
//! [`rugix_bundle_core`]. This crate builds bundles and feeds bundle bytes to the core.
//!
//! - [`reader`] consumes bundles from owned range sources or forward streams. Its
//!   documentation explains the fetch pipeline, verification, and failure handling.
//! - [`builder`] packs a manifest directory into a bundle.
//! - [`manifest`] defines and validates bundle manifests.
//! - [`format`](mod@format) re-exports the bundle format of the core.
//! - [`block_encoding`] builds encoded payloads and block indices.
//! - [`compression`] compresses and decompresses blocks with bounded memory.
//! - [`encryption`] loads keys and embeds key envelopes in bundles.
//! - [`signature`] signs bundles and loads signature settings.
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
use reportify::ResultExt;
use rugix_fs::durable::atomic_file;
use si_crypto_hashes::HashDigest;

use crate::seek_reader::SeekReader;

pub mod block_encoding;
pub mod builder;
pub mod compression;
pub mod encryption;
pub mod manifest;
mod metadata;
pub mod reader;
pub mod schema;
mod seek_reader;
pub mod signature;
pub mod xdelta;

pub(crate) use rugix_bundle_core::BUNDLE_HEADER_SIZE_LIMIT;
#[doc(inline)]
pub use rugix_bundle_core::BUNDLE_MAGIC;
#[doc(inline)]
pub use rugix_bundle_core::BundleError;
#[doc(inline)]
pub use rugix_bundle_core::BundleResult;
pub(crate) use rugix_bundle_core::PAYLOAD_HEADER_SIZE_LIMIT;
pub(crate) use rugix_bundle_core::SIGNATURES_SIZE_LIMIT;
#[doc(inline)]
pub use rugix_bundle_core::format;
pub use seek_reader::SeekReader as StlvSeekReader;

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

#[cfg(test)]
pub(crate) mod testing {
    use rugix_bundle_core::Overrides;
    use rugix_bundle_core::TrustConfig;
    use si_crypto_hashes::HashDigest;

    use crate::BundleResult;
    use crate::reader::AuthenticReader;
    use crate::reader::BundleReader;

    /// Open a bundle whose header must have the trusted hash `hash`.
    #[expect(
        clippy::disallowed_methods,
        reason = "tests trust the bundles they build"
    )]
    pub(crate) fn open_pinned(
        reader: BundleReader,
        hash: HashDigest,
    ) -> BundleResult<AuthenticReader> {
        reader.authenticate(
            &TrustConfig::empty(),
            &Overrides::none().trust_header_hash(hash),
            &[],
        )
    }
}
