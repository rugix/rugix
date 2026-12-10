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

#[doc(inline)]
pub use rugix_bundle_core::BLOCK_SIZE_LIMIT;
#[doc(inline)]
pub use rugix_bundle_core::block_size_limit;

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
    use rugix_bundle_core::TrustConfig;
    use si_crypto_hashes::HashDigest;

    use rugix_admission::AdmissionPolicy;

    use crate::BundleResult;
    use crate::reader::AdmittedReader;
    use crate::reader::BundleReader;

    /// Open a bundle whose header must have the trusted hash `hash`, and admit it without
    /// checking its compatibility.
    #[expect(
        clippy::disallowed_methods,
        reason = "tests trust and admit the bundles they build"
    )]
    pub(crate) fn open_pinned(
        reader: BundleReader,
        hash: HashDigest,
    ) -> BundleResult<AdmittedReader> {
        let root = rugix_authorization::Authority::root_operator();
        let pinned = root
            .authorize_install(&rugix_authorization::InstallRequest {
                bundle_hash: Some(hash),
                ..rugix_authorization::InstallRequest::default()
            })
            .unwrap();
        let reader = reader.authenticate(&TrustConfig::empty(), pinned.overrides(), &[])?;
        let lifecycle = root.authorize_app_lifecycle(true, false).unwrap();
        let floor = match reader.bundle().scope()? {
            rugix_admission::Scope::App(app) => {
                Some(rugix_admission::AppFloor::loaded(&(), &app, None, None))
            }
            _ => None,
        };
        let (reader, _) = reader
            .admit::<()>(
                &AdmissionPolicy::from_device_configuration(
                    false,
                    rugix_admission::BundlePolicy::new(),
                ),
                None,
                floor,
                lifecycle.admission_override(),
                None,
            )?
            .unwrap_or_else(|_| unreachable!("skipped admission never rejects"));
        Ok(reader)
    }
}
