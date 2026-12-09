//! Unsigned metadata between the bundle header and the payloads.
//!
//! Bundles keep their signatures and embedded key envelopes after the header, outside
//! of what the header hash covers, so that both can be added to an existing bundle.
//! [`read_optional_metadata`] reads them and [`rewrite_optional_metadata`] writes a
//! bundle copy with changed metadata.

use std::io::BufReader;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;

use crate::BUNDLE_HEADER_SIZE_LIMIT;
use crate::BundleError;
use crate::BundleResult;
use crate::SIGNATURES_SIZE_LIMIT;
use crate::atomic_output;
use crate::encryption::envelope::KEY_ENVELOPES_SIZE_LIMIT;
use crate::encryption::envelope::validate_embedded;
use crate::format::KeyEnvelopes;
use crate::format::Signatures;
use crate::format::StoredBundleHeader;
use crate::format::decode::decode_slice;
use crate::format::stlv::Read as StlvRead;
use crate::format::stlv::write_segment_start;
use crate::format::tags;
use crate::format::{self};
use crate::paths_refer_to_same_file;
use crate::reader::expect_atom_head;
use crate::reader::expect_start;
use crate::reader::read_into_vec;
use crate::reader::read_until_start;
use crate::reader::skip_optional;
use crate::seek_reader::SeekReader;
use crate::signature::validate_signatures;

/// Signatures and key envelopes of a bundle.
#[derive(Debug, Default)]
pub(crate) struct OptionalMetadata {
    pub(crate) signatures: Option<Signatures>,
    pub(crate) key_envelopes: Option<KeyEnvelopes>,
}

impl OptionalMetadata {
    /// Encode the metadata, checking its limits.
    fn encode(&self) -> BundleResult<Vec<u8>> {
        let mut encoded = Vec::new();
        if let Some(signatures) = &self.signatures {
            validate_signatures(signatures)?;
            let section = format::encode::to_vec(signatures, tags::SIGNATURES);
            if section.len() as u64 > SIGNATURES_SIZE_LIMIT.get() {
                return Err(
                    BundleError::Limit.report("signature section exceeds the 256 KiB size limit")
                );
            }
            encoded.extend(section);
        }
        if let Some(envelopes) = &self.key_envelopes {
            validate_embedded(envelopes)?;
            let section = format::encode::to_vec(envelopes, tags::KEY_ENVELOPES);
            if section.len() as u64 > KEY_ENVELOPES_SIZE_LIMIT.get() {
                return Err(BundleError::Limit.report(format!(
                    "key envelope section exceeds the {KEY_ENVELOPES_SIZE_LIMIT} limit"
                )));
            }
            encoded.extend(section);
        }
        Ok(encoded)
    }
}

/// Encoded signature and key envelope segments of a bundle.
#[derive(Debug, Default)]
pub(crate) struct EncodedMetadata {
    pub(crate) signatures: Option<Vec<u8>>,
    pub(crate) key_envelopes: Option<Vec<u8>>,
}

impl EncodedMetadata {
    /// Decode the segments, checking their limits.
    fn decode(&self) -> BundleResult<OptionalMetadata> {
        let signatures = self
            .signatures
            .as_deref()
            .map(decode_slice::<Signatures>)
            .transpose()?;
        if let Some(signatures) = &signatures {
            validate_signatures(signatures)?;
        }
        let key_envelopes = self
            .key_envelopes
            .as_deref()
            .map(decode_slice::<KeyEnvelopes>)
            .transpose()?;
        if let Some(envelopes) = &key_envelopes {
            validate_embedded(envelopes)?;
        }
        Ok(OptionalMetadata {
            signatures,
            key_envelopes,
        })
    }
}

/// Read optional bundle metadata advancing the source to the payload section.
///
/// Returns the encoded segments, which the trusted core decodes. Appends the unknown
/// optional atoms to `unknown` if given, instead of skipping them.
pub(crate) fn read_optional_metadata(
    source: &mut dyn StlvRead,
    mut unknown: Option<&mut Vec<u8>>,
) -> BundleResult<EncodedMetadata> {
    let mut metadata = EncodedMetadata::default();
    loop {
        let head = expect_atom_head(source)?;
        match head.tag() {
            tags::PAYLOADS if head.is_start() => break,
            tags::SIGNATURES if head.is_start() => {
                if metadata.signatures.is_some() {
                    bail!("multiple signature segments");
                }
                let mut bytes = Vec::new();
                read_into_vec(source, &mut bytes, head, SIGNATURES_SIZE_LIMIT)?;
                metadata.signatures = Some(bytes);
            }
            tags::KEY_ENVELOPES if head.is_start() => {
                if metadata.key_envelopes.is_some() {
                    bail!("multiple key envelope segments");
                }
                let mut bytes = Vec::new();
                read_into_vec(source, &mut bytes, head, KEY_ENVELOPES_SIZE_LIMIT)?;
                metadata.key_envelopes = Some(bytes);
            }
            _ => skip_optional(source, head, unknown.as_deref_mut())?,
        }
    }
    Ok(metadata)
}

/// Write a copy of `bundle` to `out` with metadata changed by `change`.
///
/// `change` receives the stored bundle header. The header, unknown optional metadata,
/// and encoded payloads are copied as they are. The input and output must refer to
/// different files.
pub(crate) fn rewrite_optional_metadata(
    bundle: &Path,
    out: &Path,
    change: impl FnOnce(&StoredBundleHeader, &mut OptionalMetadata) -> BundleResult<()>,
) -> BundleResult<()> {
    if paths_refer_to_same_file(bundle, out)? {
        bail!("input and output bundle must be different files");
    }
    let bundle_file =
        BufReader::new(std::fs::File::open(bundle).whatever("unable to open bundle file")?);
    let mut source = SeekReader::new(bundle_file)?;
    let _ = expect_start(&mut source, tags::BUNDLE)?;
    let mut leading_metadata = Vec::new();
    let start = read_until_start(
        &mut source,
        tags::BUNDLE_HEADER,
        Some(&mut leading_metadata),
    )?;
    let mut header_bytes = Vec::new();
    read_into_vec(
        &mut source,
        &mut header_bytes,
        start,
        BUNDLE_HEADER_SIZE_LIMIT,
    )?;
    let header = StoredBundleHeader::decode(&header_bytes)?;
    let mut trailing_metadata = Vec::new();
    let mut metadata =
        read_optional_metadata(&mut source, Some(&mut trailing_metadata))?.decode()?;
    change(&header, &mut metadata)?;
    let metadata = metadata.encode()?;
    atomic_output(out, |bundle_file| {
        write_segment_start(bundle_file, tags::BUNDLE).whatever("unable to write bundle root")?;
        bundle_file
            .write_all(&leading_metadata)
            .whatever("unable to write bundle metadata")?;
        bundle_file
            .write_all(&header_bytes)
            .whatever("unable to write bundle header")?;
        bundle_file
            .write_all(&metadata)
            .whatever("unable to write bundle metadata")?;
        bundle_file
            .write_all(&trailing_metadata)
            .whatever("unable to write bundle metadata")?;
        // At this point, we are in the payloads section in the source file.
        write_segment_start(bundle_file, tags::PAYLOADS)
            .whatever("unable to write payload section")?;
        // Closing tags are copied as well.
        std::io::copy(&mut source.into_inner(), bundle_file)
            .whatever("unable to copy bundle data")?;
        Ok(())
    })
}
