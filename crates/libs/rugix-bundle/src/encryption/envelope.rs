//! Key envelope files and key envelopes embedded in bundles.
//!
//! Key envelopes are defined by the trusted core, see
//! [`rugix_bundle_core::encryption::envelope`]. This module reads envelope files and
//! embeds envelopes in the unsigned metadata of a bundle, which does not change the
//! bundle hash.

use std::io::Read;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
#[doc(inline)]
pub use rugix_bundle_core::encryption::envelope::*;

use crate::BundleError;
use crate::BundleResult;
use crate::format::Bytes;
use crate::format::KeyEnvelope;
use crate::format::KeyEnvelopes;
use crate::format::StoredBundleHeader;
use crate::metadata::rewrite_optional_metadata;

/// Read a key envelope file without decoding it.
pub fn read_key_envelope_file(path: &Path) -> BundleResult<Vec<u8>> {
    let file = std::fs::File::open(path)
        .whatever("unable to open key envelope file")
        .field_debug("path", path)?;
    let mut bytes = Vec::new();
    file.take(KEY_ENVELOPE_SIZE_LIMIT.get() + 1)
        .read_to_end(&mut bytes)
        .whatever("unable to read key envelope file")
        .field_debug("path", path)?;
    if bytes.len() as u64 > KEY_ENVELOPE_SIZE_LIMIT.get() {
        return Err(BundleError::Limit.report(format!(
            "key envelope file {path:?} exceeds the {KEY_ENVELOPE_SIZE_LIMIT} limit"
        )));
    }
    Ok(bytes)
}

/// Embed a key envelope in a bundle and atomically write the result to `out`.
///
/// The envelope must wrap the content key of an encrypted bundle. The bundle hash and
/// signatures do not change.
pub fn add_key_envelope(bundle: &Path, envelope: &[u8], out: &Path) -> BundleResult<()> {
    let commitment = KeyEnvelope::decode(envelope)?.commitment()?;
    rewrite_optional_metadata(bundle, out, |header, metadata| {
        let StoredBundleHeader::Sealed(header) = header else {
            bail!("only encrypted bundles take key envelopes");
        };
        if super::check_encryption(&header.encryption)? != commitment {
            bail!("key envelope wraps the content key of a different bundle");
        }
        metadata
            .key_envelopes
            .get_or_insert_with(KeyEnvelopes::default)
            .entries
            .push(Bytes {
                raw: envelope.to_vec(),
            });
        Ok(())
    })
}
