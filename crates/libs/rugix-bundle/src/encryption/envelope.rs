//! Key envelopes, which wrap a content key for the recipients that may decrypt bundles.
//!
//! A [`KeyEnvelope`] names the content key that it wraps by the key's
//! [commitment](KeyCommitment) and lists recipients, each with the content key wrapped
//! for it. Recipients of types that a reader does not know are skipped. A key envelope
//! file contains one encoded envelope, and bundles can embed envelopes in their unsigned
//! metadata with [`add_key_envelope`]. Neither changes the bundle hash.
//!
//! Envelopes are neither secret nor trusted. [`resolve_content_key`] accepts a content
//! key only if it matches the commitment that the reader got from the signed header.
//!
//! # Pre-shared Key Recipients
//!
//! A recipient holding a [`PreSharedKey`] `PSK` is named by the key's
//! [identifier](PreSharedKey::id). The content key `K` with commitment `C` is wrapped
//! with AES-256-KW (RFC 3394) under the key `HKDF-SHA-512(salt = C, IKM = PSK, info =
//! "rugix-psk-wrap-v1")` of 32 bytes, which yields 40 bytes.
//!
//! # Future Recipient Types
//!
//! Recipients holding a public key are a planned extension. They will be a new optional
//! recipient tag, so that neither bundles nor pre-shared key recipients change, and
//! readers that do not know them skip them. The intended design:
//!
//! - The content key is wrapped with HPKE (RFC 9180) in base mode, by default with
//!   DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and AES-256-GCM, because TPMs and secure
//!   elements support P-256 key agreement. A recipient is named by the SHA-256 hash of
//!   its DER-encoded public key, the HPKE `info` is `"rugix-hpke-v1" || C`, and the
//!   recipient name is the associated data. The SHA-256 based suite is independent of the
//!   SHA-512 based key derivation of scheme 1, which starts from the unwrapped content
//!   key.
//! - Post-quantum protection uses a single hybrid KEM that combines ML-KEM-768 with a
//!   classical key agreement. Two recipients of one envelope, one classical and one
//!   post-quantum, would not do: any one of them unwraps the content key.
//! - HPKE PSK mode requires both a device key and a pre-shared key.
//! - Devices unwrap with keys in files or through an external command, for keys held by a
//!   TPM or a secure element.

use std::io::Read;
use std::path::Path;

use aws_lc_rs::key_wrap::AES_256;
use aws_lc_rs::key_wrap::AesKek;
use aws_lc_rs::key_wrap::KeyWrap;
use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use tracing::debug;
use zeroize::Zeroizing;

use super::keys::ContentKey;
use super::keys::KEY_SIZE;
use super::keys::KeyCommitment;
use super::keys::PreSharedKey;
use super::keys::PreSharedKeyId;
use super::keys::derive_key;
use crate::BundleError;
use crate::BundleResult;
use crate::format::Bytes;
use crate::format::KeyEnvelope;
use crate::format::KeyEnvelopes;
use crate::format::PskRecipient;
use crate::format::StoredBundleHeader;
use crate::format::decode::Decoder;
use crate::format::tags;
use crate::metadata::rewrite_optional_metadata;

/// Format version of the key envelopes that this version creates and reads.
pub const KEY_ENVELOPE_VERSION: u32 = 1;

/// Largest encoded key envelope.
pub const KEY_ENVELOPE_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(64);

/// Largest number of key envelopes embedded in a bundle.
pub const MAX_EMBEDDED_KEY_ENVELOPES: usize = 16;

/// Largest section of key envelopes embedded in a bundle.
pub const KEY_ENVELOPES_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(256);

const PSK_WRAP_LABEL: &[u8] = b"rugix-psk-wrap-v1";
const WRAPPED_KEY_SIZE: usize = KEY_SIZE + 8;

impl KeyEnvelope {
    /// Create an envelope wrapping `key` for the holders of `psks`.
    pub fn new(key: &ContentKey, psks: &[PreSharedKey]) -> BundleResult<Self> {
        let commitment = key.commitment();
        let psk_recipients = psks
            .iter()
            .map(|psk| {
                Ok(PskRecipient {
                    key_id: Bytes {
                        raw: psk.id().as_bytes().to_vec(),
                    },
                    wrapped_key: Bytes {
                        raw: wrap_with_psk(key, &commitment, psk)?,
                    },
                })
            })
            .collect::<BundleResult<_>>()?;
        Ok(Self {
            version: KEY_ENVELOPE_VERSION,
            key_commitment: Bytes {
                raw: commitment.as_bytes().to_vec(),
            },
            psk_recipients,
        })
    }

    /// Decode an envelope, as stored in a key envelope file.
    pub fn decode(bytes: &[u8]) -> BundleResult<Self> {
        if bytes.len() as u64 > KEY_ENVELOPE_SIZE_LIMIT.get() {
            return Err(BundleError::Limit.report(format!(
                "key envelope exceeds the {KEY_ENVELOPE_SIZE_LIMIT} limit"
            )));
        }
        let mut decoder = Decoder::new(bytes, 8, NumBytes::new(bytes.len() as u64));
        let head = decoder.next_atom_head()?;
        if head.tag() != tags::KEY_ENVELOPE {
            bail!("data is not a key envelope");
        }
        let envelope = <Self as crate::format::decode::Decode>::decode(&mut decoder, head)?;
        if !decoder.into_inner().is_empty() {
            bail!("key envelope is followed by trailing data");
        }
        if envelope.version != KEY_ENVELOPE_VERSION {
            bail!(
                "unsupported key envelope version {}, this version supports version \
                {KEY_ENVELOPE_VERSION}",
                envelope.version
            );
        }
        envelope.commitment()?;
        Ok(envelope)
    }

    /// Encode the envelope, as stored in a key envelope file.
    pub fn encode(&self) -> Vec<u8> {
        crate::format::encode::to_vec(self, tags::KEY_ENVELOPE)
    }

    /// Commitment to the content key that the envelope wraps.
    pub fn commitment(&self) -> BundleResult<KeyCommitment> {
        KeyCommitment::from_slice(&self.key_commitment.raw)
    }
}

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

/// Unwrap the content key with `commitment` from `envelopes` with one of `psks`.
///
/// Envelopes for other content keys and recipients for other keys are skipped. Fails
/// unless an unwrapped key matches `commitment`.
///
/// Every recipient that names one of `psks` is tried. The size limits of envelopes bound
/// this work, and each attempt takes microseconds, so that recipients forged with the
/// public identifier of a key cannot hide a genuine recipient behind them.
pub fn resolve_content_key(
    commitment: &KeyCommitment,
    envelopes: &[KeyEnvelope],
    psks: &[PreSharedKey],
) -> BundleResult<ContentKey> {
    let psks = psks.iter().map(|psk| (psk.id(), psk)).collect::<Vec<_>>();
    for envelope in envelopes {
        if envelope.commitment().ok().as_ref() != Some(commitment) {
            continue;
        }
        for recipient in &envelope.psk_recipients {
            let Ok(id) = PreSharedKeyId::from_slice(&recipient.key_id.raw) else {
                continue;
            };
            for (_, psk) in psks.iter().filter(|(psk_id, _)| *psk_id == id) {
                match unwrap_with_psk(&recipient.wrapped_key.raw, commitment, psk) {
                    Ok(key) => return Ok(key),
                    Err(error) => debug!(key_id = %id, ?error, "unable to unwrap content key"),
                }
            }
        }
    }
    let ids = psks
        .iter()
        .map(|(id, _)| id.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "no key envelope for the content key with commitment {commitment} has a recipient \
        for the configured keys [{ids}]"
    )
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

/// Decode the key envelopes embedded in a bundle, skipping invalid ones.
pub(crate) fn decode_embedded(envelopes: &KeyEnvelopes) -> Vec<KeyEnvelope> {
    envelopes
        .entries
        .iter()
        .filter_map(|entry| {
            KeyEnvelope::decode(&entry.raw)
                .inspect_err(|error| {
                    tracing::warn!(?error, "ignoring invalid embedded key envelope")
                })
                .ok()
        })
        .collect()
}

/// Bound the number and size of key envelopes embedded in a bundle.
pub(crate) fn validate_embedded(envelopes: &KeyEnvelopes) -> BundleResult<()> {
    if envelopes.entries.len() > MAX_EMBEDDED_KEY_ENVELOPES {
        return Err(BundleError::Limit.report(format!(
            "bundle exceeds the limit of {MAX_EMBEDDED_KEY_ENVELOPES} key envelopes"
        )));
    }
    Ok(())
}

fn wrap_with_psk(
    key: &ContentKey,
    commitment: &KeyCommitment,
    psk: &PreSharedKey,
) -> BundleResult<Vec<u8>> {
    let mut wrapped = vec![0; WRAPPED_KEY_SIZE];
    let length = psk_key_encryption_key(commitment, psk)?
        .wrap(key.as_bytes(), &mut wrapped)
        .whatever("unable to wrap content key")?
        .len();
    wrapped.truncate(length);
    Ok(wrapped)
}

fn unwrap_with_psk(
    wrapped: &[u8],
    commitment: &KeyCommitment,
    psk: &PreSharedKey,
) -> BundleResult<ContentKey> {
    if wrapped.len() != WRAPPED_KEY_SIZE {
        bail!("wrapped content key must have {WRAPPED_KEY_SIZE} bytes");
    }
    let mut unwrapped = Zeroizing::new([0; KEY_SIZE]);
    let length = psk_key_encryption_key(commitment, psk)?
        .unwrap(wrapped, unwrapped.as_mut_slice())
        .map_err(|_| BundleError::Integrity.report("unable to unwrap content key"))?
        .len();
    if length != KEY_SIZE {
        bail!("unwrapped content key must have {KEY_SIZE} bytes");
    }
    let key = ContentKey::from_bytes(unwrapped);
    if !commitment.matches(&key) {
        return Err(
            BundleError::Integrity.report("unwrapped content key does not match commitment")
        );
    }
    Ok(key)
}

/// Key with which a content key is wrapped for the holders of `psk`.
fn psk_key_encryption_key(commitment: &KeyCommitment, psk: &PreSharedKey) -> BundleResult<AesKek> {
    let kek = derive_key(commitment.as_bytes(), psk.as_bytes(), PSK_WRAP_LABEL);
    AesKek::new(&AES_256, kek.as_slice()).whatever("unable to create key encryption key")
}

#[cfg(test)]
mod tests {
    use super::KeyEnvelope;
    use super::resolve_content_key;
    use crate::encryption::ContentKey;
    use crate::encryption::PreSharedKey;

    /// Verifies that an envelope round-trips through its encoding and yields the content
    /// key to every listed recipient, but not to others, and that an encoding with
    /// trailing bytes is rejected.
    #[test]
    fn envelopes_unwrap_for_their_recipients_only() {
        let key = ContentKey::generate().unwrap();
        let recipients = [
            PreSharedKey::generate().unwrap(),
            PreSharedKey::generate().unwrap(),
        ];
        let stranger = PreSharedKey::generate().unwrap();
        let envelope = KeyEnvelope::new(&key, &recipients).unwrap();
        let envelopes = [KeyEnvelope::decode(&envelope.encode()).unwrap()];
        let commitment = key.commitment();

        for recipient in recipients {
            let resolved = resolve_content_key(&commitment, &envelopes, &[recipient]).unwrap();
            assert!(commitment.matches(&resolved));
        }
        assert!(resolve_content_key(&commitment, &envelopes, &[stranger]).is_err());
        let other = ContentKey::generate().unwrap().commitment();
        assert!(resolve_content_key(&other, &envelopes, &[]).is_err());
        let mut trailing = envelope.encode();
        trailing.push(0);
        assert!(KeyEnvelope::decode(&trailing).is_err());
    }

    /// Verifies that a wrapped key from another envelope does not unwrap under a
    /// different commitment, even for the same pre-shared key.
    #[test]
    fn wrapped_keys_are_bound_to_their_commitment() {
        let psk = PreSharedKey::generate().unwrap();
        let key = ContentKey::generate().unwrap();
        let other = ContentKey::generate().unwrap();
        let mut envelope = KeyEnvelope::new(&key, std::slice::from_ref(&psk)).unwrap();
        envelope.key_commitment.raw = other.commitment().as_bytes().to_vec();
        assert!(resolve_content_key(&other.commitment(), &[envelope], &[psk]).is_err());
    }
}
