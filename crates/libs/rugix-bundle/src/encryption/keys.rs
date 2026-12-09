//! Content keys, pre-shared keys, and key commitments.
//!
//! Keys are stored as PEM files, labeled `RUGIX CONTENT KEY` or `RUGIX PRE-SHARED
//! KEY`, so that one kind of key cannot be used as the other by mistake.

use std::fmt;
use std::io::Read;
use std::path::Path;

use aws_lc_rs::hkdf;
use aws_lc_rs::hmac;
use reportify::ResultExt;
use reportify::bail;
use zeroize::Zeroizing;

use crate::BundleResult;

/// Size of content keys and pre-shared keys in bytes.
pub const KEY_SIZE: usize = 32;

/// Size of a key commitment in bytes.
pub const KEY_COMMITMENT_SIZE: usize = 64;

/// Size of a pre-shared key identifier in bytes.
const PRE_SHARED_KEY_ID_SIZE: usize = 16;

const COMMITMENT_LABEL: &[u8] = b"rugix-key-commitment-v1";
const PRE_SHARED_KEY_ID_LABEL: &[u8] = b"rugix-psk-id-v1";
const CONTENT_KEY_PEM_LABEL: &str = "RUGIX CONTENT KEY";
const PRE_SHARED_KEY_PEM_LABEL: &str = "RUGIX PRESHARED KEY";

/// Upper bound for the size of a key file.
const KEY_FILE_SIZE_LIMIT: u64 = 4096;

/// Random key with which bundles are encrypted.
#[derive(Clone)]
pub struct ContentKey {
    bytes: Zeroizing<[u8; KEY_SIZE]>,
}

impl ContentKey {
    /// Generate a random content key.
    pub fn generate() -> BundleResult<Self> {
        Ok(Self {
            bytes: random_key()?,
        })
    }

    /// Load a content key from a PEM file.
    pub fn load(path: &Path) -> BundleResult<Self> {
        Self::from_pem(&read_key_file(path)?)
    }

    /// Decode a PEM-encoded content key.
    pub fn from_pem(pem: &[u8]) -> BundleResult<Self> {
        Ok(Self {
            bytes: decode_pem_key(pem, CONTENT_KEY_PEM_LABEL)?,
        })
    }

    /// Encode the content key as PEM.
    pub fn to_pem(&self) -> Zeroizing<String> {
        encode_pem_key(CONTENT_KEY_PEM_LABEL, &self.bytes)
    }

    /// Commitment to this content key.
    pub fn commitment(&self) -> KeyCommitment {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, self.bytes.as_slice()),
            COMMITMENT_LABEL,
        );
        KeyCommitment(
            tag.as_ref()
                .try_into()
                .expect("HMAC-SHA-512 tags have 64 bytes"),
        )
    }

    pub(crate) fn from_bytes(bytes: Zeroizing<[u8; KEY_SIZE]>) -> Self {
        Self { bytes }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentKey").finish_non_exhaustive()
    }
}

/// Commitment to a content key, which identifies the key without revealing it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyCommitment([u8; KEY_COMMITMENT_SIZE]);

impl KeyCommitment {
    /// Commitment with the given bytes.
    pub fn from_slice(bytes: &[u8]) -> BundleResult<Self> {
        match bytes.try_into() {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => bail!("key commitment must have {KEY_COMMITMENT_SIZE} bytes"),
        }
    }

    /// Bytes of the commitment.
    pub fn as_bytes(&self) -> &[u8; KEY_COMMITMENT_SIZE] {
        &self.0
    }

    /// Whether `key` is the content key committed to.
    pub fn matches(&self, key: &ContentKey) -> bool {
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA512, key.as_bytes()),
            COMMITMENT_LABEL,
            &self.0,
        )
        .is_ok()
    }
}

impl fmt::Display for KeyCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for KeyCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyCommitment({self})")
    }
}

/// Symmetric key shared by the recipients of a key envelope, such as a fleet of devices.
pub struct PreSharedKey {
    bytes: Zeroizing<[u8; KEY_SIZE]>,
}

impl PreSharedKey {
    /// Generate a random pre-shared key.
    pub fn generate() -> BundleResult<Self> {
        Ok(Self {
            bytes: random_key()?,
        })
    }

    /// Load a pre-shared key from a PEM file.
    pub fn load(path: &Path) -> BundleResult<Self> {
        Self::from_pem(&read_key_file(path)?)
    }

    /// Decode a PEM-encoded pre-shared key.
    pub fn from_pem(pem: &[u8]) -> BundleResult<Self> {
        Ok(Self {
            bytes: decode_pem_key(pem, PRE_SHARED_KEY_PEM_LABEL)?,
        })
    }

    /// Encode the pre-shared key as PEM.
    pub fn to_pem(&self) -> Zeroizing<String> {
        encode_pem_key(PRE_SHARED_KEY_PEM_LABEL, &self.bytes)
    }

    /// Identifier of the key, which key envelopes use to name their recipients.
    ///
    /// The identifier is `HMAC-SHA-512(PSK, "rugix-psk-id-v1")` truncated to 16 bytes.
    pub fn id(&self) -> PreSharedKeyId {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, self.bytes.as_slice()),
            PRE_SHARED_KEY_ID_LABEL,
        );
        PreSharedKeyId(
            tag.as_ref()[..PRE_SHARED_KEY_ID_SIZE]
                .try_into()
                .expect("HMAC-SHA-512 tags are longer than pre-shared key identifiers"),
        )
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreSharedKey")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// Identifier of a [`PreSharedKey`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PreSharedKeyId([u8; PRE_SHARED_KEY_ID_SIZE]);

impl PreSharedKeyId {
    /// Identifier with the given bytes.
    pub fn from_slice(bytes: &[u8]) -> BundleResult<Self> {
        match bytes.try_into() {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => bail!("pre-shared key identifier must have {PRE_SHARED_KEY_ID_SIZE} bytes"),
        }
    }

    /// Bytes of the identifier.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for PreSharedKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for PreSharedKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PreSharedKeyId({self})")
    }
}

/// Derive a 32-byte key with HKDF-SHA-512.
pub(crate) fn derive_key(salt: &[u8], secret: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_SIZE]> {
    let mut key = Zeroizing::new([0; KEY_SIZE]);
    hkdf::Salt::new(hkdf::HKDF_SHA512, salt)
        .extract(secret)
        .expand(&[info], KeyLength)
        .and_then(|okm| okm.fill(key.as_mut_slice()))
        .expect("HKDF-SHA-512 can derive 32 bytes");
    key
}

/// Length of keys derived with HKDF.
struct KeyLength;

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        KEY_SIZE
    }
}

fn random_key() -> BundleResult<Zeroizing<[u8; KEY_SIZE]>> {
    let mut key = Zeroizing::new([0; KEY_SIZE]);
    aws_lc_rs::rand::fill(key.as_mut_slice()).whatever("unable to generate random key")?;
    Ok(key)
}

fn read_key_file(path: &Path) -> BundleResult<Zeroizing<Vec<u8>>> {
    let file = std::fs::File::open(path)
        .whatever("unable to open key file")
        .field_debug("path", path)?;
    let mut content = Zeroizing::new(Vec::new());
    file.take(KEY_FILE_SIZE_LIMIT + 1)
        .read_to_end(&mut content)
        .whatever("unable to read key file")
        .field_debug("path", path)?;
    if content.len() as u64 > KEY_FILE_SIZE_LIMIT {
        bail!("key file {path:?} is too large");
    }
    Ok(content)
}

fn decode_pem_key(pem: &[u8], expected_label: &str) -> BundleResult<Zeroizing<[u8; KEY_SIZE]>> {
    let (label, decoded) = pem_rfc7468::decode_vec(pem).whatever("invalid PEM key")?;
    let decoded = Zeroizing::new(decoded);
    if label != expected_label {
        bail!("expected a PEM key labeled {expected_label:?}, found {label:?}");
    }
    let Ok(bytes) = <[u8; KEY_SIZE]>::try_from(decoded.as_slice()) else {
        bail!("key must have {KEY_SIZE} bytes");
    };
    Ok(Zeroizing::new(bytes))
}

fn encode_pem_key(label: &str, bytes: &[u8; KEY_SIZE]) -> Zeroizing<String> {
    Zeroizing::new(
        pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, bytes)
            .expect("PEM encoding of a key does not fail"),
    )
}

#[cfg(test)]
mod tests {
    use super::ContentKey;
    use super::PreSharedKey;

    /// Verifies that keys round-trip through PEM and that one kind of key is not
    /// accepted as the other.
    #[test]
    fn pem_keys_round_trip_and_keep_their_kind() {
        let content_key = ContentKey::generate().unwrap();
        let pem = content_key.to_pem();
        let decoded = ContentKey::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(decoded.as_bytes(), content_key.as_bytes());
        assert!(PreSharedKey::from_pem(pem.as_bytes()).is_err());

        let psk = PreSharedKey::generate().unwrap();
        let pem = psk.to_pem();
        assert_eq!(
            PreSharedKey::from_pem(pem.as_bytes()).unwrap().id(),
            psk.id()
        );
        assert!(ContentKey::from_pem(pem.as_bytes()).is_err());
    }

    /// Verifies that a commitment matches only the key it commits to.
    #[test]
    fn commitments_match_only_their_key() {
        let key = ContentKey::generate().unwrap();
        let other = ContentKey::generate().unwrap();
        assert!(key.commitment().matches(&key));
        assert!(!key.commitment().matches(&other));
    }
}
