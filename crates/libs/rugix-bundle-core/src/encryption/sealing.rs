//! Ciphers and the keys that a content key derives for one bundle.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::aead;
use aws_lc_rs::aead::Aad;
use aws_lc_rs::aead::LessSafeKey;
use aws_lc_rs::aead::Nonce;
use aws_lc_rs::aead::UnboundKey;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;

use super::keys::ContentKey;
use super::keys::derive_key;
use crate::BundleError;
use crate::BundleResult;

/// Size of the salt of an encrypted bundle in bytes.
pub const SALT_SIZE: usize = 32;

const METADATA_KEY_LABEL: &[u8] = b"rugix-v1-metadata";
const BLOCK_KEY_LABEL: &[u8] = b"rugix-v1-blocks";

/// Authenticated cipher with which a bundle is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// AES-256-GCM.
    #[default]
    Aes256Gcm,
    /// ChaCha20-Poly1305, which is faster on CPUs without AES instructions.
    ChaCha20Poly1305,
}

impl Cipher {
    /// Name of the cipher, as stored in bundles.
    pub fn as_str(self) -> &'static str {
        match self {
            Cipher::Aes256Gcm => "aes-256-gcm",
            Cipher::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Cipher::Aes256Gcm => &aead::AES_256_GCM,
            Cipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

impl FromStr for Cipher {
    type Err = UnknownCipherError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "aes-256-gcm" => Ok(Cipher::Aes256Gcm),
            "chacha20-poly1305" => Ok(Cipher::ChaCha20Poly1305),
            _ => Err(UnknownCipherError),
        }
    }
}

impl fmt::Display for Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error parsing an unknown cipher name.
#[derive(Debug, thiserror::Error)]
#[error("unknown cipher, expected `aes-256-gcm` or `chacha20-poly1305`")]
pub struct UnknownCipherError;

/// Keys with which a bundle builder encrypts one bundle.
///
/// Only encrypts. Decryption happens inside this crate, after authentication.
pub struct BundleSealer(BundleKeys);

impl BundleSealer {
    /// Derive the keys of a bundle with the given content key, cipher, and salt.
    pub fn new(key: &ContentKey, cipher: Cipher, salt: &[u8]) -> BundleResult<Self> {
        BundleKeys::derive(key, cipher, salt).map(Self)
    }

    /// Encrypt the bundle header.
    pub fn seal_header(&self, header: Vec<u8>) -> BundleResult<Vec<u8>> {
        self.0.seal_header(header)
    }

    /// Encrypt the header of payload `payload`.
    pub fn seal_payload_header(&self, payload: usize, header: Vec<u8>) -> BundleResult<Vec<u8>> {
        self.0.seal_payload_header(payload, header)
    }

    /// Encrypt the stored block `block` of payload `payload`.
    pub fn seal_block(&self, payload: usize, block: u64, data: Vec<u8>) -> BundleResult<Vec<u8>> {
        self.0.seal_block(payload, block, data)
    }
}

/// Keys that a content key derives for one bundle, given its salt.
pub(crate) struct BundleKeys {
    metadata: LessSafeKey,
    blocks: LessSafeKey,
}

impl BundleKeys {
    /// Derive the keys of a bundle with the given cipher and salt.
    pub(crate) fn derive(key: &ContentKey, cipher: Cipher, salt: &[u8]) -> BundleResult<Self> {
        if salt.len() != SALT_SIZE {
            bail!("encryption salt must have {SALT_SIZE} bytes");
        }
        // Binding the keys to the cipher keeps one key from being used with two ciphers.
        let derive = |label: &[u8]| {
            let info = [label, &[0], cipher.as_str().as_bytes()].concat();
            let key = derive_key(salt, key.as_bytes(), &info);
            UnboundKey::new(cipher.algorithm(), key.as_slice())
                .map(LessSafeKey::new)
                .whatever("unable to create cipher key")
        };
        Ok(Self {
            metadata: derive(METADATA_KEY_LABEL)?,
            blocks: derive(BLOCK_KEY_LABEL)?,
        })
    }

    /// Encrypt the bundle header.
    pub(crate) fn seal_header(&self, header: Vec<u8>) -> BundleResult<Vec<u8>> {
        seal(&self.metadata, [0; aead::NONCE_LEN], header)
    }

    /// Decrypt the bundle header.
    pub(crate) fn open_header(&self, sealed: Vec<u8>) -> BundleResult<Vec<u8>> {
        open(
            &self.metadata,
            [0; aead::NONCE_LEN],
            sealed,
            "bundle header",
        )
    }

    /// Encrypt the header of payload `payload`.
    pub(crate) fn seal_payload_header(
        &self,
        payload: usize,
        header: Vec<u8>,
    ) -> BundleResult<Vec<u8>> {
        seal(&self.metadata, payload_header_nonce(payload)?, header)
    }

    /// Decrypt the header of payload `payload`.
    pub(crate) fn open_payload_header(
        &self,
        payload: usize,
        sealed: Vec<u8>,
    ) -> BundleResult<Vec<u8>> {
        open(
            &self.metadata,
            payload_header_nonce(payload)?,
            sealed,
            "payload header",
        )
    }

    /// Encrypt the stored block `block` of payload `payload`.
    pub(crate) fn seal_block(
        &self,
        payload: usize,
        block: u64,
        data: Vec<u8>,
    ) -> BundleResult<Vec<u8>> {
        seal(&self.blocks, block_nonce(payload, block)?, data)
    }

    /// Decrypt the stored block `block` of payload `payload`.
    pub(crate) fn open_block(
        &self,
        payload: usize,
        block: u64,
        sealed: Vec<u8>,
    ) -> BundleResult<Vec<u8>> {
        open(
            &self.blocks,
            block_nonce(payload, block)?,
            sealed,
            "payload block",
        )
    }
}

/// Nonce `BE32(payload + 1) || 0^64` of a payload header.
fn payload_header_nonce(payload: usize) -> BundleResult<[u8; aead::NONCE_LEN]> {
    let number = u32::try_from(payload)
        .ok()
        .and_then(|payload| payload.checked_add(1))
        .ok_or_else(|| whatever!("payload index exceeds the encryption nonce space"))?;
    let mut nonce = [0; aead::NONCE_LEN];
    nonce[..4].copy_from_slice(&number.to_be_bytes());
    Ok(nonce)
}

/// Nonce `BE32(payload) || BE64(block)` of a stored block.
fn block_nonce(payload: usize, block: u64) -> BundleResult<[u8; aead::NONCE_LEN]> {
    let payload =
        u32::try_from(payload).whatever("payload index exceeds the encryption nonce space")?;
    let mut nonce = [0; aead::NONCE_LEN];
    nonce[..4].copy_from_slice(&payload.to_be_bytes());
    nonce[4..].copy_from_slice(&block.to_be_bytes());
    Ok(nonce)
}

fn seal(
    key: &LessSafeKey,
    nonce: [u8; aead::NONCE_LEN],
    mut data: Vec<u8>,
) -> BundleResult<Vec<u8>> {
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
        .whatever("unable to encrypt bundle data")?;
    Ok(data)
}

fn open(
    key: &LessSafeKey,
    nonce: [u8; aead::NONCE_LEN],
    mut sealed: Vec<u8>,
    what: &str,
) -> BundleResult<Vec<u8>> {
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut sealed,
        )
        .map_err(|_| BundleError::Integrity.report(format!("unable to decrypt {what}")))?
        .len();
    sealed.truncate(length);
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::BundleKeys;
    use super::Cipher;
    use crate::encryption::ContentKey;

    /// Verifies that sealed data opens only at the position it was sealed for, with
    /// either cipher.
    #[test]
    fn sealed_data_opens_only_at_its_position() {
        let key = ContentKey::generate().unwrap();
        for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
            let keys = BundleKeys::derive(&key, cipher, &[7; 32]).unwrap();
            let block = keys.seal_block(1, 2, b"block".to_vec()).unwrap();
            assert_eq!(keys.open_block(1, 2, block.clone()).unwrap(), b"block");
            assert!(keys.open_block(1, 3, block.clone()).is_err());
            assert!(keys.open_block(2, 2, block.clone()).is_err());
            assert!(keys.open_payload_header(1, block).is_err());

            let header = keys.seal_payload_header(0, b"header".to_vec()).unwrap();
            assert_eq!(
                keys.open_payload_header(0, header.clone()).unwrap(),
                b"header"
            );
            assert!(keys.open_header(header).is_err());

            let other = BundleKeys::derive(&key, cipher, &[8; 32]).unwrap();
            let sealed = keys.seal_header(b"bundle".to_vec()).unwrap();
            assert_eq!(keys.open_header(sealed.clone()).unwrap(), b"bundle");
            assert!(other.open_header(sealed).is_err());
        }
    }
}
