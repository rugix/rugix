//! Encryption of bundles with a content key, and key envelopes that wrap it.
//!
//! An encrypted bundle is encrypted with a random [`ContentKey`]. Its stored header is
//! a [`SealedBundleHeader`](crate::format::SealedBundleHeader), which carries the
//! encryption parameters in the clear and the
//! [`BundleHeader`](crate::format::BundleHeader) encrypted. Signatures sign the stored
//! header, so they cover the encryption parameters, including a commitment to the content
//! key, and the encrypted header. Payload headers and payload blocks are encrypted as
//! well.
//!
//! A bundle does not say who may decrypt it. [Key envelopes](envelope) wrap its content
//! key for recipients. They are delivered separately from the bundle or embedded in its
//! unsigned metadata, and adding them does not change the bundle hash.
//!
//! [`ParsedBundle::authenticate`](crate::ParsedBundle::authenticate) authenticates the
//! stored header, with its signatures or a trusted bundle hash, before it uses any key
//! envelope or decrypts anything. A content key unlocks a bundle only if it matches the
//! authenticated commitment, so a wrong or tampered key envelope cannot make a bundle
//! decrypt to anything other than the signed content.
//!
//! # Scheme 1
//!
//! [`SCHEME_V1`] fixes the following constructions, with all-zero bytes as `0^n` bits
//! and big-endian integers as `BE32` and `BE64`:
//!
//! - The content key `K` consists of 32 random bytes. Several bundles may share it.
//! - The commitment is `C = HMAC-SHA-512(K, "rugix-key-commitment-v1")`, all 64 bytes.
//! - Each bundle has a random salt of 32 bytes. With `PRK = HKDF-Extract-SHA-512(salt,
//!   K)`, the bundle uses the 32-byte keys `K_meta = HKDF-Expand-SHA-512(PRK,
//!   "rugix-v1-metadata" || 0x00 || cipher)` and `K_data = HKDF-Expand-SHA-512(PRK,
//!   "rugix-v1-blocks" || 0x00 || cipher)`, where `cipher` is the name of the cipher as
//!   stored in the bundle, for example `aes-256-gcm`.
//! - The [`Cipher`] is AES-256-GCM or ChaCha20-Poly1305 with 12-byte nonces, 16-byte tags
//!   appended to the ciphertext, and empty associated data.
//! - The bundle header is encrypted with `K_meta` and the nonce `0^96`.
//! - The header of payload `i` is encrypted with `K_meta` and the nonce `BE32(i + 1) ||
//!   0^64`.
//! - The stored block `j` of payload `i`, after compression, is encrypted with `K_data`
//!   and the nonce `BE32(i) || BE64(j)`. Stored blocks are counted in the order in which
//!   they are stored, so deduplicated blocks do not count.
//!
//! Encrypted payloads must use a block encoding, so that every block is verified.
//!
//! Nonces never repeat under a key, because they are derived from positions. With
//! AES-256-GCM, the confidentiality bound still depends on the amount of data encrypted
//! under `K_data`. Following the single-key analysis of RFC 9001, Appendix B.1.1, the
//! advantage of an attacker is about `2^-55` for a bundle of 1 TiB and below `2^-70` for
//! bundles of a few GiB, which leaves ample margin for realistic updates.

pub mod envelope;
mod keys;
mod sealing;

pub use self::keys::ContentKey;
pub use self::keys::KEY_COMMITMENT_SIZE;
pub use self::keys::KEY_SIZE;
pub use self::keys::KeyCommitment;
pub use self::keys::PreSharedKey;
pub use self::keys::PreSharedKeyId;
pub(crate) use self::sealing::BundleKeys;
pub use self::sealing::BundleSealer;
pub use self::sealing::Cipher;
pub use self::sealing::SALT_SIZE;
pub use self::sealing::UnknownCipherError;

use reportify::bail;

use crate::BundleResult;
use crate::format::BundleEncryption;

/// Encryption scheme of the bundles that this version creates and reads.
pub const SCHEME_V1: u32 = 1;

/// Check the encryption parameters of a bundle and return its key commitment.
pub fn check_encryption(encryption: &BundleEncryption) -> BundleResult<KeyCommitment> {
    if encryption.scheme != SCHEME_V1 {
        bail!(
            "unsupported encryption scheme {}, this version supports scheme {SCHEME_V1}",
            encryption.scheme
        );
    }
    if encryption.salt.raw.len() != SALT_SIZE {
        bail!("encryption salt must have {SALT_SIZE} bytes");
    }
    KeyCommitment::from_slice(&encryption.key_commitment.raw)
}

#[cfg(test)]
mod tests {
    use super::BundleKeys;
    use super::Cipher;
    use super::ContentKey;
    use super::PreSharedKey;
    use crate::format::KeyEnvelope;

    /// Verifies the constructions of scheme 1 against vectors computed independently
    /// with the Python `cryptography` package, so that a change of a label, nonce, or
    /// key derivation cannot go unnoticed.
    #[test]
    fn scheme_1_matches_independent_vectors() {
        let key = ContentKey::from_bytes(zeroize::Zeroizing::new(std::array::from_fn(|i| i as u8)));
        let psk = PreSharedKey::from_pem(
            pem_rfc7468::encode_string(
                "RUGIX PRESHARED KEY",
                pem_rfc7468::LineEnding::LF,
                &std::array::from_fn::<u8, 32, _>(|i| 32 + i as u8),
            )
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let commitment = key.commitment();
        assert_eq!(
            commitment.to_string(),
            "11e767a139d57182103a6019b29ea5db9268b4401b6f0b438394f36fafef5d77\
             e0a6f372dde9eeadc325f31696e6656d5aca6a54a730393b5a915c25e096a21d"
        );
        assert_eq!(psk.id().to_string(), "81709be35473786600b4c44391e96b5d");
        let envelope = KeyEnvelope::new(&key, std::slice::from_ref(&psk)).unwrap();
        assert_eq!(
            hex::encode(&envelope.psk_recipients[0].wrapped_key.raw),
            "188dd6b8867931806fc3d66302e95944ef940eb12f546976bf87b4ed01300fb1a58fdaf9e3888bec"
        );
        for (cipher, header, payload_header, block) in [
            (
                Cipher::Aes256Gcm,
                "feaa9819fda2789164785b6ba1a5c3f06f4b23286ce3",
                "5a210e8c969ab7efac21e9815f2713e979e8679e100a562197e31e256e55",
                "8d267cb75cf2c3271d5cd07fd5c9b45a427603438b",
            ),
            (
                Cipher::ChaCha20Poly1305,
                "8ff39eaa20c123f0cb08ffaf18e0877cedffcf41dc4d",
                "ad36fe451d3d5286bbd8f89a2593599adba87ef7595f28780a05a6072799",
                "f71b10a5174c307e8ce94426616fc2894f73a240f7",
            ),
        ] {
            let keys = BundleKeys::derive(&key, cipher, &[0xa5; 32]).unwrap();
            let sealed = |result: crate::BundleResult<Vec<u8>>| hex::encode(result.unwrap());
            assert_eq!(sealed(keys.seal_header(b"header".to_vec())), header);
            assert_eq!(
                sealed(keys.seal_payload_header(0, b"payload header".to_vec())),
                payload_header
            );
            assert_eq!(sealed(keys.seal_block(1, 2, b"block".to_vec())), block);
        }
    }
}
