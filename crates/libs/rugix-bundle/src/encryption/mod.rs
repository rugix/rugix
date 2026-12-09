//! Keys and key envelopes of encrypted bundles.
//!
//! The encryption scheme, its keys, and the decryption of bundles belong to the trusted
//! core, see [`rugix_bundle_core::encryption`]. This module loads keys from files and
//! handles key envelope files.

use std::io::Read;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
#[doc(inline)]
pub use rugix_bundle_core::encryption::BundleSealer;
#[doc(inline)]
pub use rugix_bundle_core::encryption::Cipher;
#[doc(inline)]
pub use rugix_bundle_core::encryption::ContentKey;
#[doc(inline)]
pub use rugix_bundle_core::encryption::KEY_COMMITMENT_SIZE;
#[doc(inline)]
pub use rugix_bundle_core::encryption::KEY_SIZE;
#[doc(inline)]
pub use rugix_bundle_core::encryption::KeyCommitment;
#[doc(inline)]
pub use rugix_bundle_core::encryption::PreSharedKey;
#[doc(inline)]
pub use rugix_bundle_core::encryption::PreSharedKeyId;
#[doc(inline)]
pub use rugix_bundle_core::encryption::SALT_SIZE;
#[doc(inline)]
pub use rugix_bundle_core::encryption::SCHEME_V1;
#[doc(inline)]
pub use rugix_bundle_core::encryption::UnknownCipherError;
#[doc(inline)]
pub use rugix_bundle_core::encryption::check_encryption;
use zeroize::Zeroizing;

use crate::BundleResult;

pub mod envelope;

/// Upper bound for the size of a key file.
const KEY_FILE_SIZE_LIMIT: u64 = 4096;

/// Load a content key from a PEM file.
pub fn load_content_key(path: &Path) -> BundleResult<ContentKey> {
    ContentKey::from_pem(&read_key_file(path)?)
}

/// Load a pre-shared key from a PEM file.
pub fn load_pre_shared_key(path: &Path) -> BundleResult<PreSharedKey> {
    PreSharedKey::from_pem(&read_key_file(path)?)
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;
    use std::io::Cursor;
    use std::path::Path;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::Cipher;
    use super::ContentKey;
    use super::PreSharedKey;
    use super::envelope::add_key_envelope;
    use super::envelope::resolve_content_key;
    use crate::BundleError;
    use crate::builder::Encryption;
    use crate::builder::pack_with;
    use crate::bundle_hash;
    use crate::format::BundleHeader;
    use crate::format::KeyEnvelope;
    use crate::format::decode::decode_slice;
    use crate::reader::BundleReader;
    use crate::reader::BundleSource;
    use crate::reader::InspectionReader;

    const SLOT_NAME: &str = "confidential-slot";

    /// Bundle directory with a payload that contains a repeated region.
    fn bundle_dir(block_encoding: &str) -> (TempDir, Vec<u8>) {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("payloads")).unwrap();
        let mut payload = vec![0; 512 * 1024];
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for chunk in payload.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let repeated = payload[..64 * 1024].to_vec();
        payload[256 * 1024..320 * 1024].copy_from_slice(&repeated);
        fs::write(directory.path().join("payloads/weights.bin"), &payload).unwrap();
        fs::write(
            directory.path().join("rugix-bundle.toml"),
            format!(
                "update-type = \"full\"\n[[payloads]]\nfilename = \"weights.bin\"\n\
                delivery = {{ type = \"slot\", slot = \"{SLOT_NAME}\" }}\n\
                block-encoding = {block_encoding}\n"
            ),
        )
        .unwrap();
        (directory, payload)
    }

    fn pack_encrypted(directory: &Path, key: &ContentKey, cipher: Cipher) -> PathBuf {
        let bundle = directory.join("bundle.rugixb");
        let encryption = Encryption {
            key: key.clone(),
            cipher,
        };
        pack_with(directory, &bundle, Some(&encryption)).unwrap();
        bundle
    }

    /// Decode all payloads of an unsealed bundle into memory.
    fn decode_payloads(reader: &mut InspectionReader, directory: &Path) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        while let Some(payload) = reader.next_payload().unwrap() {
            let output = directory.join(format!("output-{}", payloads.len()));
            let target = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&output)
                .unwrap();
            payload.decode_into(target, None, &mut |_| {}).unwrap();
            payloads.push(fs::read(output).unwrap());
        }
        payloads
    }

    /// Verifies that encrypted bundles decode to their payloads with both ciphers, with
    /// and without compression and deduplication, from streams and range sources, once
    /// the content key from an embedded key envelope unseals them.
    #[test]
    fn encrypted_bundles_decode_with_the_content_key() {
        for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
            for block_encoding in [
                r#"{ chunker = "fixed-16" }"#,
                r#"{ chunker = "casync-16", deduplicate = true, compression = { type = "xz", level = 1 } }"#,
            ] {
                let (directory, payload) = bundle_dir(block_encoding);
                let key = ContentKey::generate().unwrap();
                let psk = PreSharedKey::generate().unwrap();
                let bundle = pack_encrypted(directory.path(), &key, cipher);
                let envelope = KeyEnvelope::new(&key, std::slice::from_ref(&psk)).unwrap();
                let embedded = directory.path().join("embedded.rugixb");
                add_key_envelope(&bundle, &envelope.encode(), &embedded).unwrap();
                assert_eq!(
                    bundle_hash(&embedded).unwrap(),
                    bundle_hash(&bundle).unwrap()
                );

                let bytes = fs::read(&embedded).unwrap();
                for source in [
                    BundleSource::StreamSource(Box::new(Cursor::new(bytes.clone()))),
                    BundleSource::from_seekable(File::open(&embedded).unwrap()).unwrap(),
                ] {
                    let mut reader = BundleReader::start(source).unwrap().inspect();
                    assert!(reader.bundle().is_sealed());
                    assert!(reader.header().is_err());
                    assert!(reader.next_payload().is_err());
                    let commitment = reader.bundle().key_commitment().unwrap();
                    let resolved = resolve_content_key(
                        &commitment,
                        reader.bundle().key_envelopes(),
                        std::slice::from_ref(&psk),
                    )
                    .unwrap();
                    reader.unseal(&resolved).unwrap();
                    assert_eq!(
                        decode_payloads(&mut reader, directory.path()),
                        vec![payload.clone()]
                    );
                }
            }
        }
    }

    /// Verifies that an encrypted bundle shows neither its payload nor its metadata, and
    /// that readers without encryption support reject its header.
    #[test]
    fn encrypted_bundles_hide_payloads_and_metadata() {
        let (directory, payload) = bundle_dir(r#"{ chunker = "fixed-16" }"#);
        let key = ContentKey::generate().unwrap();
        let bundle = pack_encrypted(directory.path(), &key, Cipher::Aes256Gcm);
        let bytes = fs::read(&bundle).unwrap();
        let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        assert!(!contains(SLOT_NAME.as_bytes()));
        assert!(!contains(b"weights.bin"));
        assert!(!contains(&payload[..64]));

        let reader =
            BundleReader::start(BundleSource::from_seekable(File::open(&bundle).unwrap()).unwrap())
                .unwrap()
                .inspect();
        assert!(decode_slice::<BundleHeader>(reader.bundle().header_raw()).is_err());
    }

    /// Verifies that a different content key does not unseal a bundle and that modified
    /// payload data fails to decrypt.
    #[test]
    fn wrong_keys_and_modified_payloads_are_rejected() {
        let (directory, _) = bundle_dir(r#"{ chunker = "fixed-16" }"#);
        let key = ContentKey::generate().unwrap();
        let bundle = pack_encrypted(directory.path(), &key, Cipher::Aes256Gcm);

        let open = |bytes: Vec<u8>| {
            BundleReader::start(BundleSource::StreamSource(Box::new(Cursor::new(bytes))))
                .unwrap()
                .inspect()
        };
        let mut bytes = fs::read(&bundle).unwrap();
        let error = open(bytes.clone())
            .unseal(&ContentKey::generate().unwrap())
            .unwrap_err();
        assert_eq!(BundleError::of(&error), BundleError::Integrity);

        let last = bytes.len() - 64;
        bytes[last] ^= 1;
        let mut reader = open(bytes);
        reader.unseal(&key).unwrap();
        let payload = reader.next_payload().unwrap().unwrap();
        let target = tempfile::tempfile().unwrap();
        let Err(error) = payload.decode_into(target, None, &mut |_| {}) else {
            panic!("modified payload decoded");
        };
        assert_eq!(BundleError::of(&error), BundleError::Integrity);
    }
}
