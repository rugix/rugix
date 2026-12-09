//! Encryption keys, key envelopes, and the encryption of created bundles.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::builder::Encryption;
use rugix_bundle::encryption::Cipher;
use rugix_bundle::encryption::ContentKey;
use rugix_bundle::encryption::PreSharedKey;
use rugix_bundle::encryption::PreSharedKeyId;
use rugix_bundle::encryption::envelope::add_key_envelope;
use rugix_bundle::encryption::envelope::read_key_envelope_file;
use rugix_bundle::encryption::load_content_key;
use rugix_bundle::encryption::load_pre_shared_key;
use rugix_bundle::format::KeyEnvelope;
use rugix_bundle::reader::InspectionReader;
use tempfile::TempDir;

use crate::args::CipherArg;
use crate::args::EncryptArgs;
use crate::args::EncryptionCmd;

/// Run an `encryption` subcommand.
pub(crate) fn run(cmd: &EncryptionCmd) -> BundleResult<()> {
    match cmd {
        EncryptionCmd::GenerateContentKey { out } => {
            write_key_file(out, ContentKey::generate()?.to_pem().as_bytes())?;
        }
        EncryptionCmd::GeneratePsk { out } => {
            let psk = PreSharedKey::generate()?;
            write_key_file(out, psk.to_pem().as_bytes())?;
            println!("{}", psk.id());
        }
        EncryptionCmd::PskId { psk } => {
            println!("{}", load_pre_shared_key(psk)?.id());
        }
        EncryptionCmd::CreateEnvelope {
            content_key,
            psks,
            out,
        } => {
            let psks = psks
                .iter()
                .map(|psk| load_pre_shared_key(psk))
                .collect::<BundleResult<Vec<_>>>()?;
            let envelope = KeyEnvelope::new(&load_content_key(content_key)?, &psks)?;
            std::fs::write(out, envelope.encode()).whatever("unable to write key envelope")?;
        }
        EncryptionCmd::InspectEnvelope { envelope } => {
            let envelope = KeyEnvelope::decode(&read_key_envelope_file(envelope)?)?;
            println!("Content key commitment: {}", envelope.commitment()?);
            println!("Pre-shared key recipients:");
            for recipient in &envelope.psk_recipients {
                match PreSharedKeyId::from_slice(&recipient.key_id.raw) {
                    Ok(id) => println!("  {id}"),
                    Err(_) => println!("  invalid identifier"),
                }
            }
        }
        EncryptionCmd::EmbedEnvelope {
            bundle,
            envelope,
            out,
        } => {
            add_key_envelope(bundle, &read_key_envelope_file(envelope)?, out)?;
        }
    }
    Ok(())
}

/// Encryption settings of a bundle that a command creates.
pub(crate) fn encryption(args: &EncryptArgs) -> BundleResult<Option<Encryption>> {
    let Some(content_key) = &args.content_key else {
        return Ok(None);
    };
    Ok(Some(Encryption {
        key: load_content_key(content_key)?,
        cipher: match args.cipher {
            Some(CipherArg::Aes256Gcm) | None => Cipher::Aes256Gcm,
            Some(CipherArg::ChaCha20Poly1305) => Cipher::ChaCha20Poly1305,
        },
    }))
}

/// Unseal an encrypted bundle with the content key in `content_key`.
pub(crate) fn unseal(
    reader: &mut InspectionReader,
    content_key: Option<&Path>,
) -> BundleResult<()> {
    match (reader.bundle().is_sealed(), content_key) {
        (true, Some(content_key)) => reader.unseal(&load_content_key(content_key)?),
        (true, None) => bail!("bundle is encrypted, provide its content key with --content-key"),
        (false, Some(_)) => bail!("bundle is not encrypted, but a content key was given"),
        (false, None) => Ok(()),
    }
}

/// Create a temporary directory that only its owner can access.
///
/// Commands stage decrypted payloads and the inputs of encrypted bundles in it.
pub(crate) fn private_temp_dir() -> BundleResult<TempDir> {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .whatever("unable to create temporary directory")
}

/// Write a new key file that only its owner can read.
fn write_key_file(path: &Path, content: &[u8]) -> BundleResult<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .whatever("unable to create key file")
        .field_debug("path", path)?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .whatever("unable to write key file")
}
