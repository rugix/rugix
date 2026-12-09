//! Decryption of encrypted bundles with the keys of the device configuration.
//!
//! [`unseal_bundle`] unwraps the content key of an encrypted bundle from the key
//! envelopes given with a request or embedded in the bundle, using the keys configured
//! under `encryption` in `/etc/rugix/ctrl.toml`. Callers must authenticate the bundle
//! header before, with its signatures or an expected bundle hash, so that the key
//! commitment that selects the content key is authentic.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::encryption::PreSharedKey;
use rugix_bundle::encryption::envelope::MAX_EMBEDDED_KEY_ENVELOPES;
use rugix_bundle::encryption::envelope::resolve_content_key;
use rugix_bundle::format::KeyEnvelope;
use rugix_bundle::reader::BundleReader;
use tracing::info;
use tracing::warn;

use crate::error::CtrlResult;
use crate::operations::install::signature_policies;
use crate::operations::install::verify_bundle_signatures;
use crate::schema::config::Config;
use crate::schema::config::DecryptionKeyConfig;

/// Largest number of key envelopes given with a request.
pub(crate) const MAX_KEY_ENVELOPES: usize = MAX_EMBEDDED_KEY_ENVELOPES;

/// Decrypt the header of an encrypted bundle with a content key from `key_envelopes`
/// or from the envelopes embedded in the bundle.
///
/// Invalid envelopes are skipped with a warning, like those of other content keys.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn unseal_bundle(
    config: &Config,
    reader: &mut BundleReader,
    key_envelopes: &[Vec<u8>],
) -> CtrlResult<()> {
    let Some(commitment) = reader.key_commitment() else {
        bail!("bundle is not encrypted");
    };
    if key_envelopes.len() > MAX_KEY_ENVELOPES {
        bail!("at most {MAX_KEY_ENVELOPES} key envelopes may be given");
    }
    let mut envelopes = key_envelopes
        .iter()
        .filter_map(|envelope| {
            KeyEnvelope::decode(envelope)
                .inspect_err(|error| warn!(?error, "skipping invalid key envelope"))
                .ok()
        })
        .collect::<Vec<_>>();
    envelopes.extend(reader.key_envelopes().iter().cloned());
    let keys = configured_keys(config);
    let content_key = resolve_content_key(&commitment, &envelopes, &keys)
        .whatever("unable to obtain the content key of the encrypted bundle")?;
    reader
        .unseal(&content_key)
        .whatever("unable to decrypt bundle")?;
    info!(%commitment, "decrypted bundle header");
    Ok(())
}

/// Decrypt an encrypted bundle like [`unseal_bundle`], but only if its signatures
/// satisfy the configured signature settings.
pub(crate) fn unseal_signed_bundle(
    config: &Config,
    reader: &mut BundleReader,
    key_envelopes: &[Vec<u8>],
) -> CtrlResult<()> {
    if !verify_bundle_signatures(&signature_policies(config, None)?, reader) {
        bail!(
            "encrypted bundles are decrypted only if their signatures satisfy the signature \
            settings"
        );
    }
    unseal_bundle(config, reader, key_envelopes)
}

/// Load the configured decryption keys, skipping keys that cannot be loaded.
fn configured_keys(config: &Config) -> Vec<PreSharedKey> {
    let keys = config
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.keys.as_deref())
        .unwrap_or_default();
    keys.iter()
        .filter_map(|key| match key {
            DecryptionKeyConfig::PreShared(key) => {
                let path = Path::new(&key.path);
                warn_if_accessible_by_others(path);
                PreSharedKey::load(path)
                    .inspect_err(|error| {
                        warn!(path = %key.path, ?error, "skipping decryption key that cannot be loaded");
                    })
                    .ok()
            }
        })
        .collect()
}

/// Warn if users other than the owner of a key file can access it.
fn warn_if_accessible_by_others(path: &Path) {
    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.mode() & 0o077 != 0
    {
        warn!(
            ?path,
            "decryption key is accessible by users other than its owner"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;

    use rugix_bundle::builder::Encryption;
    use rugix_bundle::builder::pack_with;
    use rugix_bundle::encryption::Cipher;
    use rugix_bundle::encryption::ContentKey;
    use rugix_bundle::encryption::PreSharedKey;
    use rugix_bundle::encryption::envelope::add_key_envelope;
    use rugix_bundle::format::KeyEnvelope;
    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;

    use super::unseal_bundle;
    use crate::config::parse_ctrl_config;

    /// Verifies that a configured pre-shared key unseals an encrypted bundle with an
    /// envelope from the request or one embedded in the bundle, also next to an invalid
    /// envelope, and that other keys and envelopes for other bundles do not.
    #[test]
    fn configured_keys_unseal_bundles_with_matching_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        fs::create_dir_all(path("bundle/payloads")).unwrap();
        fs::write(path("bundle/payloads/data"), [7; 8192]).unwrap();
        fs::write(
            path("bundle/rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"data\"\n\
             delivery = { type = \"execute\", handler = [\"true\"] }\n\
             block-encoding = { chunker = \"fixed-4\" }\n",
        )
        .unwrap();
        let key = ContentKey::generate().unwrap();
        let encryption = Encryption {
            key: key.clone(),
            cipher: Cipher::Aes256Gcm,
        };
        pack_with(&path("bundle"), &path("bundle.rugixb"), Some(&encryption)).unwrap();
        let psk = PreSharedKey::generate().unwrap();
        fs::write(path("fleet.psk"), psk.to_pem().as_bytes()).unwrap();
        let envelope = KeyEnvelope::new(&key, std::slice::from_ref(&psk))
            .unwrap()
            .encode();
        add_key_envelope(&path("bundle.rugixb"), &envelope, &path("embedded.rugixb")).unwrap();
        let other = KeyEnvelope::new(&ContentKey::generate().unwrap(), &[psk])
            .unwrap()
            .encode();

        let config = parse_ctrl_config(&format!(
            "[[encryption.keys]]\ntype = \"pre-shared\"\npath = {:?}\n",
            path("fleet.psk")
        ))
        .unwrap();
        let open = |name: &str| {
            BundleReader::start(
                BundleSource::from_seekable(File::open(path(name)).unwrap()).unwrap(),
                None,
            )
            .unwrap()
        };
        for (bundle, envelopes, unseals) in [
            ("bundle.rugixb", vec![envelope.clone()], true),
            (
                "bundle.rugixb",
                vec![b"invalid".to_vec(), envelope.clone()],
                true,
            ),
            ("embedded.rugixb", vec![], true),
            ("bundle.rugixb", vec![], false),
            ("bundle.rugixb", vec![other], false),
        ] {
            let mut reader = open(bundle);
            assert_eq!(
                unseal_bundle(&config, &mut reader, &envelopes).is_ok(),
                unseals
            );
            assert_eq!(reader.is_sealed(), !unseals);
        }
        let mut reader = open("embedded.rugixb");
        assert!(unseal_bundle(&Default::default(), &mut reader, &[envelope]).is_err());
    }
}
