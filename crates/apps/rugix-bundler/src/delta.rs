//! Delta bundles, which encode payloads as differences to the payloads of an old bundle.

use std::io::Read;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::manifest::BlockEncoding;
use rugix_bundle::manifest::BundleManifest;
use rugix_bundle::manifest::Compression;
use rugix_bundle::manifest::DeliveryConfig;
use rugix_bundle::manifest::DeltaEncoding;
use rugix_bundle::manifest::DeltaEncodingFormat;
use rugix_bundle::manifest::DeltaEncodingInput;
use rugix_bundle::manifest::HashAlgorithm;
use rugix_bundle::manifest::XzCompression;
use rugix_bundle::xdelta::xdelta_compress;
use rugix_chunker::ChunkerAlgorithm;
use si_crypto_hashes::HashDigest;
use tracing::Level;
use tracing::info;

use crate::args::DeltaCmd;
use crate::encryption::encryption;
use crate::encryption::private_temp_dir;
use crate::unpack::unpack;

/// Create a delta bundle from an old and a new bundle.
pub(crate) fn delta(cmd: &DeltaCmd) -> BundleResult<()> {
    // Content keys are only accepted for encrypted bundles, whose deltas would reveal
    // their content if they were not encrypted as well.
    if (cmd.old_content_key.is_some() || cmd.new_content_key.is_some())
        && cmd.encryption.content_key.is_none()
    {
        bail!("the delta of encrypted bundles must be encrypted, use --encrypt-with");
    }
    let old_dir = private_temp_dir()?;
    info!(directory = ?old_dir.path(), "unpacking old update bundle");
    unpack(&cmd.old, old_dir.path(), cmd.old_content_key.as_deref())?;
    let new_dir = private_temp_dir()?;
    info!(directory = ?new_dir.path(), "unpacking new update bundle");
    unpack(&cmd.new, new_dir.path(), cmd.new_content_key.as_deref())?;
    let old_manifest = read_manifest(old_dir.path(), "old")?;
    let new_manifest_path = new_dir.path().join("rugix-bundle.toml");
    let mut new_manifest = read_manifest(new_dir.path(), "new")?;
    let mut bundles = DeltaBundles {
        old_dir: old_dir.path(),
        new_dir: new_dir.path(),
        old_manifest: &old_manifest,
        new_manifest: &mut new_manifest,
        disable_compression: cmd.disable_compression,
    };
    let explicit_slots = !cmd.slots.is_empty();
    let slots = if explicit_slots {
        cmd.slots.as_slice()
    } else {
        &["system".to_owned(), "boot:system".to_owned()]
    };
    for slot in slots {
        let (new_slot, old_slot) = slot
            .split_once(':')
            .unwrap_or((slot.as_str(), slot.as_str()));
        let Some(new_payload_idx) = slot_payload_index(bundles.new_manifest, new_slot) else {
            if explicit_slots {
                bail!("unable to find slot {new_slot:?} in new bundle");
            }
            continue;
        };
        let Some(old_payload_idx) = slot_payload_index(bundles.old_manifest, old_slot) else {
            if explicit_slots {
                bail!("unable to find slot {old_slot:?} in old bundle");
            }
            continue;
        };
        info!(%old_slot, %new_slot, "computing delta");
        bundles.encode_payload(old_payload_idx, new_payload_idx)?;
    }
    // Compute deltas for app-file payloads with matching paths.
    for new_payload_idx in 0..bundles.new_manifest.payloads.len() {
        let DeliveryConfig::AppFile(new_config) =
            &bundles.new_manifest.payloads[new_payload_idx].delivery
        else {
            continue;
        };
        let new_app = new_config.app.clone();
        let new_app_path = new_config.path.clone();
        let Some(old_payload_idx) = bundles.old_manifest.payloads.iter().position(|p| {
            matches!(
                &p.delivery,
                DeliveryConfig::AppFile(config)
                    if config.app == new_app && config.path == new_app_path
            )
        }) else {
            info!(app = %new_app, path = %new_app_path, "no matching app-file in old bundle, skipping");
            continue;
        };
        info!(app = %new_app, path = %new_app_path, "computing app-file delta");
        bundles.encode_payload(old_payload_idx, new_payload_idx)?;
    }
    std::fs::write(
        new_manifest_path,
        toml::to_string(&new_manifest).whatever("unable to serialize delta manifest")?,
    )
    .whatever("unable to write delta manifest")?;
    rugix_bundle::builder::pack_with(
        new_dir.path(),
        &cmd.out,
        encryption(&cmd.encryption)?.as_ref(),
    )?;
    Ok(())
}

/// Unpacked old and new bundle of a delta bundle.
struct DeltaBundles<'bundles> {
    old_dir: &'bundles Path,
    new_dir: &'bundles Path,
    old_manifest: &'bundles BundleManifest,
    new_manifest: &'bundles mut BundleManifest,
    disable_compression: bool,
}

impl DeltaBundles<'_> {
    /// Replace a payload of the new bundle with its delta to a payload of the old one.
    fn encode_payload(
        &mut self,
        old_payload_idx: usize,
        new_payload_idx: usize,
    ) -> BundleResult<()> {
        let (old_filename, new_filename) = delta_payload_filenames(
            self.old_manifest,
            self.new_manifest,
            old_payload_idx,
            new_payload_idx,
        )?;
        // A delta to or from a payload that is a delta itself would reconstruct a patch
        // instead of the payload.
        for (which, manifest, idx) in [
            ("old", self.old_manifest, old_payload_idx),
            ("new", &*self.new_manifest, new_payload_idx),
        ] {
            if manifest.payloads[idx].delta_encoding.is_some() {
                bail!("payload {idx} of the {which} bundle is already delta-encoded");
            }
        }
        let new_filename_patched = format!("{new_filename}.xdelta");
        let old_path = self.old_dir.join("payloads").join(&old_filename);
        let new_path = self.new_dir.join("payloads").join(&new_filename);
        let old_hashes = delta_input_hashes(self.old_manifest, self.new_manifest, &old_path)?;
        let new_hash = hash_file(bundle_hash_algorithm(self.new_manifest).into(), &new_path)?;
        let patch_path = self.new_dir.join("payloads").join(&new_filename_patched);
        xdelta_compress(&old_path, &new_path, &patch_path)?;
        std::fs::remove_file(&new_path).whatever("unable to replace new payload with its delta")?;
        let new_payload = &mut self.new_manifest.payloads[new_payload_idx];
        new_payload.filename = new_filename_patched.into();
        new_payload.block_encoding = Some(
            BlockEncoding::new(ChunkerAlgorithm::Fixed {
                block_size_kib: 256,
            })
            .with_compression(if self.disable_compression {
                None
            } else {
                Some(Compression::Xz(XzCompression::new()))
            }),
        );
        new_payload.delta_encoding = Some(DeltaEncoding::new(
            (vec![DeltaEncodingInput {
                hashes: old_hashes
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<_>>()
                    .into(),
            }])
            .into(),
            DeltaEncodingFormat::Xdelta,
            new_hash.into(),
        ));
        Ok(())
    }
}

/// Hashes of an old payload by which devices find it as the input of a delta.
///
/// Devices record an installed payload under the hash algorithm of its bundle, so the
/// old bundle's algorithm comes first. The new bundle's algorithm follows if it differs.
fn delta_input_hashes(
    old_manifest: &BundleManifest,
    new_manifest: &BundleManifest,
    old_path: &Path,
) -> BundleResult<Vec<HashDigest>> {
    let old_algorithm = bundle_hash_algorithm(old_manifest);
    let new_algorithm = bundle_hash_algorithm(new_manifest);
    let mut hashes = vec![hash_file(old_algorithm.into(), old_path)?];
    if new_algorithm != old_algorithm {
        hashes.push(hash_file(new_algorithm.into(), old_path)?);
    }
    Ok(hashes)
}

/// Hash algorithm of a bundle, which hashes its header and payloads.
fn bundle_hash_algorithm(manifest: &BundleManifest) -> si_crypto_hashes::HashAlgorithm {
    manifest
        .hash_algorithm
        .map_or(si_crypto_hashes::HashAlgorithm::Sha512_256, |algorithm| {
            algorithm.0
        })
}

/// Read the manifest of an unpacked bundle.
fn read_manifest(dir: &Path, which: &str) -> BundleResult<BundleManifest> {
    let content = std::fs::read_to_string(dir.join("rugix-bundle.toml"))
        .whatever_with(|_| format!("unable to read {which} bundle manifest"))?;
    toml::from_str(&content).whatever_with(|_| format!("unable to parse {which} bundle manifest"))
}

fn delta_payload_filenames(
    old_manifest: &BundleManifest,
    new_manifest: &BundleManifest,
    old_payload_idx: usize,
    new_payload_idx: usize,
) -> BundleResult<(String, String)> {
    let old_filename = old_manifest
        .payloads
        .get(old_payload_idx)
        .ok_or_else(|| reportify::whatever!("old payload index {old_payload_idx} is out of range"))?
        .filename
        .clone();
    let new_filename = new_manifest
        .payloads
        .get(new_payload_idx)
        .ok_or_else(|| reportify::whatever!("new payload index {new_payload_idx} is out of range"))?
        .filename
        .clone();
    Ok((old_filename.into(), new_filename.into()))
}

fn slot_payload_index(manifest: &BundleManifest, slot: &str) -> Option<usize> {
    manifest.payloads.iter().position(
        |payload| matches!(&payload.delivery, DeliveryConfig::Slot(config) if config.slot == slot),
    )
}

#[tracing::instrument(level = Level::DEBUG)]
fn hash_file(algorithm: HashAlgorithm, path: &Path) -> BundleResult<HashDigest> {
    let mut file = std::fs::File::open(path).whatever("unable to open payload for hashing")?;
    let mut buffer = vec![0u8; 8192];
    let mut hasher = algorithm.hasher();
    loop {
        let chunk_size = file
            .read(&mut buffer)
            .whatever("unable to read payload for hashing")?;
        if chunk_size > 0 {
            hasher.update(&buffer[..chunk_size]);
        } else {
            break;
        }
    }
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use rugix_bundle::manifest::BundleManifest;
    use rugix_bundle::manifest::DeliveryConfig;
    use rugix_bundle::manifest::Payload;
    use rugix_bundle::manifest::SlotDeliveryConfig;
    use rugix_bundle::manifest::UpdateType;

    use super::delta_input_hashes;
    use super::delta_payload_filenames;
    use super::slot_payload_index;

    fn payload(slot: &str, filename: &str) -> Payload {
        Payload::new(
            DeliveryConfig::Slot(SlotDeliveryConfig::new(slot.to_owned())),
            filename.to_owned(),
        )
    }

    /// Delta creation reads source and target payload filenames from their own manifests.
    #[test]
    fn delta_filenames_come_from_their_respective_manifests() {
        let old = BundleManifest::new(
            UpdateType::Full,
            vec![payload("a", "old-a.img"), payload("b", "old-b.img")].into(),
        );
        let new = BundleManifest::new(
            UpdateType::Full,
            vec![payload("b", "new-b.img"), payload("a", "renamed-a.img")].into(),
        );

        assert_eq!(
            delta_payload_filenames(&old, &new, 0, 1).unwrap(),
            ("old-a.img".to_owned(), "renamed-a.img".to_owned())
        );
        assert!(delta_payload_filenames(&old, &new, 0, 2).is_err());
        assert_eq!(slot_payload_index(&old, "a"), Some(0));
        assert_eq!(slot_payload_index(&new, "a"), Some(1));
        assert_eq!(slot_payload_index(&old, "missing"), None);
    }

    /// Verifies that payloads that are already delta-encoded are rejected on both sides.
    #[test]
    fn delta_encoded_payloads_are_rejected() {
        use rugix_bundle::manifest::DeltaEncoding;
        use rugix_bundle::manifest::DeltaEncodingFormat;

        let directory = tempfile::tempdir().unwrap();
        let plain = BundleManifest::new(UpdateType::Full, vec![payload("a", "a.img")].into());
        let mut encoded = plain.clone();
        encoded.payloads[0].delta_encoding = Some(DeltaEncoding::new(
            Vec::new().into(),
            DeltaEncodingFormat::Xdelta,
            si_crypto_hashes::HashAlgorithm::Sha256.hash(b"").into(),
        ));
        for (old, new) in [(&encoded, &plain), (&plain, &encoded)] {
            let mut new = new.clone();
            let mut bundles = super::DeltaBundles {
                old_dir: directory.path(),
                new_dir: directory.path(),
                old_manifest: old,
                new_manifest: &mut new,
                disable_compression: false,
            };
            let error = bundles.encode_payload(0, 0).unwrap_err();
            assert!(format!("{error:?}").contains("already delta-encoded"));
        }
    }

    /// Verifies that a delta names its input by the hash algorithm of the old bundle,
    /// under which devices recorded the old payload, and also by that of the new one.
    #[test]
    fn delta_inputs_use_the_old_hash_algorithm_first() {
        use rugix_bundle::manifest::HashAlgorithm;
        use si_crypto_hashes::HashAlgorithm as Algorithm;

        let directory = tempfile::tempdir().unwrap();
        let old_path = directory.path().join("old.img");
        std::fs::write(&old_path, b"old payload").unwrap();
        let mut old = BundleManifest::new(UpdateType::Full, vec![payload("a", "a.img")].into());
        old.hash_algorithm = Some(HashAlgorithm::from(Algorithm::Sha256));
        let new = BundleManifest::new(UpdateType::Full, vec![payload("a", "a.img")].into());

        let hashes = delta_input_hashes(&old, &new, &old_path).unwrap();
        assert_eq!(
            hashes,
            [
                Algorithm::Sha256.hash(b"old payload"),
                Algorithm::Sha512_256.hash(b"old payload"),
            ]
        );
        assert_eq!(delta_input_hashes(&new, &new, &old_path).unwrap().len(), 1);
    }
}
