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
use crate::unpack::unpack;

/// Create a delta bundle from an old and a new bundle.
pub(crate) fn delta(cmd: &DeltaCmd) -> BundleResult<()> {
    let old_dir = tempfile::TempDir::new().whatever("unable to create old-bundle workspace")?;
    info!(directory = ?old_dir.path(), "unpacking old update bundle");
    unpack(&cmd.old, old_dir.path())?;
    let new_dir = tempfile::TempDir::new().whatever("unable to create new-bundle workspace")?;
    info!(directory = ?new_dir.path(), "unpacking new update bundle");
    unpack(&cmd.new, new_dir.path())?;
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
    rugix_bundle::builder::pack(new_dir.path(), &cmd.out)?;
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
        let new_filename_patched = format!("{new_filename}.xdelta");
        let old_path = self.old_dir.join("payloads").join(&old_filename);
        let new_path = self.new_dir.join("payloads").join(&new_filename);
        let hash_algorithm = self
            .new_manifest
            .hash_algorithm
            .map_or(si_crypto_hashes::HashAlgorithm::Sha512_256, |algorithm| {
                algorithm.0
            });
        let old_hash = hash_file(hash_algorithm.into(), &old_path)?;
        let new_hash = hash_file(hash_algorithm.into(), &new_path)?;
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
                hashes: vec![old_hash.into()].into(),
            }])
            .into(),
            DeltaEncodingFormat::Xdelta,
            new_hash.into(),
        ));
        Ok(())
    }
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
    let mut buffer = vec![0u8; 8096];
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

    use super::delta_payload_filenames;
    use super::slot_payload_index;

    fn payload(slot: &str, filename: &str) -> Payload {
        Payload::new(
            DeliveryConfig::Slot(SlotDeliveryConfig::new(slot.to_owned())),
            filename.to_owned(),
        )
    }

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
}
