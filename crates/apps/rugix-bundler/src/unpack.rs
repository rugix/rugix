//! Unpacking bundles into bundle directories and extracting single payloads.

use std::fs::File;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::manifest::BundleManifest;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use tracing::info;

use crate::args::ExtractCmd;
use crate::encryption::unseal;

/// Unpack the bundle `src` into the bundle directory `dst`.
///
/// Encrypted bundles require their content key.
pub fn unpack(src: &Path, dst: &Path, content_key: Option<&Path>) -> BundleResult<()> {
    if std::fs::symlink_metadata(dst)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("bundle output directory must not be a symbolic link");
    }
    std::fs::create_dir_all(dst).whatever("unable to create bundle output directory")?;
    let source = BundleSource::from_seekable(
        File::open(src).whatever("unable to open bundle for unpacking")?,
    )?;
    let mut reader = BundleReader::start(source)?.inspect();
    unseal(&mut reader, content_key)?;
    let header = reader.header()?;
    let Some(manifest) = &header.manifest else {
        bail!("unpacking requires a manifest");
    };
    let mut manifest = serde_json::from_str::<BundleManifest>(manifest)
        .whatever("unable to parse embedded bundle manifest")?;
    // Devices read the version and products from the header, not from the embedded copy of
    // the manifest, so the unpacked manifest keeps those of the header.
    manifest.version = header.version.as_deref().map(Into::into);
    manifest.products = (!header.products.is_empty()).then(|| {
        header
            .products
            .iter()
            .map(|product| product.as_str().into())
            .collect()
    });
    rugix_bundle::manifest::validate_manifest(&manifest)?;
    if manifest.payloads.len() != header.payload_index.len() {
        bail!(
            "embedded manifest declares {} payloads, but the bundle has {}",
            manifest.payloads.len(),
            header.payload_index.len()
        );
    }
    // An empty component section still declares that the bundle has components.
    if let Some(components) = &header.components {
        let components_dir = confined_path(dst, "components")?;
        std::fs::create_dir_all(components_dir)
            .whatever("unable to create component output directory")?;
        for file in &components.files {
            let path = confined_path(dst, &format!("components/{}", file.path))?;
            std::fs::write(path, &file.data.raw).whatever("unable to write component metadata")?;
        }
    }
    std::fs::write(
        confined_path(dst, "rugix-bundle.toml")?,
        toml::to_string_pretty(&manifest).whatever("unable to serialize bundle manifest")?,
    )
    .whatever("unable to write unpacked bundle manifest")?;
    std::fs::create_dir_all(confined_path(dst, "payloads")?)
        .whatever("unable to create payload output directory")?;
    while let Some(payload_reader) = reader.next_payload()? {
        let filename = &manifest.payloads[payload_reader.idx()].filename;
        info!(%filename, "unpacking bundle payload");
        let target_path = confined_path(dst, &format!("payloads/{filename}"))?;
        let target = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(target_path)
            .whatever("unable to open payload target")?;
        payload_reader.decode_into(target, None, &mut |_| {})?;
    }
    Ok(())
}

/// Path of `relative` below the output directory `root`, creating its parent.
///
/// Fails if `relative` is not a plain relative path or if a symbolic link, including
/// `relative` itself, could lead out of `root`.
fn confined_path(root: &Path, relative: &str) -> BundleResult<std::path::PathBuf> {
    let relative = rugix_fs::path::ValidatedRelativePath::new(relative)
        .whatever_with(|_| format!("invalid output path {relative:?}"))?;
    rugix_fs::path::ensure_no_symlink_components(root, &relative)
        .whatever("output path contains a symbolic link")?;
    let path = root.join(&relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).whatever("unable to create output directory")?;
    }
    Ok(path)
}

/// Extract a single payload of a bundle into a file.
///
/// Replaces the output only once the payload is decoded and verified.
pub(crate) fn extract(unpack_cmd: &ExtractCmd) -> BundleResult<()> {
    if rugix_bundle::paths_refer_to_same_file(&unpack_cmd.bundle, &unpack_cmd.dst)? {
        bail!("payload output must not overwrite the bundle");
    }
    let source = BundleSource::from_seekable(
        File::open(&unpack_cmd.bundle).whatever("unable to open bundle")?,
    )?;
    let mut reader = crate::inspect::open_bundle(source, unpack_cmd.bundle_hash)?;
    unseal(&mut reader, unpack_cmd.content_key.as_deref())?;
    let mut did_read = false;
    while let Some(payload_reader) = reader.next_payload()? {
        if payload_reader.idx() != unpack_cmd.payload {
            payload_reader.skip()?;
        } else {
            info!(payload = unpack_cmd.payload, "extracting payload");
            let output = rugix_fs::durable::atomic_file(&unpack_cmd.dst)
                .whatever("unable to create payload output")?;
            let target = output
                .as_file()
                .try_clone()
                .whatever("unable to open payload output")?;
            payload_reader.decode_into(target, None, &mut |_| {})?;
            output
                .commit()
                .whatever("unable to replace payload output")?;
            did_read = true;
            break;
        }
    }
    if !did_read {
        bail!("not enough payloads");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rugix_bundle::manifest::BlockEncoding;
    use rugix_bundle::manifest::BundleManifest;
    use rugix_bundle::manifest::ChunkerAlgorithm;
    use rugix_bundle::manifest::DeliveryConfig;
    use rugix_bundle::manifest::Payload;
    use rugix_bundle::manifest::SlotDeliveryConfig;
    use rugix_bundle::manifest::UpdateType;

    use super::extract;
    use super::unpack;
    use crate::args::ExtractCmd;

    /// Pack a bundle with one slot payload and a component declaration.
    fn pack_bundle(directory: &std::path::Path) -> std::path::PathBuf {
        let source_dir = directory.join("source");
        std::fs::create_dir_all(source_dir.join("payloads")).unwrap();
        std::fs::create_dir_all(source_dir.join("components/nested")).unwrap();
        let manifest = BundleManifest::new(
            UpdateType::Full,
            vec![payload("system", "system.img")].into(),
        );
        std::fs::write(
            source_dir.join("rugix-bundle.toml"),
            toml::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        std::fs::write(source_dir.join("payloads/system.img"), b"payload").unwrap();
        std::fs::write(
            source_dir.join("components/nested/system.toml"),
            "id = 'system'\n",
        )
        .unwrap();
        let bundle = directory.join("bundle.rugixb");
        rugix_bundle::builder::pack(&source_dir, &bundle).unwrap();
        bundle
    }

    /// Verifies that unpacking keeps the component declarations, so that repacking,
    /// as delta generation does, yields an equivalent bundle.
    #[test]
    fn unpacking_keeps_component_declarations() {
        let tempdir = tempfile::tempdir().unwrap();
        let bundle = pack_bundle(tempdir.path());
        let output = tempdir.path().join("output");
        unpack(&bundle, &output, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(output.join("components/nested/system.toml")).unwrap(),
            "id = 'system'\n"
        );
        let repacked = tempdir.path().join("repacked.rugixb");
        assert_eq!(
            rugix_bundle::builder::pack(&output, &repacked).unwrap(),
            rugix_bundle::bundle_hash(&bundle).unwrap()
        );
    }

    /// Verifies that an empty component section survives unpacking and repacking.
    #[test]
    fn unpacking_keeps_empty_component_sections() {
        let tempdir = tempfile::tempdir().unwrap();
        let bundle = pack_bundle(tempdir.path());
        std::fs::remove_dir_all(tempdir.path().join("source/components/nested")).unwrap();
        let empty = tempdir.path().join("empty.rugixb");
        rugix_bundle::builder::pack(&tempdir.path().join("source"), &empty).unwrap();
        assert_ne!(
            rugix_bundle::bundle_hash(&empty).unwrap(),
            rugix_bundle::bundle_hash(&bundle).unwrap()
        );
        let output = tempdir.path().join("output");
        unpack(&empty, &output, None).unwrap();
        assert!(output.join("components").is_dir());
        let repacked = tempdir.path().join("repacked.rugixb");
        assert_eq!(
            rugix_bundle::builder::pack(&output, &repacked).unwrap(),
            rugix_bundle::bundle_hash(&empty).unwrap()
        );
    }

    /// Verifies that unpacking writes nothing through symbolic links in its output
    /// directory, whether they replace a directory or a file.
    #[cfg(unix)]
    #[test]
    fn unpacking_never_follows_symbolic_links() {
        use std::os::unix::fs::symlink;

        let tempdir = tempfile::tempdir().unwrap();
        let bundle = pack_bundle(tempdir.path());
        for name in ["components", "payloads", "rugix-bundle.toml"] {
            let output = tempdir.path().join(format!("output-{name}"));
            let outside = tempdir.path().join(format!("outside-{name}"));
            std::fs::create_dir_all(&output).unwrap();
            std::fs::create_dir_all(&outside).unwrap();
            symlink(&outside, output.join(name)).unwrap();
            assert!(unpack(&bundle, &output, None).is_err(), "{name}");
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "{name}");
        }
    }

    /// Verifies that extraction never overwrites the bundle and keeps an existing output
    /// unless it succeeds.
    #[test]
    fn extraction_replaces_only_other_files_on_success() {
        let tempdir = tempfile::tempdir().unwrap();
        let bundle = pack_bundle(tempdir.path());
        let original = std::fs::read(&bundle).unwrap();
        let command = |payload: usize, dst: &std::path::Path| ExtractCmd {
            bundle_hash: None,
            content_key: None,
            bundle: bundle.clone(),
            payload,
            dst: dst.to_owned(),
        };
        let alias = tempdir.path().join("alias.rugixb");
        std::fs::hard_link(&bundle, &alias).unwrap();
        assert!(extract(&command(0, &bundle)).is_err());
        assert!(extract(&command(0, &alias)).is_err());
        assert_eq!(std::fs::read(&bundle).unwrap(), original);

        let output = tempdir.path().join("system.img");
        std::fs::write(&output, b"existing").unwrap();
        assert!(extract(&command(1, &output)).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing");
        extract(&command(0, &output)).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"payload");
    }

    fn payload(slot: &str, filename: &str) -> Payload {
        Payload::new(
            DeliveryConfig::Slot(SlotDeliveryConfig::new(slot.to_owned())),
            filename.to_owned(),
        )
        .with_block_encoding(Some(BlockEncoding::new(ChunkerAlgorithm::Fixed {
            block_size_kib: 64,
        })))
    }

    /// A symlink within the payload directory cannot redirect unpacked files.
    #[cfg(unix)]
    #[test]
    fn unpack_rejects_symlinked_payload_output_components() {
        use std::os::unix::fs::symlink;

        let tempdir = tempfile::tempdir().unwrap();
        let source_dir = tempdir.path().join("source");
        std::fs::create_dir_all(source_dir.join("payloads/redirect")).unwrap();
        let manifest = BundleManifest::new(
            UpdateType::Full,
            vec![payload("system", "redirect/system.img")].into(),
        );
        std::fs::write(
            source_dir.join("rugix-bundle.toml"),
            toml::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        std::fs::write(source_dir.join("payloads/redirect/system.img"), b"payload").unwrap();
        let bundle = tempdir.path().join("bundle.rugixb");
        rugix_bundle::builder::pack(&source_dir, &bundle).unwrap();

        let output = tempdir.path().join("output");
        let outside = tempdir.path().join("outside");
        std::fs::create_dir_all(output.join("payloads")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, output.join("payloads/redirect")).unwrap();

        assert!(unpack(&bundle, &output, None).is_err());
        assert!(!outside.join("system.img").exists());
    }
}
