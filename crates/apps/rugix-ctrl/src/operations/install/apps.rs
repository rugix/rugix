//! Application bundle installation.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::fs::File;
use std::io;
use std::io::Write;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::format;
use rugix_bundle::format::BundleComponents;
use rugix_bundle::reader::AuthenticReader;
use rugix_bundle::reader::PayloadReader;
use rugix_bundle::reader::StoredBlockProvider;
use rugix_bundle::xdelta::xdelta_decompress;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::AuthenticBundle;
use rugix_bundle_core::VerifiedPayload;
use rugix_fs::path::ValidatedRelativePath;
use rugix_fs::path::ensure_no_symlink_components;
use rugix_store::DEFAULT_CHUNKER;
use rugix_store::DEFAULT_HASH_ALGORITHM;
use si_crypto_hashes::HashDigest;
use tracing::debug;
use tracing::info;
use tracing::warn;

use super::BufferedPipeTarget;
use super::BundleInstallEvent;
use super::BundleInstallOptions;
use super::BundleKind;
use super::ObservedWriter;
use super::admit_bundle;
use super::enforce_bundle_component_policy;
use super::require_compatible_components;
use super::require_streamable;
use crate::admission::AdmissionPolicy;
use crate::apps::files::GenerationFiles;
use crate::apps::manager::AppManager;
use crate::components::ComponentSource;
use crate::components::InstalledComponents;
use crate::error::CtrlResult;
use crate::operations::EventSink;
use crate::payload_db;
use crate::payload_db::BlockProvider;
use crate::payload_db::PayloadState;
use crate::schema::config::Config;

pub(crate) fn install_payloads(
    config: &Config,
    admission_policy: &AdmissionPolicy,
    app_manager: &AppManager,
    mut bundle_reader: AuthenticReader,
    options: &BundleInstallOptions,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<()> {
    let header = bundle_reader.bundle().header();
    let app_name = validate_app_bundle_header(header)?;
    let bundle_components = header.components.clone();
    if let Some(components) = &bundle_components {
        crate::components::validate_bundle_components(components)?;
    }

    let lock = app_manager
        .lock_app(&app_name)
        .whatever("unable to lock app")?;

    let versions = admit_bundle(
        bundle_reader.bundle(),
        admission_policy,
        || InstalledComponents::load(app_manager, ComponentSource::from_config(config)),
        options,
        BundleKind::App,
        events,
    )?;
    let (generation, generation_dir) = app_manager
        .create_generation(&lock)
        .whatever("unable to create app generation")?;
    let new_generation = NewGeneration {
        manager: app_manager,
        app_name: &app_name,
        number: generation,
        dir: &generation_dir,
    };
    let mut app_files = HashMap::new();
    let mut verified_payloads = Vec::new();
    let mut progress = |_source: &_| {};

    while let Some(payload) = bundle_reader
        .next_payload()
        .whatever("unable to read payload")?
    {
        let payload_entry = payload.entry();
        if let Some(format::PayloadDelivery::AppFile(type_app_file)) = payload_entry.delivery() {
            let payload_path = ValidatedRelativePath::new(type_app_file.path.clone())
                .whatever("invalid app-file path")?;
            let mode = type_app_file.mode;
            let store = type_app_file.store == Some(true);
            let (verified, state) =
                install_app_file(&new_generation, &payload_path, mode, store, payload)?;
            // A later payload replaces an earlier one at the same path.
            app_files.insert(payload_path.as_str().to_owned(), state);
            verified_payloads.push(verified);
            continue;
        }

        if let Some(format::PayloadDelivery::AppArchive(_)) = payload_entry.delivery() {
            info!(
                app = app_name,
                "extracting app archive payload {}",
                payload.idx()
            );
            // The generation's directory has room for the archive, unlike `/tmp` on many
            // devices.
            let staging_dir = new_generation.dir.join(".rugix");
            fs::create_dir_all(&staging_dir).whatever("unable to create .rugix directory")?;
            let temporary_archive = tempfile::NamedTempFile::new_in(&staging_dir)
                .whatever("unable to create temporary file for archive")?;
            let temporary_file = temporary_archive
                .as_file()
                .try_clone()
                .whatever("unable to clone temp file handle")?;
            let block_encoding = payload.block_encoding();
            let mut block_provider = BlockProvider::new(
                block_encoding.chunker.clone(),
                block_encoding.hash_algorithm,
            );
            block_provider.add_store(app_manager.store());
            let verified = payload
                .decode_into(temporary_file, Some(&block_provider), &mut progress)
                .map(|decoded| decoded.payload)
                .whatever("unable to decode app archive payload")?;
            let archive_file = File::open(temporary_archive.path())
                .whatever("unable to reopen archive for extraction")?;
            validate_app_archive(archive_file, &generation_dir)?;
            let archive_file = File::open(temporary_archive.path())
                .whatever("unable to reopen validated archive for extraction")?;
            tar::Archive::new(archive_file)
                .unpack(&generation_dir)
                .whatever("unable to extract app archive")?;
            verified_payloads.push(verified);
            continue;
        }

        bail!("payload {} is not an app payload", payload.idx());
    }
    bundle_reader
        .bundle()
        .finish(&verified_payloads)
        .whatever("bundle was not installed completely")?;

    AppManager::save_payload_states(&generation_dir, &app_files)
        .whatever("unable to save app payload states")?;
    // Validating before the generation is complete keeps a generation that cannot be
    // activated from being staged with `--no-activate`; garbage collection removes it.
    crate::apps::manifest::validate(&generation_dir)
        .whatever("app bundle does not contain a valid app generation")?;
    info!(app = %app_name, generation, "finalizing app generation");
    if let Some(bundle_components) = &bundle_components {
        crate::components::write_bundle_components(
            bundle_components,
            &generation_dir.join(".rugix/components"),
        )
        .whatever("unable to install app component metadata")?;
    }
    app_manager
        .write_generation_metadata(
            &generation_dir,
            &crate::schema::apps::AppGeneration::new(
                generation,
                jiff::Timestamp::now().to_string(),
            )
            .with_origin(options.app_origin.clone())
            .with_staged(options.skip_app_activation.then_some(true)),
        )
        .whatever("unable to write generation metadata")?;
    AppManager::finalize_generation(&generation_dir, &versions)
        .whatever("unable to finalize app generation")?;
    if options.skip_app_activation {
        info!(app = %app_name, generation, "installed app generation without activating it");
        return Ok(());
    }

    // Other apps may have changed since the first check. Checking again under the
    // activation lock keeps concurrent app operations from activating conflicting
    // components.
    let _activation = app_manager
        .lock_activation(&lock)
        .whatever("unable to lock app activation")?;
    if !options.skip_compatibility_check {
        check_app_bundle_compatibility(
            config,
            app_manager,
            bundle_components.as_ref(),
            &app_name,
            events,
        )?;
    }
    // Resolving configuration before activation means a document that does not satisfy
    // the new generation's schema fails the installation without stopping a running
    // workload. The generation is finalized first, so a rejected document leaves a
    // complete generation that `apps activate --config` can take over without
    // downloading the bundle again.
    app_manager
        .activate_generation(
            &lock,
            generation,
            options.app_configuration.as_ref(),
            admission_policy.bundles(),
            super::version_override(options.allow_downgrade).as_ref(),
            |_| {}, // Admission already reported the version override for this bundle.
        )
        .whatever("unable to activate app generation")?;

    Ok(())
}

/// Generation an app bundle is installed into.
struct NewGeneration<'generation> {
    manager: &'generation AppManager,
    app_name: &'generation str,
    number: u64,
    dir: &'generation Path,
}

/// Install an `app-file` payload into the generation directory or, if `store` is set,
/// the store.
///
/// The file `mode` applies to files in the generation directory.
fn install_app_file(
    generation: &NewGeneration<'_>,
    payload_path: &ValidatedRelativePath,
    mode: Option<u32>,
    store: bool,
    payload: PayloadReader<'_, AuthenticBundle>,
) -> CtrlResult<(VerifiedPayload<Authentic>, PayloadState)> {
    ensure_no_symlink_components(generation.dir, payload_path)
        .whatever("app-file path contains a symbolic link")?;
    let file_path = generation.dir.join(payload_path);
    let block_provider = app_file_block_provider(generation, payload_path, &payload)?;
    let block_provider = Some(&block_provider as &dyn StoredBlockProvider);
    let delta_encoding = payload.entry().delta_encoding.clone();
    let mut store_writer = if store {
        // Blocks of a delta payload encode the patch, not the file, so the file is
        // chunked like files that do not arrive as blocks.
        let (chunker, hash_algorithm) = match delta_encoding {
            None => {
                let encoding = payload.block_encoding();
                (encoding.chunker.clone(), encoding.hash_algorithm)
            }
            Some(_) => (DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM),
        };
        Some(
            generation
                .manager
                .store()
                .writer(chunker, hash_algorithm)
                .whatever("unable to write to store")?,
        )
    } else {
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent).whatever("unable to create parent directory")?;
        }
        None
    };
    let open_file = || {
        fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&file_path)
            .whatever("unable to open app file target")
    };

    let (verified, state) = if let Some(delta_encoding) = delta_encoding {
        info!(
            app = generation.app_name,
            path = %payload_path,
            "installing delta app file payload {}",
            payload.idx()
        );
        let [input] = delta_encoding.inputs.as_slice() else {
            bail!("unsupported number of delta encoding inputs");
        };
        match delta_encoding.format {
            format::DeltaEncodingFormat::Xdelta => {}
        }
        let source = find_delta_source(generation, payload_path, &input.hashes)?;
        let mut output = payload
            .delta_output()
            .whatever("unable to verify delta app payload")?;
        let observe = |bytes: &[u8]| output.update(bytes);
        let patch = match &mut store_writer {
            Some(writer) => {
                let mut writer = ObservedWriter::new(writer, observe);
                apply_xdelta(payload, source.path(), &mut writer, block_provider)?
            }
            None => {
                let mut writer = ObservedWriter::new(open_file()?, observe);
                let patch = apply_xdelta(payload, source.path(), &mut writer, block_provider)?;
                let mut file = writer.into_inner();
                file.flush()
                    .and_then(|()| file.sync_all())
                    .whatever("unable to synchronize delta app payload")?;
                patch
            }
        };
        let (hash, size) = output
            .finish()
            .whatever("decoded app file data does not match hash")?;
        (patch, PayloadState::recorded(hash, size))
    } else {
        info!(
            app = generation.app_name,
            path = %payload_path,
            "extracting app file payload {}",
            payload.idx()
        );
        let mut progress = |_source: &_| {};
        let decoded = match &mut store_writer {
            Some(writer) => payload.decode_into(writer, block_provider, &mut progress),
            None => payload.decode_into(open_file()?, block_provider, &mut progress),
        }
        .whatever("unable to decode app payload")?;
        let verified = decoded.payload;
        let state = PayloadState::recorded(verified.hash(), verified.size());
        (verified, state)
    };

    // A later payload replaces an earlier one at the same path, wherever it is kept.
    let name = GenerationFiles::file_ref(generation.app_name, generation.number, payload_path);
    match store_writer {
        Some(writer) => {
            writer
                .commit(&name)
                .whatever("unable to commit app file to store")?;
            match fs::remove_file(&file_path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(error).whatever("unable to remove replaced app file");
                }
                _ => {}
            }
        }
        None => {
            generation
                .manager
                .store()
                .remove(&name)
                .whatever("unable to remove replaced stored app file")?;
            #[cfg(unix)]
            if let Some(mode) = mode {
                fs::set_permissions(&file_path, fs::Permissions::from_mode(mode))
                    .whatever("unable to set app file permissions")?;
            }
        }
    }
    Ok((verified, state))
}

/// Collect local block candidates for an `app-file` payload.
///
/// Candidates come from indexed copies of the file in earlier generations and from
/// the store.
fn app_file_block_provider(
    generation: &NewGeneration<'_>,
    payload_path: &ValidatedRelativePath,
    payload: &PayloadReader<'_, AuthenticBundle>,
) -> CtrlResult<BlockProvider> {
    let block_encoding = payload.block_encoding();
    let mut provider = BlockProvider::new(
        block_encoding.chunker.clone(),
        block_encoding.hash_algorithm,
    );
    for old_generation in generation
        .manager
        .list_generations(generation.app_name)
        .unwrap_or_default()
    {
        if !old_generation.complete {
            continue;
        }
        let old_generation_dir = generation
            .manager
            .generation_dir(generation.app_name, old_generation.meta.number)
            .whatever("invalid app name")?;
        let indices = payload_db::get_app_file_indices(&old_generation_dir, payload_path.as_str())
            .unwrap_or_default();
        if !indices.is_empty() {
            let data_file = old_generation_dir.join(payload_path);
            if data_file.exists()
                && let Err(error) = provider.add_indices(&indices, data_file)
            {
                warn!("failed to load app-file block indices: {error:?}");
            }
        }
    }
    provider.add_store(generation.manager.store());
    Ok(provider)
}

/// Source file of a delta payload.
enum DeltaSource {
    /// File in the directory of an earlier generation.
    File(PathBuf),
    /// Copy of a stored file of an earlier generation.
    Materialized(tempfile::NamedTempFile),
}

impl DeltaSource {
    fn path(&self) -> &Path {
        match self {
            DeltaSource::File(path) => path,
            DeltaSource::Materialized(file) => file.path(),
        }
    }
}

/// Find the copy of the file in an earlier generation that a delta payload applies to.
///
/// The source must match one of the `input_hashes`. Xdelta requires a seekable source,
/// so a stored file is copied into the new generation directory, which an interrupted
/// installation leaves incomplete.
fn find_delta_source(
    generation: &NewGeneration<'_>,
    payload_path: &ValidatedRelativePath,
    input_hashes: &[HashDigest],
) -> CtrlResult<DeltaSource> {
    let store = generation.manager.store();
    for old_generation in generation
        .manager
        .list_generations(generation.app_name)
        .unwrap_or_default()
    {
        if !old_generation.complete {
            continue;
        }
        let number = old_generation.meta.number;
        let old_generation_dir = generation
            .manager
            .generation_dir(generation.app_name, number)
            .whatever("invalid app name")?;
        let old_states = AppManager::load_payload_states(&old_generation_dir);
        let Some(old_state) = old_states.get(payload_path.as_str()) else {
            continue;
        };
        if !input_hashes
            .iter()
            .any(|hash| old_state.hashes.get(&hash.algorithm()) == Some(hash))
        {
            continue;
        }
        let candidate = old_generation_dir.join(payload_path);
        if candidate.exists() {
            return Ok(DeltaSource::File(candidate));
        }
        let name = GenerationFiles::file_ref(generation.app_name, number, payload_path);
        if let Some(object) = store
            .resolve(&name)
            .whatever("unable to resolve stored file")?
        {
            let staging_dir = generation.dir.join(".rugix");
            fs::create_dir_all(&staging_dir).whatever("unable to create .rugix directory")?;
            let mut copy = tempfile::NamedTempFile::new_in(&staging_dir)
                .whatever("unable to create delta source")?;
            let mut reader = store.open(&object).whatever("unable to open stored file")?;
            io::copy(&mut reader, &mut copy).whatever("unable to copy stored delta source")?;
            return Ok(DeltaSource::Materialized(copy));
        }
    }
    bail!("no suitable delta source found for app-file {payload_path}");
}

/// Apply an Xdelta payload to `source`, writing the reconstructed file to `output`, and
/// return the verified patch.
fn apply_xdelta<W: Write + Send>(
    payload: PayloadReader<'_, AuthenticBundle>,
    source: &Path,
    output: &mut W,
    block_provider: Option<&dyn StoredBlockProvider>,
) -> CtrlResult<VerifiedPayload<Authentic>> {
    require_streamable(&payload)?;
    let (mut patch_reader, patch_writer) =
        std::io::pipe().whatever("unable to create pipe for delta payload")?;
    let mut progress = |_source: &_| {};
    let (decode_result, xdelta_result) = std::thread::scope(|scope| {
        let handle = scope.spawn(move || xdelta_decompress(source, &mut patch_reader, output));
        let decode_result = payload.decode_into(
            BufferedPipeTarget::new(patch_writer),
            block_provider,
            &mut progress,
        );
        (decode_result, handle.join())
    });
    let patch = decode_result
        .map(|decoded| decoded.payload)
        .whatever("unable to decode delta app payload")?;
    let xdelta_result =
        xdelta_result.map_err(|_| whatever!("delta app payload worker terminated unexpectedly"))?;
    xdelta_result.whatever("unable to decompress delta app payload")?;
    Ok(patch)
}

fn check_app_bundle_compatibility(
    config: &Config,
    app_manager: &AppManager,
    bundle_components: Option<&BundleComponents>,
    app_name: &str,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<()> {
    enforce_bundle_component_policy(config, bundle_components.is_some(), "app")?;
    if bundle_components.is_none() {
        debug!(
            "app bundle does not declare components, checking removal of touched app components"
        );
    }
    let installed = InstalledComponents::load(app_manager, ComponentSource::from_config(config))
        .whatever("unable to load installed components")?;
    let output = installed
        .check_app_update(app_name, bundle_components)
        .whatever("unable to check app bundle compatibility")?;
    require_compatible_components(output, events)
}

/// Delivery of a payload as far as app updates are concerned.
#[derive(Debug, Clone, Copy)]
enum AppDelivery<'a> {
    File { app: &'a str, path: &'a str },
    Archive { app: &'a str },
    System,
}

/// Validate an app bundle header and return the app it installs.
fn validate_app_bundle_header(header: &format::BundleHeader) -> CtrlResult<String> {
    let mut deliveries = Vec::with_capacity(header.payload_index.len());
    for (payload_idx, entry) in header.payload_index.iter().enumerate() {
        deliveries.push(entry.delivery().map(|delivery| match delivery {
            format::PayloadDelivery::AppFile(file) => AppDelivery::File {
                app: file.app.as_str(),
                path: file.path.as_str(),
            },
            format::PayloadDelivery::AppArchive(archive) => AppDelivery::Archive {
                app: archive.app.as_str(),
            },
            format::PayloadDelivery::Slot(_) | format::PayloadDelivery::Execute(_) => {
                AppDelivery::System
            }
        }));
        if let Some(format::PayloadDelivery::AppFile(file)) = entry.delivery()
            && file.store == Some(true)
            && file.mode.is_some()
        {
            bail!("app bundle payload {payload_idx} declares a file mode for a stored file");
        }
        if entry.delta_encoding.is_some()
            && matches!(
                entry.delivery(),
                Some(format::PayloadDelivery::AppArchive(_))
            )
        {
            bail!("app archive payload {payload_idx} must not be a delta payload");
        }
    }
    Ok(validate_app_deliveries(&deliveries)?.to_owned())
}

/// Validate every app payload delivery and return the app the bundle installs.
fn validate_app_deliveries<'a>(deliveries: &[Option<AppDelivery<'a>>]) -> CtrlResult<&'a str> {
    if deliveries.is_empty() {
        bail!("app bundle does not contain any payloads");
    }
    let mut installed_app = None;
    for (payload_idx, delivery) in deliveries.iter().enumerate() {
        let (app, path) = match *delivery {
            None => {
                bail!("app bundle payload {payload_idx} must declare exactly one delivery type")
            }
            Some(AppDelivery::System) => {
                bail!("app bundle payload {payload_idx} is not an app payload")
            }
            Some(AppDelivery::File { app, path }) => (app, Some(path)),
            Some(AppDelivery::Archive { app }) => (app, None),
        };
        rugix_bundle::manifest::validate_app_name(app)
            .whatever("invalid app name in bundle payload")?;
        if let Some(path) = path {
            let path = ValidatedRelativePath::new(path)
                .whatever("invalid app-file path in bundle payload")?;
            rugix_bundle::manifest::validate_app_generation_path(&path, false)
                .whatever("invalid app-file path in bundle payload")?;
        }
        match installed_app {
            Some(installed) if installed != app => bail!(
                "app bundle installs more than one app ({installed:?} and {app:?}); \
                 pack one bundle per app"
            ),
            _ => installed_app = Some(app),
        }
    }
    Ok(installed_app.expect("a bundle with payloads always names an app"))
}

/// Validate the entries of an app archive before extracting it into `generation_dir`.
///
/// Links of earlier payloads must not redirect entries, for example, into `.rugix`.
fn validate_app_archive(file: File, generation_dir: &Path) -> CtrlResult<()> {
    let mut archive = tar::Archive::new(file);
    let mut paths = Vec::new();
    let mut link_paths = HashSet::new();
    let mut unique_paths = HashSet::new();
    for entry in archive
        .entries()
        .whatever("unable to read app archive entries")?
    {
        let entry = entry.whatever("unable to read app archive entry")?;
        let path = entry.path().whatever("unable to read app archive path")?;
        let path = path
            .to_str()
            .ok_or_else(|| whatever!("app archive path is not UTF-8"))?;
        let path = ValidatedRelativePath::new(path).whatever("invalid path in app archive")?;
        rugix_bundle::manifest::validate_app_generation_path(
            &path,
            entry.header().entry_type().is_dir(),
        )
        .whatever("invalid path in app archive")?;
        ensure_no_symlink_components(generation_dir, &path)
            .whatever("app archive path contains a symbolic link")?;
        if !unique_paths.insert(path.as_str().to_owned()) {
            bail!("duplicate path in app archive: {path}");
        }
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            let target = entry
                .link_name()
                .whatever("unable to read app archive link target")?
                .ok_or_else(|| whatever!("app archive link has no target"))?;
            let target = target
                .to_str()
                .ok_or_else(|| whatever!("app archive link target is not UTF-8"))?;
            ValidatedRelativePath::new(target).whatever("invalid link target in app archive")?;
            link_paths.insert(path.as_str().to_owned());
        }
        paths.push(path);
    }

    for path in &paths {
        if link_paths.iter().any(|link| {
            path.as_str() != link
                && path
                    .as_str()
                    .strip_prefix(link)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }) {
            bail!("app archive contains a path beneath a symbolic or hard link: {path}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::fs::File;
    use std::io::Read;
    use std::io::Write;

    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;
    use rugix_fs::path::ValidatedRelativePath;
    use rugix_store::DEFAULT_CHUNKER;
    use rugix_store::DEFAULT_HASH_ALGORITHM;
    use rugix_store::Store;
    use si_crypto_hashes::HashDigest;

    use super::AppDelivery;
    use super::DeltaSource;
    use super::NewGeneration;
    use super::find_delta_source;
    use super::install_app_file;
    use super::validate_app_archive;
    use super::validate_app_deliveries;
    use crate::apps::files::GenerationFiles;
    use crate::apps::manager::AppManager;
    use crate::payload_db::PayloadState;
    use crate::schema::apps::AppsConfig;

    /// Verifies that a stored file of an earlier generation is copied out of the store
    /// as the seekable source of a delta payload.
    #[test]
    fn stored_delta_sources_are_copied_out_of_the_store() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        )
        .with_locks_dir(tempdir.path().join("app-locks"));
        let path = ValidatedRelativePath::new("images/app.tar").unwrap();
        let content = b"content of the old image";
        let hash: HashDigest = DEFAULT_HASH_ALGORITHM.hash(content);
        let old_dir = manager.generation_dir("example", 1).unwrap();
        fs::create_dir_all(&old_dir).unwrap();
        let state = PayloadState {
            hashes: [(hash.algorithm(), hash)].into_iter().collect(),
            ..PayloadState::default()
        };
        AppManager::save_payload_states(
            &old_dir,
            &HashMap::from([(path.as_str().to_owned(), state)]),
        )
        .unwrap();
        AppManager::mark_complete(&old_dir).unwrap();
        let mut writer = manager
            .store()
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        writer.write_all(content).unwrap();
        writer
            .commit(&GenerationFiles::file_ref("example", 1, &path))
            .unwrap();
        let new_dir = manager.generation_dir("example", 2).unwrap();
        fs::create_dir_all(&new_dir).unwrap();
        let generation = NewGeneration {
            manager: &manager,
            app_name: "example",
            number: 2,
            dir: &new_dir,
        };

        let source = find_delta_source(&generation, &path, &[hash]).unwrap();
        assert!(matches!(source, DeltaSource::Materialized(_)));
        assert_eq!(fs::read(source.path()).unwrap(), content);
    }

    /// Verifies that a delta app file payload is installed only if the file it
    /// reconstructs has the hash that the bundle declares for it.
    #[test]
    fn delta_app_files_are_installed_only_with_their_declared_output() {
        let tempdir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        )
        .with_locks_dir(tempdir.path().join("app-locks"));
        let path = ValidatedRelativePath::new("images/app.tar").unwrap();
        let old = (0..2_000)
            .map(|line| format!("layer {line}\n"))
            .collect::<String>();
        let new = old.replace("layer 1000", "layer one thousand");
        let old_hash: HashDigest = DEFAULT_HASH_ALGORITHM.hash(old.as_bytes());
        let old_dir = manager.generation_dir("example", 1).unwrap();
        fs::create_dir_all(old_dir.join("images")).unwrap();
        fs::write(old_dir.join(&path), &old).unwrap();
        let state = PayloadState {
            hashes: [(old_hash.algorithm(), old_hash)].into_iter().collect(),
            ..PayloadState::default()
        };
        AppManager::save_payload_states(
            &old_dir,
            &HashMap::from([(path.as_str().to_owned(), state)]),
        )
        .unwrap();
        AppManager::mark_complete(&old_dir).unwrap();
        fs::write(tempdir.path().join("new.tar"), &new).unwrap();

        for (declared, accepted) in [(new.as_str(), true), (old.as_str(), false)] {
            let bundle_dir = tempdir.path().join("bundle");
            let _ = fs::remove_dir_all(&bundle_dir);
            fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
            rugix_bundle::xdelta::xdelta_compress(
                &old_dir.join(&path),
                &tempdir.path().join("new.tar"),
                &bundle_dir.join("payloads/app.tar.xdelta"),
            )
            .unwrap();
            let declared_hash = DEFAULT_HASH_ALGORITHM.hash(declared.as_bytes());
            fs::write(
                bundle_dir.join("rugix-bundle.toml"),
                format!(
                    r#"
                    update-type = "full"
                    [[payloads]]
                    filename = "app.tar.xdelta"
                    delivery = {{ type = "app-file", app = "example", path = "images/app.tar" }}
                    block-encoding = {{ chunker = "fixed-4" }}
                    delta-encoding = {{ inputs = [{{ hashes = ["{old_hash}"] }}], format = "xdelta", original-hash = "{declared_hash}" }}
                    "#
                ),
            )
            .unwrap();
            let bundle = tempdir.path().join("bundle.rugixb");
            let hash = rugix_bundle::builder::pack(&bundle_dir, &bundle).unwrap();
            let source = BundleSource::from_seekable(File::open(&bundle).unwrap()).unwrap();
            let mut reader = BundleReader::start(source)
                .and_then(|reader| crate::trust::open_pinned_for_tests(reader, hash))
                .unwrap();
            let payload = reader.next_payload().unwrap().unwrap();
            let new_dir = manager.generation_dir("example", 2).unwrap();
            let _ = fs::remove_dir_all(&new_dir);
            fs::create_dir_all(&new_dir).unwrap();
            let generation = NewGeneration {
                manager: &manager,
                app_name: "example",
                number: 2,
                dir: &new_dir,
            };
            let result = install_app_file(&generation, &path, None, false, payload);
            assert_eq!(result.is_ok(), accepted, "{result:?}");
            if let Ok((_, state)) = result {
                assert_eq!(
                    state.hashes[&DEFAULT_HASH_ALGORITHM],
                    DEFAULT_HASH_ALGORITHM.hash(new.as_bytes())
                );
                assert_eq!(fs::read_to_string(new_dir.join(&path)).unwrap(), new);
            }
        }
    }

    /// Verifies that a stored app file payload is written to the store instead of the
    /// generation directory, replacing a file installed earlier at the same path.
    #[test]
    fn stored_app_files_replace_earlier_files_in_the_generation_directory() {
        let tempdir = tempfile::tempdir().unwrap();
        let bundle_dir = tempdir.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        let content = (0..20_000)
            .map(|line| format!("layer {line}\n"))
            .collect::<String>();
        fs::write(bundle_dir.join("payloads/image.tar"), &content).unwrap();
        fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            r#"
            update-type = "full"
            [[payloads]]
            filename = "image.tar"
            delivery = { type = "app-file", app = "example", path = "images/image.tar", store = true }
            block-encoding = { chunker = "casync-64", compression = { type = "xz" } }
            "#,
        )
        .unwrap();
        let bundle = tempdir.path().join("bundle.rugixb");
        let hash = rugix_bundle::builder::pack(&bundle_dir, &bundle).unwrap();
        let source = BundleSource::from_seekable(File::open(&bundle).unwrap()).unwrap();
        let mut reader = BundleReader::start(source)
            .and_then(|reader| crate::trust::open_pinned_for_tests(reader, hash))
            .unwrap();
        let payload = reader.next_payload().unwrap().unwrap();

        let manager = AppManager::new(
            tempdir.path().join("apps"),
            Store::new(tempdir.path().join("store")),
            AppsConfig::new(),
        )
        .with_locks_dir(tempdir.path().join("app-locks"));
        let path = ValidatedRelativePath::new("images/image.tar").unwrap();
        let dir = manager.generation_dir("example", 1).unwrap();
        fs::create_dir_all(dir.join("images")).unwrap();
        fs::write(dir.join(&path), "from an earlier payload").unwrap();
        let generation = NewGeneration {
            manager: &manager,
            app_name: "example",
            number: 1,
            dir: &dir,
        };
        let (_, state) = install_app_file(&generation, &path, None, true, payload).unwrap();
        assert_eq!(state.size.unwrap().get(), content.len() as u64);
        assert!(!dir.join(&path).exists());
        let mut stored = String::new();
        manager
            .generation_files("example", 1)
            .unwrap()
            .open(&path)
            .unwrap()
            .read_to_string(&mut stored)
            .unwrap();
        assert_eq!(stored, content);
    }

    /// App bundle destinations must stay within the generation directory.
    #[test]
    fn app_bundle_paths_are_validated_before_installation() {
        let valid = [
            Some(AppDelivery::File {
                app: "example_app",
                path: "config/settings.json",
            }),
            Some(AppDelivery::Archive { app: "example_app" }),
        ];
        assert_eq!(validate_app_deliveries(&valid).unwrap(), "example_app");

        for (app, path) in [
            ("../escape", "file"),
            ("example", "/absolute"),
            ("example", "../escape"),
            ("example", "directory/./file"),
            ("example", ""),
        ] {
            let delivery = [Some(AppDelivery::File { app, path })];
            assert!(
                validate_app_deliveries(&delivery).is_err(),
                "{app:?} {path:?}"
            );
        }

        assert!(validate_app_deliveries(&[Some(AppDelivery::System)]).is_err());
        assert!(validate_app_deliveries(&[None]).is_err());
    }

    /// Verifies an app bundle may only install a single app.
    #[test]
    fn app_bundle_payloads_for_several_apps_are_rejected() {
        let deliveries = [
            Some(AppDelivery::Archive { app: "first-app" }),
            Some(AppDelivery::Archive { app: "second-app" }),
        ];

        let error = validate_app_deliveries(&deliveries).unwrap_err();

        assert!(format!("{error:?}").contains("more than one app"));
    }

    /// App archive extraction refuses paths that could escape or redirect writes.
    #[test]
    fn app_archive_validation_rejects_escaping_and_redirected_paths() {
        fn archive_with<F>(build: F) -> tempfile::NamedTempFile
        where
            F: FnOnce(&mut tar::Builder<File>),
        {
            let file = tempfile::NamedTempFile::new().unwrap();
            let mut builder = tar::Builder::new(file.as_file().try_clone().unwrap());
            build(&mut builder);
            builder.finish().unwrap();
            drop(builder);
            file
        }

        fn file_archive(path: &str) -> tempfile::NamedTempFile {
            archive_with(|builder| {
                let mut header = tar::Header::new_gnu();
                header.set_size(4);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, b"data".as_slice())
                    .unwrap();
            })
        }

        let generation = tempfile::tempdir().unwrap();
        let validate = |archive: &tempfile::NamedTempFile| {
            validate_app_archive(File::open(archive.path()).unwrap(), generation.path())
        };

        assert!(validate(&file_archive("directory/file")).is_ok());
        assert!(validate(&file_archive(".rugix/health/nodes/example.json")).is_ok());
        assert!(validate(&file_archive(".rugix/complete")).is_err());

        // A link of an earlier payload must not redirect a later one into `.rugix`.
        std::os::unix::fs::symlink(".rugix", generation.path().join("earlier")).unwrap();
        assert!(validate(&file_archive("earlier/complete")).is_err());

        let escaping_link = archive_with(|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder
                .append_link(&mut header, "redirect", "../outside")
                .unwrap();
        });
        assert!(validate(&escaping_link).is_err());

        let redirected_write = archive_with(|builder| {
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            link.set_cksum();
            builder
                .append_link(&mut link, "redirect", "directory")
                .unwrap();

            let mut file = tar::Header::new_gnu();
            file.set_size(4);
            file.set_mode(0o644);
            file.set_cksum();
            builder
                .append_data(&mut file, "redirect/file", b"data".as_slice())
                .unwrap();
        });
        assert!(validate(&redirected_write).is_err());
    }
}
