//! App bundle packing logic for Docker Compose, binary, and generic orchestrators.

use std::collections::HashSet;
use std::fs::File;
use std::fs::{self};
use std::path::Component as PathComponent;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::BundleResult;
use rugix_bundle::manifest::APP_MANIFEST_FORMAT_VERSION;
use rugix_bundle::manifest::AppArchiveDeliveryConfig;
use rugix_bundle::manifest::AppConfigurationConfig;
use rugix_bundle::manifest::AppFileDeliveryConfig;
use rugix_bundle::manifest::AppLogFormat;
use rugix_bundle::manifest::AppLogsConfig;
use rugix_bundle::manifest::AppManifest;
use rugix_bundle::manifest::BlockEncoding;
use rugix_bundle::manifest::BundleManifest;
use rugix_bundle::manifest::Compression;
use rugix_bundle::manifest::DeliveryConfig;
use rugix_bundle::manifest::Payload;
use rugix_bundle::manifest::UpdateType;
use rugix_bundle::manifest::XzCompression;
use rugix_chunker::ChunkerAlgorithm;
use tracing::info;

use crate::args::EncryptArgs;
use crate::args::VersioningArgs;
use crate::encryption::private_temp_dir;

mod exports;

const CONFIG_SCHEMA_FILE: &str = "config.schema.json";
const CONFIG_DEFAULT_FILE: &str = "config.default.json";

/// Normalize non-deterministic tar header fields (timestamps, ownership) for
/// reproducible builds while preserving permission bits.
fn normalize_tar_header(header: &mut tar::Header) {
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("").ok();
    header.set_groupname("").ok();
    header.set_cksum();
}

/// Append raw bytes to a tar archive with normalized metadata.
fn tar_append_bytes(archive: &mut tar::Builder<File>, name: &str, data: &[u8]) -> BundleResult<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    normalize_tar_header(&mut header);
    archive
        .append_data(&mut header, name, data)
        .whatever_with(|_| format!("unable to add {name} to archive"))?;
    Ok(())
}

/// Append a file to a tar archive with normalized metadata for reproducibility.
///
/// The mode becomes `0755` for files executable by anyone and `0644` otherwise. A
/// symbolic link is stored as a copy of the file it points to.
fn tar_append_file(archive: &mut tar::Builder<File>, path: &Path, name: &str) -> BundleResult<()> {
    let mut file =
        File::open(path).whatever_with(|_| format!("unable to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .whatever_with(|_| format!("unable to read metadata of {}", path.display()))?;
    let mut header = tar::Header::new_gnu();
    header.set_size(metadata.len());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_executable = metadata.permissions().mode() & 0o111 != 0;
        header.set_mode(if is_executable { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    {
        header.set_mode(0o644);
    }
    normalize_tar_header(&mut header);
    archive
        .append_data(&mut header, name, &mut file)
        .whatever_with(|_| format!("unable to add {} to archive", name))?;
    Ok(())
}

/// Append a directory tree to a tar archive with normalized metadata for
/// reproducibility, sorting entries for deterministic ordering.
///
/// Directories get mode `0755` and files are added with [`tar_append_file`]. Symbolic
/// links are followed, failing on a link back to one of its own ancestors.
fn tar_append_dir(archive: &mut tar::Builder<File>, name: &str, src: &Path) -> BundleResult<()> {
    /// Device and inode of a directory.
    fn directory_id(path: &Path) -> BundleResult<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(path)
            .whatever_with(|_| format!("unable to inspect {}", path.display()))?;
        Ok((metadata.dev(), metadata.ino()))
    }

    fn walk(
        archive: &mut tar::Builder<File>,
        prefix: &str,
        dir: &Path,
        ancestors: &mut Vec<(u64, u64)>,
    ) -> BundleResult<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .whatever_with(|_| format!("unable to read directory {}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .whatever("unable to read directory entry")?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let file_name = entry.file_name();
            let Some(file_name_str) = file_name.to_str() else {
                bail!("non-UTF-8 filename in directory {}", dir.display());
            };
            let entry_name = format!("{}/{}", prefix, file_name_str);
            check_generation_path(&entry_name, path.is_dir())?;
            if path.is_dir() {
                let id = directory_id(&path)?;
                if ancestors.contains(&id) {
                    bail!("symbolic link cycle at {}", path.display());
                }
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
                normalize_tar_header(&mut header);
                archive
                    .append_data(&mut header, &entry_name, &[][..])
                    .whatever("unable to add directory entry to archive")?;
                ancestors.push(id);
                walk(archive, &entry_name, &path, ancestors)?;
                ancestors.pop();
            } else {
                tar_append_file(archive, &path, &entry_name)?;
            }
        }
        Ok(())
    }
    check_generation_path(name, true)?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    normalize_tar_header(&mut header);
    archive
        .append_data(&mut header, name, &[][..])
        .whatever("unable to add directory entry to archive")?;
    walk(archive, name, src, &mut vec![directory_id(src)?])
}

/// Fail early for an archive entry that Rugix Ctrl rejects, such as one in `.rugix`.
fn check_generation_path(name: &str, is_dir: bool) -> BundleResult<()> {
    let path = rugix_fs::path::ValidatedRelativePath::new(name)
        .whatever_with(|_| format!("invalid app archive path {name:?}"))?;
    rugix_bundle::manifest::validate_app_generation_path(&path, is_dir)
}

/// Write an `app.toml` entry with an explicit format version into a tar archive.
fn tar_append_app_toml(
    archive: &mut tar::Builder<File>,
    manifest: &AppManifest,
) -> BundleResult<()> {
    let manifest = manifest
        .clone()
        .with_format_version(Some(APP_MANIFEST_FORMAT_VERSION));
    let content = toml::to_string_pretty(&manifest).whatever("unable to serialize app.toml")?;
    let bytes = content.as_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    normalize_tar_header(&mut header);
    archive
        .append_data(&mut header, "app.toml", bytes)
        .whatever("unable to add app.toml to archive")?;
    Ok(())
}

/// Append included files/directories to a tar archive.
fn tar_append_includes(archive: &mut tar::Builder<File>, includes: &[PathBuf]) -> BundleResult<()> {
    const RESERVED_PATHS: &[&str] = &[
        "app.toml",
        "app-meta.json",
        CONFIG_SCHEMA_FILE,
        CONFIG_DEFAULT_FILE,
        "orchestrator",
        "systemd.service",
        "docker-compose.yml",
    ];
    let mut names = HashSet::new();
    for include in includes {
        let Some(name) = include.file_name().and_then(|n| n.to_str()) else {
            bail!(
                "unable to determine name for include path: {}",
                include.display()
            );
        };
        if RESERVED_PATHS.contains(&name) {
            bail!("include path {name:?} is reserved by the app archive format");
        }
        if !names.insert(name.to_owned()) {
            bail!("duplicate app archive include path {name:?}");
        }
        if include.is_dir() {
            tar_append_dir(archive, name, include)?;
        } else {
            check_generation_path(name, false)?;
            tar_append_file(archive, include, name)?;
        }
    }
    Ok(())
}

/// Declare the log format of the workload in an app manifest.
fn with_log_format(manifest: AppManifest, logs: &crate::args::PackLogsArgs) -> AppManifest {
    let Some(format) = logs.format else {
        return manifest;
    };
    let format = match format {
        crate::args::LogFormat::Text => AppLogFormat::Text,
        crate::args::LogFormat::Json => AppLogFormat::Json,
    };
    manifest.with_logs(Some(AppLogsConfig::new().with_format(Some(format))))
}

/// Add optional configuration declarations and files to an app manifest and archive.
fn append_configuration(
    archive: &mut tar::Builder<File>,
    manifest: AppManifest,
    configuration: &crate::args::PackConfigurationArgs,
) -> BundleResult<AppManifest> {
    if configuration.schema.is_none() && configuration.default.is_none() {
        return Ok(manifest);
    }

    let schema = configuration
        .schema
        .as_ref()
        .map(|path| read_json_file(path, "configuration schema"))
        .transpose()?;
    let default = configuration
        .default
        .as_ref()
        .map(|path| read_json_file(path, "default configuration"))
        .transpose()?;

    if let Some((_, schema)) = &schema {
        let validator = jsonschema::draft7::options()
            .should_validate_formats(true)
            .build(schema.as_json())
            .map_err(|error| {
                reportify::whatever!("invalid application configuration schema: {error}")
            })?;
        if let Some((_, default)) = &default
            && let Err(error) = validator.validate(default.as_json())
        {
            let location = error.instance_path().to_string();
            if location.is_empty() {
                bail!("default application configuration does not match its schema");
            }
            bail!("default application configuration at {location} does not match its schema");
        }
    }

    let mut declaration = AppConfigurationConfig::new();
    if let Some((content, _)) = schema {
        tar_append_bytes(archive, CONFIG_SCHEMA_FILE, content.as_bytes())?;
        declaration = declaration.with_schema(Some(CONFIG_SCHEMA_FILE.to_owned().into()));
    }
    if let Some((content, _)) = default {
        tar_append_bytes(archive, CONFIG_DEFAULT_FILE, content.as_bytes())?;
        declaration = declaration.with_default(Some(CONFIG_DEFAULT_FILE.to_owned().into()));
    }
    Ok(manifest.with_configuration(Some(declaration)))
}

/// Read a JSON document while preserving its original bytes for the archive.
fn read_json_file(path: &Path, description: &str) -> BundleResult<(String, JsonDocument)> {
    let content = fs::read_to_string(path)
        .whatever_with(|_| format!("unable to read {description} {}", path.display()))?;
    let value = serde_json::from_str::<JsonDocument>(&content)
        .whatever_with(|_| format!("{description} {} is not valid JSON", path.display()))?;
    Ok((content, value))
}

/// Append a metadata file to the archive if provided.
fn tar_append_metadata(
    archive: &mut tar::Builder<File>,
    metadata_file: Option<&Path>,
) -> BundleResult<()> {
    if let Some(path) = metadata_file {
        // Validate that it's valid JSON before including it.
        let content = fs::read_to_string(path)
            .whatever_with(|_| format!("unable to read metadata file {}", path.display()))?;
        let _: serde_json::Value = serde_json::from_str(&content)
            .whatever_with(|_| format!("metadata file {} is not valid JSON", path.display()))?;
        tar_append_bytes(archive, "app-meta.json", content.as_bytes())?;
    }
    Ok(())
}

/// Stage app component metadata so the low-level bundle builder embeds it in
/// the bundle header.
fn stage_component_files(bundle_dir: &Path, components: &[PathBuf]) -> BundleResult<()> {
    if components.is_empty() {
        return Ok(());
    }

    let component_root = bundle_dir.join("components");
    fs::create_dir_all(&component_root).whatever("unable to create components directory")?;
    let mut staged = HashSet::new();
    for component in components {
        stage_component_path(component, &component_root, &mut staged)?;
    }
    if staged.is_empty() {
        bail!("no component files found");
    }
    Ok(())
}

fn stage_component_path(
    path: &Path,
    dst_root: &Path,
    staged: &mut HashSet<String>,
) -> BundleResult<()> {
    let metadata = fs::symlink_metadata(path)
        .whatever("unable to inspect component path")
        .field("path", path)?;
    if metadata.file_type().is_symlink() {
        bail!("component path must not be a symlink: {}", path.display());
    }
    if metadata.is_dir() {
        stage_component_dir(path, path, dst_root, staged)?;
    } else if metadata.is_file() {
        let Some(file_name) = path.file_name() else {
            bail!("unable to determine component filename: {}", path.display());
        };
        let relative_path = component_path_string(Path::new(file_name))?;
        stage_component_file(path, dst_root, relative_path, staged)?;
    } else {
        bail!(
            "component path is not a regular file or directory: {}",
            path.display()
        );
    }
    Ok(())
}

fn stage_component_dir(
    root: &Path,
    dir: &Path,
    dst_root: &Path,
    staged: &mut HashSet<String>,
) -> BundleResult<()> {
    let mut entries = fs::read_dir(dir)
        .whatever("unable to read component directory")
        .field("path", dir)?
        .collect::<Result<Vec<_>, _>>()
        .whatever("unable to read component directory entry")?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .whatever("unable to inspect component directory entry")
            .field("path", path.as_path())?;
        if file_type.is_symlink() {
            bail!("component path must not be a symlink: {}", path.display());
        }
        if file_type.is_dir() {
            stage_component_dir(root, &path, dst_root, staged)?;
            continue;
        }
        if !file_type.is_file() {
            bail!("component path is not a regular file: {}", path.display());
        }
        let relative_path = component_path_string(
            path.strip_prefix(root)
                .whatever("unable to resolve component path")?,
        )?;
        stage_component_file(&path, dst_root, relative_path, staged)?;
    }
    Ok(())
}

fn stage_component_file(
    src: &Path,
    dst_root: &Path,
    relative_path: String,
    staged: &mut HashSet<String>,
) -> BundleResult<()> {
    if !is_component_file(Path::new(&relative_path)) {
        bail!("unsupported component file extension: {}", src.display());
    }
    if !staged.insert(relative_path.clone()) {
        bail!("duplicate component path: {relative_path}");
    }
    let dst = dst_root.join(relative_path);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).whatever("unable to create component parent directory")?;
    }
    fs::copy(src, &dst)
        .whatever("unable to copy component file")
        .field("source", src)
        .field("destination", dst.as_path())?;
    Ok(())
}

fn component_path_string(path: &Path) -> BundleResult<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        let PathComponent::Normal(part) = component else {
            bail!("invalid component path: {}", path.display());
        };
        let part = part
            .to_str()
            .ok_or_else(|| whatever!("component path is not UTF-8: {}", path.display()))?;
        if part.is_empty() {
            bail!("invalid component path: {}", path.display());
        }
        parts.push(part);
    }
    if parts.is_empty() {
        bail!("invalid component path: {}", path.display());
    }
    Ok(parts.join("/"))
}

fn is_component_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("toml") || extension.eq_ignore_ascii_case("json")
        })
}

/// Common block encoding configuration for app bundles.
fn app_block_encoding() -> Option<BlockEncoding> {
    Some(
        BlockEncoding::new(ChunkerAlgorithm::Casync {
            avg_block_size_kib: 64,
        })
        .with_compression(Some(Compression::Xz(XzCompression::new()))),
    )
}

/// Write a manifest, pack the bundle, and print the hash.
fn finalize_bundle(
    bundle_dir: &Path,
    output: &Path,
    app: &str,
    payloads: Vec<Payload>,
    encryption: &EncryptArgs,
    versioning: &VersioningArgs,
) -> BundleResult<()> {
    let mut manifest = BundleManifest::new(UpdateType::Full, payloads.into());
    versioning.apply(&mut manifest);
    fs::write(
        bundle_dir.join("rugix-bundle.toml"),
        toml::to_string_pretty(&manifest).whatever("unable to serialize manifest")?,
    )
    .whatever("unable to write manifest")?;
    let hash = rugix_bundle::builder::pack_with(
        bundle_dir,
        output,
        crate::encryption::encryption(encryption)?.as_ref(),
    )?;
    info!(app = %app, output = ?output, "packed app bundle");
    println!("{hash}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Docker Compose apps
// ---------------------------------------------------------------------------

mod docker_compose;

pub fn pack_docker_compose(cmd: &crate::args::PackDockerComposeCmd) -> BundleResult<()> {
    docker_compose::pack(cmd)
}

/// Pack a binary app into an app bundle.
///
/// Creates a bundle with:
/// - An `app-archive` payload containing `app.toml`, `systemd.service`, and any extra
///   included files/directories.
/// - An `app-file` payload for the binary executable.
pub fn pack_binary(cmd: &crate::args::PackBinaryCmd) -> BundleResult<()> {
    rugix_bundle::manifest::validate_app_name(&cmd.app)?;
    let bundle_dir = private_temp_dir()?;
    let payloads_dir = bundle_dir.path().join("payloads");
    fs::create_dir_all(&payloads_dir).whatever("unable to create payloads directory")?;

    let block_encoding = app_block_encoding();

    // Build the base tar archive: app.toml + systemd.service + includes.
    let archive_path = payloads_dir.join("base.tar");
    {
        let archive_file = File::create(&archive_path).whatever("unable to create base.tar")?;
        let mut archive = tar::Builder::new(archive_file);
        let manifest = append_configuration(
            &mut archive,
            exports::with_exports(
                with_log_format(AppManifest::new("binary".to_owned()), &cmd.logs),
                &cmd.exports,
            )?,
            &cmd.configuration,
        )?;
        tar_append_app_toml(&mut archive, &manifest)?;
        tar_append_file(&mut archive, &cmd.service, "systemd.service")?;
        tar_append_includes(&mut archive, &cmd.includes)?;
        tar_append_metadata(&mut archive, cmd.metadata_file.as_deref())?;
        archive.finish().whatever("unable to finish archive")?;
    }
    stage_component_files(bundle_dir.path(), &cmd.components)?;

    // The binary goes as a separate app-file payload for optimal delta updates.
    let Some(binary_name) = cmd.binary.file_name().and_then(|n| n.to_str()) else {
        bail!(
            "unable to determine binary filename: {}",
            cmd.binary.display()
        );
    };
    fs::copy(&cmd.binary, payloads_dir.join("binary")).whatever("unable to copy binary")?;

    let payloads = vec![
        Payload {
            delivery: DeliveryConfig::AppArchive(AppArchiveDeliveryConfig::new(cmd.app.clone())),
            filename: "base.tar".to_owned().into(),
            block_encoding: block_encoding.clone(),
            delta_encoding: None,
        },
        Payload {
            delivery: DeliveryConfig::AppFile(
                AppFileDeliveryConfig::new(cmd.app.clone(), binary_name.to_owned())
                    .with_mode(Some(0o755)),
            ),
            filename: "binary".to_owned().into(),
            block_encoding: block_encoding.clone(),
            delta_encoding: None,
        },
    ];

    finalize_bundle(
        bundle_dir.path(),
        &cmd.output,
        &cmd.app,
        payloads,
        &cmd.encryption,
        &cmd.versioning,
    )
}

/// Pack a generic app into an app bundle.
///
/// Creates a bundle with:
/// - An `app-archive` payload containing `app.toml`, the `orchestrator` script, and any
///   extra included files/directories.
pub fn pack_generic(cmd: &crate::args::PackGenericCmd) -> BundleResult<()> {
    rugix_bundle::manifest::validate_app_name(&cmd.app)?;
    let bundle_dir = private_temp_dir()?;
    let payloads_dir = bundle_dir.path().join("payloads");
    fs::create_dir_all(&payloads_dir).whatever("unable to create payloads directory")?;

    let block_encoding = app_block_encoding();

    // Build the base tar archive: app.toml + orchestrator + includes.
    let archive_path = payloads_dir.join("base.tar");
    {
        let archive_file = File::create(&archive_path).whatever("unable to create base.tar")?;
        let mut archive = tar::Builder::new(archive_file);
        let manifest = append_configuration(
            &mut archive,
            exports::with_exports(
                with_log_format(AppManifest::new("generic".to_owned()), &cmd.logs),
                &cmd.exports,
            )?,
            &cmd.configuration,
        )?;
        tar_append_app_toml(&mut archive, &manifest)?;
        tar_append_file(&mut archive, &cmd.orchestrator, "orchestrator")?;
        tar_append_includes(&mut archive, &cmd.includes)?;
        tar_append_metadata(&mut archive, cmd.metadata_file.as_deref())?;
        archive.finish().whatever("unable to finish archive")?;
    }
    stage_component_files(bundle_dir.path(), &cmd.components)?;

    let payloads = vec![Payload {
        delivery: DeliveryConfig::AppArchive(AppArchiveDeliveryConfig::new(cmd.app.clone())),
        filename: "base.tar".to_owned().into(),
        block_encoding,
        delta_encoding: None,
    }];

    finalize_bundle(
        bundle_dir.path(),
        &cmd.output,
        &cmd.app,
        payloads,
        &cmd.encryption,
        &cmd.versioning,
    )
}

/// An arbitrary JSON document used while assembling an app bundle.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct JsonDocument(serde_json::Value);

impl JsonDocument {
    /// Borrow the underlying JSON representation for schema validation.
    fn as_json(&self) -> &serde_json::Value {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;

    /// Verifies packed app manifests declare their format version.
    #[test]
    fn app_manifests_declare_their_format_version() {
        let mut archive = tar::Builder::new(tempfile::tempfile().unwrap());
        tar_append_app_toml(&mut archive, &AppManifest::new("generic".to_owned())).unwrap();
        let mut file = archive.into_inner().unwrap();
        std::io::Seek::rewind(&mut file).unwrap();
        let mut archive = tar::Archive::new(file);
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut entry, &mut content).unwrap();
        let manifest = toml::from_str::<AppManifest>(&content).unwrap();
        assert_eq!(manifest.format_version, Some(APP_MANIFEST_FORMAT_VERSION));
    }

    /// Verifies that included directories normalize file modes, follow symbolic links,
    /// and fail on a link back to an ancestor instead of recursing forever.
    #[test]
    fn included_directories_are_archived_with_normalized_modes() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let src = directory.path().join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("secret"), b"secret").unwrap();
        fs::set_permissions(src.join("secret"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(src.join("nested/tool"), b"tool").unwrap();
        fs::set_permissions(src.join("nested/tool"), fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(src.join("nested"), src.join("linked")).unwrap();

        let mut archive = tar::Builder::new(tempfile::tempfile().unwrap());
        tar_append_dir(&mut archive, "files", &src).unwrap();
        let mut file = archive.into_inner().unwrap();
        std::io::Seek::rewind(&mut file).unwrap();
        let modes = tar::Archive::new(file)
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                (path, entry.header().mode().unwrap())
            })
            .collect::<Vec<_>>();
        assert!(modes.contains(&("files/secret".to_owned(), 0o644)));
        assert!(modes.contains(&("files/nested/tool".to_owned(), 0o755)));
        assert!(modes.contains(&("files/linked/tool".to_owned(), 0o755)));

        std::os::unix::fs::symlink(&src, src.join("nested/cycle")).unwrap();
        let mut archive = tar::Builder::new(tempfile::tempfile().unwrap());
        assert!(tar_append_dir(&mut archive, "files", &src).is_err());
    }

    #[test]
    fn app_archive_includes_reject_reserved_and_duplicate_paths() {
        let tempdir = tempfile::tempdir().unwrap();
        let first = tempdir.path().join("first");
        let second = tempdir.path().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("same"), b"one").unwrap();
        fs::write(second.join("same"), b"two").unwrap();
        fs::write(first.join("app.toml"), b"reserved").unwrap();

        let archive = tempfile::tempfile().unwrap();
        let mut builder = tar::Builder::new(archive);
        assert!(tar_append_includes(&mut builder, &[first.join("app.toml")]).is_err());
        assert!(
            tar_append_includes(&mut builder, &[first.join("same"), second.join("same")],).is_err()
        );
    }

    /// Verifies bundle packing rejects defaults that violate the bundled schema.
    #[test]
    fn app_bundle_rejects_a_default_that_does_not_match_its_configuration_schema() {
        let tempdir = tempfile::tempdir().unwrap();
        let schema = tempdir.path().join("config.schema.json");
        let default = tempdir.path().join("config.default.json");
        fs::write(&schema, r#"{"type":"string"}"#).unwrap();
        fs::write(&default, "42").unwrap();
        let archive = tempfile::tempfile().unwrap();
        let mut archive = tar::Builder::new(archive);

        let result = append_configuration(
            &mut archive,
            AppManifest::new("generic".to_owned()),
            &crate::args::PackConfigurationArgs {
                schema: Some(schema),
                default: Some(default),
            },
        );

        assert!(result.is_err());
    }

    #[test]
    fn app_bundle_includes_component_files() {
        let tempdir = tempfile::tempdir().unwrap();
        let app_dir = tempdir.path().join("app");
        fs::create_dir_all(app_dir.join("components/nested")).unwrap();
        fs::write(app_dir.join("orchestrator"), b"#!/bin/sh\n").unwrap();
        fs::write(app_dir.join("components/app.toml"), b"id = \"app.test\"\n").unwrap();
        fs::write(
            app_dir.join("components/nested/runtime.json"),
            br#"{"id":"app.test.runtime"}"#,
        )
        .unwrap();

        let output = tempdir.path().join("app.rugixb");
        let cmd = crate::args::PackGenericCmd {
            app: "test_app".to_owned(),
            orchestrator: app_dir.join("orchestrator"),
            includes: Vec::new(),
            components: vec![app_dir.join("components")],
            configuration: crate::args::PackConfigurationArgs {
                schema: None,
                default: None,
            },
            logs: crate::args::PackLogsArgs { format: None },
            exports: crate::args::PackExportsArgs {
                exports: Vec::new(),
            },
            metadata_file: None,
            encryption: crate::args::EncryptArgs {
                content_key: None,
                cipher: None,
            },
            versioning: crate::args::VersioningArgs {
                version: None,
                version_floor: None,
                products: Vec::new(),
            },
            output: output.clone(),
        };

        pack_generic(&cmd).unwrap();

        let bundle_file = File::open(output).unwrap();
        let source = BundleSource::from_seekable(bundle_file).unwrap();
        let reader = BundleReader::start(source)
            .map(BundleReader::inspect)
            .unwrap();
        let components = reader.header().unwrap().components.as_ref().unwrap();

        assert_eq!(components.files.len(), 2);
        assert_eq!(components.files[0].path, "app.toml");
        assert_eq!(components.files[0].data.raw, b"id = \"app.test\"\n");
        assert_eq!(components.files[1].path, "nested/runtime.json");
        assert_eq!(
            components.files[1].data.raw,
            br#"{"id":"app.test.runtime"}"#
        );
    }

    /// Verifies that the version, the floor, and the products given on the command line
    /// end up in the authenticated header, and that a floor above the version is refused.
    #[test]
    fn app_bundle_carries_version_floor_and_products() {
        let tempdir = tempfile::tempdir().unwrap();
        let orchestrator = tempdir.path().join("orchestrator");
        fs::write(&orchestrator, b"#!/bin/sh\n").unwrap();
        let output = tempdir.path().join("app.rugixb");
        let pack = |version: &str, floor: &str| {
            pack_generic(&crate::args::PackGenericCmd {
                app: "test_app".to_owned(),
                orchestrator: orchestrator.clone(),
                includes: Vec::new(),
                components: Vec::new(),
                configuration: crate::args::PackConfigurationArgs {
                    schema: None,
                    default: None,
                },
                logs: crate::args::PackLogsArgs { format: None },
                exports: crate::args::PackExportsArgs {
                    exports: Vec::new(),
                },
                metadata_file: None,
                encryption: crate::args::EncryptArgs {
                    content_key: None,
                    cipher: None,
                },
                versioning: crate::args::VersioningArgs {
                    version: Some(version.to_owned()),
                    version_floor: Some(floor.to_owned()),
                    products: vec!["gateway".to_owned(), "panel".to_owned()],
                },
                output: output.clone(),
            })
        };

        pack("1.4.0", "1.2.0").unwrap();
        let source = BundleSource::from_seekable(File::open(&output).unwrap()).unwrap();
        let reader = BundleReader::start(source)
            .map(BundleReader::inspect)
            .unwrap();
        let header = reader.header().unwrap();
        assert_eq!(header.version.as_deref(), Some("1.4.0"));
        assert_eq!(header.version_floor.as_deref(), Some("1.2.0"));
        assert_eq!(header.products, ["gateway", "panel"]);

        assert!(pack("1.4.0", "1.5.0").is_err());
    }
}
