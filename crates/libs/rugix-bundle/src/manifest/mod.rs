//! Bundle manifest types, Compose image contracts, and manifest validation.
//!
//! Reexports the generated manifest types and [`compose`] image options and metadata.
//! [`validate_manifest`] checks manifest paths, app names, and app deliveries before use.
//! [`app_exports`] decodes the exports of app manifests.

use crate::BundleResult;
use reportify::ResultExt;
use rugix_fs::path::ValidatedRelativePath;

pub mod app_exports;

pub use crate::schema::compose;
pub use crate::schema::manifest::*;

/// Latest version of the app manifest (`app.toml`) format.
///
/// Rugix Ctrl accepts manifests up to this version. Increase it only for changes that
/// an older Rugix Ctrl would misinterpret by ignoring them, and have Rugix Bundler
/// write the lowest version that covers the content of a manifest, so that bundles
/// using no new features still install on older devices.
pub const APP_MANIFEST_FORMAT_VERSION: u32 = 1;

/// Latest version of the Compose image metadata format, see [`IMAGE_METADATA_PATH`].
pub const IMAGE_METADATA_SCHEMA_VERSION: u32 = 1;

/// Check whether a string is an RFC 6901 JSON Pointer.
pub fn is_valid_json_pointer(pointer: &str) -> bool {
    if pointer.is_empty() {
        return true;
    }
    if !pointer.starts_with('/') {
        return false;
    }
    let mut characters = pointer.chars();
    while let Some(character) = characters.next() {
        if character == '~' && !matches!(characters.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

/// Check whether a string is a portable, non-reserved environment variable name.
pub fn is_valid_environment_variable_name(name: &str) -> bool {
    let mut characters = name.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
        && !name.starts_with("RUGIX_")
}

/// Path of the Compose image metadata relative to an app generation directory.
pub const IMAGE_METADATA_PATH: &str = "images/rugix-images.json";

/// Repository prefix of the Rugix-owned tags under which an app's Compose images
/// are bundled.
pub fn owned_image_prefix(app: &str) -> String {
    format!("localhost/rugix-apps/{app}/")
}

/// Directory of an app generation that Rugix Ctrl keeps for itself, for example, for
/// the marker of a complete installation.
pub const APP_GENERATION_RESERVED_DIR: &str = ".rugix";

/// Directory within [`APP_GENERATION_RESERVED_DIR`] for health nodes that app payloads
/// provide.
pub const APP_GENERATION_HEALTH_NODES_DIR: &str = ".rugix/health/nodes";

/// Fail if an app payload would write `path`, relative to the generation directory, into
/// [`APP_GENERATION_RESERVED_DIR`].
///
/// Payloads may provide health nodes in [`APP_GENERATION_HEALTH_NODES_DIR`] and create
/// the directories leading to it.
pub fn validate_app_generation_path(
    path: &ValidatedRelativePath,
    is_dir: bool,
) -> BundleResult<()> {
    let path_ref = path.as_path();
    let health_nodes = std::path::Path::new(APP_GENERATION_HEALTH_NODES_DIR);
    if !path_ref.starts_with(APP_GENERATION_RESERVED_DIR)
        || path_ref.starts_with(health_nodes)
        || (is_dir && health_nodes.starts_with(path_ref))
    {
        return Ok(());
    }
    reportify::bail!("path {path} is reserved for Rugix Ctrl")
}

/// Validate that an app name is safe for use in file paths, systemd unit names, and
/// Docker project names.
///
/// Allowed characters: ASCII lowercase letters, digits, hyphens, and underscores.
///
/// Names must not be empty, must not start with a hyphen or digit.
pub fn validate_app_name(name: &str) -> BundleResult<()> {
    if name.is_empty() {
        reportify::bail!("app name must not be empty");
    }
    if name.starts_with('-') {
        reportify::bail!("app name must not start with a hyphen: {name:?}");
    }
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        reportify::bail!("app name must not start with a digit: {name:?}");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        reportify::bail!(
            "app name contains invalid characters (allowed: a-z, 0-9, hyphen, underscore): {name:?}"
        );
    }
    Ok(())
}

/// Products that a bundle manifest lists.
pub fn manifest_products(manifest: &BundleManifest) -> Vec<String> {
    manifest
        .products
        .iter()
        .flatten()
        .map(|product| product.to_string())
        .collect()
}

/// Validate every path, app name, and app delivery declared by a bundle manifest.
///
/// App payloads must all name the same app. Rugix Ctrl installs an app bundle as one
/// generation of one app, so a manifest naming several apps has no valid installation.
/// Stored app files cannot carry a file mode.
pub fn validate_manifest(manifest: &BundleManifest) -> BundleResult<()> {
    // Only bundles whose payloads are all app deliveries install as an app.
    let app_bundle = !manifest.payloads.is_empty()
        && manifest.payloads.iter().all(|payload| {
            matches!(
                payload.delivery,
                DeliveryConfig::AppFile(_) | DeliveryConfig::AppArchive(_)
            )
        });
    rugix_admission::BundleVersions::parse(
        manifest.version.as_deref(),
        manifest.version_floor.as_deref(),
        &manifest_products(manifest),
        app_bundle,
    )
    .whatever("invalid version or products in the bundle manifest")?;
    let mut declared_app: Option<&str> = None;
    for (payload_idx, payload) in manifest.payloads.iter().enumerate() {
        ValidatedRelativePath::new(payload.filename.clone())
            .whatever_with(|_| format!("invalid filename for payload {payload_idx}"))?;
        let app = match &payload.delivery {
            DeliveryConfig::AppFile(config) => {
                validate_app_name(&config.app)
                    .whatever_with(|_| format!("invalid app name for payload {payload_idx}"))?;
                let path = ValidatedRelativePath::new(config.path.clone()).whatever_with(|_| {
                    format!("invalid app-file path for payload {payload_idx}")
                })?;
                validate_app_generation_path(&path, false)?;
                if config.store == Some(true) && config.mode.is_some() {
                    reportify::bail!(
                        "payload {payload_idx} declares a file mode for a stored file"
                    );
                }
                config.app.as_str()
            }
            DeliveryConfig::AppArchive(config) => {
                validate_app_name(&config.app)
                    .whatever_with(|_| format!("invalid app name for payload {payload_idx}"))?;
                config.app.as_str()
            }
            DeliveryConfig::Slot(_) | DeliveryConfig::Execute(_) => continue,
        };
        match declared_app {
            Some(declared) if declared != app => reportify::bail!(
                "bundle declares app payloads for more than one app ({declared:?} and {app:?}); \
                 pack one bundle per app"
            ),
            _ => declared_app = Some(app),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::AppArchiveDeliveryConfig;
    use super::AppFileDeliveryConfig;
    use super::BundleManifest;
    use super::DeliveryConfig;
    use super::Payload;
    use super::SlotDeliveryConfig;
    use super::UpdateType;
    use super::validate_manifest;

    fn slot_payload(filename: &str) -> Payload {
        Payload::new(
            DeliveryConfig::Slot(SlotDeliveryConfig::new("system".to_owned())),
            filename.to_owned(),
        )
    }

    #[test]
    fn manifest_payload_paths_are_confined() {
        let valid = BundleManifest::new(UpdateType::Full, vec![slot_payload("system.img")].into());
        assert!(validate_manifest(&valid).is_ok());

        for filename in ["../outside", "/absolute", "directory/./file", "C:\\file"] {
            let manifest =
                BundleManifest::new(UpdateType::Full, vec![slot_payload(filename)].into());
            assert!(validate_manifest(&manifest).is_err(), "{filename:?}");
        }

        let app_file = Payload::new(
            DeliveryConfig::AppFile(AppFileDeliveryConfig::new(
                "example".to_owned(),
                "../outside".to_owned(),
            )),
            "payload".to_owned(),
        );
        assert!(
            validate_manifest(&BundleManifest::new(
                UpdateType::Full,
                vec![app_file].into()
            ))
            .is_err()
        );

        let health_node = Payload::new(
            DeliveryConfig::AppFile(AppFileDeliveryConfig::new(
                "example".to_owned(),
                ".rugix/health/nodes/example.json".to_owned(),
            )),
            "payload".to_owned(),
        );
        let manifest = BundleManifest::new(UpdateType::Full, vec![health_node].into());
        assert!(validate_manifest(&manifest).is_ok());

        for path in [".rugix", ".rugix/complete", ".rugix/health"] {
            let app_file = Payload::new(
                DeliveryConfig::AppFile(AppFileDeliveryConfig::new(
                    "example".to_owned(),
                    path.to_owned(),
                )),
                "payload".to_owned(),
            );
            let manifest = BundleManifest::new(UpdateType::Full, vec![app_file].into());
            assert!(validate_manifest(&manifest).is_err(), "{path:?}");
        }
    }

    /// Verifies a bundle may only carry app payloads for a single app.
    #[test]
    fn manifest_app_payloads_for_several_apps_are_rejected() {
        let archive = |app: &str| {
            Payload::new(
                DeliveryConfig::AppArchive(AppArchiveDeliveryConfig::new(app.to_owned())),
                format!("{app}.tar"),
            )
        };

        let single = BundleManifest::new(
            UpdateType::Full,
            vec![archive("example"), archive("example")].into(),
        );
        assert!(validate_manifest(&single).is_ok());

        let several = BundleManifest::new(
            UpdateType::Full,
            vec![archive("first"), archive("second")].into(),
        );
        let error = validate_manifest(&several).unwrap_err();
        assert!(format!("{error:?}").contains("more than one app"));

        // Slot payloads alongside an app payload are rejected on the device rather
        // than here, so they must not interfere with the single-app rule.
        let mixed = BundleManifest::new(
            UpdateType::Full,
            vec![slot_payload("system.img"), archive("example")].into(),
        );
        assert!(validate_manifest(&mixed).is_ok());
    }

    /// Verifies that only bundles whose payloads all install an app may declare a version
    /// floor, while versions and products are allowed for every bundle.
    #[test]
    fn floors_are_allowed_only_in_app_bundles() {
        let app = || {
            Payload::new(
                DeliveryConfig::AppArchive(AppArchiveDeliveryConfig::new("example".to_owned())),
                "app.tar".to_owned(),
            )
        };
        let versioned = |payloads: Vec<Payload>, floor: Option<&str>| {
            let mut manifest = BundleManifest::new(UpdateType::Full, payloads.into());
            manifest.version = Some("2.0".into());
            manifest.version_floor = floor.map(Into::into);
            manifest.products = Some(vec!["gateway".into()].into());
            validate_manifest(&manifest)
        };
        assert!(versioned(vec![app()], Some("1.0")).is_ok());
        assert!(versioned(vec![slot_payload("system.img")], None).is_ok());
        assert!(versioned(vec![app(), slot_payload("system.img")], None).is_ok());
        assert!(versioned(vec![slot_payload("system.img")], Some("1.0")).is_err());
        assert!(versioned(vec![app(), slot_payload("system.img")], Some("1.0")).is_err());
        assert!(versioned(Vec::new(), Some("1.0")).is_err());
    }
}
