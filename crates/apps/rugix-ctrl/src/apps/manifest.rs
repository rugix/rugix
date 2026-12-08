//! Loading and validation of app manifests (`app.toml`).
//!
//! [`load`] reads the manifest of a generation for lifecycle operations. [`validate`]
//! checks a newly installed generation before Rugix Ctrl marks it complete, so that a
//! generation it cannot activate is never installed. Both reject manifests with a
//! format version that this Rugix Ctrl does not support.
//!
//! [`load_exports`] reads the exports of a generation. Exports never prevent the
//! installation or activation of a generation: Rugix Ctrl skips exports that it cannot
//! fully interpret (see [`rugix_bundle::manifest::app_exports`]), and [`validate`]
//! warns about them.

use std::fs;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::manifest::APP_MANIFEST_FORMAT_VERSION;
use rugix_bundle::manifest::AppManifest;
use rugix_bundle::manifest::app_exports;
use rugix_bundle::manifest::app_exports::ManifestExport;
use rugix_bundle::manifest::app_exports::ManifestExports;
use rugix_bundle::manifest::app_exports::SkippedExport;
use sidex::types::JsonValue;
use sidex::types::Map;
use sidex::types::Str;
use tracing::debug;
use tracing::warn;

use super::AppsResult;
use super::configuration;
use super::orchestrators;

/// Path of the app manifest relative to a generation directory.
const MANIFEST_PATH: &str = "app.toml";

/// Load the manifest of a generation.
///
/// The manifest has no exports. [`load_exports`] reads them.
pub fn load(generation_dir: &Path) -> AppsResult<AppManifest> {
    Ok(parse(generation_dir)?.manifest)
}

/// Load the exports of a generation that this Rugix Ctrl can fully interpret.
pub fn load_exports(generation_dir: &Path) -> AppsResult<Vec<ManifestExport>> {
    let exports = parse(generation_dir)?.decode_exports();
    for skipped in &exports.skipped {
        debug!(
            index = skipped.index,
            reason = skipped.reason,
            "skipping export"
        );
    }
    Ok(exports.exports)
}

/// Check that a newly installed generation can be activated.
///
/// Requires a supported manifest with a known orchestrator, the files the orchestrator
/// requires, and a default configuration that matches the configuration schema. Warns
/// about manifest fields unknown to this Rugix Ctrl and about exports that it skips.
#[tracing::instrument(level = "debug")]
pub fn validate(generation_dir: &Path) -> AppsResult<()> {
    let parsed = parse(generation_dir)?;
    if !parsed.unknown_fields.is_empty() {
        warn!(fields = ?parsed.unknown_fields, "unknown fields in app.toml");
    }
    for skipped in parsed.decode_exports().skipped {
        warn!(
            index = skipped.index,
            reason = skipped.reason,
            "skipping export in app.toml"
        );
    }
    orchestrators::get(&parsed.manifest.orchestrator)?.validate(generation_dir)?;
    configuration::load_effective(generation_dir, &parsed.manifest, None)?;
    Ok(())
}

/// Manifest of a generation as read from `app.toml`.
struct ParsedManifest {
    /// Manifest without exports.
    manifest: AppManifest,
    /// Paths of manifest fields unknown to this Rugix Ctrl.
    unknown_fields: Vec<String>,
    /// Raw value of `exports`, which is decoded separately so that exports this Rugix
    /// Ctrl cannot interpret do not prevent reading the manifest.
    raw_exports: Option<JsonValue>,
}

impl ParsedManifest {
    /// Decode the exports.
    ///
    /// Treats a value of `exports` other than a list as one export that cannot be
    /// interpreted.
    fn decode_exports(&self) -> ManifestExports {
        match &self.raw_exports {
            None => ManifestExports::default(),
            Some(JsonValue::Seq(entries)) => app_exports::decode_exports(entries),
            Some(_) => ManifestExports {
                exports: Vec::new(),
                skipped: vec![SkippedExport {
                    index: 0,
                    reason: "`exports` must be a list of tables".to_owned(),
                }],
            },
        }
    }
}

/// Parse the manifest of a generation.
///
/// Separates the exports from the rest of the manifest, so that an export which this
/// Rugix Ctrl cannot interpret does not prevent reading the manifest.
fn parse(generation_dir: &Path) -> AppsResult<ParsedManifest> {
    let content = fs::read_to_string(generation_dir.join(MANIFEST_PATH))
        .whatever("unable to read app.toml")?;
    let mut document = sidex::formats::toml::from_str::<Map<Str, JsonValue>>(&content)
        .whatever("unable to parse app.toml")?;
    let raw_exports = document.remove("exports");
    let (manifest, unknown_fields) =
        sidex::formats::json::from_value_with_unknown::<AppManifest>(&JsonValue::Map(document))
            .whatever("unable to parse app.toml")?;
    let version = manifest.format_version.unwrap_or(1);
    if !(1..=APP_MANIFEST_FORMAT_VERSION).contains(&version) {
        bail!(
            "app.toml has format version {version}, which this Rugix Ctrl does not support \
             (supported: 1 to {APP_MANIFEST_FORMAT_VERSION})"
        );
    }
    Ok(ParsedManifest {
        manifest,
        unknown_fields: unknown_fields.iter().map(ToString::to_string).collect(),
        raw_exports,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::load;
    use super::load_exports;
    use super::validate;

    fn generation_with_manifest(manifest: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.toml"), manifest).unwrap();
        dir
    }

    /// Verifies that manifests without a format version and with a supported one load.
    #[test]
    fn supported_format_versions_load() {
        for manifest in [
            "orchestrator = \"generic\"\n",
            "format-version = 1\norchestrator = \"generic\"\n",
        ] {
            let generation = generation_with_manifest(manifest);
            assert_eq!(&*load(generation.path()).unwrap().orchestrator, "generic");
        }
    }

    /// Verifies that manifests with an unsupported format version are rejected.
    #[test]
    fn unsupported_format_versions_are_rejected() {
        for version in [0, 2] {
            let generation = generation_with_manifest(&format!(
                "format-version = {version}\norchestrator = \"generic\"\n"
            ));
            let error = load(generation.path()).unwrap_err();
            assert!(format!("{error:?}").contains("format version"), "{error:?}");
        }
    }

    /// Verifies that installation rejects generations Rugix Ctrl cannot activate.
    #[test]
    fn validation_rejects_generations_that_cannot_be_activated() {
        let unknown_orchestrator = generation_with_manifest("orchestrator = \"unknown\"\n");
        assert!(validate(unknown_orchestrator.path()).is_err());

        let missing_manifest = tempfile::tempdir().unwrap();
        assert!(validate(missing_manifest.path()).is_err());

        let invalid_default = generation_with_manifest(
            "orchestrator = \"generic\"\n\n[configuration]\nschema = \"schema.json\"\ndefault = \"default.json\"\n",
        );
        fs::write(
            invalid_default.path().join("schema.json"),
            r#"{"type": "object", "required": ["port"]}"#,
        )
        .unwrap();
        fs::write(invalid_default.path().join("default.json"), "{}").unwrap();
        assert!(validate(invalid_default.path()).is_err());

        let valid = generation_with_manifest("orchestrator = \"generic\"\nunknown-field = true\n");
        let orchestrator = valid.path().join("orchestrator");
        assert!(validate(valid.path()).is_err());
        fs::write(&orchestrator, "#!/bin/sh\n").unwrap();
        assert!(validate(valid.path()).is_err());
        fs::set_permissions(&orchestrator, fs::Permissions::from_mode(0o755)).unwrap();
        validate(valid.path()).unwrap();
    }

    /// Verifies that exports which Rugix Ctrl cannot interpret, including exports that
    /// are no list at all, neither prevent installation nor hide the other exports.
    #[test]
    fn uninterpretable_exports_do_not_prevent_installation() {
        let generation = generation_with_manifest(
            r#"orchestrator = "generic"

[[exports]]
id = "ssh"
protocol = "tcp"
port = 22

[[exports]]
id = "web"
protocol = "http"
port = 8080
"#,
        );
        let orchestrator = generation.path().join("orchestrator");
        fs::write(&orchestrator, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&orchestrator, fs::Permissions::from_mode(0o755)).unwrap();
        validate(generation.path()).unwrap();
        assert_eq!(load_exports(generation.path()).unwrap().len(), 1);

        fs::write(
            generation.path().join("app.toml"),
            "orchestrator = \"generic\"\nexports = 1\n",
        )
        .unwrap();
        validate(generation.path()).unwrap();
        assert!(load_exports(generation.path()).unwrap().is_empty());
    }
}
