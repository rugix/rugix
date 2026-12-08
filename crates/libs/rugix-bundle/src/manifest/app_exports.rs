//! Exports of app manifests.
//!
//! [`decode_exports`] reads the exports of an app manifest (`app.toml`) by the rules
//! that [`AppExport`] documents. It decodes each export on its own and skips exports
//! that it cannot fully interpret, so that a manifest written for a later version still
//! loads while no export is acted on partially. Rugix Ctrl warns about skipped exports.
//! Rugix Bundler, which writes manifests, treats them as errors.

use std::collections::HashSet;

use sidex::types::JsonValue;
use sidex::types::Map;
use sidex::types::Str;

use super::AppExport;
use super::AppExportId;

/// Prefix of export fields that are reserved for consumers.
pub const EXPORT_EXTENSION_PREFIX: &str = "x-";

/// Export decoded from an app manifest.
#[derive(Debug, Clone)]
pub struct ManifestExport {
    /// The export.
    pub export: AppExport,
    /// Fields reserved for consumers by name, as declared.
    pub extensions: Map<Str, JsonValue>,
}

/// Export that [`decode_exports`] skipped.
#[derive(Debug, Clone)]
pub struct SkippedExport {
    /// Position of the export in the manifest.
    pub index: usize,
    /// Why the export was skipped.
    pub reason: String,
}

/// Exports of an app manifest.
#[derive(Debug, Clone, Default)]
pub struct ManifestExports {
    /// Exports that could be fully interpreted, in the order of the manifest.
    pub exports: Vec<ManifestExport>,
    /// Exports that could not be fully interpreted.
    pub skipped: Vec<SkippedExport>,
}

/// Decode the entries of the `exports` list of an app manifest.
///
/// Skips an export with a protocol or a field that is unknown, with an invalid value,
/// or with the identifier of a previous export. Fields starting with
/// [`EXPORT_EXTENSION_PREFIX`] are no fields of the export and never cause it to be
/// skipped.
pub fn decode_exports(entries: &[JsonValue]) -> ManifestExports {
    let mut decoded = ManifestExports::default();
    let mut ids = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let result = decode_export(entry).and_then(|export| {
            let id = export_id(&export.export).as_str();
            if ids.insert(id.to_owned()) {
                Ok(export)
            } else {
                Err(format!("duplicate export identifier {id:?}"))
            }
        });
        match result {
            Ok(export) => decoded.exports.push(export),
            Err(reason) => decoded.skipped.push(SkippedExport { index, reason }),
        }
    }
    decoded
}

/// Identifier of an export.
pub fn export_id(export: &AppExport) -> &AppExportId {
    match export {
        AppExport::Http(http) => &http.id,
    }
}

impl AppExportId {
    /// Identifier as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Decode a single export, returning why it cannot be interpreted if it cannot.
fn decode_export(entry: &JsonValue) -> Result<ManifestExport, String> {
    let fields = entry
        .as_map()
        .ok_or_else(|| "export must be a table".to_owned())?;
    let (extensions, declared): (Map<Str, JsonValue>, Map<Str, JsonValue>) = fields
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .partition(|(name, _)| name.starts_with(EXPORT_EXTENSION_PREFIX));
    let (export, unknown) =
        sidex::formats::json::from_value_with_unknown::<AppExport>(&JsonValue::Map(declared))
            .map_err(|error| error.to_string())?;
    if let Some(field) = unknown.first() {
        return Err(format!("unknown field {field}"));
    }
    sidex::validation::validate(&export).map_err(|report| report.to_string())?;
    Ok(ManifestExport { export, extensions })
}

#[cfg(test)]
mod tests {
    use sidex::types::JsonValue;

    use super::AppExport;
    use super::decode_exports;

    /// Verifies that exports are decoded in order with their extension fields and that
    /// exports which cannot be fully interpreted are skipped individually.
    #[test]
    fn exports_are_decoded_individually() {
        let exports: Vec<JsonValue> = sidex::formats::json::from_str(
            r#"[
                {"id": "dashboard", "protocol": "http", "title": "Dashboard", "port": 8080,
                 "path": "/admin/", "x-nexigon": {"pinned": true}},
                {"id": "future-protocol", "protocol": "tcp", "port": 22},
                {"id": "future-field", "protocol": "http", "port": 8080,
                 "address": "172.18.0.2"},
                {"id": "Invalid", "protocol": "http", "port": 8081},
                {"id": "dashboard", "protocol": "http", "port": 8082},
                {"id": "query", "protocol": "http", "port": 8083, "path": "/?query"},
                {"id": "port-zero", "protocol": "http", "port": 0},
                {"id": "docs", "protocol": "http", "port": 8080}
            ]"#,
        )
        .unwrap();
        let decoded = decode_exports(&exports);
        let ids = decoded
            .exports
            .iter()
            .map(|export| super::export_id(&export.export).as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, ["dashboard", "docs"]);
        let AppExport::Http(dashboard) = &decoded.exports[0].export;
        assert_eq!(dashboard.path.as_deref(), Some("/admin/"));
        assert!(decoded.exports[0].extensions.contains_key("x-nexigon"));
        let skipped = decoded
            .skipped
            .iter()
            .map(|skipped| skipped.index)
            .collect::<Vec<_>>();
        assert_eq!(skipped, [1, 2, 3, 4, 5, 6]);
    }
}
