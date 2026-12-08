//! Exports declared with `--export`.
//!
//! Each `--export` value lists the fields of one export as comma-separated
//! `NAME=VALUE` pairs, for example `id=web,protocol=http,port=8080`. The names are
//! those of the manifest fields. Unlike Rugix Ctrl, which skips exports that it cannot
//! fully interpret, packing fails for every export that is invalid.

use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::manifest::AppManifest;
use rugix_bundle::manifest::app_exports;
use rugix_bundle::manifest::app_exports::EXPORT_EXTENSION_PREFIX;
use sidex::types::JsonValue;
use sidex::types::Map;
use sidex::types::Str;

/// Declare the exports given with `--export` in an app manifest.
pub(crate) fn with_exports(
    manifest: AppManifest,
    exports: &crate::args::PackExportsArgs,
) -> BundleResult<AppManifest> {
    if exports.exports.is_empty() {
        return Ok(manifest);
    }
    let entries = exports
        .exports
        .iter()
        .map(|fields| parse_export_fields(fields))
        .collect::<BundleResult<Vec<_>>>()?;
    let decoded = app_exports::decode_exports(&entries);
    if let Some(skipped) = decoded.skipped.first() {
        bail!(
            "invalid export {:?}: {}",
            exports.exports[skipped.index],
            skipped.reason
        );
    }
    Ok(manifest.with_exports(Some(
        decoded
            .exports
            .into_iter()
            .map(|export| export.export)
            .collect::<Vec<_>>()
            .into(),
    )))
}

/// Parse the `NAME=VALUE` pairs of an export into a table of manifest fields.
fn parse_export_fields(fields: &str) -> BundleResult<JsonValue> {
    let mut table = Map::<Str, JsonValue>::new();
    for field in fields.split(',') {
        let Some((name, value)) = field.split_once('=') else {
            bail!("invalid export {fields:?}: expected NAME=VALUE, found {field:?}");
        };
        if name.starts_with(EXPORT_EXTENSION_PREFIX) {
            bail!("invalid export {fields:?}: `--export` does not support `{name}`");
        }
        if table
            .insert(name.into(), field_value(name, value))
            .is_some()
        {
            bail!("invalid export {fields:?}: duplicate field {name:?}");
        }
    }
    Ok(JsonValue::from(table))
}

/// Value of a field, as an integer for the integer field `port`.
fn field_value(name: &str, value: &str) -> JsonValue {
    match (name, value.parse::<u64>()) {
        ("port", Ok(port)) => JsonValue::from(port),
        _ => JsonValue::from(value),
    }
}

#[cfg(test)]
mod tests {
    use rugix_bundle::manifest::AppManifest;

    use super::with_exports;
    use crate::args::PackExportsArgs;

    fn pack(exports: &[&str]) -> Result<AppManifest, String> {
        let args = PackExportsArgs {
            exports: exports.iter().map(|export| (*export).to_owned()).collect(),
        };
        with_exports(AppManifest::new("generic".to_owned()), &args)
            .map_err(|error| format!("{error:?}"))
    }

    /// Verifies that `--export` values become manifest exports in their order and that
    /// packing fails for exports that Rugix Ctrl would skip.
    #[test]
    fn exports_are_declared_strictly() {
        let manifest = pack(&[
            "id=dashboard,protocol=http,port=8080,path=/admin/,title=Dashboard",
            "id=docs,protocol=http,port=8080",
        ])
        .unwrap();
        let toml = toml::to_string(&manifest).unwrap();
        assert!(toml.contains("[[exports]]"), "{toml}");
        assert_eq!(manifest.exports.unwrap().len(), 2);

        for invalid in [
            "id=web,protocol=tcp,port=22",
            "id=web,protocol=http,port=80,x-nexigon=yes",
            "id=web,protocol=http,port=80,port=81",
            "id=web,protocol=http,port",
        ] {
            assert!(pack(&[invalid]).is_err(), "{invalid}");
        }
    }
}
