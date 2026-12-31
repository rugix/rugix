//! Parsing and validation of component declarations.
//!
//! JSON declarations follow the System Runtime Specification. TOML declarations use the
//! format of `component.sidex`, which has the same fields as the first version of the
//! specification except for those that only the specification defines. They are
//! translated in memory.

use std::path::Path;

use reportify::ResultExt;
use reportify::whatever;
use system_runtime_spec::Records;
use system_runtime_spec::types::component::ComponentDeclaration;

use crate::error::CtrlResult;
use crate::schema::component::ComponentDeclaration as TomlComponentDeclaration;

/// Parse and validate one TOML or JSON component declaration.
#[tracing::instrument(level = "debug", skip(content))]
pub(crate) fn parse_component(path: &Path, content: &str) -> CtrlResult<ComponentDeclaration> {
    let (component, unknown_fields) = parse_component_with_unknown(path, content)?;
    if !unknown_fields.is_empty() {
        tracing::warn!(
            path = %path.display(),
            fields = ?unknown_fields,
            "unknown fields in component declaration"
        );
    }
    Ok(component)
}

/// Parse and validate a declaration, retaining unknown field paths for diagnostics.
fn parse_component_with_unknown(
    path: &Path,
    content: &str,
) -> CtrlResult<(ComponentDeclaration, Vec<String>)> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    let (component, unknown_fields) = if extension.eq_ignore_ascii_case("json") {
        sidex::formats::json::from_str_with_unknown::<ComponentDeclaration>(content)
            .whatever("unable to parse JSON component file")
            .field_debug("path", path)?
    } else {
        let (component, unknown_fields) =
            sidex::formats::toml::from_str_with_unknown::<TomlComponentDeclaration>(content)
                .whatever("unable to parse TOML component file")
                .field_debug("path", path)?;
        let component = translate_toml_component(&component).field_debug("path", path)?;
        (component, unknown_fields)
    };
    validate_component(&component).field_debug("path", path)?;
    Ok((
        component,
        unknown_fields.iter().map(ToString::to_string).collect(),
    ))
}

/// Translate a TOML declaration, whose fields have the same names in the specification.
fn translate_toml_component(
    component: &TomlComponentDeclaration,
) -> CtrlResult<ComponentDeclaration> {
    let component = sidex::formats::json::to_value(component)
        .whatever("unable to translate TOML component declaration")?;
    sidex::formats::json::from_value(&component)
        .whatever("unable to translate TOML component declaration")
}

/// Check the conditions of the specification that the structure does not express, such as
/// valid versions.
fn validate_component(component: &ComponentDeclaration) -> CtrlResult<()> {
    let mut records = Records::new();
    records.push(component.clone());
    match records.diagnostics().first() {
        Some(diagnostic) => Err(whatever!(
            "invalid component declaration: {}",
            diagnostic.message
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that the Sidex declaration format maps every TOML field into the domain
    /// model.
    #[test]
    fn parses_complete_toml_component_declaration() {
        let component = parse_component(
            Path::new("component.toml"),
            r#"
id = "app.web"
version = "1.2.3"

[[provides]]
id = "service.http"
version = "2.0"

[[claims]]
id = "network.tcp.8080"

[[requires]]
id = "host.arch"
value = "aarch64"

[[conflicts]]
id = "app.legacy"
"#,
        )
        .unwrap();

        assert_eq!(component.id, "app.web");
        assert_eq!(component.version.as_deref(), Some("1.2.3"));
        assert_eq!(component.provides.unwrap()[0].id, "service.http");
        assert_eq!(component.claims.unwrap()[0].id, "network.tcp.8080");
        assert_eq!(
            component.requires.unwrap()[0].value.as_deref(),
            Some("aarch64")
        );
        assert_eq!(component.conflicts.unwrap()[0].id, "app.legacy");
    }

    /// Verifies that JSON declarations use the same Sidex-owned format as TOML
    /// declarations.
    #[test]
    fn parses_json_component_declaration() {
        let component = parse_component(
            Path::new("component.json"),
            r#"{
                "id": "app.web",
                "provides": [{"id": "service.http", "value": "enabled"}]
            }"#,
        )
        .unwrap();

        assert_eq!(component.id, "app.web");
        let provides = component.provides.unwrap();
        assert_eq!(provides[0].id, "service.http");
        assert_eq!(provides[0].value.as_deref(), Some("enabled"));
    }

    /// Unknown top-level fields are accepted and reported in both formats.
    #[test]
    fn accepts_and_reports_unknown_component_fields() {
        for (path, content) in [
            (
                "component.toml",
                "id = \"app.web\"\nversion = \"1.2.3\"\nfuture = { enabled = true }",
            ),
            (
                "component.json",
                r#"{"id":"app.web","version":"1.2.3","future":{"enabled":true}}"#,
            ),
        ] {
            let (component, unknown_fields) =
                parse_component_with_unknown(Path::new(path), content).unwrap();

            assert_eq!(component.id, "app.web");
            assert_eq!(component.version.as_deref(), Some("1.2.3"));
            assert_eq!(unknown_fields, ["future"]);
        }
    }

    /// Nested unknown fields retain their full paths without changing known data.
    #[test]
    fn accepts_and_reports_unknown_nested_component_fields() {
        for (path, content) in [
            (
                "component.toml",
                r#"
id = "app.web"
provides = [{ id = "service.http" }, { id = "service.https", value = "enabled", future = true }]
claims = [{ id = "network.tcp.8080", future = true }]
requires = [{ id = "host.arch", value = "aarch64", future = true }]
conflicts = [{ id = "app.legacy", future = true }]
"#,
            ),
            (
                "component.json",
                r#"{
                    "id": "app.web",
                    "provides": [
                        {"id": "service.http"},
                        {"id": "service.https", "value": "enabled", "future": true}
                    ],
                    "claims": [{"id": "network.tcp.8080", "future": true}],
                    "requires": [{"id": "host.arch", "value": "aarch64", "future": true}],
                    "conflicts": [{"id": "app.legacy", "future": true}]
                }"#,
            ),
        ] {
            let (component, mut unknown_fields) =
                parse_component_with_unknown(Path::new(path), content).unwrap();

            assert_eq!(
                component.provides.unwrap()[1].value.as_deref(),
                Some("enabled")
            );
            assert_eq!(component.claims.unwrap()[0].id, "network.tcp.8080");
            assert_eq!(
                component.requires.unwrap()[0].value.as_deref(),
                Some("aarch64")
            );
            assert_eq!(component.conflicts.unwrap()[0].id, "app.legacy");
            unknown_fields.sort();
            assert_eq!(
                unknown_fields,
                [
                    "claims[0].future",
                    "conflicts[0].future",
                    "provides[1].future",
                    "requires[0].future",
                ]
            );
        }
    }

    /// Accepting unknown fields preserves type, required-field, and version checks.
    #[test]
    fn rejects_invalid_component_declarations_with_unknown_fields() {
        for (toml, json, expected) in [
            ("id = 42", r#"{"id":42}"#, "expected a string"),
            (
                "version = \"1.2.3\"",
                r#"{"version":"1.2.3"}"#,
                "missing field `id`",
            ),
            (
                "id = \"app.web\"\nprovides = [{}]",
                r#"{"id":"app.web","provides":[{}]}"#,
                "missing field `id`",
            ),
            (
                "id = \"app.web\"\nversion = \"\"",
                r#"{"id":"app.web","version":""}"#,
                "invalid version",
            ),
            (
                "id = \"app.web\"\nprovides = [{ id = \"service.http\", version = \"\" }]",
                r#"{"id":"app.web","provides":[{"id":"service.http","version":""}]}"#,
                "invalid version of capability \"service.http\"",
            ),
            (
                "id = \"app.web\"\nrequires = [{ id = \"service.http\", version = \"\" }]",
                r#"{"id":"app.web","requires":[{"id":"service.http","version":""}]}"#,
                "invalid version requirement for capability \"service.http\"",
            ),
            (
                "id = \"app.web\"\nconflicts = [{ id = \"service.http\", version = \"\" }]",
                r#"{"id":"app.web","conflicts":[{"id":"service.http","version":""}]}"#,
                "invalid version requirement for capability \"service.http\"",
            ),
        ] {
            let toml = format!("future = true\n{toml}");
            let json = json.replacen('{', "{\"future\":true,", 1);
            for (path, content) in [("component.toml", toml), ("component.json", json)] {
                let error = parse_component(Path::new(path), &content).unwrap_err();
                let report = format!("{error:?}");
                assert!(report.contains(expected), "{path}: {report}");
                assert!(report.contains(path), "{report}");
            }
        }
    }

    /// Verifies that a provided capability has at most one kind of associated data.
    #[test]
    fn rejects_capability_with_version_and_value() {
        let error = parse_component(
            Path::new("component.toml"),
            r#"
id = "app.web"

[[provides]]
id = "service.http"
version = "2.0"
value = "enabled"
"#,
        )
        .unwrap_err();

        assert!(format!("{error:?}").contains("has both version and value"));
    }

    /// Verifies that a selector has at most one kind of matching constraint.
    #[test]
    fn rejects_selector_with_version_and_value() {
        let error = parse_component(
            Path::new("component.toml"),
            r#"
id = "app.web"

[[requires]]
id = "service.http"
version = ">=2"
value = "enabled"
"#,
        )
        .unwrap_err();

        assert!(format!("{error:?}").contains("has both version and value"));
    }
}
