//! Device component policy and explicit compatibility override.

use super::versions::BundlePolicy;

/// Device policy for admitting updates.
#[derive(Debug)]
pub struct AdmissionPolicy {
    require_bundle_components: bool,
    bundles: BundlePolicy,
}

impl AdmissionPolicy {
    /// Policy from the device configuration, with the versions and products that it
    /// accepts.
    pub fn from_device_configuration(
        require_bundle_components: bool,
        bundles: BundlePolicy,
    ) -> Self {
        Self {
            require_bundle_components,
            bundles,
        }
    }

    /// Versions and products that the policy accepts.
    pub fn bundles(&self) -> &BundlePolicy {
        &self.bundles
    }

    /// Whether bundles must declare their components.
    pub fn requires_bundle_components(&self) -> bool {
        self.require_bundle_components
    }
}

/// Explicit override that admits an update without checking its compatibility.
#[derive(Debug)]
pub struct AdmissionOverride {
    _private: (),
}

impl AdmissionOverride {
    /// Skip the compatibility check, as `--skip-compatibility-check` requests.
    ///
    /// Rugix Ctrl creates this override only where it converts the options of a request,
    /// which Clippy's `disallowed-methods` lint enforces.
    pub fn skip_compatibility_check() -> Self {
        Self { _private: () }
    }
}

#[cfg(test)]
mod tests {
    use rugix_bundle::format::BundleComponentFile;
    use rugix_bundle::format::BundleComponents;

    /// Verifies that declared component files need distinct normalized paths with a known
    /// extension and valid content.
    #[test]
    fn declared_component_files_are_validated() {
        let bundle_component_declarations = |files: &[(&str, &[u8])]| {
            let bundle = BundleComponents::new(
                files
                    .iter()
                    .map(|(path, data)| BundleComponentFile::new(*path, data.to_vec()))
                    .collect(),
            );
            super::super::bundle_component_declarations(&bundle)
        };
        let component = b"id = \"a\"\n".as_slice();
        for path in [
            "",
            "/a.toml",
            "./a.toml",
            "x/../a.toml",
            "x//a.toml",
            "a\\b.toml",
            "a.yaml",
        ] {
            assert!(
                bundle_component_declarations(&[(path, component)]).is_err(),
                "{path:?}"
            );
        }
        assert!(
            bundle_component_declarations(&[("a.toml", component), ("a.toml", component)]).is_err()
        );
        assert!(bundle_component_declarations(&[("a.toml", b"not toml".as_slice())]).is_err());
        let declared = bundle_component_declarations(&[
            ("z.json", br#"{"id": "z"}"#.as_slice()),
            ("nested/a.toml", component),
        ])
        .unwrap();
        assert_eq!(
            declared
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["nested/a.toml", "z.json"]
        );
    }
}
