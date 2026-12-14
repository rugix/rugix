//! Loading the configuration of Rugix Ctrl from `/etc/rugix/ctrl.toml`.

use std::fs;

use crate::components::versions::BundlePolicy;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle_core::signatures::validate_signatures_config;
use rugix_component_set::Version;
use sidex::decode::PathSegment;

use crate::error::CtrlResult;
use crate::schema::config::Config;

/// Path of the configuration file.
const CTRL_CONFIG_PATH: &str = "/etc/rugix/ctrl.toml";

/// Load the configuration, or the default configuration if the file does not exist.
pub fn load_ctrl_config() -> CtrlResult<Config> {
    match fs::read_to_string(CTRL_CONFIG_PATH) {
        Ok(content) => parse_ctrl_config(&content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(error) => Err(error).whatever("unable to read configuration file"),
    }
}

/// Parse the configuration and validate its signature settings and bundle policy.
pub(crate) fn parse_ctrl_config(content: &str) -> CtrlResult<Config> {
    let (config, unknown_fields) = sidex::formats::toml::from_str_with_unknown::<Config>(content)
        .whatever("unable to parse configuration file")?;
    validate_signatures_config(config.signatures.as_ref(), &unknown_fields)
        .whatever("invalid configuration file")?;
    let unsupported = unknown_fields
        .iter()
        .filter(|field| {
            matches!(field.segments().first(), Some(PathSegment::Key(key)) if &**key == "versions")
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !unsupported.is_empty() {
        bail!(
            "invalid configuration file: unsupported version settings: {}",
            unsupported.join(", ")
        );
    }
    bundle_policy(&config).whatever("invalid configuration file")?;
    Ok(config)
}

/// Versions and products of the bundles that the device accepts.
///
/// Fails for an empty product, invalid app names, or versions that do not parse.
pub(crate) fn bundle_policy(config: &Config) -> CtrlResult<BundlePolicy> {
    let mut policy = BundlePolicy::new();
    if let Some(product) = config.product.as_deref() {
        if product.is_empty() {
            bail!("product must not be empty");
        }
        policy = policy.with_product(product);
    }
    let Some(versions) = &config.versions else {
        return Ok(policy);
    };
    let version = |version: &str, setting: &str| {
        Version::parse(version)
            .whatever("invalid version")
            .field("setting", setting.to_owned())
    };
    if let Some(minimum) = &versions.minimum_system {
        policy = policy.with_minimum_system_version(version(minimum, "versions.minimum-system")?);
    }
    for (app, minimum) in versions.minimum_apps.iter().flatten() {
        rugix_bundle::manifest::validate_app_name(app)
            .whatever("invalid app name in versions.minimum-apps")?;
        policy = policy
            .with_minimum_app_version(app.to_string(), version(minimum, "versions.minimum-apps")?);
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::parse_ctrl_config;
    use crate::schema::config::Config;

    /// Unknown signature settings, which may restrict policies in later versions, and
    /// invalid signature settings make the configuration fail to load, while other
    /// unknown settings are ignored. An empty legacy `roots` list stays valid, and CRLs
    /// combine with policies.
    #[test]
    fn signature_settings_are_validated_on_load() {
        let policy = "[[signatures.policies]]\nsigners = [{ roots = [\"/root.crt\"] }]\n";
        let error = |config: &str| format!("{:?}", parse_ctrl_config(config).unwrap_err());
        assert!(
            parse_ctrl_config(&format!(
                "[signatures]\ncrls = [\"/root.crl\"]\n{policy}[future]\nsetting = 1\n"
            ))
            .is_ok()
        );
        assert!(parse_ctrl_config("[signatures]\nroots = []\n").is_ok());
        for (config, reason) in [
            (
                "[signatures]\ncrls = []\n".to_owned(),
                "Configure at least one CRL or omit crls.",
            ),
            (
                format!("{policy}allow = {{ apps = [\"app\"] }}\n"),
                "unsupported signature settings: signatures.policies[0].allow",
            ),
            (
                "[[signatures.policies]]\nsigners = [{ roots = [\"/root.crt\"], count = 2 }]\n"
                    .to_owned(),
                "unsupported signature settings: signatures.policies[0].signers[0].count",
            ),
            (
                "[signatures]\nroots = []\nrequire = 2\n".to_owned(),
                "unsupported signature settings: signatures.require",
            ),
            (
                "[signatures]\npolicies = []\n".to_owned(),
                "The signature settings require at least one policy.",
            ),
            (
                "[[signatures.policies]]\nsigners = []\n".to_owned(),
                "A policy requires at least one signer.",
            ),
            (
                "[[signatures.policies]]\nsigners = [{ roots = [] }]\n".to_owned(),
                "A signer requires at least one root.",
            ),
            (
                format!("[signatures]\nroots = []\n{policy}"),
                "cannot be combined with `policies`",
            ),
            (
                "[signatures]\nalgorithms = [\"ml-dsa-65\"]\n".to_owned(),
                "`algorithms` requires `roots`",
            ),
        ] {
            assert!(error(&config).contains(reason), "{config}");
        }
    }

    /// Configurations in the syntax of earlier releases load into the same values as
    /// with the Serde-based loader that earlier releases used.
    #[test]
    fn earlier_configurations_load_as_before() {
        for config in [
            "[signatures]\nroots = [\"/etc/rugix/root.crt\"]\n",
            "[signatures]\nroots = [\"/etc/rugix/bundle-root.crt\"]\n\n[install]\nauto-index = true\n",
            "[signatures]\nroots = [\"/etc/rugix/ml-dsa-root.crt\"]\n\
             algorithms = [\"ecdsa-p256\", \"ecdsa-p384\", \"ecdsa-p521\", \"rsa\", \"ed25519\", \
             \"ml-dsa-44\", \"ml-dsa-65\", \"ml-dsa-87\"]\n",
            "[signatures]\nroots = []\n",
            "[compatibility]\nrequire-bundle-components = true\n\n[install]\nauto-index = false\n",
            "[unknown]\nsetting = 1\n",
            "",
        ] {
            let previous: Config = toml::from_str(config).unwrap();
            assert_eq!(
                format!("{:?}", parse_ctrl_config(config).unwrap()),
                format!("{previous:?}"),
                "{config}"
            );
        }
    }

    /// The bundle policy is validated when the configuration loads, so that an invalid
    /// policy never silently accepts bundles.
    #[test]
    fn bundle_policies_are_validated_on_load() {
        let policy =
            |config: &str| super::bundle_policy(&parse_ctrl_config(config).unwrap()).unwrap();
        let loaded = policy(
            "product = \"gateway\"\n[versions]\nminimum-system = \"5.2.0\"\n\
             minimum-apps = { web = \"1.4.0\" }\n",
        );
        assert_eq!(loaded.product(), Some("gateway"));
        assert_eq!(
            loaded.minimum_system_version().unwrap().to_string(),
            "5.2.0"
        );
        assert_eq!(
            loaded.minimum_app_version("web").unwrap().to_string(),
            "1.4.0"
        );
        assert!(loaded.minimum_app_version("other").is_none());
        assert!(policy("").product().is_none());

        let error = |config: &str| format!("{:?}", parse_ctrl_config(config).unwrap_err());
        for (config, reason) in [
            (
                "[versions]\nminimum-version = \"1.0\"\n",
                "unsupported version settings: versions.minimum-version",
            ),
            ("product = \"\"\n", "must not be empty"),
            ("[versions]\nminimum-system = \"five\"\n", "invalid version"),
            (
                "[versions]\nminimum-apps = { web = \"\" }\n",
                "invalid version",
            ),
            (
                "[versions]\nminimum-apps = { \"Web App\" = \"1.0\" }\n",
                "invalid app name",
            ),
        ] {
            assert!(
                error(config).contains(reason),
                "{config}: {}",
                error(config)
            );
        }
    }
}
