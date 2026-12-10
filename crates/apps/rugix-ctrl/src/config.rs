//! Loading the configuration of Rugix Ctrl from `/etc/rugix/ctrl.toml`.

use std::fs;

use reportify::ResultExt;
use reportify::bail;
use rugix_admission::BundlePolicy;
use rugix_admission::component_set::Version;
use rugix_bundle_core::signatures::validate_signatures_config;
use sidex::decode::PathSegment;

use crate::error::CtrlResult;
use crate::schema::config::BundlePolicyConfig;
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
            matches!(field.segments().first(), Some(PathSegment::Key(key)) if &**key == "bundle-policy")
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !unsupported.is_empty() {
        bail!(
            "invalid configuration file: unsupported bundle policy settings: {}",
            unsupported.join(", ")
        );
    }
    bundle_policy(config.bundle_policy.as_ref()).whatever("invalid configuration file")?;
    Ok(config)
}

/// Versions and products of the bundles that the device accepts.
///
/// Fails for an empty product, `require-app-products` without a product, invalid app
/// names, and versions that do not parse.
pub(crate) fn bundle_policy(config: Option<&BundlePolicyConfig>) -> CtrlResult<BundlePolicy> {
    let mut policy = BundlePolicy::new();
    let Some(config) = config else {
        return Ok(policy);
    };
    let version = |version: &str, setting: &str| {
        Version::parse(version)
            .whatever("invalid version")
            .field("setting", setting.to_owned())
    };
    match config.product.as_deref() {
        Some("") => bail!("bundle-policy.product must not be empty"),
        Some(product) => policy = policy.with_product(product),
        None if config.require_app_products == Some(true) => {
            bail!("bundle-policy.require-app-products requires bundle-policy.product")
        }
        None => {}
    }
    policy = policy.with_required_app_products(config.require_app_products.unwrap_or(false));
    if let Some(minimum) = &config.minimum_system_version {
        policy = policy
            .with_minimum_system_version(version(minimum, "bundle-policy.minimum-system-version")?);
    }
    for (app, minimum) in config.minimum_app_versions.iter().flatten() {
        rugix_bundle::manifest::validate_app_name(app)
            .whatever("invalid app name in bundle-policy.minimum-app-versions")?;
        policy = policy.with_minimum_app_version(
            app.to_string(),
            version(minimum, "bundle-policy.minimum-app-versions")?,
        );
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::parse_ctrl_config;
    use crate::schema::config::Config;

    /// Unknown signature settings, which may restrict policies in later versions, and
    /// invalid signature settings make the configuration fail to load, while other
    /// unknown settings are ignored. An empty legacy `roots` list stays valid.
    #[test]
    fn signature_settings_are_validated_on_load() {
        let policy = "[[signatures.policies]]\nsigners = [{ roots = [\"/root.crt\"] }]\n";
        let error = |config: &str| format!("{:?}", parse_ctrl_config(config).unwrap_err());
        assert!(parse_ctrl_config(&format!("{policy}[future]\nsetting = 1\n")).is_ok());
        assert!(parse_ctrl_config("[signatures]\nroots = []\n").is_ok());
        for (config, reason) in [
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
            "[bundle-policy]\nproduct = \"gateway\"\nminimum-system-version = \"5.2.0\"\n\
             [bundle-policy.minimum-app-versions]\nweb = \"1.4.0\"\n",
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
        let policy = |config: &str| {
            super::bundle_policy(parse_ctrl_config(config).unwrap().bundle_policy.as_ref()).unwrap()
        };
        let loaded = policy(
            "[bundle-policy]\nproduct = \"gateway\"\nrequire-app-products = true\n\
             minimum-system-version = \"5.2.0\"\n[bundle-policy.minimum-app-versions]\n\
             web = \"1.4.0\"\n",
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
                "[bundle-policy]\nminimum-version = \"1.0\"\n",
                "unsupported bundle policy settings: bundle-policy.minimum-version",
            ),
            ("[bundle-policy]\nproduct = \"\"\n", "must not be empty"),
            (
                "[bundle-policy]\nrequire-app-products = true\n",
                "requires bundle-policy.product",
            ),
            (
                "[bundle-policy]\nminimum-system-version = \"five\"\n",
                "invalid version",
            ),
            (
                "[bundle-policy.minimum-app-versions]\nweb = \"\"\n",
                "invalid version",
            ),
            (
                "[bundle-policy.minimum-app-versions]\n\"Web App\" = \"1.0\"\n",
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
