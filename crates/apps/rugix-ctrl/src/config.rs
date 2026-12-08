//! Loading the configuration of Rugix Ctrl from `/etc/rugix/ctrl.toml`.

use std::fs;

use reportify::ResultExt;
use rugix_bundle::signature::policy::validate_signatures_config;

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

/// Parse the configuration and validate its signature settings.
fn parse_ctrl_config(content: &str) -> CtrlResult<Config> {
    let (config, unknown_fields) = sidex::formats::toml::from_str_with_unknown::<Config>(content)
        .whatever("unable to parse configuration file")?;
    validate_signatures_config(config.signatures.as_ref(), &unknown_fields)
        .whatever("invalid configuration file")?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::parse_ctrl_config;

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
}
