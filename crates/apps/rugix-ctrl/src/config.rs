//! Loading the configuration of Rugix Ctrl from `/etc/rugix/ctrl.toml`.

use std::fs;

use reportify::ResultExt;

use crate::error::CtrlResult;
use crate::schema::config::Config;

/// Path of the configuration file.
const CTRL_CONFIG_PATH: &str = "/etc/rugix/ctrl.toml";

/// Load the configuration, or the default configuration if the file does not exist.
pub fn load_ctrl_config() -> CtrlResult<Config> {
    match fs::read_to_string(CTRL_CONFIG_PATH) {
        Ok(content) => toml::from_str(&content).whatever("unable to parse configuration file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(error) => Err(error).whatever("unable to read configuration file"),
    }
}
