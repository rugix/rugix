//! Loading the configuration of Rugix Ctrl from `/etc/rugix/ctrl.toml`.

use std::fs;
use std::path::Path;

use reportify::ResultExt;

use crate::error::CtrlResult;
use crate::schema::config::Config;

/// Path of the configuration file.
const CTRL_CONFIG_PATH: &str = "/etc/rugix/ctrl.toml";

/// Load the configuration, or the default configuration if the file does not exist.
pub fn load_ctrl_config() -> CtrlResult<Config> {
    Ok(if Path::new(CTRL_CONFIG_PATH).exists() {
        toml::from_str(
            &fs::read_to_string(CTRL_CONFIG_PATH).whatever("unable to read configuration file")?,
        )
        .whatever("unable to parse configuration file")?
    } else {
        Config::default()
    })
}
