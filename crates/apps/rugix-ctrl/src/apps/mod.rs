//! Installation, lifecycle management, and configuration of Rugix Apps.

pub mod config;
pub mod configuration;
pub mod files;
pub mod logs;
pub mod manager;
pub mod manifest;
pub mod orchestrators;
pub mod systemd;

use reportify::Report;

use self::manager::AppManager;

reportify::new_whatever_type! {
    pub AppsError
}

pub type AppsResult<T> = Result<T, Report<AppsError>>;

/// Open the device's app manager with the apps configuration and the device's store.
pub fn open_manager() -> AppsResult<AppManager> {
    Ok(AppManager::new(
        config::apps_dir(),
        crate::state::open_store(),
        config::load_apps_config()?,
    ))
}
