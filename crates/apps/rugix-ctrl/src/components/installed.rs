//! Loading the installed components for admission decisions.
//!
//! Admission decides whether an update is compatible with every installed component, so
//! it must see all of them. This is the only place that hands installed components to
//! admission, so it is part of Rugix's audited critical path.

use rugix_admission::Installed;

use super::ComponentLocation;
use super::InstalledComponents;
use crate::apps::manager::AppManager;
use crate::error::CtrlResult;

/// Load the installed components from the component directories and the active
/// generations of `apps`.
#[expect(
    clippy::disallowed_methods,
    reason = "the loader of installed components is their only source"
)]
pub(crate) fn load_installed(apps: &AppManager) -> CtrlResult<Installed<ComponentLocation>> {
    Ok(Installed::loaded(
        InstalledComponents::load(apps)?.inventory(),
    ))
}
