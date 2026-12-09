//! Loading the installed components for admission decisions.
//!
//! Admission decides whether an update is compatible with every installed component, so
//! it must see all of them. This is the only place that hands installed components to
//! admission, so it is part of Rugix's audited critical path.

use reportify::ResultExt;
use rugix_admission::Entry;
use rugix_admission::Installed;

use super::ComponentLocation;
use super::InstalledComponents;
use super::load_root_components;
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

/// Load the components that `generation` of `app` declares, from its
/// `.rugix/components` directory, which the installation wrote from the authenticated
/// bundle.
pub(crate) fn load_generation_components(
    apps: &AppManager,
    app: &str,
    generation: u64,
) -> CtrlResult<(ComponentLocation, Vec<Entry<ComponentLocation>>)> {
    let root = apps
        .generation_dir(app, generation)
        .whatever("invalid app name")?
        .join(".rugix/components");
    load_root_components(ComponentLocation::app(app.to_owned(), generation, root))
}
