//! Loading the installed components for admission decisions.
//!
//! Admission decides whether an update is compatible with every installed component, so
//! it must see all of them. This is the only place that hands installed components to
//! admission, so it is part of Rugix's audited critical path.

use reportify::ResultExt;
use rugix_admission::AppChange;
use rugix_admission::GenerationComponents;
use rugix_admission::Installed;
use rugix_admission::Locked;

use super::ComponentLocation;
use super::InstalledComponents;
use super::load_root_components;
use crate::apps::manager::ActivationLock;
use crate::apps::manager::AppLock;
use crate::apps::manager::AppManager;
use crate::apps::manager::load_floor;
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
#[expect(
    clippy::disallowed_methods,
    reason = "the loader of installed components is their only source"
)]
pub(crate) fn load_generation_components(
    apps: &AppManager,
    app: &str,
    generation: u64,
) -> CtrlResult<GenerationComponents<ComponentLocation>> {
    let root = apps
        .generation_dir(app, generation)
        .whatever("invalid app name")?
        .join(".rugix/components");
    let (root, components) =
        load_root_components(ComponentLocation::app(app.to_owned(), generation, root))?;
    let versions = apps
        .generation_versions(app, generation)
        .whatever("unable to load the versions of the generation")?;
    Ok(GenerationComponents::loaded(
        app, generation, root, components, versions,
    ))
}

/// Hold `activation` with what a decision on `change` of the app that `lock` protects
/// needs, loaded while it is held: the installed components, unless `skip_components`,
/// and, for an activation, the app's floor.
#[expect(
    clippy::disallowed_methods,
    reason = "the loader of installed components is their only source"
)]
pub(crate) fn load_locked<'guard>(
    apps: &AppManager,
    lock: &'guard AppLock,
    activation: &'guard mut ActivationLock,
    change: AppChange,
    skip_components: bool,
) -> CtrlResult<Locked<'guard, ActivationLock, ComponentLocation>> {
    if !activation.protects(apps) {
        reportify::bail!("the activation lock does not protect the apps it loads");
    }
    let floor = match change {
        AppChange::Activate(_) => {
            Some(load_floor(apps, lock).whatever("unable to load the app's floor")?)
        }
        AppChange::Deactivate => None,
    };
    let inventory = if skip_components {
        None
    } else {
        Some(InstalledComponents::load(apps)?.inventory())
    };
    Ok(Locked::loaded(activation, inventory, floor))
}
