//! Loading the installed components for admission decisions.
//!
//! Admission decides whether an update is compatible with every installed component, so
//! it must see all of them. This is the only place that hands installed components to
//! admission, so it is part of Rugix's audited critical path.

use reportify::ResultExt;
use rugix_admission::AppChange;
use rugix_admission::AppFloor;
use rugix_admission::BundleVersions;
use rugix_admission::Entry;
use rugix_admission::GenerationComponents;
use rugix_admission::Installed;
use rugix_admission::Inventory;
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
pub(crate) fn load_installed(apps: &AppManager) -> CtrlResult<Installed<ComponentLocation>> {
    Ok(installed(InstalledComponents::load(apps)?.inventory()))
}

/// Load the components that `generation` of `app` declares, from its
/// `.rugix/components` directory, which the installation wrote from the authenticated
/// bundle.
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
    Ok(generation_components(
        app, generation, root, components, versions,
    ))
}

/// Hold `activation` with what a decision on `change` of the app that `lock` protects
/// needs, loaded while it is held: the installed components, unless `skip_components`,
/// and, for an activation, the app's floor.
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
    Ok(locked(activation, inventory, floor))
}

// The wrappers below are pinned in `trusted-calls.toml`: each body is exactly the
// restricted call.

/// Installed components for an admission decision.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn installed(inventory: Inventory<ComponentLocation>) -> Installed<ComponentLocation> {
    Installed::loaded(inventory)
}

/// Components and versions of a generation for an admission decision.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn generation_components(
    app: &str,
    generation: u64,
    root: ComponentLocation,
    components: Vec<Entry<ComponentLocation>>,
    versions: BundleVersions,
) -> GenerationComponents<ComponentLocation> {
    GenerationComponents::loaded(app, generation, root, components, versions)
}

/// Hold of the activation lock with what an admission decision needs.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn locked<'guard>(
    activation: &'guard mut ActivationLock,
    inventory: Option<Inventory<ComponentLocation>>,
    floor: Option<AppFloor<'guard>>,
) -> Locked<'guard, ActivationLock, ComponentLocation> {
    Locked::loaded(activation, inventory, floor)
}
