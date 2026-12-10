//! Admission of changes to the active generation of an app.

use reportify::bail;
use rugix_authorization::AdmissionOverride;
use rugix_authorization::VersionOverride;

use crate::AdmissionResult;
use crate::admission::AdmissionPolicy;
use crate::admission::Installed;
use crate::admission::Scope;
use crate::inventory::ComponentSource;
use crate::inventory::Entry;
use crate::inventory::Inventory;
use crate::versions::AppFloor;
use crate::versions::BundleVersions;
use crate::versions::VersionRejection;
use crate::versions::app_floor;
use crate::versions::check_versions;

/// Change of the active generation of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppChange {
    /// Activate the generation with this number, replacing the active one.
    Activate(u64),
    /// Deactivate the active generation, for example to remove the app.
    Deactivate,
}

/// Components and versions that a generation of an app declares, as the device's
/// audited loader found them.
#[derive(Debug)]
pub struct GenerationComponents<S> {
    app: String,
    generation: u64,
    root: S,
    components: Vec<Entry<S>>,
    versions: BundleVersions,
}

impl<S> GenerationComponents<S> {
    /// Components that `generation` of `app` declares, loaded from `root`, and the
    /// versions recorded for it when it was installed.
    ///
    /// Rugix Ctrl creates this value only in its loader of installed components, which
    /// `trusted-calls.toml` enforces, so that an activation is always
    /// checked against everything the generation declares.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
    pub fn loaded(
        app: &str,
        generation: u64,
        root: S,
        components: Vec<Entry<S>>,
        versions: BundleVersions,
    ) -> Self {
        Self {
            app: app.to_owned(),
            generation,
            root,
            components,
            versions,
        }
    }

    /// Versions recorded for the generation when it was installed.
    pub fn versions(&self) -> &BundleVersions {
        &self.versions
    }
}

/// Exclusive hold of `guard`, the lock on changes of active generations, with what the
/// device's loader found while holding it: the installed components and the floor of the
/// app whose generation is activated.
///
/// Each decision consumes one, so that every decision is made against components and a
/// floor loaded under the lock, and at most one admitted change per hold of the lock is
/// pending.
///
/// ```compile_fail,E0499
/// use rugix_admission::Locked;
/// fn twice(guard: &mut ()) {
///     let first = Locked::<(), ()>::without_components(guard);
///     let second = Locked::<(), ()>::without_components(guard);
///     drop((first, second));
/// }
/// ```
#[derive(Debug)]
pub struct Locked<'guard, G, S> {
    guard: &'guard mut G,
    installed: Option<Installed<S>>,
    floor: Option<AppFloor<'guard>>,
}

impl<'guard, G, S> Locked<'guard, G, S> {
    /// Hold `guard` with what the device's loader found while holding it: the installed
    /// components, unless an override skips the compatibility check, and, for an
    /// activation, the floor of the app.
    ///
    /// Rugix Ctrl creates this value only in its loader of installed components, which
    /// `trusted-calls.toml` enforces.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
    pub fn loaded(
        guard: &'guard mut G,
        inventory: Option<Inventory<S>>,
        floor: Option<AppFloor<'guard>>,
    ) -> Self {
        Self {
            guard,
            installed: inventory.map(|inventory| Installed { inventory }),
            floor,
        }
    }

    /// Hold `guard` without the installed components or a floor, for deactivations whose
    /// compatibility check an override skips.
    pub fn without_components(guard: &'guard mut G) -> Self {
        Self {
            guard,
            installed: None,
            floor: None,
        }
    }

    /// Floor of the app that the loader found, if any.
    pub fn floor(&self) -> Option<&AppFloor<'guard>> {
        self.floor.as_ref()
    }
}

/// Proof that a change of an app's active generation was admitted while the caller held
/// `guard`, the lock on changes of active generations.
///
/// Callers name their actual lock type as `G`, so that only proofs checked under that
/// lock are accepted.
///
/// Created only by [`admit_app_change`]. It borrows the guard exclusively, so that it
/// cannot outlive the lock under which the change was checked and no other change can be
/// admitted under the same hold before it is used.
///
/// ```compile_fail,E0451
/// use rugix_admission::{AppChange, AppChangeAdmitted};
/// fn forge<'guard>() -> AppChangeAdmitted<'guard, ()> {
///     AppChangeAdmitted { guard: todo!(), app: "app".to_owned(), change: AppChange::Deactivate }
/// }
/// ```
#[derive(Debug)]
pub struct AppChangeAdmitted<'guard, G> {
    guard: &'guard mut G,
    app: String,
    change: AppChange,
}

impl<G> AppChangeAdmitted<'_, G> {
    /// The lock under which the change was admitted, so that its holder can check that
    /// the lock protects the state it changes.
    pub fn guard(&self) -> &G {
        self.guard
    }

    /// The app whose change was admitted.
    pub fn app(&self) -> &str {
        &self.app
    }

    /// The admitted change.
    pub fn change(&self) -> AppChange {
        self.change
    }
}

/// A rejected app change.
#[derive(Debug)]
pub enum AppChangeRejected<S> {
    /// The activated generation's version or product is not accepted.
    Version(Box<VersionRejection>),
    /// The components after the change are inconsistent.
    Incompatible(Inventory<S>),
}

/// Admitted app change, or why it was rejected.
pub type AppChangeDecision<'guard, G, S> =
    Result<AppChangeAdmitted<'guard, G>, AppChangeRejected<S>>;

/// Overrides of the checks of an app change.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppChangeOverrides<'overrides> {
    /// Skip the compatibility check.
    pub compatibility: Option<&'overrides AdmissionOverride>,
    /// Skip the comparison of the activated generation's version with the minimum.
    pub version: Option<&'overrides VersionOverride>,
}

/// Decide whether `change` of `app` may happen under `policy`, with the lock, the
/// installed components, and the app's floor of `locked`.
///
/// Activating a generation needs the components and versions it declares, as
/// `generation`, which must be those of the activated generation, and the app's floor.
/// Its product and version are checked first, see
/// [`check_versions`](crate::check_versions), unless it is the generation that the app's
/// state names as active. The change is then admitted if the components after it are
/// consistent, or without that check if `overrides` skips it. Deactivating a generation
/// is never refused for its version.
pub fn admit_app_change<'guard, G, S: ComponentSource>(
    locked: Locked<'guard, G, S>,
    policy: &AdmissionPolicy,
    app: &str,
    change: AppChange,
    generation: Option<GenerationComponents<S>>,
    overrides: AppChangeOverrides<'_>,
) -> AdmissionResult<AppChangeDecision<'guard, G, S>> {
    let Locked {
        guard,
        installed,
        floor,
    } = locked;
    let generation = match (change, generation) {
        (AppChange::Activate(number), Some(generation)) => {
            if generation.app != app || generation.generation != number {
                bail!("the generation components belong to another generation");
            }
            let scope = Scope::App(app.to_owned());
            let active = floor.as_ref().and_then(AppFloor::active);
            let floor = app_floor(&scope, floor.as_ref())?;
            // Activating the active generation again keeps the version that runs.
            if active != Some(number)
                && let Err(rejection) = check_versions(
                    policy.bundles(),
                    floor,
                    &scope,
                    &generation.versions,
                    overrides.version,
                )
            {
                return Ok(Err(AppChangeRejected::Version(Box::new(rejection))));
            }
            Some(generation)
        }
        (AppChange::Activate(_), None) => {
            bail!("activating a generation needs the components it declares")
        }
        (AppChange::Deactivate, _) => None,
    };
    let admitted = AppChangeAdmitted {
        guard,
        app: app.to_owned(),
        change,
    };
    if overrides.compatibility.is_some() {
        return Ok(Ok(admitted));
    }
    let Some(installed) = &installed else {
        bail!("the decision needs the installed components");
    };
    let candidate = match generation {
        Some(generation) => {
            installed
                .inventory()
                .app_generation(app, generation.root, generation.components)
        }
        None => installed.inventory().app_removal(app),
    };
    Ok(if candidate.is_consistent() {
        Ok(admitted)
    } else {
        Err(AppChangeRejected::Incompatible(candidate))
    })
}
