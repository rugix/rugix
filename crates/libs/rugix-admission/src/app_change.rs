//! Admission of changes to the active generation of an app.

use reportify::bail;

use crate::AdmissionResult;
use crate::admission::AdmissionOverride;
use crate::admission::Installed;
use crate::inventory::ComponentSource;
use crate::inventory::Entry;
use crate::inventory::Inventory;

/// Change of the active generation of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppChange {
    /// Activate the generation with this number, replacing the active one.
    Activate(u64),
    /// Deactivate the active generation, for example to remove the app.
    Deactivate,
}

/// Components that a generation of an app declares, as the device's audited loader
/// found them.
#[derive(Debug)]
pub struct GenerationComponents<S> {
    app: String,
    generation: u64,
    root: S,
    components: Vec<Entry<S>>,
}

impl<S> GenerationComponents<S> {
    /// Components that `generation` of `app` declares, loaded from `root`.
    ///
    /// Rugix Ctrl creates this value only in its loader of installed components, which
    /// Clippy's `disallowed-methods` lint enforces, so that an activation is always
    /// checked against everything the generation declares.
    pub fn loaded(app: &str, generation: u64, root: S, components: Vec<Entry<S>>) -> Self {
        Self {
            app: app.to_owned(),
            generation,
            root,
            components,
        }
    }
}

/// Exclusive hold of `guard`, the lock on changes of active generations, with the
/// installed components loaded while it is held.
///
/// Each decision consumes one, so that every decision is made against components loaded
/// under the lock, and at most one admitted change per hold of the lock is pending.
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
}

impl<'guard, G, S> Locked<'guard, G, S> {
    /// Hold `guard` with the components that the device's loader found while holding it.
    ///
    /// Rugix Ctrl creates this value only in its loader of installed components, which
    /// Clippy's `disallowed-methods` lint enforces.
    pub fn loaded(guard: &'guard mut G, inventory: Inventory<S>) -> Self {
        Self {
            guard,
            installed: Some(Installed { inventory }),
        }
    }

    /// Hold `guard` without the installed components, for changes whose check an
    /// override skips.
    pub fn without_components(guard: &'guard mut G) -> Self {
        Self {
            guard,
            installed: None,
        }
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

/// Admitted app change, or the inconsistent components after the change.
pub type AppChangeDecision<'guard, G, S> = Result<AppChangeAdmitted<'guard, G>, Inventory<S>>;

/// Decide whether `change` of `app` may happen, with the lock and the installed
/// components of `locked`.
///
/// Activating a generation needs the components it declares, as `generation`, which must
/// be those of the activated generation. The change is admitted if the components after
/// it are consistent, or without a check if `skip` is given. Otherwise the inconsistent
/// components after the change are returned.
pub fn admit_app_change<'guard, G, S: ComponentSource>(
    locked: Locked<'guard, G, S>,
    app: &str,
    change: AppChange,
    generation: Option<GenerationComponents<S>>,
    skip: Option<&AdmissionOverride>,
) -> AdmissionResult<AppChangeDecision<'guard, G, S>> {
    let Locked { guard, installed } = locked;
    let admitted = AppChangeAdmitted {
        guard,
        app: app.to_owned(),
        change,
    };
    if skip.is_some() {
        return Ok(Ok(admitted));
    }
    let Some(installed) = &installed else {
        bail!("the decision needs the installed components");
    };
    let candidate = match (change, generation) {
        (AppChange::Activate(number), Some(generation)) => {
            if generation.app != app || generation.generation != number {
                bail!("the generation components belong to another generation");
            }
            installed
                .inventory()
                .app_generation(app, generation.root, generation.components)
        }
        (AppChange::Activate(_), None) => {
            bail!("activating a generation needs the components it declares")
        }
        (AppChange::Deactivate, _) => installed.inventory().app_removal(app),
    };
    Ok(if candidate.is_consistent() {
        Ok(admitted)
    } else {
        Err(candidate)
    })
}
