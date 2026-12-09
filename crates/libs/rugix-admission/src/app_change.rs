//! Admission of changes to the active generation of an app.

use std::marker::PhantomData;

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

/// Proof that a change of an app's active generation was admitted while the caller held
/// `guard`, the lock on changes of active generations.
///
/// Created only by [`admit_app_change`]. It borrows the guard, so that it cannot outlive
/// the lock under which the change was checked.
///
/// ```compile_fail,E0451
/// use rugix_admission::{AppChange, AppChangeAdmitted};
/// fn forge<'guard>() -> AppChangeAdmitted<'guard, ()> {
///     AppChangeAdmitted { guard: Default::default(), app: "app".to_owned(), change: AppChange::Deactivate }
/// }
/// ```
#[derive(Debug)]
pub struct AppChangeAdmitted<'guard, G> {
    guard: PhantomData<&'guard G>,
    app: String,
    change: AppChange,
}

impl<G> AppChangeAdmitted<'_, G> {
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

/// Decide whether `change` of `app` may happen on a device with the `installed`
/// components, while the caller holds `guard`.
///
/// Activating a generation needs the components it declares, as `generation` with the
/// root they were loaded from. The change is admitted if the components after it are
/// consistent, or without a check if `skip` is given. Otherwise the inconsistent
/// components after the change are returned.
pub fn admit_app_change<'guard, G, S: ComponentSource>(
    _guard: &'guard G,
    installed: Option<&Installed<S>>,
    app: &str,
    change: AppChange,
    generation: Option<(S, Vec<Entry<S>>)>,
    skip: Option<&AdmissionOverride>,
) -> AdmissionResult<AppChangeDecision<'guard, G, S>> {
    let admitted = AppChangeAdmitted {
        guard: PhantomData,
        app: app.to_owned(),
        change,
    };
    if skip.is_some() {
        return Ok(Ok(admitted));
    }
    let Some(installed) = installed else {
        bail!("the decision needs the installed components");
    };
    let candidate = match (change, generation) {
        (AppChange::Activate(_), Some((root, components))) => {
            installed.inventory().app_generation(app, root, components)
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
