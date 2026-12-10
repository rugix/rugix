//! Removal of apps, generations, configuration revisions, and unreferenced store files.

use std::collections::HashSet;
use std::fs;

use reportify::ResultExt;
use rugix_admission::AppChangeAdmitted;
use rugix_admission::BundlePolicy;
use rugix_admission::Scope;
use rugix_admission::check_versions;
use rugix_authorization::AppLifecycle;
use rugix_store::GcSummary;
use tracing::info;
use tracing::warn;

use super::ActivationLock;
use super::AppLock;
use super::AppManager;
use super::ResolvedGeneration;
use super::state_deployments;
use crate::apps::AppsResult;
use crate::schema::apps::AppState;

impl AppManager {
    /// Collect the garbage of the store, releasing stored files of generations that no
    /// longer exist.
    ///
    /// This covers generations and apps removed by Rugix Apps as well as by other
    /// means, for example by a Rugix Ctrl version without the store. The store holds
    /// back writers while deciding which refs to keep, and a generation directory is
    /// created before the refs of its files, so refs of a running installation are
    /// always kept.
    pub fn collect_store_garbage(&self) -> AppsResult<GcSummary> {
        self.store
            .gc(|name| self.is_live_ref(name.as_str()))
            .whatever("unable to collect store garbage")
    }

    /// Whether a ref may still be in use, which a ref of Rugix Apps is while its
    /// generation directory exists.
    ///
    /// A ref whose generation directory cannot be checked is kept.
    fn is_live_ref(&self, name: &str) -> bool {
        let mut components = name.split('/');
        let (Some("apps"), Some(app_name), Some(generation)) =
            (components.next(), components.next(), components.next())
        else {
            return true;
        };
        generation.parse::<u64>().map_or(true, |generation| {
            self.generation_dir_unchecked(app_name, generation)
                .try_exists()
                .unwrap_or(true)
        })
    }

    /// Garbage collect old generations.
    ///
    /// Generations that `policy` and the app's floor refuse can no longer be activated
    /// and are removed. Generations that were never activated are removed (they are not
    /// valid rollback targets), except for complete generations installed with
    /// `--no-activate` that are newer than every activated generation, which wait
    /// for their activation. Among previously-activated generations, at most `keep`
    /// of the most recent ones are retained. The generations that the app's state names,
    /// including the active one, are never removed. Stored files of removed generations
    /// remain in the store until its next garbage collection. Requires the requester's
    /// `lifecycle` permit.
    pub fn gc(
        &self,
        lock: &AppLock,
        keep: usize,
        policy: &BundlePolicy,
        _lifecycle: &AppLifecycle,
    ) -> AppsResult<Vec<u64>> {
        let app_name = lock.app();
        let state = self.read_state(app_name)?;
        let protected_generations = state_deployments(&state)
            .into_iter()
            .map(|deployment| deployment.generation)
            .collect::<HashSet<_>>();
        let mut generations = self.list_generations(app_name)?;
        generations.sort_by_key(|g| g.meta.number);
        let mut removed = Vec::new();

        // Generations whose version or product the policy and the floor refuse.
        let floor = self.effective_floor(app_name)?;
        let scope = Scope::App(app_name.to_owned());
        generations.retain(|generation| {
            let number = generation.meta.number;
            if protected_generations.contains(&number) {
                return true;
            }
            let refused = match self.generation_versions(app_name, number) {
                Ok(versions) => {
                    check_versions(policy, floor.as_ref(), &scope, &versions, None).is_err()
                }
                Err(error) => {
                    warn!(
                        app = app_name,
                        generation = number,
                        "keeping generation whose versions cannot be read: {error:?}"
                    );
                    false
                }
            };
            if !refused {
                return true;
            }
            match self.remove_generation(app_name, number) {
                Ok(()) => {
                    removed.push(number);
                    false
                }
                Err(error) => {
                    warn!(
                        app = app_name,
                        generation = number,
                        "failed to remove refused generation: {error}"
                    );
                    true
                }
            }
        });

        // An activation of a newer generation supersedes generations installed
        // without activation. Generation numbers only grow, unlike the clock.
        let newest_activated = generations
            .iter()
            .filter(|generation| generation.meta.last_activated.is_some())
            .map(|generation| generation.meta.number)
            .max();
        let is_staged = |generation: &ResolvedGeneration| {
            generation.complete
                && generation.meta.staged == Some(true)
                && newest_activated.is_none_or(|newest| generation.meta.number > newest)
        };

        // Generations whose state cannot be read may be rollback targets or staged.
        generations.retain(|generation| {
            if !generation.known {
                warn!(
                    app = app_name,
                    generation = generation.meta.number,
                    "keeping generation whose state cannot be read"
                );
            }
            generation.known
        });

        // Remove all incomplete generations and never-activated ones that do not wait for
        // activation. An interrupted removal leaves an incomplete generation, which is no
        // rollback target, even if it was activated before.
        for generation in &generations {
            if (generation.meta.last_activated.is_none() || !generation.complete)
                && !is_staged(generation)
                && !protected_generations.contains(&generation.meta.number)
            {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    warn!(
                        app = app_name,
                        generation = generation.meta.number,
                        "failed to remove generation: {e}"
                    );
                } else {
                    removed.push(generation.meta.number);
                }
            }
        }

        // Among previously-activated generations, keep the `keep` most recently activated
        // ones, which rollback selects from.
        let mut activated: Vec<_> = generations
            .iter()
            .filter(|generation| {
                generation.meta.last_activated.is_some()
                    && generation.complete
                    && !protected_generations.contains(&generation.meta.number)
            })
            .collect();
        activated.sort_by_key(|generation| generation.activation_order);
        if activated.len() > keep {
            let to_remove = activated.len() - keep;
            for generation in activated.iter().take(to_remove) {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    warn!(
                        app = app_name,
                        generation = generation.meta.number,
                        "failed to remove generation: {e}"
                    );
                } else {
                    removed.push(generation.meta.number);
                }
            }
        }

        self.garbage_collect_configuration_revisions(app_name)?;
        removed.sort();
        Ok(removed)
    }

    /// Remove configuration revisions that cannot be used by desired state or rollback.
    fn garbage_collect_configuration_revisions(&self, app_name: &str) -> AppsResult<()> {
        let configurations_dir = self.configurations_dir(app_name);
        if !configurations_dir.exists() {
            return Ok(());
        }

        let mut retained = HashSet::new();
        retained.extend(self.read_configuration_revision(app_name)?);
        for generation in self.list_generations(app_name)? {
            // The revision of a generation whose metadata cannot be read is unknown.
            if !generation.known {
                warn!(
                    app = app_name,
                    generation = generation.meta.number,
                    "keeping configuration revisions, a generation has unreadable metadata"
                );
                return Ok(());
            }
            retained.extend(generation.meta.configuration_revision);
        }
        for deployment in state_deployments(&self.read_state(app_name)?) {
            retained.extend(deployment.configuration_revision);
        }

        for entry in fs::read_dir(&configurations_dir)
            .whatever("unable to read app configurations directory")?
        {
            let entry = entry.whatever("unable to read app configuration entry")?;
            let path = entry.path();
            let Some(revision) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse::<u64>().ok())
                .filter(|_| {
                    path.extension().and_then(|extension| extension.to_str()) == Some("json")
                })
            else {
                continue;
            };
            if !retained.contains(&revision)
                && let Err(error) = fs::remove_file(&path)
            {
                warn!(
                    app = app_name,
                    revision, "failed to remove app configuration revision: {error}"
                );
            }
        }
        Ok(())
    }

    /// Remove an app entirely.
    ///
    /// Removing an active app deactivates it, which must be `admitted`. Requires the
    /// requester's `lifecycle` permit. Stored files remain in the store until its next
    /// garbage collection.
    pub fn remove_app(
        &self,
        lock: &AppLock,
        admitted: Option<AppChangeAdmitted<'_, ActivationLock>>,
        lifecycle: &AppLifecycle,
    ) -> AppsResult<()> {
        let app_name = lock.app();
        match self.read_state(app_name)? {
            AppState::Inactive => {}
            AppState::Active(_) | AppState::Starting(_) | AppState::Stopping(_) => {
                let Some(admitted) = admitted else {
                    reportify::bail!(
                        "removing active app {app_name} needs an admitted deactivation"
                    );
                };
                self.deactivate(lock, admitted, lifecycle)?;
            }
            // If a deactivation fails, the files stay so that removal can be retried.
            state @ (AppState::Switching(_) | AppState::Error(_)) => {
                self.deactivate_recorded(app_name, &state)?;
            }
        }
        let app_dir = self.app_dir(app_name);
        if app_dir.exists() {
            fs::remove_dir_all(&app_dir).whatever("unable to remove app directory")?;
        }
        info!(app = app_name, "app removed");
        Ok(())
    }
}
