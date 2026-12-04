//! Removal of apps, generations, configuration revisions, and unreferenced store files.

use std::collections::HashSet;
use std::fs;

use reportify::ResultExt;
use rugix_store::GcSummary;
use tracing::info;
use tracing::warn;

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
    fn is_live_ref(&self, name: &str) -> bool {
        let mut components = name.split('/');
        let (Some("apps"), Some(app_name), Some(generation)) =
            (components.next(), components.next(), components.next())
        else {
            return true;
        };
        generation.parse::<u64>().map_or(true, |generation| {
            self.generation_dir_unchecked(app_name, generation).exists()
        })
    }

    /// Garbage collect old generations.
    ///
    /// Generations that were never activated are removed (they are not valid
    /// rollback targets), except for complete generations installed with
    /// `--no-activate` that are newer than every activated generation, which wait
    /// for their activation. Among previously-activated generations, at most `keep`
    /// of the most recent ones are retained. The currently active generation is never
    /// removed. Stored files of removed generations remain in the store until its
    /// next garbage collection.
    pub fn gc(&self, lock: &AppLock, keep: usize) -> AppsResult<Vec<u64>> {
        let app_name = lock.app();
        let state = self.read_state(app_name)?;
        let protected_generations = state_deployments(&state)
            .into_iter()
            .map(|deployment| deployment.generation)
            .collect::<HashSet<_>>();
        let mut generations = self.list_generations(app_name)?;
        generations.sort_by_key(|g| g.meta.number);
        let mut removed = Vec::new();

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

        // Remove all never-activated generations that do not wait for activation.
        for generation in &generations {
            if generation.meta.last_activated.is_none()
                && !is_staged(generation)
                && !protected_generations.contains(&generation.meta.number)
            {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    info!(
                        generation = generation.meta.number,
                        "failed to remove generation: {e}"
                    );
                } else {
                    removed.push(generation.meta.number);
                }
            }
        }

        // Among previously-activated generations, keep the most recent `keep`.
        let activated: Vec<_> = generations
            .iter()
            .filter(|generation| {
                generation.meta.last_activated.is_some()
                    && !protected_generations.contains(&generation.meta.number)
            })
            .collect();
        if activated.len() > keep {
            let to_remove = activated.len() - keep;
            for generation in activated.iter().take(to_remove) {
                if let Err(e) = self.remove_generation(app_name, generation.meta.number) {
                    info!(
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
    /// Stored files remain in the store until its next garbage collection.
    pub fn remove_app(&self, lock: &AppLock) -> AppsResult<()> {
        let app_name = lock.app();
        match self.read_state(app_name)? {
            AppState::Inactive => {}
            AppState::Active(_) | AppState::Starting(_) | AppState::Stopping(_) => {
                self.deactivate(lock)?;
            }
            state @ (AppState::Switching(_) | AppState::Error(_)) => {
                // An interrupted or failed transition may have left the workload of either
                // deployment running, so both are deactivated even if one fails. If any fails,
                // the files stay so that removal can be retried.
                let mut failure = None;
                for deployment in state_deployments(&state) {
                    if let Err(error) = self.run_deactivate(app_name, deployment, true) {
                        warn!(
                            app = app_name,
                            generation = deployment.generation,
                            "unable to deactivate generation for removal: {error:?}"
                        );
                        failure.get_or_insert(error);
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
                self.write_state(app_name, &AppState::Inactive)?;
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
