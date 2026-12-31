//! Activation, start and stop, rollback, and recovery of app deployments.

use reportify::ResultExt;
use rugix_bundle_core::Scope;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::AppDeployment;
use super::AppLock;
use super::AppManager;
use super::state_deployments;
use super::validate_app_name;
use crate::apps::AppsResult;
use crate::apps::manifest;
use crate::apps::orchestrators;
use crate::apps::orchestrators::AppContext;
use crate::components::ComponentSource;
use crate::components::InstalledComponents;
use crate::schema::apps::AppConfiguration;
use crate::schema::apps::AppState;
use crate::schema::apps::AppStateActive;
use crate::schema::apps::AppStateError;
use crate::schema::apps::AppStateStarting;
use crate::schema::apps::AppStateStopping;
use crate::schema::apps::AppStateSwitching;
use crate::versions::BundlePolicy;
use crate::versions::VersionOverride;
use crate::versions::check_versions;

impl AppManager {
    /// Check for and recover any interrupted transition for a single app.
    ///
    /// Recovery restores the generation that was active before an interrupted or failed
    /// switch without checking its version. It continues a switch to another generation
    /// only if that generation's version and product are accepted under `policy`, and it
    /// adds no problems to the components of `source` and the apps.
    pub fn recover_app(
        &self,
        lock: &AppLock,
        policy: &BundlePolicy,
        source: ComponentSource,
    ) -> AppsResult<()> {
        let app_name = lock.app();
        let state = self.read_state(app_name)?;
        self.sync_current_generation(app_name, &state)?;
        match state {
            AppState::Switching(AppStateSwitching {
                from,
                from_configuration_revision,
                to,
                to_configuration_revision,
                recovery,
            }) => {
                let from = from
                    .map(|generation| AppDeployment::new(generation, from_configuration_revision));
                let mut to =
                    to.map(|generation| AppDeployment::new(generation, to_configuration_revision));
                if from != to
                    && (self.recovery_adds_component_problems(app_name, to, source)?
                        || (from.map(|deployment| deployment.generation)
                            != to.map(|deployment| deployment.generation)
                            && self.recovery_refuses_version(policy, lock, to)?))
                {
                    warn!(
                        app = app_name,
                        ?to,
                        "rolling back interrupted switch, it would add component problems or \
                         activate a refused version"
                    );
                    // The target may have started before the interruption. The state keeps
                    // naming it until it is stopped, so that a later recovery stops it too.
                    if let Some(target) = to
                        && let Err(error) = self.run_deactivate(app_name, target, true)
                    {
                        error!(
                            app = app_name,
                            generation = target.generation,
                            "app stays down until the rejected generation can be stopped"
                        );
                        return Err(error);
                    }
                    to = from;
                }
                if recovery.unwrap_or(false) {
                    warn!(
                        app = app_name,
                        ?from,
                        ?to,
                        "recovering interrupted switch that was itself a recovery"
                    );
                } else {
                    info!(app = app_name, ?from, ?to, "recovering interrupted switch");
                }
                self.do_switch(app_name, from, to, true)?;
            }
            AppState::Starting(AppStateStarting {
                generation,
                configuration_revision,
                ..
            }) => {
                info!(app = app_name, generation, "recovering interrupted start");
                let deployment = AppDeployment::new(generation, configuration_revision);
                if let Err(e) = self.run_start(app_name, deployment, true) {
                    warn!(app = app_name, generation, "start recovery failed: {e:?}");
                }
                self.write_active_state(app_name, deployment)?;
            }
            AppState::Stopping(AppStateStopping {
                generation,
                configuration_revision,
                ..
            }) => {
                info!(app = app_name, generation, "recovering interrupted stop");
                let deployment = AppDeployment::new(generation, configuration_revision);
                if let Err(e) = self.run_stop(app_name, deployment, true) {
                    warn!(app = app_name, generation, "stop recovery failed: {e:?}");
                }
                self.write_active_state(app_name, deployment)?;
            }
            AppState::Error(error_state) => {
                let failed_state = AppState::Error(error_state.clone());
                let AppStateError {
                    from,
                    from_configuration_revision,
                    to,
                    to_configuration_revision,
                    message,
                } = error_state;
                // Try to recover by activating the previously working generation first. If there
                // was none, or if that also fails, try the generation that originally failed. The
                // underlying issue may have been transient.
                info!(app = %app_name, from, to, %message, "recovering from error state");
                let recorded = state_deployments(&failed_state);
                let targets = from
                    .map(|generation| AppDeployment::new(generation, from_configuration_revision))
                    .into_iter()
                    .chain([AppDeployment::new(to, to_configuration_revision)]);
                for target in targets {
                    // Only the generation that failed is new; the previous one is restored.
                    if Some(target.generation) != from
                        && self.recovery_refuses_version(policy, lock, Some(target))?
                    {
                        warn!(
                            app = app_name,
                            target = target.generation,
                            "skipping recovery target, its version is refused"
                        );
                        continue;
                    }
                    // The app contributes no components in the error state, so other apps
                    // may have claimed them meanwhile.
                    if self.recovery_adds_component_problems(app_name, Some(target), source)? {
                        warn!(
                            app = app_name,
                            target = target.generation,
                            "skipping recovery target, it conflicts with other components"
                        );
                        continue;
                    }
                    if let Err(error) = self.deactivate_not_taken_over(app_name, &recorded, target)
                    {
                        warn!(
                            app = app_name,
                            target = target.generation,
                            "skipping recovery target, another generation could not be stopped: {error:?}"
                        );
                        continue;
                    }
                    match self.run_activate(app_name, target, true) {
                        Ok(()) => break,
                        Err(e) => {
                            warn!(
                                app = app_name,
                                target = target.generation,
                                "recovery activation failed: {e:?}"
                            );
                            self.write_state(app_name, &failed_state)?;
                        }
                    }
                }
            }
            // Nothing else to recover.
            AppState::Inactive | AppState::Active(..) => {}
        }
        Ok(())
    }

    /// Whether recovering `app` to `target`, or deactivating it for `None`, adds problems
    /// to the installed components.
    ///
    /// Recovery restores deployments that passed the compatibility check before, but
    /// other apps may have changed since. Only problems that the target adds block
    /// it, so that unrelated problems never keep an app from recovering.
    fn recovery_adds_component_problems(
        &self,
        app: &str,
        target: Option<AppDeployment>,
        source: ComponentSource,
    ) -> AppsResult<bool> {
        let installed = InstalledComponents::load(self, source)
            .whatever("unable to load installed components")?;
        let generation = target
            .map(|target| {
                let root = self
                    .generation_dir(app, target.generation)?
                    .join(".rugix/components");
                AppsResult::Ok((target.generation, root))
            })
            .transpose()?;
        installed
            .app_change_adds_problems(app, generation)
            .whatever("unable to check app compatibility")
    }

    /// Whether recovering `app` to `target` would activate a generation whose version or
    /// product `policy` refuses.
    fn recovery_refuses_version(
        &self,
        policy: &BundlePolicy,
        lock: &AppLock,
        target: Option<AppDeployment>,
    ) -> AppsResult<bool> {
        let Some(target) = target else {
            return Ok(false);
        };
        let app = lock.app();
        let versions = self.generation_versions(app, target.generation)?;
        Ok(check_versions(policy, &Scope::App(app.to_owned()), &versions, None).is_err())
    }

    /// Check for and recover interrupted transitions across all apps.
    ///
    /// Acquires the lock for each app internally, and the activation lock while an app
    /// recovers, so that recoveries check compatibility like other app changes.
    pub fn recover_all(&self, policy: &BundlePolicy, source: ComponentSource) -> AppsResult<()> {
        let apps = self.list_apps()?;
        for app_name in &apps {
            match self
                .lock_app(app_name)
                .and_then(|lock| Ok((self.lock_activation(&lock)?, lock)))
            {
                Ok((_activation, lock)) => {
                    if let Err(e) = self.recover_app(&lock, policy, source) {
                        warn!(app = %app_name, "recovery failed: {e:?}");
                    }
                }
                Err(e) => {
                    warn!(app = %app_name, "unable to lock app for recovery: {e:?}");
                }
            }
        }
        Ok(())
    }

    /// Activate a complete generation under the app lock.
    ///
    /// A change of generation must satisfy the version and product policy before its
    /// configuration is stored. `on_activation` receives whether this change uses the
    /// downgrade override.
    ///
    /// If another generation is currently active it is deactivated first. In the `error`
    /// state, both generations of the failed transition are deactivated first. Other
    /// transitions must be recovered first.
    ///
    /// If activation fails, the previous generation is automatically rolled back.
    ///
    /// If rollback also fails, the app enters the `error` state.
    pub fn activate_generation(
        &self,
        lock: &AppLock,
        generation: u64,
        configuration: Option<&AppConfiguration>,
        policy: &BundlePolicy,
        version_override: Option<&VersionOverride>,
        on_activation: impl FnOnce(bool),
    ) -> AppsResult<()> {
        let app_name = lock.app();
        let gen_dir = self.generation_dir_unchecked(app_name, generation);
        if !Self::is_complete(&gen_dir) {
            reportify::bail!("generation is not complete (installation may have been interrupted)");
        }

        let state = self.read_state(app_name)?;
        let skipped = if matches!(&state, AppState::Active(active) if active.generation == generation)
        {
            false
        } else {
            self.check_activation_version(lock, generation, policy, version_override)?
        };
        let target = self.prepare_configuration(lock, generation, configuration)?;
        on_activation(skipped);
        let from = match state {
            AppState::Inactive => None,
            AppState::Active(state) => Some(AppDeployment::new(
                state.generation,
                state.configuration_revision,
            )),
            state @ AppState::Error(_) => {
                self.deactivate_recorded(app_name, &state)?;
                None
            }
            AppState::Switching(_) | AppState::Starting(_) | AppState::Stopping(_) => {
                // Replacing the state would forget deployments whose workloads may run.
                reportify::bail!(
                    "app {app_name} has an interrupted transition, run `rugix-ctrl apps recover` first"
                );
            }
        };
        self.do_switch(app_name, from, Some(target), false)
    }

    /// Check a forward activation while holding the app's lock.
    fn check_activation_version(
        &self,
        lock: &AppLock,
        generation: u64,
        policy: &BundlePolicy,
        version_override: Option<&VersionOverride>,
    ) -> AppsResult<bool> {
        let app = lock.app();
        let versions = self.generation_versions(app, generation)?;
        check_versions(
            policy,
            &Scope::App(app.to_owned()),
            &versions,
            version_override,
        )
        .map_err(|rejection| reportify::whatever!("{rejection}"))
    }

    /// Deactivate every deployment that `state` records and, once all are deactivated,
    /// record the app as inactive.
    ///
    /// An interrupted or failed transition may have left the workload of either
    /// deployment running, so all are deactivated even if one fails. If any fails,
    /// the state keeps recording them, so that the deactivation can be retried.
    pub(crate) fn deactivate_recorded(&self, app_name: &str, state: &AppState) -> AppsResult<()> {
        let mut failure = None;
        for deployment in state_deployments(state) {
            if let Err(error) = self.run_deactivate(app_name, deployment, true) {
                warn!(
                    app = app_name,
                    generation = deployment.generation,
                    "unable to deactivate generation: {error:?}"
                );
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.write_state(app_name, &AppState::Inactive)
    }

    /// Deactivate the current generation.
    pub fn deactivate(&self, lock: &AppLock) -> AppsResult<()> {
        let app_name = lock.app();
        let Some(current) = self.current_deployment(app_name)? else {
            reportify::bail!("app {app_name} has no active generation");
        };

        self.do_switch(app_name, Some(current), None, false)
    }

    /// Execute a switch: deactivate `from` (if set), then activate `to` (if set).
    ///
    /// On activation failure, attempts to roll back to the `from` generation.
    ///
    /// If rollback also fails, transitions to the `Error` state.
    pub(crate) fn do_switch(
        &self,
        app_name: &str,
        from: Option<AppDeployment>,
        to: Option<AppDeployment>,
        recovery: bool,
    ) -> AppsResult<()> {
        let switching = AppStateSwitching::new()
            .with_from(from.map(|deployment| deployment.generation))
            .with_from_configuration_revision(
                from.and_then(|deployment| deployment.configuration_revision),
            )
            .with_to(to.map(|deployment| deployment.generation))
            .with_to_configuration_revision(
                to.and_then(|deployment| deployment.configuration_revision),
            )
            .with_recovery(Some(recovery));
        let switching = AppState::Switching(switching);
        self.write_state(app_name, &switching)?;

        if let Some(from_deployment) = from
            && let Err(e) = self.run_deactivate(app_name, from_deployment, recovery)
        {
            // Orchestrators address the workload by app, so activating a generation with the
            // same orchestrator takes over a workload whose deactivation failed. This keeps
            // updates from being blocked by a broken deactivation. Otherwise, the state keeps
            // recording `from` until it is deactivated.
            if let Some(to_deployment) = to
                && self.same_orchestrator(app_name, from_deployment, to_deployment)
            {
                warn!(
                    app = app_name,
                    generation = from_deployment.generation,
                    "deactivation of old generation failed, activation takes over: {e:?}"
                );
            } else {
                return Err(e);
            }
        }

        let Some(to_deployment) = to else {
            // Pure deactivation, already done.
            self.write_state(app_name, &AppState::Inactive)?;
            info!(app = app_name, recovery, "generation deactivated");
            return Ok(());
        };

        if let Err(err) = self.run_activate(app_name, to_deployment, recovery) {
            error!(
                app = app_name,
                generation = to_deployment.generation,
                "activation failed: {err:?}"
            );
            // Activation may have persisted Active before publishing its link failed.
            self.write_state(app_name, &switching)?;
            // Try to clean up any residual resources from the failed activation
            // (e.g. partially started containers) before attempting rollback.
            if let Err(cleanup_err) = self.run_deactivate(app_name, to_deployment, true) {
                warn!(
                    app = app_name,
                    generation = to_deployment.generation,
                    "failed to clean up after failed activation: {cleanup_err:?}"
                );
                // Rolling back takes over the residual workload only with the same
                // orchestrator. Otherwise, the error state keeps recording both.
                if let Some(previous) = from
                    && !self.same_orchestrator(app_name, previous, to_deployment)
                {
                    self.write_state(
                        app_name,
                        &AppState::Error(
                            AppStateError::new(
                                to_deployment.generation,
                                format!("activation failed and its cleanup also failed: {err:?}"),
                            )
                            .with_from(Some(previous.generation))
                            .with_from_configuration_revision(previous.configuration_revision)
                            .with_to_configuration_revision(to_deployment.configuration_revision),
                        ),
                    )?;
                    return Err(err);
                }
            }
            // Attempt rollback to the previous generation.
            if let Some(previous) = from {
                let prev_dir = self.generation_dir_unchecked(app_name, previous.generation);
                if prev_dir.exists() && Self::is_complete(&prev_dir) {
                    info!(
                        app = app_name,
                        from = to_deployment.generation,
                        to = previous.generation,
                        "rolling back to previous generation"
                    );
                    if let Err(rollback_err) = self.run_activate(app_name, previous, true) {
                        warn!(
                            app = app_name,
                            generation = previous.generation,
                            "rollback also failed: {rollback_err:?}"
                        );
                        self.write_state(
                            app_name,
                            &AppState::Error(
                                AppStateError::new(
                                    to_deployment.generation,
                                    format!(
                                        "activation failed and rollback to generation {} also failed",
                                        previous.generation
                                    ),
                                )
                                .with_from(Some(previous.generation))
                                .with_from_configuration_revision(
                                    previous.configuration_revision,
                                )
                                .with_to_configuration_revision(
                                    to_deployment.configuration_revision,
                                ),
                            ),
                        )?;
                        return Err(err);
                    }
                    // Rollback succeeded.
                    reportify::bail!(
                        "activation of generation {} failed; successfully rolled back to generation {}: {err:?}",
                        to_deployment.generation,
                        previous.generation
                    );
                }
            }
            // No previous generation to roll back to.
            self.write_state(
                app_name,
                &AppState::Error(
                    AppStateError::new(
                        to_deployment.generation,
                        format!("activation failed: {err:?}"),
                    )
                    .with_from(from.map(|deployment| deployment.generation))
                    .with_from_configuration_revision(
                        from.and_then(|deployment| deployment.configuration_revision),
                    )
                    .with_to_configuration_revision(to_deployment.configuration_revision),
                ),
            )?;
            return Err(err);
        }

        Ok(())
    }

    /// Deactivate the deployments among `recorded` whose workloads activating `target`
    /// would not take over, which are those with another orchestrator.
    ///
    /// Stops at the first failure, so that the caller keeps recording all of them.
    fn deactivate_not_taken_over(
        &self,
        app_name: &str,
        recorded: &[AppDeployment],
        target: AppDeployment,
    ) -> AppsResult<()> {
        for other in recorded {
            if *other != target && !self.same_orchestrator(app_name, *other, target) {
                self.run_deactivate(app_name, *other, true)?;
            }
        }
        Ok(())
    }

    /// Whether two deployments of an app use the same orchestrator, which is unknown
    /// unless both manifests can be read.
    fn same_orchestrator(
        &self,
        app_name: &str,
        first: AppDeployment,
        second: AppDeployment,
    ) -> bool {
        match (
            self.read_orchestrator(app_name, first.generation),
            self.read_orchestrator(app_name, second.generation),
        ) {
            (Ok(first), Ok(second)) => first == second,
            _ => false,
        }
    }

    /// Run the orchestrator's activate operation.
    fn run_activate(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };

        orchestrator
            .activate(&ctx)
            .whatever("orchestrator activation failed")?;

        self.mark_activated(app_name, &gen_dir, deployment.configuration_revision)?;

        self.write_configuration_revision(app_name, deployment.configuration_revision)?;
        self.write_active_state(app_name, deployment)?;
        info!(
            app = app_name,
            generation = deployment.generation,
            recovery,
            "generation activated"
        );
        Ok(())
    }

    /// Run the orchestrator's deactivate operation for a specific generation.
    pub(crate) fn run_deactivate(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        if !gen_dir.exists() {
            return Ok(());
        }
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };

        orchestrator
            .deactivate(&ctx)
            .whatever("orchestrator deactivation failed")?;
        Ok(())
    }

    /// Start the workload of an already-active generation.
    ///
    /// The state transitions to `Starting` before the orchestrator is called and back to
    /// `Active` afterwards, ensuring crash recovery can replay the operation if it is
    /// interrupted.
    pub fn start_app(&self, lock: &AppLock) -> AppsResult<()> {
        let app_name = lock.app();
        let AppState::Active(AppStateActive {
            generation,
            configuration_revision,
        }) = self.read_state(app_name)?
        else {
            reportify::bail!("app {app_name} has no active generation");
        };
        let deployment = AppDeployment::new(generation, configuration_revision);

        self.write_state(
            app_name,
            &AppState::Starting(
                AppStateStarting::new(generation)
                    .with_configuration_revision(configuration_revision),
            ),
        )?;

        let result = self.run_start(app_name, deployment, false);

        // Always transition back to Active regardless of outcome.
        self.write_active_state(app_name, deployment)?;

        result.whatever("failed to start app workload")?;
        info!(app = app_name, "workload started");
        Ok(())
    }

    /// Stop the workload of an already-active generation without deactivating it.
    ///
    /// The state transitions to `Stopping` before the orchestrator is called and back to
    /// `Active` afterwards, ensuring crash recovery can replay the operation if it is
    /// interrupted.
    pub fn stop_app(&self, lock: &AppLock) -> AppsResult<()> {
        let app_name = lock.app();
        let AppState::Active(AppStateActive {
            generation,
            configuration_revision,
        }) = self.read_state(app_name)?
        else {
            reportify::bail!("app {app_name} has no active generation");
        };
        let deployment = AppDeployment::new(generation, configuration_revision);

        self.write_state(
            app_name,
            &AppState::Stopping(
                AppStateStopping::new(generation)
                    .with_configuration_revision(configuration_revision),
            ),
        )?;

        let result = self.run_stop(app_name, deployment, false);

        // Always transition back to Active regardless of outcome.
        self.write_active_state(app_name, deployment)?;

        result.whatever("failed to stop app workload")?;
        info!(app = app_name, "workload stopped");
        Ok(())
    }

    /// Run the orchestrator's start operation for a specific generation.
    fn run_start(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        orchestrator
            .start(&ctx)
            .whatever("orchestrator start failed")
    }

    /// Run the orchestrator's stop operation for a specific generation.
    fn run_stop(
        &self,
        app_name: &str,
        deployment: AppDeployment,
        recovery: bool,
    ) -> AppsResult<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, deployment.generation);
        let manifest = manifest::load(&gen_dir)?;
        let configuration = self.resolve_configuration(app_name, deployment)?;
        let orchestrator = orchestrators::get(manifest.orchestrator.as_str())?;
        let app_dir = self.app_dir(app_name);
        let data_dir = self.data_dir(app_name);
        let files = self.files_unchecked(app_name, deployment.generation);
        let ctx = AppContext {
            app_name,
            app_dir: &app_dir,
            generation: deployment.generation,
            generation_dir: &gen_dir,
            files: &files,
            data_dir: &data_dir,
            configuration_path: configuration.path.as_deref(),
            configuration: configuration.value.as_ref(),
            recovery,
            service_manager: &self.service_manager,
            manifest: &manifest,
        };
        orchestrator.stop(&ctx).whatever("orchestrator stop failed")
    }

    /// Find the generation that [`Self::rollback`] would activate.
    pub fn rollback_target_generation(&self, app_name: &str) -> AppsResult<u64> {
        Ok(self.rollback_target_deployment(app_name)?.generation)
    }

    /// Find the generation and configuration pair restored by rollback.
    fn rollback_target_deployment(&self, app_name: &str) -> AppsResult<AppDeployment> {
        validate_app_name(app_name)?;
        let Some(current) = self.current_generation(app_name)? else {
            reportify::bail!("no current generation to rollback from");
        };
        let generations = self.list_generations(app_name)?;
        let Some(previous) = generations
            .iter()
            .filter(|generation| generation.meta.number != current && generation.complete)
            .max_by_key(|generation| generation.activation_order)
            .filter(|generation| generation.activation_order.is_some())
        else {
            reportify::bail!("no previous complete activated generation to rollback to");
        };
        Ok(AppDeployment::new(
            previous.meta.number,
            previous.meta.configuration_revision,
        ))
    }

    /// Rollback: deactivate the current generation and activate the complete generation
    /// that was activated most recently before it, which need not have a lower number.
    pub fn rollback(
        &self,
        lock: &AppLock,
        policy: &BundlePolicy,
        version_override: Option<&VersionOverride>,
        on_downgrade: impl FnOnce(),
    ) -> AppsResult<()> {
        let app_name = lock.app();
        let Some(current) = self.current_deployment(app_name)? else {
            reportify::bail!("no current generation to rollback from");
        };
        let previous = self.rollback_target_deployment(app_name)?;
        let skipped =
            self.check_activation_version(lock, previous.generation, policy, version_override)?;
        self.resolve_configuration(app_name, previous)?;
        if skipped {
            on_downgrade();
        }
        info!(
            app = app_name,
            from = current.generation,
            to = previous.generation,
            "rolling back"
        );
        self.do_switch(app_name, Some(current), Some(previous), false)
    }
}
