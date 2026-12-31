//! Operations concerning the Rugix system and its components.

use std::path::Path;

use reportify::ResultExt;
use serde::Deserialize;
use serde::Serialize;
use tracing::info;
use xscript::Vars;

use super::EventSink;
use super::NoEvent;
use super::Operation;
use super::local::ExecutionContext;
use crate::apps::manager::AppManager;
use crate::components::ComponentSource;
use crate::components::InstalledComponents;
use crate::error::CtrlResult;
use crate::hooks::HooksLoader;
use crate::schema::output::ComponentsCheckOutput;
use crate::schema::output::SystemInfoOutput;
use crate::system::System;
use crate::system::process::lock_update;

/// Query the current system state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct QuerySystem;

impl Operation for QuerySystem {
    type Input = ();
    type Event = NoEvent;
    type Output = SystemInfoOutput;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let system = System::initialize()?;
        let policy = context.admission_policy()?;
        let bundles = policy.bundles();
        Ok(query_system(&system)?
            .with_product(bundles.product().map(Into::into))
            .with_minimum_system_version(
                bundles
                    .minimum_system_version()
                    .map(|version| version.to_string().into()),
            ))
    }
}

/// Check the installed compatibility components.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CheckComponents;

impl Operation for CheckComponents {
    type Input = ();
    type Event = NoEvent;
    type Output = ComponentsCheckOutput;

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let source = ComponentSource::from_config(context.config());
        context.with_app_manager(|manager| check_components(manager, source))
    }
}

/// Commit the active system as the default system.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CommitSystem;

impl Operation for CommitSystem {
    type Input = ();
    type Event = NoEvent;
    type Output = ();

    fn execute(
        self,
        _context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        commit_system()
    }
}

/// Reboot the system.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RebootSystem {
    pub(crate) spare: bool,
}

impl Operation for RebootSystem {
    type Input = ();
    type Event = NoEvent;
    type Output = ();

    fn execute(
        self,
        _context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        reboot_system(self.spare)
    }
}

fn query_system(system: &System) -> CtrlResult<SystemInfoOutput> {
    crate::system::info::state_from_system(system)
}

fn check_components(
    apps: &AppManager,
    source: ComponentSource,
) -> CtrlResult<ComponentsCheckOutput> {
    let components = InstalledComponents::load(apps, source)?;
    let mut output = components.check_output();
    let warnings = components.warnings(source, Path::new("/"));
    if !warnings.is_empty() {
        let diagnostics = output.diagnostics.into_iter().flatten();
        output.diagnostics = Some(diagnostics.chain(warnings).collect());
    }
    Ok(output)
}

fn commit_system() -> CtrlResult<()> {
    let system = System::initialize()?;
    if !system.needs_commit()? {
        info!("active boot group is already the default");
        return Ok(());
    }

    let hooks = HooksLoader::default()
        .load_hooks("system-commit")
        .whatever("unable to load `system-commit` hooks")?;
    hooks
        .run_hooks("pre-commit", Vars::new(), &Default::default())
        .whatever("unable to run `pre-commit` hooks")?;
    system.commit()?;
    hooks
        .run_hooks("post-commit", Vars::new(), &Default::default())
        .whatever("unable to run `post-commit` hooks")
}

fn reboot_system(spare: bool) -> CtrlResult<()> {
    // An install must not change the boot selection or rewrite the spare meanwhile.
    let _update_lock = if spare { Some(lock_update()?) } else { None };
    let system = System::initialize()?;
    if spare && let Some(spare) = system.spare_boot_group()? {
        system
            .boot_flow()
            .set_try_next(spare)
            .whatever("unable to set next boot group")?;
    }
    system.reboot()
}
