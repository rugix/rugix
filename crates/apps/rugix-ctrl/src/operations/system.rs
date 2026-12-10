//! Operations concerning the Rugix system and its components.

use rugix_admission::BundlePolicy;
use rugix_authorization::SystemCommit;
use rugix_authorization::SystemReboot;

use crate::system::boot_flows::BootSelection;
use crate::system::boot_flows::RebootReason;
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
use crate::error::CtrlResult;
use crate::hooks::HooksLoader;
use crate::schema::output::BundlePolicyOutput;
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
        Ok(query_system(&system)?.with_bundle_policy(bundle_policy_output(policy.bundles())))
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
        context.with_app_manager(check_components)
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
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let permit = context
            .authority()
            .grant_system_commit()
            .whatever("system commit not permitted")?;
        commit_system(&permit)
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
        context: &ExecutionContext<'_>,
        _input: Self::Input,
        _events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let permit = context
            .authority()
            .grant_system_reboot()
            .whatever("system reboot not permitted")?;
        reboot_system(&permit, self.spare)
    }
}

fn query_system(system: &System) -> CtrlResult<SystemInfoOutput> {
    crate::system::info::state_from_system(system)
}

/// The parts of `policy` that apply to system updates, if any are configured.
fn bundle_policy_output(policy: &BundlePolicy) -> Option<BundlePolicyOutput> {
    let product = policy.product();
    let minimum = policy.minimum_system_version();
    let require_app_products = policy.requires_app_products();
    (product.is_some() || minimum.is_some() || require_app_products).then(|| {
        BundlePolicyOutput::new()
            .with_product(product.map(Into::into))
            .with_minimum_system_version(minimum.map(|minimum| minimum.to_string().into()))
            .with_require_app_products(require_app_products.then_some(true))
    })
}

fn check_components(apps: &AppManager) -> CtrlResult<ComponentsCheckOutput> {
    let components = crate::components::InstalledComponents::load(apps)?;
    Ok(components.check_output())
}

fn commit_system(permit: &SystemCommit) -> CtrlResult<()> {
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
    system.commit(permit)?;
    hooks
        .run_hooks("post-commit", Vars::new(), &Default::default())
        .whatever("unable to run `post-commit` hooks")
}

fn reboot_system(permit: &SystemReboot, spare: bool) -> CtrlResult<()> {
    // An install must not change the boot selection or rewrite the spare meanwhile.
    let _update_lock = if spare { Some(lock_update()?) } else { None };
    let system = System::initialize()?;
    if spare && let Some(spare) = system.spare_boot_group()? {
        system
            .boot_flow()
            .set_try_next(spare, BootSelection::operator(permit))
            .whatever("unable to set next boot group")?;
    }
    system.reboot(RebootReason::operator(permit))
}
