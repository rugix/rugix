//! The admission decision for an update.

use reportify::bail;
use rugix_authorization::AdmissionOverride;
use rugix_authorization::Target;
use rugix_authorization::VersionOverride;
use rugix_component_set::Component;

use crate::AdmissionResult;
use crate::inventory::ComponentSource;
use crate::inventory::Inventory;
use crate::versions::AppFloor;
use crate::versions::BundlePolicy;
use crate::versions::BundleVersions;
use crate::versions::VersionRejection;
use crate::versions::app_floor;
use crate::versions::check_versions;

/// What an update changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// A full system update, which replaces the system's components.
    System,
    /// An incremental system update, which replaces the components it declares.
    Incremental,
    /// A new generation of the app with this name, which replaces the app's components.
    App(String),
}

impl Scope {
    /// What an update with this scope changes, for authorization.
    pub fn target(&self) -> Target<'_> {
        match self {
            Scope::System => Target::System,
            Scope::Incremental => Target::Incremental,
            Scope::App(app) => Target::App(app),
        }
    }
}

/// Device policy for admitting updates.
#[derive(Debug)]
pub struct AdmissionPolicy {
    require_bundle_components: bool,
    bundles: BundlePolicy,
}

impl AdmissionPolicy {
    /// Policy from the device configuration, with the versions and products that it
    /// accepts.
    ///
    /// Rugix Ctrl creates the policy only where it loads its configuration, which
    /// `trusted-calls.toml` enforces.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
    pub fn from_device_configuration(
        require_bundle_components: bool,
        bundles: BundlePolicy,
    ) -> Self {
        Self {
            require_bundle_components,
            bundles,
        }
    }

    /// Versions and products that the policy accepts.
    pub fn bundles(&self) -> &BundlePolicy {
        &self.bundles
    }

    /// Whether bundles must declare their components.
    pub fn requires_bundle_components(&self) -> bool {
        self.require_bundle_components
    }
}

/// Components installed on the device, as its audited loader found them.
#[derive(Debug)]
pub struct Installed<S> {
    pub(crate) inventory: Inventory<S>,
}

impl<S> Installed<S> {
    /// Components that the device's loader found.
    ///
    /// Rugix Ctrl creates this value only in its loader of installed components, which
    /// `trusted-calls.toml` enforces, so that admission decisions always
    /// consider every installed component.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
    pub fn loaded(inventory: Inventory<S>) -> Self {
        Self { inventory }
    }

    /// The installed components.
    pub fn inventory(&self) -> &Inventory<S> {
        &self.inventory
    }
}

/// Whether deciding on an update with `scope` needs the installed components.
///
/// Updates that the override skips, system updates without declared components, and
/// updates that the policy rejects for lacking them are decided without them.
pub fn needs_installed(
    policy: &AdmissionPolicy,
    scope: &Scope,
    declares_components: bool,
    skip: Option<&AdmissionOverride>,
) -> bool {
    skip.is_none()
        && (declares_components || !policy.require_bundle_components)
        && (declares_components || matches!(scope, Scope::App(_)))
}

/// Decision on an update.
pub type Decision<S> = Result<Admitted<S>, Rejected<S>>;

/// An admitted update.
#[derive(Debug)]
pub enum Admitted<S> {
    /// The components after the update are consistent.
    Compatible(Inventory<S>),
    /// The system update declares no components, and the policy does not require them.
    Undeclared,
    /// An explicit override skipped the check.
    Skipped,
}

/// A rejected update.
#[derive(Debug)]
pub enum Rejected<S> {
    /// The update's version or product is not accepted.
    Version(Box<VersionRejection>),
    /// The update declares no components, but the policy requires them.
    Undeclared,
    /// The components after the update are inconsistent.
    Incompatible(Inventory<S>),
}

/// Decide whether an update with `scope` that declares `versions` and the components
/// `declared` may be installed on a device with the `installed` components.
///
/// The update's product and version are checked first, see
/// [`check_versions`](crate::check_versions), against the device `floor` of the app for
/// app updates. `version_skip` skips only the comparison with the minimum, and `skip`
/// only the compatibility check. App updates without declared components are still
/// checked, since replacing an app's generation removes the components of the previous
/// one. Fails if the decision needs the installed components, see [`needs_installed`],
/// or the floor of the app, and they are not given.
#[expect(clippy::too_many_arguments, reason = "each input decides admission")]
pub fn admit<S: ComponentSource>(
    policy: &AdmissionPolicy,
    installed: Option<&Installed<S>>,
    floor: Option<AppFloor<'_>>,
    scope: &Scope,
    versions: &BundleVersions,
    declared: Option<&[(String, Component)]>,
    skip: Option<&AdmissionOverride>,
    version_skip: Option<&VersionOverride>,
) -> AdmissionResult<Decision<S>> {
    let floor = app_floor(scope, floor.as_ref())?;
    if let Err(rejection) = check_versions(&policy.bundles, floor, scope, versions, version_skip) {
        return Ok(Err(Rejected::Version(Box::new(rejection))));
    }
    if skip.is_some() {
        return Ok(Ok(Admitted::Skipped));
    }
    if declared.is_none() && policy.require_bundle_components {
        return Ok(Err(Rejected::Undeclared));
    }
    let inventory = || match installed {
        Some(installed) => Ok(installed.inventory()),
        None => bail!("the decision needs the installed components"),
    };
    let candidate = match (scope, declared) {
        (Scope::System | Scope::Incremental, None) => return Ok(Ok(Admitted::Undeclared)),
        (Scope::System, Some(declared)) => inventory()?.system_update(declared),
        (Scope::Incremental, Some(declared)) => inventory()?.incremental_update(declared),
        (Scope::App(app), declared) => inventory()?.app_update(app, declared),
    };
    Ok(if candidate.is_consistent() {
        Ok(Admitted::Compatible(candidate))
    } else {
        Err(Rejected::Incompatible(candidate))
    })
}
