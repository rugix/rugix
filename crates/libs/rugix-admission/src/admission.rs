//! The admission decision for an update.

use rugix_component_set::Component;

use crate::inventory::ComponentSource;
use crate::inventory::Inventory;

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

/// Device policy for admitting updates.
#[derive(Debug)]
pub struct AdmissionPolicy {
    require_bundle_components: bool,
}

impl AdmissionPolicy {
    /// Policy from the device configuration.
    ///
    /// Rugix Ctrl creates the policy only where it loads its configuration, which
    /// Clippy's `disallowed-methods` lint enforces.
    pub fn from_device_configuration(require_bundle_components: bool) -> Self {
        Self {
            require_bundle_components,
        }
    }

    /// Whether bundles must declare their components.
    pub fn requires_bundle_components(&self) -> bool {
        self.require_bundle_components
    }
}

/// Explicit override that admits an update without checking its compatibility.
#[derive(Debug)]
pub struct AdmissionOverride {
    _private: (),
}

impl AdmissionOverride {
    /// Skip the compatibility check, as `--skip-compatibility-check` requests.
    ///
    /// Rugix Ctrl creates this override only where it converts the options of a request,
    /// which Clippy's `disallowed-methods` lint enforces.
    pub fn skip_compatibility_check() -> Self {
        Self { _private: () }
    }
}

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
    /// The update declares no components, but the policy requires them.
    Undeclared,
    /// The components after the update are inconsistent.
    Incompatible(Inventory<S>),
}

/// Decide whether an update with `scope` that declares `declared` may be installed on a
/// device with the `installed` components.
///
/// App updates without declared components are still checked, since replacing an app's
/// generation removes the components of the previous one.
pub fn admit<S: ComponentSource>(
    policy: &AdmissionPolicy,
    installed: &Inventory<S>,
    scope: &Scope,
    declared: Option<&[(String, Component)]>,
    skip: Option<&AdmissionOverride>,
) -> Result<Admitted<S>, Rejected<S>> {
    if skip.is_some() {
        return Ok(Admitted::Skipped);
    }
    if declared.is_none() && policy.require_bundle_components {
        return Err(Rejected::Undeclared);
    }
    let candidate = match (scope, declared) {
        (Scope::System | Scope::Incremental, None) => return Ok(Admitted::Undeclared),
        (Scope::System, Some(declared)) => installed.system_update(declared),
        (Scope::Incremental, Some(declared)) => installed.incremental_update(declared),
        (Scope::App(app), declared) => installed.app_update(app, declared),
    };
    if candidate.is_consistent() {
        Ok(Admitted::Compatible(candidate))
    } else {
        Err(Rejected::Incompatible(candidate))
    }
}
