//! Authorization of privileged Rugix operations.
//!
//! An [`Authority`] stands for whoever requests an operation: the root operator, who may
//! do everything, or a client of the Rugix Ctrl daemon, whose requests the daemon's
//! [`DaemonPolicy`] limits. Operations with security-relevant effects need a value that
//! only an authority creates:
//!
//! - installations need an [`AuthorizedInstall`], which also carries the verification and
//!   compatibility overrides the request may use and decides, with [`PostInstall`], what
//!   happens after the update;
//! - app lifecycle changes need an [`AppLifecycle`], which carries the compatibility
//!   override the request may use;
//! - activating the generation an installation installed needs an [`AppActivation`] for
//!   its app, and setting an app's configuration a [`ConfigurationChange`], which an
//!   [`AppLifecycle`] creates for any app and an [`AuthorizedInstall`] for the app of an
//!   installed app bundle;
//! - factory resets, system commits, and operator reboots need a [`FactoryReset`],
//!   [`SystemCommit`], or [`SystemReboot`] permit.
//!
//! Rugix Ctrl's effects, such as committing, rebooting, selecting a boot group, and
//! managing apps, take these values or a verified bundle as evidence. This crate
//! performs no I/O.
//!
//! # Trust Boundary
//!
//! The authorities come from constructors that the workspace's `clippy.toml` bans
//! everywhere except in audited places, which are reviewed together with this crate:
//!
//! - [`Authority::root_operator`] in Rugix Ctrl's `src/cli/exec.rs`, for root's direct
//!   invocations, and in `src/init/mod.rs`, for the reboots of init at boot.
//! - [`DaemonPolicy::from_daemon_configuration`] in Rugix Ctrl's `src/daemon/config.rs`,
//!   which creates the daemon's authority while it loads `/etc/rugix/daemon.toml`.
//!
//! This crate itself calls the banned constructors of the overrides of
//! `rugix-bundle-core` and `rugix-admission`. The workspace lints make the ban an error,
//! and `scripts/check_trusted_calls.py` checks that no other code silences it.

#![forbid(unsafe_code)]

use reportify::Report;
use reportify::bail;
use rugix_admission::AdmissionOverride;
use rugix_admission::Scope;
use rugix_admission::VersionOverride;
use rugix_bundle_core::Overrides;
use rugix_bundle_core::VerifiedBundle;
use si_crypto_hashes::HashDigest;

/// Error of the authorization crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationError;

impl reportify::Error for AuthorizationError {
    fn message(&self) -> Option<&dyn std::fmt::Display> {
        None
    }
}

impl reportify::Whatever for AuthorizationError {
    fn new() -> Self {
        AuthorizationError
    }
}

/// Result with [`AuthorizationError`] as error type.
pub type AuthorizationResult<T> = Result<T, Report<AuthorizationError>>;

/// Privileged operation families that the daemon offers to its clients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Features {
    /// Explicit reboots, also after updates.
    pub system_reboot: bool,
    /// Factory resets.
    pub factory_reset: bool,
    /// Committing the active system.
    pub system_commit: bool,
    /// Managing apps beyond installing them.
    pub app_lifecycle: bool,
}

/// What the daemon permits its clients.
#[derive(Debug, Clone)]
pub struct DaemonPolicy {
    dangerously_insecure: bool,
    features: Features,
}

impl DaemonPolicy {
    /// Policy from the daemon configuration.
    ///
    /// Rugix Ctrl creates the policy only where it loads the daemon configuration, which
    /// Clippy's `disallowed-methods` lint enforces.
    pub fn from_daemon_configuration(dangerously_insecure: bool, features: Features) -> Self {
        Self {
            dangerously_insecure,
            features,
        }
    }
}

/// Whoever requests an operation.
#[derive(Debug, Clone)]
pub struct Authority {
    daemon: Option<DaemonPolicy>,
}

impl Authority {
    /// The root operator, who may request every operation and override.
    ///
    /// Rugix Ctrl creates this authority only where root invokes it directly, which
    /// Clippy's `disallowed-methods` lint enforces.
    pub fn root_operator() -> Self {
        Self { daemon: None }
    }

    /// A client of the daemon, limited by `policy`.
    pub fn daemon(policy: DaemonPolicy) -> Self {
        Self {
            daemon: Some(policy),
        }
    }

    /// Authorize an installation as `request` describes it.
    #[expect(
        clippy::disallowed_methods,
        reason = "authorization converts the overrides it permits"
    )]
    pub fn authorize_install(
        &self,
        request: &InstallRequest<'_>,
    ) -> AuthorizationResult<AuthorizedInstall> {
        let has_override = request.bundle_hash.is_some()
            || request.root_cert.is_some()
            || request.skip_verification
            || request.skip_compatibility_check
            || request.allow_downgrade;
        if let Some(policy) = &self.daemon {
            if has_override && !policy.dangerously_insecure {
                bail!(
                    "daemon installation security overrides are disabled; set `dangerously-insecure = true` in /etc/rugix/daemon.toml to enable them"
                );
            }
            // Supplying a configuration sets it, as `apps configuration set` does.
            if request.sets_app_configuration {
                require_app_lifecycle(policy)?;
            }
            if matches!(
                request.reboot,
                Some(InstallReboot::Yes | InstallReboot::Deferred)
            ) {
                require_feature(
                    policy.features.system_reboot,
                    "system-reboot",
                    "explicit system update reboot",
                )?;
            }
        }
        let mut overrides = Overrides::none();
        if let Some(hash) = request.bundle_hash {
            overrides = overrides.trust_header_hash(hash);
        }
        if let Some(root_cert) = request.root_cert {
            overrides = overrides.replace_roots(root_cert.to_vec());
        }
        if request.skip_verification {
            overrides = overrides.skip_verification();
        }
        Ok(AuthorizedInstall {
            overrides,
            admission_override: request
                .skip_compatibility_check
                .then(AdmissionOverride::skip_compatibility_check),
            version_override: request
                .allow_downgrade
                .then(VersionOverride::allow_downgrade),
            reboot: request.reboot,
            sets_app_configuration: request.sets_app_configuration,
        })
    }

    /// Authorize managing apps beyond installing them, skipping the compatibility check
    /// of lifecycle changes if `skip_compatibility_check` is set, and allowing versions
    /// below the minimum if `allow_downgrade` is set.
    #[expect(
        clippy::disallowed_methods,
        reason = "authorization converts the overrides it permits"
    )]
    pub fn authorize_app_lifecycle(
        &self,
        skip_compatibility_check: bool,
        allow_downgrade: bool,
    ) -> AuthorizationResult<AppLifecycle> {
        if let Some(policy) = &self.daemon {
            require_app_lifecycle(policy)?;
            if (skip_compatibility_check || allow_downgrade) && !policy.dangerously_insecure {
                bail!(
                    "daemon compatibility and downgrade overrides are disabled; set `dangerously-insecure = true` in /etc/rugix/daemon.toml to enable them"
                );
            }
        }
        Ok(AppLifecycle {
            admission_override: skip_compatibility_check
                .then(AdmissionOverride::skip_compatibility_check),
            version_override: allow_downgrade.then(VersionOverride::allow_downgrade),
        })
    }

    /// Permit a factory reset.
    pub fn grant_factory_reset(&self) -> AuthorizationResult<FactoryReset> {
        if let Some(policy) = &self.daemon {
            require_feature(
                policy.features.factory_reset,
                "factory-reset",
                "factory reset",
            )?;
        }
        Ok(FactoryReset { _private: () })
    }

    /// Permit committing the active system.
    pub fn grant_system_commit(&self) -> AuthorizationResult<SystemCommit> {
        if let Some(policy) = &self.daemon {
            require_feature(
                policy.features.system_commit,
                "system-commit",
                "system commit",
            )?;
        }
        Ok(SystemCommit { _private: () })
    }

    /// Permit rebooting the system, also into the spare boot group.
    pub fn grant_system_reboot(&self) -> AuthorizationResult<SystemReboot> {
        if let Some(policy) = &self.daemon {
            require_feature(
                policy.features.system_reboot,
                "system-reboot",
                "system reboot",
            )?;
        }
        Ok(SystemReboot { _private: () })
    }
}

fn require_app_lifecycle(policy: &DaemonPolicy) -> AuthorizationResult<()> {
    require_feature(
        policy.features.app_lifecycle,
        "app-lifecycle",
        "application lifecycle management",
    )
}

fn require_feature(enabled: bool, feature: &str, operation: &str) -> AuthorizationResult<()> {
    if !enabled {
        bail!(
            "daemon {operation} operations are disabled; set `features.{feature} = true` in /etc/rugix/daemon.toml to enable them"
        );
    }
    Ok(())
}

/// What an installation requests after the update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallReboot {
    /// Leave the boot selection unchanged.
    No,
    /// Select the installed boot group for the next boot without rebooting.
    Set,
    /// Select the installed boot group and reboot.
    Yes,
    /// Select the installed boot group at the next boot.
    Deferred,
}

/// Security-relevant parts of an installation request.
#[derive(Debug, Clone, Default)]
pub struct InstallRequest<'request> {
    /// Hash of the bundle header to trust instead of its signatures.
    pub bundle_hash: Option<HashDigest>,
    /// Root certificate to trust instead of the configured roots.
    pub root_cert: Option<&'request [u8]>,
    /// Whether to skip the verification of an unencrypted bundle.
    pub skip_verification: bool,
    /// Whether to skip the compatibility check.
    pub skip_compatibility_check: bool,
    /// Whether to allow a version below the minimum.
    pub allow_downgrade: bool,
    /// What the request explicitly asks for after the update, if anything.
    pub reboot: Option<InstallReboot>,
    /// Whether the request sets the configuration of the installed app.
    pub sets_app_configuration: bool,
}

/// Authorized installation with the overrides it may use.
///
/// Created only by [`Authority::authorize_install`].
///
/// ```compile_fail,E0451
/// fn forge() -> rugix_authorization::AuthorizedInstall {
///     rugix_authorization::AuthorizedInstall {
///         overrides: rugix_bundle_core::Overrides::none(),
///         admission_override: None,
///         version_override: None,
///         reboot: None,
///         sets_app_configuration: false,
///     }
/// }
/// ```
#[derive(Debug)]
pub struct AuthorizedInstall {
    overrides: Overrides,
    admission_override: Option<AdmissionOverride>,
    version_override: Option<VersionOverride>,
    reboot: Option<InstallReboot>,
    sets_app_configuration: bool,
}

impl AuthorizedInstall {
    /// Verification overrides of the installation.
    pub fn overrides(&self) -> &Overrides {
        &self.overrides
    }

    /// Override of the compatibility check, if the installation skips it.
    pub fn admission_override(&self) -> Option<&AdmissionOverride> {
        self.admission_override.as_ref()
    }

    /// Override that allows a version below the minimum, if the installation may use
    /// it.
    pub fn version_override(&self) -> Option<&VersionOverride> {
        self.version_override.as_ref()
    }

    /// Check that the installation can do what it requests after an update of `scope`.
    ///
    /// Fails for an incremental update that requests a boot group selection, either
    /// immediately or deferred. Checking before the update is installed leaves the
    /// system unchanged.
    pub fn check_scope(&self, scope: &Scope) -> AuthorizationResult<()> {
        post_install_action(self.reboot, scope).map(|_| ())
    }

    /// What the installation does after it installed `bundle`.
    ///
    /// That is the requested action or, by default, a reboot into the installed boot
    /// group after a full system update and nothing after other updates. An incremental
    /// update changes the running system and never selects a boot group: an explicit
    /// reboot restarts the active boot group, and a requested boot group selection
    /// fails. App bundles never change the boot selection.
    pub fn post_install<'a>(
        &'a self,
        bundle: &'a VerifiedBundle,
    ) -> AuthorizationResult<PostInstall<'a>> {
        let (action, selects_boot_group) = post_install_action(self.reboot, bundle.scope())?;
        Ok(PostInstall {
            action,
            selects_boot_group,
            bundle,
        })
    }

    /// Permission to activate a generation of the app that the installation of `bundle`
    /// installed, if it is an app bundle.
    pub fn app_activation<'a>(&'a self, bundle: &'a VerifiedBundle) -> Option<AppActivation<'a>> {
        match bundle.scope() {
            Scope::App(app) => Some(AppActivation { app }),
            Scope::System | Scope::Incremental => None,
        }
    }

    /// Permission to set the configuration of the app that the installation of `bundle`
    /// installed, if the request sets it and `bundle` is an app bundle.
    pub fn configuration_change<'a>(
        &'a self,
        bundle: &'a VerifiedBundle,
    ) -> Option<ConfigurationChange<'a>> {
        match bundle.scope() {
            Scope::App(app) if self.sets_app_configuration => {
                Some(ConfigurationChange { app: Some(app) })
            }
            _ => None,
        }
    }
}

/// Action after an update of `scope` for the `requested` one, and whether it selects the
/// installed boot group.
fn post_install_action(
    requested: Option<InstallReboot>,
    scope: &Scope,
) -> AuthorizationResult<(InstallReboot, bool)> {
    match scope {
        Scope::App(_) => Ok((InstallReboot::No, false)),
        Scope::System => Ok((requested.unwrap_or(InstallReboot::Yes), true)),
        Scope::Incremental => match requested.unwrap_or(InstallReboot::No) {
            action @ (InstallReboot::No | InstallReboot::Yes) => Ok((action, false)),
            InstallReboot::Set | InstallReboot::Deferred => bail!(
                "incremental updates do not select a boot group; reboot with `yes` or not at all with `no`"
            ),
        },
    }
}

/// What an authorized installation does after installing a bundle.
///
/// Created only by [`AuthorizedInstall::post_install`], so that effects after an
/// installation follow the authorized request.
#[derive(Debug, Clone, Copy)]
pub struct PostInstall<'a> {
    action: InstallReboot,
    selects_boot_group: bool,
    bundle: &'a VerifiedBundle,
}

impl PostInstall<'_> {
    /// Action after the installation.
    ///
    /// Without [`selects_boot_group`](Self::selects_boot_group), `Yes` reboots into the
    /// active boot group.
    pub fn action(&self) -> InstallReboot {
        self.action
    }

    /// Whether the action selects the installed boot group.
    pub fn selects_boot_group(&self) -> bool {
        self.selects_boot_group
    }

    /// The installed bundle.
    pub fn bundle(&self) -> &VerifiedBundle {
        self.bundle
    }
}

/// Permission to activate a generation of the app that an installation installed.
///
/// ```compile_fail,E0451
/// fn forge() -> rugix_authorization::AppActivation<'static> {
///     rugix_authorization::AppActivation { app: "app" }
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct AppActivation<'a> {
    app: &'a str,
}

impl AppActivation<'_> {
    /// Whether the permission covers `app`.
    pub fn permits(&self, app: &str) -> bool {
        self.app == app
    }
}

/// Permission to set an app's configuration.
#[derive(Debug, Clone, Copy)]
pub struct ConfigurationChange<'a> {
    /// App whose configuration may be set, or `None` for any app.
    app: Option<&'a str>,
}

impl ConfigurationChange<'_> {
    /// Whether the permission covers `app`.
    pub fn permits(&self, app: &str) -> bool {
        self.app.is_none_or(|permitted| permitted == app)
    }
}

/// Permission to manage apps, with the compatibility and downgrade overrides the request
/// may use.
///
/// Created only by [`Authority::authorize_app_lifecycle`].
#[derive(Debug)]
pub struct AppLifecycle {
    admission_override: Option<AdmissionOverride>,
    version_override: Option<VersionOverride>,
}

impl AppLifecycle {
    /// Override of the compatibility check, if the request skips it.
    pub fn admission_override(&self) -> Option<&AdmissionOverride> {
        self.admission_override.as_ref()
    }

    /// Override that allows versions below the minimum, if the request may use it.
    pub fn version_override(&self) -> Option<&VersionOverride> {
        self.version_override.as_ref()
    }

    /// Permission to set the configuration of any app.
    pub fn configuration_change(&self) -> ConfigurationChange<'_> {
        ConfigurationChange { app: None }
    }
}

/// Permission to reset the device to its factory state.
///
/// ```compile_fail,E0451
/// fn forge() -> rugix_authorization::FactoryReset {
///     rugix_authorization::FactoryReset { _private: () }
/// }
/// ```
#[derive(Debug)]
pub struct FactoryReset {
    _private: (),
}

/// Permission to commit the active system as the default.
#[derive(Debug)]
pub struct SystemCommit {
    _private: (),
}

/// Permission to reboot the system, also into the spare boot group.
#[derive(Debug)]
pub struct SystemReboot {
    _private: (),
}
