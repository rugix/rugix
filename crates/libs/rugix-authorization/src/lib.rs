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
//! performs no I/O and depends on no other crate of Rugix.
//!
//! # Trust Boundary
//!
//! The overrides that widen what a device trusts are defined here: the
//! [`VerificationOverrides`] of bundle authentication, the [`AdmissionOverride`] of the
//! compatibility check, and the [`VersionOverride`] of the version check. Their
//! constructors are private to this crate, so the compiler guarantees that only an
//! authorization decision creates them. `rugix-bundle-core` and `rugix-admission` take
//! them as arguments.
//!
//! The authorities come from constructors that the workspace's `trusted-calls.toml`
//! restricts to audited places, which are reviewed together with this crate:
//!
//! - [`Authority::root_operator`] in Rugix Ctrl's `src/cli/exec.rs`, for root's direct
//!   invocations, and in `src/init/mod.rs`, for the reboots of init at boot.
//! - [`DaemonPolicy::from_daemon_configuration`] in Rugix Ctrl's `src/daemon/config.rs`,
//!   which creates the daemon's authority while it loads `/etc/rugix/daemon.toml`.
//!
//! Each audited place is a wrapper in Rugix Ctrl whose body is exactly the call. The
//! `trusted_calls` lint in `lints/trusted-calls` reports every other use as an error,
//! and `trusted-calls.toml` pins the callers of each wrapper by a hash of their code, so
//! that a new call or a changed caller requires a change of the policy file.

#![forbid(unsafe_code)]
#![cfg_attr(
    dylint_lib = "trusted_calls",
    feature(register_tool),
    register_tool(trusted_calls)
)]

use std::marker::PhantomData;

use reportify::Report;
use reportify::bail;
use si_crypto_hashes::HashDigest;

/// What an update changes, as far as authorization decides on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// A full system update, which installs into a boot group.
    System,
    /// An incremental update of the running system.
    Incremental,
    /// An update of the app with this name.
    App(&'a str),
}

/// A bundle that an installation installed.
///
/// `rugix-bundle-core` implements it for its verified bundles. Effects that follow an
/// installation require a [`PostInstall`] of that bundle type, so that another
/// implementation gains nothing.
pub trait InstalledBundle {
    /// What the bundle updates.
    fn target(&self) -> Target<'_>;
}

/// Explicit decisions of root that replace or skip parts of bundle authentication.
///
/// [`VerificationOverrides::none`] applies the device's trust configuration unchanged.
/// Only [`Authority::authorize_install`] creates other values, for the overrides that the
/// requester may use. Code outside this crate can neither build them field by field nor
/// call their constructors:
///
/// ```compile_fail,E0451
/// use rugix_authorization::VerificationOverrides;
/// fn forge() -> VerificationOverrides {
///     VerificationOverrides { header_hash: None, root_cert: None, skip_verification: true }
/// }
/// ```
///
/// ```compile_fail,E0624
/// use rugix_authorization::VerificationOverrides;
/// fn forge(hash: si_crypto_hashes::HashDigest) -> VerificationOverrides {
///     VerificationOverrides::none().trust_header_hash(hash)
/// }
/// ```
#[derive(Debug, Default)]
pub struct VerificationOverrides {
    header_hash: Option<HashDigest>,
    root_cert: Option<Vec<u8>>,
    skip_verification: bool,
}

impl VerificationOverrides {
    /// No overrides: authenticate with the device's trust configuration.
    pub fn none() -> Self {
        Self::default()
    }

    /// Accept the bundle whose stored header has this hash instead of checking
    /// signatures (`--bundle-hash`).
    pub(crate) fn trust_header_hash(mut self, hash: HashDigest) -> Self {
        self.header_hash = Some(hash);
        self
    }

    /// Replace the configured roots with the PEM-encoded `root_cert` (`--root-cert`).
    pub(crate) fn replace_roots(mut self, root_cert: Vec<u8>) -> Self {
        self.root_cert = Some(root_cert);
        self
    }

    /// Skip authentication of unencrypted bundles
    /// (`--insecure-skip-bundle-verification`).
    pub(crate) fn skip_verification(mut self) -> Self {
        self.skip_verification = true;
        self
    }

    /// Hash of the header to accept instead of checking signatures, if any.
    ///
    /// The hash comes from a source that an attacker cannot influence.
    pub fn header_hash(&self) -> Option<&HashDigest> {
        self.header_hash.as_ref()
    }

    /// PEM-encoded root certificate that replaces the configured roots, if any.
    ///
    /// Authentication fails if the configuration declares explicit signature policies.
    pub fn root_cert(&self) -> Option<&[u8]> {
        self.root_cert.as_deref()
    }

    /// Whether to skip the authentication of unencrypted bundles.
    ///
    /// Encrypted bundles are never decrypted without authentication.
    pub fn skips_verification(&self) -> bool {
        self.skip_verification
    }
}

/// Explicit override that admits an update without checking its compatibility.
///
/// Only an authorization of an installation or of app lifecycle changes creates it:
///
/// ```compile_fail,E0624
/// fn forge() -> rugix_authorization::AdmissionOverride {
///     rugix_authorization::AdmissionOverride::skip_compatibility_check()
/// }
/// ```
#[derive(Debug)]
pub struct AdmissionOverride {
    _private: (),
}

impl AdmissionOverride {
    /// Skip the compatibility check, as `--skip-compatibility-check` requests.
    pub(crate) fn skip_compatibility_check() -> Self {
        Self { _private: () }
    }
}

/// Explicit override that admits a version below the minimum.
///
/// Only an authorization of an installation or of app lifecycle changes creates it. It
/// skips only the comparison with the minimum, never the product check.
///
/// ```compile_fail,E0624
/// fn forge() -> rugix_authorization::VersionOverride {
///     rugix_authorization::VersionOverride::allow_downgrade()
/// }
/// ```
#[derive(Debug)]
pub struct VersionOverride {
    _private: (),
}

impl VersionOverride {
    /// Allow a downgrade, as `--insecure-allow-downgrade` requests.
    pub(crate) fn allow_downgrade() -> Self {
        Self { _private: () }
    }
}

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
    /// `trusted-calls.toml` enforces.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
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
    /// `trusted-calls.toml` enforces.
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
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
        let mut overrides = VerificationOverrides::none();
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
///         overrides: rugix_authorization::VerificationOverrides::none(),
///         admission_override: None,
///         version_override: None,
///         reboot: None,
///         sets_app_configuration: false,
///     }
/// }
/// ```
#[derive(Debug)]
pub struct AuthorizedInstall {
    overrides: VerificationOverrides,
    admission_override: Option<AdmissionOverride>,
    version_override: Option<VersionOverride>,
    reboot: Option<InstallReboot>,
    sets_app_configuration: bool,
}

impl AuthorizedInstall {
    /// Verification overrides of the installation.
    pub fn overrides(&self) -> &VerificationOverrides {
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

    /// Check that the installation can do what it requests after an update of `target`.
    ///
    /// Fails for an incremental update that requests a boot group selection, either
    /// immediately or deferred. Checking before the update is installed leaves the
    /// system unchanged.
    pub fn check_target(&self, target: Target<'_>) -> AuthorizationResult<()> {
        post_install_action(self.reboot, target).map(|_| ())
    }

    /// What the installation does after it installed `bundle`.
    ///
    /// That is the requested action or, by default, a reboot into the installed boot
    /// group after a full system update and nothing after other updates. An incremental
    /// update changes the running system and never selects a boot group: an explicit
    /// reboot restarts the active boot group, and a requested boot group selection
    /// fails. App bundles never change the boot selection.
    pub fn post_install<'a, B: InstalledBundle>(
        &'a self,
        bundle: &'a B,
    ) -> AuthorizationResult<PostInstall<'a, B>> {
        let (action, selects_boot_group) = post_install_action(self.reboot, bundle.target())?;
        Ok(PostInstall {
            action,
            selects_boot_group,
            bundle,
        })
    }

    /// Permission to activate a generation of the app that the installation of `bundle`
    /// installed, if it is an app bundle.
    pub fn app_activation<'a, B: InstalledBundle>(
        &'a self,
        bundle: &'a B,
    ) -> Option<AppActivation<'a, B>> {
        match bundle.target() {
            Target::App(app) => Some(AppActivation {
                app,
                bundle: PhantomData,
            }),
            Target::System | Target::Incremental => None,
        }
    }

    /// Permission to set the configuration of the app that the installation of `bundle`
    /// installed, if the request sets it and `bundle` is an app bundle.
    pub fn configuration_change<'a, B: InstalledBundle>(
        &'a self,
        bundle: &'a B,
    ) -> Option<ConfigurationChange<'a, B>> {
        match bundle.target() {
            Target::App(app) if self.sets_app_configuration => Some(ConfigurationChange {
                app: Some(app),
                bundle: PhantomData,
            }),
            _ => None,
        }
    }
}

/// Action after an update of `target` for the `requested` one, and whether it selects
/// the installed boot group.
fn post_install_action(
    requested: Option<InstallReboot>,
    target: Target<'_>,
) -> AuthorizationResult<(InstallReboot, bool)> {
    match target {
        Target::App(_) => Ok((InstallReboot::No, false)),
        Target::System => Ok((requested.unwrap_or(InstallReboot::Yes), true)),
        Target::Incremental => match requested.unwrap_or(InstallReboot::No) {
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
#[derive(Debug)]
pub struct PostInstall<'a, B> {
    action: InstallReboot,
    selects_boot_group: bool,
    bundle: &'a B,
}

impl<B> Clone for PostInstall<'_, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B> Copy for PostInstall<'_, B> {}

impl<B> PostInstall<'_, B> {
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
    pub fn bundle(&self) -> &B {
        self.bundle
    }
}

/// Permission to activate a generation of the app that an installation of a bundle of
/// type `B` installed.
///
/// Effects require the bundle type that `rugix-bundle-core` verifies, so that permits
/// from other implementations of [`InstalledBundle`] are not accepted.
///
/// ```compile_fail,E0451
/// fn forge() -> rugix_authorization::AppActivation<'static, ()> {
///     rugix_authorization::AppActivation { app: "app", bundle: std::marker::PhantomData }
/// }
/// ```
#[derive(Debug)]
pub struct AppActivation<'a, B> {
    app: &'a str,
    bundle: PhantomData<&'a B>,
}

impl<B> Clone for AppActivation<'_, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B> Copy for AppActivation<'_, B> {}

impl<B> AppActivation<'_, B> {
    /// Whether the permission covers `app`.
    pub fn permits(&self, app: &str) -> bool {
        self.app == app
    }
}

/// Permission to set an app's configuration, from an installation of a bundle of type `B`
/// or from an operator's [`AppLifecycle`].
///
/// Effects require the bundle type that `rugix-bundle-core` verifies, so that permits
/// from other implementations of [`InstalledBundle`] are not accepted.
#[derive(Debug)]
pub struct ConfigurationChange<'a, B> {
    /// App whose configuration may be set, or `None` for any app.
    app: Option<&'a str>,
    bundle: PhantomData<&'a B>,
}

impl<B> Clone for ConfigurationChange<'_, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B> Copy for ConfigurationChange<'_, B> {}

impl<B> ConfigurationChange<'_, B> {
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
    pub fn configuration_change<B>(&self) -> ConfigurationChange<'_, B> {
        ConfigurationChange {
            app: None,
            bundle: PhantomData,
        }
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
