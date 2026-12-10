//! Bundle installation operation and implementation.

use std::fs;
use std::io;
use std::io::Write;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::AppFloor;
use rugix_admission::Installed;
use rugix_admission::Rejected;
use rugix_admission::Scope;
use rugix_admission::VersionRejection;
use rugix_admission::check_versions;
use rugix_authorization::AuthorizedInstall;
use rugix_authorization::InstallReboot;
use rugix_authorization::InstallRequest;
use rugix_authorization::PostInstall;
use rugix_authorization::VerificationOverrides;
use rugix_bundle::reader::AdmittedReader;
use rugix_bundle::reader::AuthenticReader;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::PayloadReader;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle::reader::ReaderOptions;
use rugix_bundle_core::AdmittedBundle;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::Finished;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::VerifiedBlock;
use rugix_bundle_core::VerifiedBundle;
use serde::Deserialize;
use serde::Serialize;
use si_crypto_hashes::HashDigest;
use tracing::info;
use tracing::warn;

use super::EventSink;
use super::Operation;
use super::local::ExecutionContext;
use crate::apps::manager::AppManager;
use crate::bundle::source::BundleInput;
use crate::bundle::source::BundleSourceResult;
use crate::bundle::source::InstallSource;
use crate::bundle::source::with_bundle_source;
use crate::components::ComponentLocation;
use crate::components::InstalledComponents;
use crate::error::CtrlResult;
use crate::schema::apps::AppConfiguration;
use crate::schema::apps::AppOrigin;
use crate::schema::output::ComponentsCheckOutput;
use crate::system::System;
use crate::system::boot_flows::BootSelection;
use crate::system::boot_flows::RebootReason;
use crate::system::boot_groups::BootGroup;
use crate::system::deferred_reboot::set_deferred_reboot_target;
use crate::system::process::lock_update;

/// Install a system or application bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallBundle {
    pub(crate) source: InstallSource,
    pub(crate) target: InstallTarget,
    pub(crate) options: BundleInstallOptions,
}

impl Operation for InstallBundle {
    type Input = BundleInput;
    type Event = BundleInstallEvent;
    type Output = ();

    fn execute(
        self,
        context: &ExecutionContext<'_>,
        input: Self::Input,
        events: &mut dyn EventSink<Self::Event>,
    ) -> CtrlResult<Self::Output> {
        let Self {
            source,
            target,
            options,
        } = self;
        let authorized = context
            .authority()
            .authorize_install(&install_request(&options, &target))
            .whatever("installation not permitted")?;
        match target {
            InstallTarget::Apps => {
                events.emit(BundleInstallEvent::Started);
                context.with_app_manager(|manager| {
                    install_bundle(
                        context,
                        source,
                        input,
                        options,
                        &authorized,
                        ResolvedInstallTarget::Apps(manager),
                        events,
                    )
                })
            }
            InstallTarget::System {
                reboot,
                keep_overlay,
                boot_group,
            } => {
                events.emit(BundleInstallEvent::Started);
                // Fail before reading the bundle. The update lock is taken only once the
                // bundle is verified, which then checks the system again. Whether the
                // update selects a boot group is known only then.
                SystemTarget::resolve(boot_group.as_deref(), None)?;
                install_bundle(
                    context,
                    source,
                    input,
                    options,
                    &authorized,
                    ResolvedInstallTarget::System {
                        boot_group,
                        reboot,
                        keep_overlay,
                    },
                    events,
                )
            }
        }
    }
}

/// Destination and target-specific settings for a bundle installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InstallTarget {
    /// Install application payloads.
    Apps,
    /// Install system payloads.
    System {
        reboot: Option<SystemRebootMode>,
        keep_overlay: bool,
        boot_group: Option<String>,
    },
}

/// Post-installation behavior for a system update.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum SystemRebootMode {
    /// Select the installed system and reboot.
    Yes,
    /// Leave boot selection unchanged.
    No,
    /// Select the installed system without rebooting.
    Set,
    /// Defer boot selection until the next boot.
    Deferred,
}

impl From<SystemRebootMode> for InstallReboot {
    fn from(mode: SystemRebootMode) -> Self {
        match mode {
            SystemRebootMode::Yes => Self::Yes,
            SystemRebootMode::No => Self::No,
            SystemRebootMode::Set => Self::Set,
            SystemRebootMode::Deferred => Self::Deferred,
        }
    }
}

/// An event emitted while installing a bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BundleInstallEvent {
    /// Bundle installation started.
    Started,
    /// Installation progress changed.
    UpdateProgress {
        progress: f64,
        bytes_read: u64,
        bytes_total: u64,
    },
    /// A component compatibility check was skipped.
    CompatibilityCheckSkipped { scope: String, reason: String },
    /// The comparison of a version with its minimum was skipped.
    VersionCheckSkipped { scope: String, reason: String },
    /// A component compatibility check failed.
    CompatibilityCheckFailed {
        /// Component compatibility report.
        report: ComponentsCheckOutput,
    },
}

/// Bundle verification, compatibility, and app installation options.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct BundleInstallOptions {
    pub(crate) bundle_hash: Option<HashDigest>,
    pub(crate) root_cert: Option<Vec<u8>>,
    pub(crate) insecure_skip_bundle_verification: bool,
    pub(crate) skip_compatibility_check: bool,
    /// Allow a version below the minimum.
    #[serde(default)]
    pub(crate) allow_downgrade: bool,
    /// Device-specific configuration for the app installed by the bundle.
    pub(crate) app_configuration: Option<AppConfiguration>,
    /// Origin to record with the generation of the app installed by the bundle.
    #[serde(default)]
    pub(crate) app_origin: Option<AppOrigin>,
    /// Install the app's generation without activating it.
    #[serde(default)]
    pub(crate) skip_app_activation: bool,
    /// Key envelopes that may wrap the content key of an encrypted bundle.
    #[serde(default)]
    pub(crate) key_envelopes: Vec<Vec<u8>>,
}

mod apps;
mod system;

enum ResolvedInstallTarget<'a> {
    Apps(&'a AppManager),
    System {
        boot_group: Option<String>,
        reboot: Option<SystemRebootMode>,
        keep_overlay: bool,
    },
}

enum TargetInstallOutput {
    Apps,
    System {
        target: Box<SystemTarget>,
        bundle: Box<VerifiedBundle>,
        /// The update lock, held until the boot selection is complete.
        _update_lock: nix::fcntl::Flock<fs::File>,
    },
}

/// System that an update is installed to, with its target boot group, if any.
struct SystemTarget {
    system: System,
    boot_group: Option<BootGroup>,
}

impl SystemTarget {
    /// Check that the system can take an update and select the target boot group, which
    /// the explicitly requested `reboot` may require.
    fn resolve(boot_group: Option<&str>, reboot: Option<SystemRebootMode>) -> CtrlResult<Self> {
        let system = System::initialize()?;
        if system.needs_commit()? {
            bail!("system needs to be committed before installing an update");
        }
        let active = system.active_boot_group();
        let boot_group = match boot_group {
            Some(group_name) => {
                let Some(group) = system.boot_group(group_name) else {
                    bail!("unable to find boot group {group_name}");
                };
                Some(group.clone())
            }
            None if system.boot_groups().len() > 2 => None,
            None => system
                .boot_groups()
                .iter()
                .find(|group| Some(*group) != active)
                .cloned(),
        };
        if let Some(group) = &boot_group
            && Some(group) == active
        {
            bail!("selected boot group {} is active", group.name());
        }
        if boot_group.is_none()
            && let Some(mode) = reboot
            && !matches!(mode, SystemRebootMode::No)
        {
            bail!("{mode:?} reboot requires a target boot group, select it with `--boot-group`");
        }
        Ok(Self { system, boot_group })
    }

    fn boot_group(&self) -> Option<&BootGroup> {
        self.boot_group.as_ref()
    }
}

#[derive(Debug, Clone, Copy)]
enum BundleKind {
    App,
    System,
}

impl BundleKind {
    fn scope(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::System => "system",
        }
    }
}

fn install_bundle(
    context: &ExecutionContext<'_>,
    source: InstallSource,
    input: BundleInput,
    options: BundleInstallOptions,
    authorized: &AuthorizedInstall,
    target: ResolvedInstallTarget<'_>,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<()> {
    let config = context.config();
    let kind = match &target {
        ResolvedInstallTarget::Apps(_) => BundleKind::App,
        ResolvedInstallTarget::System { .. } => BundleKind::System,
    };
    let BundleSourceResult {
        output,
        download_stats,
    } = with_verified_bundle(
        context,
        source,
        input,
        &options,
        authorized,
        kind,
        |bundle_reader| match &target {
            ResolvedInstallTarget::Apps(manager) => {
                let policy = context.admission_policy()?;
                apps::install_payloads(
                    &policy,
                    manager,
                    bundle_reader,
                    &options,
                    authorized,
                    events,
                )?;
                Ok(TargetInstallOutput::Apps)
            }
            ResolvedInstallTarget::System {
                boot_group,
                reboot,
                keep_overlay,
            } => {
                // Only a client with a verified bundle can hold the update lock.
                let update_lock = lock_update()?;
                // Incremental updates never select a boot group.
                let is_incremental = bundle_reader
                    .bundle()
                    .scope()
                    .is_ok_and(|scope| scope == Scope::Incremental);
                let target = SystemTarget::resolve(
                    boot_group.as_deref(),
                    reboot.filter(|_| !is_incremental),
                )?;
                if let Some(group) = target.boot_group() {
                    info!("installing update to boot group {:?}", group.name());
                }
                let bundle = system::install_payloads(
                    &target.system,
                    config,
                    &context.admission_policy()?,
                    bundle_reader,
                    target.boot_group(),
                    authorized,
                    *keep_overlay,
                    events,
                )?;
                Ok(TargetInstallOutput::System {
                    target: Box::new(target),
                    bundle: Box::new(bundle),
                    _update_lock: update_lock,
                })
            }
        },
    )?;

    match (target, output) {
        (ResolvedInstallTarget::Apps(_), TargetInstallOutput::Apps) => Ok(()),
        (
            ResolvedInstallTarget::System { .. },
            TargetInstallOutput::System {
                target,
                bundle,
                _update_lock,
            },
        ) => {
            let system = &target.system;
            let boot_group = target.boot_group();
            if let Some(stats) = download_stats {
                info!(
                    "downloaded {:.1}% ({}/{}) of the full bundle",
                    stats.download_ratio() * 100.0,
                    stats.bytes_read,
                    stats.total_bytes(),
                );
            }
            let post_install = authorized
                .post_install(&*bundle)
                .whatever("unable to complete the installation")?;
            match post_install.action() {
                InstallReboot::Yes => {
                    if post_install.selects_boot_group() {
                        let boot_group = require_update_target(boot_group, "reboot")?;
                        try_installed_group(system, boot_group, &post_install)?;
                    }
                    info!("rebooting");
                    system.reboot(
                        RebootReason::installed(&post_install)
                            .whatever("unable to reboot system")?,
                    )?;
                }
                InstallReboot::No => {}
                InstallReboot::Set => {
                    let boot_group = require_update_target(boot_group, "boot selection")?;
                    try_installed_group(system, boot_group, &post_install)?;
                }
                InstallReboot::Deferred => {
                    let target = require_update_target(boot_group, "deferred reboot")?;
                    set_deferred_reboot_target(target.name(), &post_install)?;
                }
            }
            Ok(())
        }
        _ => unreachable!("install target output does not match the prepared target"),
    }
}

/// Schedule a trial boot of the boot group that the update of `post_install` was
/// installed to.
fn try_installed_group(
    system: &System,
    boot_group: &BootGroup,
    post_install: &PostInstall<'_, VerifiedBundle>,
) -> CtrlResult<()> {
    let selection =
        BootSelection::installed(post_install).whatever("unable to select boot group")?;
    info!(
        "instructing boot flow to try booting into {:?}",
        boot_group.name()
    );
    system
        .boot_flow()
        .set_try_next(boot_group, selection)
        .whatever("unable to set next boot group")
}

/// Security-relevant parts of an installation with `options` to `target`.
pub(crate) fn install_request<'options>(
    options: &'options BundleInstallOptions,
    target: &InstallTarget,
) -> InstallRequest<'options> {
    InstallRequest {
        bundle_hash: options.bundle_hash,
        root_cert: options.root_cert.as_deref(),
        skip_verification: options.insecure_skip_bundle_verification,
        skip_compatibility_check: options.skip_compatibility_check,
        allow_downgrade: options.allow_downgrade,
        reboot: match target {
            InstallTarget::System { reboot, .. } => reboot.map(InstallReboot::from),
            InstallTarget::Apps => None,
        },
        sets_app_configuration: options.app_configuration.is_some(),
    }
}

fn require_update_target<T: Copy>(target: Option<T>, operation: &str) -> CtrlResult<T> {
    target.ok_or_else(|| whatever!("{operation} requires a target boot group"))
}

/// Progress thresholds shared by hooks and command-line event output.
#[derive(Debug, Default)]
pub(crate) struct ProgressCursors {
    hook: f64,
    json: f64,
}

impl ProgressCursors {
    fn should_emit_hook(&self, progress: f64) -> bool {
        (progress >= 100.0 && self.hook < 100.0) || progress - self.hook > 0.9
    }

    pub(crate) fn should_emit_json(&self, progress: f64) -> bool {
        (progress >= 100.0 && self.json < 100.0) || progress - self.json > 0.4
    }

    fn mark_hook_emitted(&mut self, progress: f64) {
        self.hook = progress;
    }

    pub(crate) fn mark_json_emitted(&mut self, progress: f64) {
        self.json = progress;
    }
}

/// Writer that passes the bytes its inner writer accepted to `observe`, such as the
/// output of a delta payload to its verifier.
struct ObservedWriter<W, F> {
    writer: W,
    observe: F,
}

impl<W, F: FnMut(&[u8])> ObservedWriter<W, F> {
    fn new(writer: W, observe: F) -> Self {
        Self { writer, observe }
    }

    fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: Write, F: FnMut(&[u8])> Write for ObservedWriter<W, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.writer.write(buf)?;
        (self.observe)(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Fail if the payload needs a target that reads earlier blocks back.
///
/// Handlers and patch decoders act on their input as it arrives and cannot provide
/// earlier blocks again. Checking before starting them keeps them from acting on part of
/// a payload.
fn require_streamable(payload: &PayloadReader<'_, AdmittedBundle>) -> CtrlResult<()> {
    if payload.reads_back_blocks() {
        bail!(
            "payload {} repeats deduplicated blocks, which cannot be streamed into a handler \
            or a delta update",
            payload.idx()
        );
    }
    Ok(())
}

#[derive(Debug)]
struct BufferedPipeTarget {
    writer: std::io::PipeWriter,
}

impl BufferedPipeTarget {
    fn new(writer: std::io::PipeWriter) -> Self {
        Self { writer }
    }
}

impl PayloadTarget<Authentic> for BufferedPipeTarget {
    fn write_block(
        &mut self,
        block: &VerifiedBlock<'_, Authentic>,
    ) -> rugix_bundle::BundleResult<()> {
        self.writer.write_all(block.data()).whatever("write failed")
    }

    fn finalize(mut self, _patch: &Finished<Authentic>) -> rugix_bundle::BundleResult<()> {
        self.writer.flush().whatever("flush failed")
    }
}

fn with_verified_bundle<T>(
    context: &ExecutionContext<'_>,
    source: InstallSource,
    input: BundleInput,
    options: &BundleInstallOptions,
    authorized: &AuthorizedInstall,
    kind: BundleKind,
    install: impl FnOnce(AuthenticReader) -> CtrlResult<T>,
) -> CtrlResult<BundleSourceResult<T>> {
    let deadline = context.verification_deadline();
    with_bundle_source(
        source,
        input,
        deadline,
        context.cancellation(),
        |source, size_hint, reader_options| {
            // The trust anchors, including the device's keys, are dropped once the
            // bundle is authenticated.
            let bundle_reader = start_verified_bundle(
                || context.trust(),
                source,
                authorized.overrides(),
                &options.key_envelopes,
                kind,
                reader_options,
            )?
            .with_size_hint(size_hint);
            deadline.settle_verified()?;
            install(bundle_reader)
        },
    )
}

/// Admit an authentic bundle for installation if its version and product are accepted,
/// for an app bundle also given the app's `floor`, and if the components after it are
/// consistent with the `installed` ones, with the overrides that `authorized` permits.
///
/// The installed components are loaded only if the decision needs them.
fn admit_bundle(
    reader: AuthenticReader,
    policy: &AdmissionPolicy,
    installed: impl FnOnce() -> CtrlResult<Installed<ComponentLocation>>,
    floor: Option<AppFloor<'_>>,
    authorized: &AuthorizedInstall,
    kind: BundleKind,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<AdmittedReader> {
    let skip = authorized.admission_override();
    let version_skip = authorized.version_override();
    let needs_installed = reader
        .bundle()
        .needs_installed(policy, skip)
        .whatever("unable to check component compatibility")?;
    let installed = needs_installed
        .then(installed)
        .transpose()
        .whatever("unable to load installed components")?;
    // The override matters only if the bundle is below its minimum.
    let skips_minimum = version_skip.is_some() && {
        let bundle = reader.bundle();
        let scope = bundle
            .scope()
            .whatever("unable to check the bundle's version")?;
        let versions = bundle
            .versions()
            .whatever("unable to check the bundle's version")?;
        matches!(
            check_versions(
                policy.bundles(),
                floor.as_ref().and_then(AppFloor::floor),
                &scope,
                &versions,
                None
            ),
            Err(VersionRejection::BelowMinimum { .. })
        )
    };
    let admission = reader
        .admit(policy, installed.as_ref(), floor, skip, version_skip)
        .whatever("unable to check component compatibility")?;
    if skips_minimum && admission.is_ok() {
        warn!(scope = kind.scope(), "skipping version check");
        events.emit(BundleInstallEvent::VersionCheckSkipped {
            scope: kind.scope().to_owned(),
            reason: "explicit --insecure-allow-downgrade option".to_owned(),
        });
    }
    match admission {
        Ok((reader, Admitted::Compatible(_))) => Ok(reader),
        Ok((reader, Admitted::Undeclared)) => {
            report_compatibility_skip(
                kind.scope(),
                "bundle component metadata is absent and not required by policy",
                events,
            );
            Ok(reader)
        }
        Ok((reader, Admitted::Skipped)) => {
            report_compatibility_skip(
                kind.scope(),
                "explicit --skip-compatibility-check option",
                events,
            );
            Ok(reader)
        }
        Err(Rejected::Version(rejection)) => bail!("{rejection}"),
        Err(Rejected::Undeclared) => bail!(
            "{} bundle does not declare required component metadata; use --skip-compatibility-check to bypass the configured policy",
            match kind {
                BundleKind::App => "app",
                BundleKind::System => "update",
            }
        ),
        Err(Rejected::Incompatible(candidate)) => require_compatible_components(
            InstalledComponents::from_inventory(candidate).check_output(),
            events,
        )
        .and_then(|()| bail!("component compatibility check failed")),
    }
}

fn report_compatibility_skip(
    scope: &str,
    reason: &str,
    events: &mut dyn EventSink<BundleInstallEvent>,
) {
    warn!(scope, reason, "skipping component compatibility check");
    events.emit(BundleInstallEvent::CompatibilityCheckSkipped {
        scope: scope.to_owned(),
        reason: reason.to_owned(),
    });
}

fn require_compatible_components(
    report: ComponentsCheckOutput,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<()> {
    if report.consistent {
        return Ok(());
    }
    events.emit(BundleInstallEvent::CompatibilityCheckFailed { report });
    bail!("component compatibility check failed")
}

/// Read a bundle and authenticate it with the device's trust anchors and the requested
/// overrides, decrypting it if it is encrypted.
///
/// The trust configuration is loaded with `load_trust` only once the bundle metadata is
/// read, so that signer certificates are checked at the time of authentication.
fn start_verified_bundle(
    load_trust: impl FnOnce() -> CtrlResult<TrustConfig>,
    source: BundleSource,
    overrides: &VerificationOverrides,
    key_envelopes: &[Vec<u8>],
    kind: BundleKind,
    reader_options: ReaderOptions,
) -> CtrlResult<AuthenticReader> {
    let reader = match kind {
        BundleKind::App => BundleReader::start_with_options(source, reader_options)
            .whatever("unable to read app bundle")?,
        BundleKind::System => BundleReader::start_with_options(source, reader_options)
            .whatever("unable to read bundle")?,
    };
    let refusal = match kind {
        BundleKind::App => "refusing to install app bundle",
        BundleKind::System => "refusing to install update",
    };
    reader
        .authenticate(&load_trust()?, overrides, key_envelopes)
        .whatever(refusal)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::io::Write;

    use rugix_bundle::reader::AuthenticReader;
    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;
    use rugix_bundle::reader::ReaderOptions;

    use super::BundleInstallOptions;
    use super::BundleKind;
    use super::ObservedWriter;
    use super::ProgressCursors;
    use super::require_update_target;
    use super::start_verified_bundle;
    use crate::schema::config::Config;
    use crate::trust::trust_for_tests;

    #[test]
    fn reboot_modes_without_a_target_return_command_errors() {
        assert!(require_update_target::<usize>(None, "reboot").is_err());
        assert_eq!(require_update_target(Some(1usize), "reboot").unwrap(), 1);
    }

    #[test]
    fn observed_writers_observe_only_bytes_actually_written() {
        struct ShortWriter;

        impl Write for ShortWriter {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                Ok(buffer.len().min(2))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut observed = Vec::new();
        let mut writer = ObservedWriter::new(ShortWriter, |bytes: &[u8]| {
            observed.extend_from_slice(bytes)
        });
        assert_eq!(writer.write(b"four").unwrap(), 2);
        assert_eq!(observed, b"fo");
    }

    #[test]
    fn hook_and_json_progress_use_independent_cursors() {
        let mut cursors = ProgressCursors::default();
        assert!(cursors.should_emit_hook(1.0));
        assert!(cursors.should_emit_json(1.0));

        cursors.mark_hook_emitted(1.0);
        assert!(!cursors.should_emit_hook(1.4));
        assert!(cursors.should_emit_json(1.4));

        cursors.mark_json_emitted(1.4);
        assert!(cursors.should_emit_hook(2.0));
        assert!(cursors.should_emit_json(2.0));
    }

    #[test]
    fn final_progress_is_always_emitted_once() {
        let mut cursors = ProgressCursors::default();
        cursors.mark_hook_emitted(99.8);
        cursors.mark_json_emitted(99.8);
        assert!(cursors.should_emit_hook(100.0));
        assert!(cursors.should_emit_json(100.0));
        cursors.mark_hook_emitted(100.0);
        cursors.mark_json_emitted(100.0);
        assert!(!cursors.should_emit_hook(100.0));
        assert!(!cursors.should_emit_json(100.0));
    }

    /// With `signatures.algorithms` set to ML-DSA, a bundle signed only with ECDSA is
    /// rejected, while a bundle that also carries an ML-DSA signature is accepted. All
    /// documented algorithm names are accepted. A hybrid policy requires both an ECDSA
    /// and an ML-DSA signature, and an explicit root cannot replace it, even when a
    /// bundle hash or the insecure bypass skips signature verification. A signature that
    /// exceeds the size limit is ignored for system and app bundles.
    #[test]
    fn signature_settings_decide_accepted_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir_all(path("bundle/payloads")).unwrap();
        std::fs::write(path("bundle/payloads/data"), b"payload").unwrap();
        std::fs::write(
            path("bundle/rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"data\"\n\
             delivery = { type = \"execute\", handler = [\"true\"] }\n\
         block-encoding = { chunker = \"fixed-64\" }\n",
        )
        .unwrap();
        rugix_bundle::builder::pack(&path("bundle"), &path("unsigned.rugixb")).unwrap();
        let metadata = rugix_bundle::signature::signed_metadata(&path("unsigned.rugixb")).unwrap();

        let create_pki = |key_algorithm: &str, prefix: &str| {
            for command in [
                format!("genpkey -algorithm {key_algorithm} -out {prefix}-root.key"),
                format!("genpkey -algorithm {key_algorithm} -out {prefix}-signer.key"),
                format!(
                    "req -x509 -new -key {prefix}-root.key -out {prefix}-root.crt -subj /CN=Root \
                     -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign"
                ),
                format!(
                    "req -x509 -key {prefix}-signer.key -CA {prefix}-root.crt \
                     -CAkey {prefix}-root.key -out {prefix}-signer.crt -subj /CN=Signer \
                     -addext basicConstraints=critical,CA:FALSE \
                     -addext keyUsage=digitalSignature"
                ),
            ] {
                let status = std::process::Command::new("openssl")
                    .current_dir(dir.path())
                    .args(command.split_whitespace())
                    .status()
                    .unwrap();
                assert!(status.success(), "openssl {command} failed");
            }
        };
        let read = |name: String| std::fs::read(path(&name)).unwrap();
        let sign = |prefix: &str, bundle: &str, out: &str| {
            let signature = rugix_pki::CmsSigner::new(
                &read(format!("{prefix}-signer.crt")),
                &read(format!("{prefix}-signer.key")),
            )
            .unwrap()
            .sign(&metadata)
            .unwrap();
            rugix_bundle::signature::add_signature(&path(bundle), signature, &path(out)).unwrap();
        };
        create_pki("EC -pkeyopt ec_paramgen_curve:P-256", "ecdsa");
        create_pki("ML-DSA-65", "ml-dsa");
        sign("ecdsa", "unsigned.rugixb", "ecdsa.rugixb");
        sign("ml-dsa", "unsigned.rugixb", "ml-dsa.rugixb");
        sign("ml-dsa", "ecdsa.rugixb", "both.rugixb");

        let ecdsa_root = path("ecdsa-root.crt");
        let ml_dsa_root = path("ml-dsa-root.crt");
        let roots = format!("[signatures]\nroots = [{ecdsa_root:?}, {ml_dsa_root:?}]\n");
        let verifies_with_root = |config: &str, explicit_root: Option<&[u8]>, bundle: &str| {
            let config: Config = toml::from_str(config).unwrap();
            let source =
                BundleSource::from_seekable(std::fs::File::open(path(bundle)).unwrap()).unwrap();
            let options = BundleInstallOptions {
                root_cert: explicit_root.map(<[u8]>::to_vec),
                ..BundleInstallOptions::default()
            };
            start_verified_bundle(
                || Ok(trust_for_tests(&config)),
                source,
                crate::trust::authorized_for_tests(&options).overrides(),
                &options.key_envelopes,
                BundleKind::System,
                ReaderOptions::default(),
            )
            .is_ok()
        };
        let verifies = |config: &str, bundle: &str| verifies_with_root(config, None, bundle);
        let ml_dsa_only = format!("{roots}algorithms = [\"ml-dsa-65\", \"ml-dsa-87\"]\n");
        let all_documented = format!(
            "{roots}algorithms = [\"ecdsa-p256\", \"ecdsa-p384\", \"ecdsa-p521\", \"rsa\", \
             \"ed25519\", \"ml-dsa-44\", \"ml-dsa-65\", \"ml-dsa-87\"]\n"
        );
        assert!(verifies(&roots, "ecdsa.rugixb"));
        assert!(verifies(&all_documented, "ecdsa.rugixb"));
        assert!(!verifies(&ml_dsa_only, "ecdsa.rugixb"));
        assert!(verifies(&ml_dsa_only, "both.rugixb"));
        let ecdsa_root_pem = std::fs::read(&ecdsa_root).unwrap();
        assert!(verifies_with_root(
            "",
            Some(&ecdsa_root_pem),
            "ecdsa.rugixb"
        ));
        assert!(!verifies_with_root(
            &ml_dsa_only,
            Some(&ecdsa_root_pem),
            "ecdsa.rugixb"
        ));

        let hybrid = format!(
            "[[signatures.policies]]\nsigners = [\n  \
             {{ roots = [{ecdsa_root:?}], algorithms = [\"ecdsa-p256\"] }},\n  \
             {{ roots = [{ml_dsa_root:?}], algorithms = [\"ml-dsa-65\"] }},\n]\n"
        );
        assert!(!verifies(&hybrid, "ecdsa.rugixb"));
        assert!(!verifies(&hybrid, "ml-dsa.rugixb"));
        assert!(verifies(&hybrid, "both.rugixb"));
        let hybrid_config: Config = toml::from_str(&hybrid).unwrap();
        let bundle_hash = rugix_bundle::bundle_hash(&path("ecdsa.rugixb")).unwrap();
        let bypasses = [
            BundleInstallOptions {
                insecure_skip_bundle_verification: true,
                ..BundleInstallOptions::default()
            },
            BundleInstallOptions {
                bundle_hash: Some(bundle_hash),
                ..BundleInstallOptions::default()
            },
        ];
        for mut options in bypasses {
            let start = |options: &BundleInstallOptions| {
                let source =
                    BundleSource::from_seekable(std::fs::File::open(path("ecdsa.rugixb")).unwrap())
                        .unwrap();
                start_verified_bundle(
                    || Ok(trust_for_tests(&hybrid_config)),
                    source,
                    crate::trust::authorized_for_tests(options).overrides(),
                    &options.key_envelopes,
                    BundleKind::System,
                    ReaderOptions::default(),
                )
                .map(|_| ())
            };
            assert!(start(&options).is_ok());
            options.root_cert = Some(ecdsa_root_pem.clone());
            assert!(start(&options).is_err());
        }

        // A signature that exceeds the size limit is ignored. The other signatures of
        // the bundle still decide whether system and app updates are accepted.
        let oversized = vec![0; rugix_bundle::signature::MAX_CMS_SIGNATURE_SIZE + 1];
        for (bundle, out) in [
            ("ecdsa.rugixb", "ecdsa-oversized.rugixb"),
            ("unsigned.rugixb", "only-oversized.rugixb"),
        ] {
            rugix_bundle::signature::add_signature(&path(bundle), oversized.clone(), &path(out))
                .unwrap();
        }
        assert!(verifies(&roots, "ecdsa-oversized.rugixb"));
        assert!(!verifies(&roots, "only-oversized.rugixb"));
        let roots_config: Config = toml::from_str(&roots).unwrap();
        let start = |bundle: &str, options: &BundleInstallOptions, kind: BundleKind| {
            let source =
                BundleSource::from_seekable(std::fs::File::open(path(bundle)).unwrap()).unwrap();
            start_verified_bundle(
                || Ok(trust_for_tests(&roots_config)),
                source,
                crate::trust::authorized_for_tests(options).overrides(),
                &options.key_envelopes,
                kind,
                ReaderOptions::default(),
            )
            .map(|_| ())
        };
        for kind in [BundleKind::System, BundleKind::App] {
            let default = BundleInstallOptions::default();
            assert!(start("ecdsa-oversized.rugixb", &default, kind).is_ok());
            assert!(start("only-oversized.rugixb", &default, kind).is_err());
            let bypasses = [
                BundleInstallOptions {
                    insecure_skip_bundle_verification: true,
                    ..BundleInstallOptions::default()
                },
                BundleInstallOptions {
                    bundle_hash: Some(
                        rugix_bundle::bundle_hash(&path("only-oversized.rugixb")).unwrap(),
                    ),
                    ..BundleInstallOptions::default()
                },
            ];
            for options in bypasses {
                assert!(start("only-oversized.rugixb", &options, kind).is_ok());
            }
        }
    }

    /// Bundles signed by Rugix Bundler 1.5.1 and signature settings in the syntax of
    /// Rugix 1.5.1 verify exactly as they did with Rugix Ctrl 1.5.1. The expected
    /// results were recorded with the verification code of Rugix Ctrl before signature
    /// policies existed. An explicit root certificate replaces the configured roots and
    /// keeps the configured algorithms, as before.
    #[test]
    fn rugix_1_5_1_bundles_and_settings_verify_as_before() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/signatures-1.5.1");
        let root = |name: &str| fixtures.join(name);
        let (ecdsa, ml_dsa, other) = (
            root("ecdsa-root.crt"),
            root("ml-dsa-root.crt"),
            root("other-root.crt"),
        );
        let missing = root("missing.crt");
        let ml_dsa_only = "algorithms = [\"ml-dsa-65\", \"ml-dsa-87\"]\n";
        // Each case lists the results for `ecdsa.rugixb`, `hybrid.rugixb`, and
        // `unsigned.rugixb`.
        let cases = [
            (
                format!("[signatures]\nroots = [{ecdsa:?}]\n"),
                None,
                [true, true, false],
            ),
            (
                format!("[signatures]\nroots = [{ml_dsa:?}]\n"),
                None,
                [false, true, false],
            ),
            (
                format!("[signatures]\nroots = [{other:?}]\n"),
                None,
                [false, false, false],
            ),
            (
                format!("[signatures]\nroots = [{ecdsa:?}, {ml_dsa:?}]\n{ml_dsa_only}"),
                None,
                [false, true, false],
            ),
            (
                format!("[signatures]\nroots = [{ecdsa:?}]\nalgorithms = [\"ed25519\"]\n"),
                None,
                [false, false, false],
            ),
            (
                format!("[signatures]\nroots = [{other:?}, {ecdsa:?}]\n"),
                None,
                [true, true, false],
            ),
            (
                "[signatures]\nroots = []\n".to_owned(),
                None,
                [false, false, false],
            ),
            (String::new(), None, [false, false, false]),
            (
                format!("[signatures]\nroots = [{ecdsa:?}]\nalgorithms = [\"ecdsa-p256\"]\n"),
                None,
                [true, true, false],
            ),
            (
                format!("[signatures]\nroots = [{missing:?}, {ecdsa:?}]\n"),
                None,
                [true, true, false],
            ),
            (
                format!("[signatures]\nroots = [{ecdsa:?}, {ml_dsa:?}]\n{ml_dsa_only}"),
                Some(&ecdsa),
                [false, false, false],
            ),
            (String::new(), Some(&ml_dsa), [false, true, false]),
            (
                format!("[signatures]\nroots = [{other:?}]\n"),
                Some(&ecdsa),
                [true, true, false],
            ),
        ];
        for (config_text, explicit_root, expected) in cases {
            let config = crate::config::parse_ctrl_config(&config_text).unwrap();
            let explicit_root = explicit_root.map(|path| std::fs::read(path).unwrap());
            let options = BundleInstallOptions {
                root_cert: explicit_root.clone(),
                ..BundleInstallOptions::default()
            };
            let results = ["ecdsa.rugixb", "hybrid.rugixb", "unsigned.rugixb"].map(|bundle| {
                let source = BundleSource::from_seekable(
                    std::fs::File::open(fixtures.join(bundle)).unwrap(),
                )
                .unwrap();
                start_verified_bundle(
                    || Ok(trust_for_tests(&config)),
                    source,
                    crate::trust::authorized_for_tests(&options).overrides(),
                    &options.key_envelopes,
                    BundleKind::System,
                    ReaderOptions::default(),
                )
                .is_ok()
            });
            assert_eq!(
                results,
                expected,
                "{config_text} with explicit root {:?}",
                explicit_root.is_some()
            );
        }
    }

    /// Rugix Ctrl decrypts an encrypted bundle only once its header is authentic, during
    /// installation and inspection. Without verified signatures or a bundle hash, it
    /// refuses the bundle before it loads any key, also when verification is skipped.
    /// With a trusted signature or the bundle hash, the configured pre-shared key and
    /// the envelope given with the request decrypt it.
    #[test]
    fn encrypted_bundles_are_decrypted_only_once_authenticated() {
        use rugix_bundle::builder::Encryption;
        use rugix_bundle::encryption::Cipher;
        use rugix_bundle::encryption::ContentKey;
        use rugix_bundle::encryption::PreSharedKey;
        use rugix_bundle::format::KeyEnvelope;

        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir_all(path("bundle/payloads")).unwrap();
        std::fs::write(path("bundle/payloads/data"), [7; 8192]).unwrap();
        std::fs::write(
            path("bundle/rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"data\"\n\
             delivery = { type = \"execute\", handler = [\"true\"] }\n\
             block-encoding = { chunker = \"fixed-4\" }\n",
        )
        .unwrap();
        let key = ContentKey::generate().unwrap();
        let encryption = Encryption {
            key: key.clone(),
            cipher: Cipher::Aes256Gcm,
        };
        let bundle_hash = rugix_bundle::builder::pack_with(
            &path("bundle"),
            &path("bundle.rugixb"),
            Some(&encryption),
        )
        .unwrap();
        let metadata = rugix_bundle::signature::signed_metadata(&path("bundle.rugixb")).unwrap();
        for party in ["trusted", "foreign"] {
            for command in [
                format!("genpkey -algorithm ED25519 -out {party}-root.key"),
                format!("genpkey -algorithm ED25519 -out {party}-signer.key"),
                format!(
                    "req -x509 -new -key {party}-root.key -out {party}-root.crt -subj /CN=Root \
                     -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign"
                ),
                format!(
                    "req -x509 -key {party}-signer.key -CA {party}-root.crt \
                     -CAkey {party}-root.key -out {party}-signer.crt -subj /CN=Signer \
                     -addext basicConstraints=critical,CA:FALSE \
                     -addext keyUsage=digitalSignature"
                ),
            ] {
                let status = std::process::Command::new("openssl")
                    .current_dir(dir.path())
                    .args(command.split_whitespace())
                    .status()
                    .unwrap();
                assert!(status.success(), "openssl {command} failed");
            }
            let read = |name: String| std::fs::read(path(&name)).unwrap();
            let signature = rugix_pki::CmsSigner::new(
                &read(format!("{party}-signer.crt")),
                &read(format!("{party}-signer.key")),
            )
            .unwrap()
            .sign(&metadata)
            .unwrap();
            rugix_bundle::signature::add_signature(
                &path("bundle.rugixb"),
                signature,
                &path(&format!("{party}.rugixb")),
            )
            .unwrap();
        }
        let psk = PreSharedKey::generate().unwrap();
        std::fs::write(path("fleet.psk"), psk.to_pem().as_bytes()).unwrap();
        let envelope = KeyEnvelope::new(&key, &[psk]).unwrap().encode();
        let config = crate::config::parse_ctrl_config(&format!(
            "[signatures]\nroots = [{:?}]\n\n\
             [[encryption.keys]]\ntype = \"pre-shared\"\npath = {:?}\n",
            path("trusted-root.crt"),
            path("fleet.psk")
        ))
        .unwrap();
        let open = |bundle: &str| {
            BundleSource::from_seekable(std::fs::File::open(path(bundle)).unwrap()).unwrap()
        };
        let start_bundle = |bundle: &str, options: BundleInstallOptions| {
            let source = open(bundle);
            start_verified_bundle(
                || Ok(trust_for_tests(&config)),
                source,
                crate::trust::authorized_for_tests(&options).overrides(),
                std::slice::from_ref(&envelope),
                BundleKind::System,
                ReaderOptions::default(),
            )
        };
        let start = |options: BundleInstallOptions| start_bundle("bundle.rugixb", options);
        let error = |result: crate::error::CtrlResult<AuthenticReader>| match result {
            Ok(_) => panic!("unauthenticated encrypted bundle was decrypted"),
            Err(error) => format!("{error:?}"),
        };
        let signed = start_bundle("trusted.rugixb", BundleInstallOptions::default()).unwrap();
        assert!(!signed.bundle().header().payload_index.is_empty());
        assert!(
            error(start_bundle(
                "foreign.rugixb",
                BundleInstallOptions::default()
            ))
            .contains("verification failed")
        );
        for (bundle, decrypts) in [
            ("trusted.rugixb", true),
            ("foreign.rugixb", false),
            ("bundle.rugixb", false),
        ] {
            let result = BundleReader::start(open(bundle)).unwrap().authenticate(
                &trust_for_tests(&config),
                &rugix_authorization::VerificationOverrides::none(),
                std::slice::from_ref(&envelope),
            );
            assert_eq!(result.is_ok(), decrypts, "{bundle}");
        }
        assert!(error(start(BundleInstallOptions::default())).contains("verification failed"));
        assert!(
            error(start(BundleInstallOptions {
                insecure_skip_bundle_verification: true,
                ..BundleInstallOptions::default()
            }))
            .contains("encrypted bundles require verified signatures")
        );
        let reader = start(BundleInstallOptions {
            bundle_hash: Some(bundle_hash),
            ..BundleInstallOptions::default()
        })
        .unwrap();
        assert!(!reader.bundle().header().payload_index.is_empty());
    }
}
