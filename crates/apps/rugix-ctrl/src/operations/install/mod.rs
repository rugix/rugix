//! Bundle installation operation and implementation.

use std::fs;
use std::fs::File;
use std::io;
use std::io::Write;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::PayloadReader;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle::reader::ReaderOptions;
use rugix_bundle::signature::SignatureCheck;
use rugix_bundle::signature::check_signatures;
use rugix_bundle::signature::policy::SignaturePolicy;
use rugix_bundle::signature::policy::load_policies;
use rugix_bundle::signature::policy::root_verifier;
use serde::Deserialize;
use serde::Serialize;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use si_crypto_hashes::Hasher;
use tracing::info;
use tracing::warn;

use super::EventSink;
use super::Operation;
use super::local::ExecutionContext;
use crate::apps::manager::AppManager;
use crate::bundle::decryption::unseal_bundle;
use crate::bundle::source::BundleInput;
use crate::bundle::source::BundleSourceResult;
use crate::bundle::source::InstallSource;
use crate::bundle::source::with_bundle_source;
use crate::error::CtrlResult;
use crate::schema::apps::AppConfiguration;
use crate::schema::apps::AppOrigin;
use crate::schema::config::Config;
use crate::schema::output::ComponentsCheckOutput;
use crate::system::System;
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
        match target {
            InstallTarget::Apps => {
                events.emit(BundleInstallEvent::Started);
                context.with_app_manager(|manager| {
                    install_bundle(
                        context,
                        source,
                        input,
                        options,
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
                // bundle is verified, which then checks the system again.
                SystemTarget::resolve(boot_group.as_deref(), reboot)?;
                install_bundle(
                    context,
                    source,
                    input,
                    options,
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
    pub(crate) insecure_allow_missing_block_index: bool,
    pub(crate) skip_compatibility_check: bool,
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
        default_reboot: SystemRebootMode,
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
    /// Check that the system can take an update and select the target boot group.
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
        kind,
        |bundle_reader| match &target {
            ResolvedInstallTarget::Apps(manager) => {
                apps::install_payloads(config, manager, bundle_reader, &options, events)?;
                Ok(TargetInstallOutput::Apps)
            }
            ResolvedInstallTarget::System {
                boot_group,
                reboot,
                keep_overlay,
            } => {
                // Only a client with a verified bundle can hold the update lock.
                let update_lock = lock_update()?;
                let target = SystemTarget::resolve(boot_group.as_deref(), *reboot)?;
                if let Some(group) = target.boot_group() {
                    info!("installing update to boot group {:?}", group.name());
                }
                let default_reboot = system::install_payloads(
                    &target.system,
                    config,
                    bundle_reader,
                    target.boot_group(),
                    &options,
                    *keep_overlay,
                    events,
                )?;
                Ok(TargetInstallOutput::System {
                    target: Box::new(target),
                    default_reboot,
                    _update_lock: update_lock,
                })
            }
        },
    )?;

    match (target, output) {
        (ResolvedInstallTarget::Apps(_), TargetInstallOutput::Apps) => Ok(()),
        (
            ResolvedInstallTarget::System { reboot, .. },
            TargetInstallOutput::System {
                target,
                default_reboot,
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
            match reboot.unwrap_or(default_reboot) {
                SystemRebootMode::Yes => {
                    let boot_group = require_update_target(boot_group, "reboot")?;
                    info!(
                        "instructing boot flow to try booting into {:?}",
                        boot_group.name()
                    );
                    system
                        .boot_flow()
                        .set_try_next(boot_group)
                        .whatever("unable to set next boot group")?;
                    info!("rebooting");
                    system.reboot()?;
                }
                SystemRebootMode::No => {}
                SystemRebootMode::Set => {
                    let boot_group = require_update_target(boot_group, "boot selection")?;
                    info!(
                        "instructing boot flow to try booting into {:?}",
                        boot_group.name()
                    );
                    system
                        .boot_flow()
                        .set_try_next(boot_group)
                        .whatever("unable to set next boot group")?;
                }
                SystemRebootMode::Deferred => {
                    let target = require_update_target(boot_group, "deferred reboot")?;
                    set_deferred_reboot_target(target.name())?;
                }
            }
            Ok(())
        }
        _ => unreachable!("install target output does not match the prepared target"),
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

#[derive(Debug)]
struct HashWriter<W> {
    writer: W,
    hasher: Hasher,
    size: u64,
}

impl<W> HashWriter<W> {
    fn new(algorithm: HashAlgorithm, writer: W) -> Self {
        Self {
            writer,
            hasher: algorithm.hasher(),
            size: 0,
        }
    }

    /// Return the hash and size of the written bytes.
    fn finalize(self) -> (HashDigest, u64) {
        (self.hasher.finalize(), self.size)
    }
}

impl HashWriter<File> {
    fn finalize_synced(mut self) -> io::Result<(HashDigest, u64)> {
        self.writer.flush()?;
        self.writer.sync_all()?;
        Ok((self.hasher.finalize(), self.size))
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.writer.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.size += written as u64;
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
fn require_streamable(payload: &PayloadReader<'_>) -> CtrlResult<()> {
    if payload
        .reads_back_blocks()
        .whatever("unable to read block metadata of payload")?
    {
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

impl PayloadTarget for BufferedPipeTarget {
    fn write(&mut self, bytes: &[u8]) -> rugix_bundle::BundleResult<()> {
        self.writer.write_all(bytes).whatever("write failed")
    }

    fn finalize(mut self) -> rugix_bundle::BundleResult<()> {
        self.writer.flush().whatever("flush failed")
    }
}

fn with_verified_bundle<T>(
    context: &ExecutionContext<'_>,
    source: InstallSource,
    input: BundleInput,
    options: &BundleInstallOptions,
    kind: BundleKind,
    install: impl FnOnce(BundleReader) -> CtrlResult<T>,
) -> CtrlResult<BundleSourceResult<T>> {
    let deadline = context.verification_deadline();
    with_bundle_source(
        source,
        input,
        deadline,
        context.cancellation(),
        |source, size_hint, reader_options| {
            let bundle_reader =
                start_verified_bundle(context.config(), source, options, kind, reader_options)?
                    .with_size_hint(size_hint);
            deadline.settle_verified()?;
            install(bundle_reader)
        },
    )
}

fn run_compatibility_check(
    options: &BundleInstallOptions,
    kind: BundleKind,
    events: &mut dyn EventSink<BundleInstallEvent>,
    check: impl FnOnce(&mut dyn EventSink<BundleInstallEvent>) -> CtrlResult<()>,
) -> CtrlResult<()> {
    if options.skip_compatibility_check {
        report_compatibility_skip(
            kind.scope(),
            "explicit --skip-compatibility-check option",
            events,
        );
        return Ok(());
    }
    check(events)
}

fn enforce_bundle_component_policy(
    config: &Config,
    components_present: bool,
    bundle_kind: &str,
) -> CtrlResult<()> {
    if !components_present && requires_bundle_components(config) {
        bail!(
            "{bundle_kind} bundle does not declare required component metadata; use --skip-compatibility-check to bypass the configured policy"
        );
    }
    Ok(())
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

fn start_verified_bundle(
    config: &Config,
    source: BundleSource,
    options: &BundleInstallOptions,
    kind: BundleKind,
    reader_options: ReaderOptions,
) -> CtrlResult<BundleReader> {
    check_explicit_root(config, options.root_cert.as_deref())?;
    let mut bundle_reader = match kind {
        BundleKind::App => {
            BundleReader::start_with_options(source, options.bundle_hash, reader_options)
                .whatever("unable to read app bundle")?
        }
        BundleKind::System => {
            BundleReader::start_with_options(source, options.bundle_hash, reader_options)
                .whatever("unable to read bundle")?
        }
    };
    // Skipping verification does not extend to encrypted bundles, which are decrypted
    // only once their header, with the key commitment that selects the content key, is
    // authentic.
    let authenticated = options.bundle_hash.is_some()
        || ((bundle_reader.is_sealed() || !options.insecure_skip_bundle_verification)
            && verify_bundle_signatures(
                &signature_policies(config, options.root_cert.as_deref())?,
                &bundle_reader,
            ));
    if !authenticated && !options.insecure_skip_bundle_verification {
        match kind {
            BundleKind::App => {
                bail!("bundle verification failed, refusing to install app bundle")
            }
            BundleKind::System => {
                bail!("bundle verification failed, refusing to install update")
            }
        }
    }
    if bundle_reader.is_sealed() {
        if !authenticated {
            bail!(
                "encrypted bundles require verified signatures or a bundle hash, refusing to \
                decrypt the bundle"
            );
        }
        unseal_bundle(config, &mut bundle_reader, &options.key_envelopes)?;
    }
    Ok(bundle_reader)
}

/// Fail if an explicit root certificate would replace configured signature policies,
/// which may require several signatures.
fn check_explicit_root(config: &Config, explicit_root: Option<&[u8]>) -> CtrlResult<()> {
    let policies_configured = config
        .signatures
        .as_ref()
        .is_some_and(|signatures| signatures.policies.is_some());
    if explicit_root.is_some() && policies_configured {
        bail!("an explicit root certificate cannot be used with configured signature policies");
    }
    Ok(())
}

/// Policies that bundle signatures must satisfy.
///
/// An explicit root certificate replaces the configured roots, see
/// [`check_explicit_root`].
pub(crate) fn signature_policies(
    config: &Config,
    explicit_root: Option<&[u8]>,
) -> CtrlResult<Vec<SignaturePolicy>> {
    let signatures = config.signatures.as_ref();
    let Some(explicit_root) = explicit_root else {
        return match signatures {
            Some(signatures) => {
                load_policies(signatures).whatever("unable to load signature policies")
            }
            None => Ok(Vec::new()),
        };
    };
    let algorithms = signatures.and_then(|signatures| signatures.algorithms.as_deref());
    let root = root_verifier(explicit_root, algorithms).whatever("invalid root certificate")?;
    Ok(vec![SignaturePolicy::single_signer(vec![root])])
}

/// Check whether the bundle's signatures satisfy one of the policies.
pub(crate) fn verify_bundle_signatures(
    policies: &[SignaturePolicy],
    bundle_reader: &BundleReader,
) -> bool {
    if policies.is_empty() {
        warn!("no signature roots or policies configured");
        return false;
    }
    info!(policy_count = policies.len(), "checking bundle signatures");
    match check_signatures(bundle_reader, policies) {
        SignatureCheck::Verified { policy, signatures } => {
            info!(policy, ?signatures, "bundle signatures satisfy policy");
            true
        }
        SignatureCheck::Rejected { unmatched } => {
            for signer in &unmatched {
                for failure in &signer.failures {
                    info!(
                        policy = signer.policy,
                        signer = signer.signer,
                        signature = failure.signature,
                        error = ?failure.error,
                        "signature does not match signer"
                    );
                }
            }
            warn!("bundle signatures satisfy no signature policy");
            false
        }
        SignatureCheck::Unsigned => {
            warn!("signature policies configured but no signatures found");
            false
        }
    }
}

fn requires_bundle_components(config: &Config) -> bool {
    config
        .compatibility
        .as_ref()
        .and_then(|config| config.require_bundle_components)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::io::Write;

    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;
    use rugix_bundle::reader::ReaderOptions;

    use super::BundleInstallOptions;
    use super::BundleKind;
    use super::HashWriter;
    use super::ProgressCursors;
    use super::check_explicit_root;
    use super::enforce_bundle_component_policy;
    use super::require_update_target;
    use super::requires_bundle_components;
    use super::signature_policies;
    use super::start_verified_bundle;
    use super::verify_bundle_signatures;
    use crate::schema::config::Config;

    #[test]
    fn reboot_modes_without_a_target_return_command_errors() {
        assert!(require_update_target::<usize>(None, "reboot").is_err());
        assert_eq!(require_update_target(Some(1usize), "reboot").unwrap(), 1);
    }

    #[test]
    fn hash_writer_accounts_only_for_bytes_actually_written() {
        struct ShortWriter;

        impl Write for ShortWriter {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                Ok(buffer.len().min(2))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut writer = HashWriter::new(si_crypto_hashes::HashAlgorithm::Sha256, ShortWriter);
        assert_eq!(writer.write(b"four").unwrap(), 2);
        let (_, size) = writer.finalize();
        assert_eq!(size, 2);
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

    #[test]
    fn component_metadata_policy_is_explicit_and_defaults_to_compatible() {
        let default = Config::default();
        assert!(!requires_bundle_components(&default));

        let required: Config =
            toml::from_str("[compatibility]\nrequire-bundle-components = true\n").unwrap();
        assert!(requires_bundle_components(&required));
        assert!(
            toml::to_string(&required)
                .unwrap()
                .contains("require-bundle-components = true")
        );
        assert!(enforce_bundle_component_policy(&default, false, "system").is_ok());
        assert!(enforce_bundle_component_policy(&required, true, "system").is_ok());
        assert!(enforce_bundle_component_policy(&required, false, "system").is_err());
        assert!(enforce_bundle_component_policy(&required, false, "app").is_err());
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
             delivery = { type = \"execute\", handler = [\"true\"] }\n",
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
        let policies = |config: &str, explicit_root: Option<&[u8]>| {
            let config: Config = toml::from_str(config).unwrap();
            signature_policies(&config, explicit_root)
        };
        let verifies_with_root = |config: &str, explicit_root: Option<&[u8]>, bundle: &str| {
            let source =
                BundleSource::from_seekable(std::fs::File::open(path(bundle)).unwrap()).unwrap();
            verify_bundle_signatures(
                &policies(config, explicit_root).unwrap(),
                &BundleReader::start(source, None).unwrap(),
            )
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
                    &hybrid_config,
                    source,
                    options,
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
                &roots_config,
                source,
                options,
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
            check_explicit_root(&config, explicit_root.as_deref()).unwrap();
            let policies = signature_policies(&config, explicit_root.as_deref()).unwrap();
            let results = ["ecdsa.rugixb", "hybrid.rugixb", "unsigned.rugixb"].map(|bundle| {
                let source = BundleSource::from_seekable(
                    std::fs::File::open(fixtures.join(bundle)).unwrap(),
                )
                .unwrap();
                verify_bundle_signatures(&policies, &BundleReader::start(source, None).unwrap())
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
                &config,
                source,
                &BundleInstallOptions {
                    key_envelopes: vec![envelope.clone()],
                    ..options
                },
                BundleKind::System,
                ReaderOptions::default(),
            )
        };
        let start = |options: BundleInstallOptions| start_bundle("bundle.rugixb", options);
        let error = |result: crate::error::CtrlResult<BundleReader>| match result {
            Ok(_) => panic!("unauthenticated encrypted bundle was decrypted"),
            Err(error) => format!("{error:?}"),
        };
        let signed = start_bundle("trusted.rugixb", BundleInstallOptions::default()).unwrap();
        assert!(!signed.is_sealed());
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
            let mut reader = BundleReader::start(open(bundle), None).unwrap();
            let result = crate::bundle::decryption::unseal_signed_bundle(
                &config,
                &mut reader,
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
        assert!(!reader.is_sealed());
    }
}
