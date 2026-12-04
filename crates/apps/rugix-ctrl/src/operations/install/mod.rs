//! Bundle installation operation and implementation.

use std::fs;
use std::fs::File;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::Write;
use std::path::Path;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::format;
use rugix_bundle::format::decode::decode_slice;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle::reader::ReaderOptions;
use rugix_common::pipe::PipeWriter;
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
use crate::config::apps::AppConfiguration;
use crate::config::apps::AppOrigin;
use crate::config::config::Config;
use crate::config::config::SignatureKeyAlgorithm;
use crate::config::output::ComponentsCheckOutput;
use crate::http_source::DownloadStats;
use crate::http_source::HttpFetchConfig;
use crate::http_source::HttpSource;
use crate::http_source::RangeQueryStrategy;
use crate::http_source::RetryConfig;
use crate::system::System;
use crate::system::SystemResult;
use crate::system::boot_groups::BootGroup;
use crate::system::boot_groups::BootGroupIdx;
use crate::utils::lock_update;
use crate::utils::set_deferred_reboot_target;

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
    ) -> SystemResult<Self::Output> {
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
                        context.config(),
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
                let _update_lock = lock_update()?;
                events.emit(BundleInstallEvent::Started);
                let system = System::initialize()?;
                if system.needs_commit()? {
                    bail!("system needs to be committed before installing an update");
                }
                let boot_group = match boot_group.as_deref() {
                    Some(group_name) => {
                        let Some(group) = system.boot_entries().find_by_name(group_name) else {
                            bail!("unable to find boot group {group_name}");
                        };
                        Some(group)
                    }
                    None => {
                        if system.boot_entries().iter().count() > 2 {
                            None
                        } else {
                            system
                                .boot_entries()
                                .iter()
                                .find(|(_, entry)| !entry.active())
                        }
                    }
                };
                if let Some((_, boot_group)) = boot_group {
                    info!("installing update to boot group {:?}", boot_group.name());
                    if boot_group.active() {
                        bail!("selected boot group {} is active", boot_group.name());
                    }
                }
                install_bundle(
                    context.config(),
                    source,
                    input,
                    options,
                    ResolvedInstallTarget::System {
                        system: &system,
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

/// Source of a bundle installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InstallSource {
    /// Read the bundle from the operation input stream.
    Stream,
    /// Fetch the bundle over HTTP.
    Http {
        url: String,
        disable_range_queries: bool,
        retry: RetryConfig,
        #[serde(default)]
        fetch: HttpFetchConfig,
    },
}

/// Bundle data supplied alongside an install operation.
pub enum BundleInput {
    /// The bundle source does not require a data stream.
    None,
    /// A sequential input stream, such as standard input or a socket.
    Stream(Box<dyn Read + Send>),
    /// A seekable input stream, such as a local file.
    Seekable(Box<dyn ReadSeek + Send>),
}

/// A readable and seekable operation input.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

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
}

mod apps;
mod system;

enum ResolvedInstallTarget<'a> {
    Apps(&'a AppManager),
    System {
        system: &'a System,
        boot_group: Option<(BootGroupIdx, &'a BootGroup)>,
        reboot: Option<SystemRebootMode>,
        keep_overlay: bool,
    },
}

enum TargetInstallOutput {
    Apps,
    System(SystemRebootMode),
}

pub(crate) struct BundleSourceResult<T> {
    pub(crate) output: T,
    download_stats: Option<DownloadStats>,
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
    config: &Config,
    source: InstallSource,
    input: BundleInput,
    options: BundleInstallOptions,
    target: ResolvedInstallTarget<'_>,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> SystemResult<()> {
    let kind = match &target {
        ResolvedInstallTarget::Apps(_) => BundleKind::App,
        ResolvedInstallTarget::System { .. } => BundleKind::System,
    };
    let BundleSourceResult {
        output,
        download_stats,
    } = with_verified_bundle(
        config,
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
                system,
                boot_group,
                keep_overlay,
                ..
            } => system::install_payloads(
                system,
                config,
                bundle_reader,
                boot_group.as_ref(),
                &options,
                *keep_overlay,
                events,
            )
            .map(TargetInstallOutput::System),
        },
    )?;

    match (target, output) {
        (ResolvedInstallTarget::Apps(_), TargetInstallOutput::Apps) => Ok(()),
        (
            ResolvedInstallTarget::System {
                system,
                boot_group,
                reboot,
                ..
            },
            TargetInstallOutput::System(default_reboot),
        ) => {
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
                    let (entry_idx, boot_group) = require_update_target(boot_group, "reboot")?;
                    info!(
                        "instructing boot flow to try booting into {:?}",
                        boot_group.name()
                    );
                    system
                        .boot_flow()
                        .set_try_next(system, entry_idx)
                        .whatever("unable to set next boot group")?;
                    info!("rebooting");
                    system.reboot()?;
                }
                SystemRebootMode::No => {}
                SystemRebootMode::Set => {
                    let (entry_idx, boot_group) =
                        require_update_target(boot_group, "boot selection")?;
                    info!(
                        "instructing boot flow to try booting into {:?}",
                        boot_group.name()
                    );
                    system
                        .boot_flow()
                        .set_try_next(system, entry_idx)
                        .whatever("unable to set next boot group")?;
                }
                SystemRebootMode::Deferred => {
                    let (_, target) = require_update_target(boot_group, "deferred reboot")?;
                    set_deferred_reboot_target(target.name())?;
                }
            }
            Ok(())
        }
        _ => unreachable!("install target output does not match the prepared target"),
    }
}

fn require_update_target<T: Copy>(target: Option<T>, operation: &str) -> SystemResult<T> {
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

#[derive(Debug)]
struct BufferedPipeTarget {
    writer: PipeWriter,
}

impl BufferedPipeTarget {
    fn new(writer: PipeWriter) -> Self {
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
    config: &Config,
    source: InstallSource,
    input: BundleInput,
    options: &BundleInstallOptions,
    kind: BundleKind,
    install: impl FnOnce(BundleReader) -> SystemResult<T>,
) -> SystemResult<BundleSourceResult<T>> {
    with_bundle_source(source, input, |source, size_hint, reader_options| {
        let bundle_reader = start_verified_bundle(config, source, options, kind, reader_options)?
            .with_size_hint(size_hint);
        install(bundle_reader)
    })
}

fn run_compatibility_check(
    options: &BundleInstallOptions,
    kind: BundleKind,
    events: &mut dyn EventSink<BundleInstallEvent>,
    check: impl FnOnce(&mut dyn EventSink<BundleInstallEvent>) -> SystemResult<()>,
) -> SystemResult<()> {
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
) -> SystemResult<()> {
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
) -> SystemResult<()> {
    if report.consistent {
        return Ok(());
    }
    events.emit(BundleInstallEvent::CompatibilityCheckFailed { report });
    bail!("component compatibility check failed")
}

/// Open the shared file, stream, or HTTP input for a bundle operation.
pub(crate) fn with_bundle_source<T>(
    source: InstallSource,
    input: BundleInput,
    install: impl FnOnce(BundleSource, Option<NumBytes>, ReaderOptions) -> SystemResult<T>,
) -> SystemResult<BundleSourceResult<T>> {
    match source {
        InstallSource::Stream => {
            let output = match input {
                BundleInput::None => bail!("bundle input stream is required"),
                BundleInput::Stream(input) => install(
                    BundleSource::StreamSource(input),
                    None,
                    ReaderOptions::default(),
                )?,
                BundleInput::Seekable(input) => {
                    let source = BundleSource::from_seekable(input)
                        .whatever("unable to open seekable bundle input")?;
                    install(source, None, ReaderOptions::default())?
                }
            };
            Ok(BundleSourceResult {
                output,
                download_stats: None,
            })
        }
        InstallSource::Http {
            url,
            disable_range_queries,
            retry,
            fetch,
        } => {
            if !matches!(input, BundleInput::None) {
                bail!("HTTP bundle source does not accept an input stream");
            }
            let range_query_strategy = if disable_range_queries {
                RangeQueryStrategy::Disabled
            } else {
                RangeQueryStrategy::Dynamic
            };
            let (input, tracker) = HttpSource::new(&url, range_query_strategy, retry, &fetch)
                .whatever("unable to create HTTP source")?
                .into_parts();
            let output = install(input, tracker.size_hint(), fetch.reader_options())?;
            Ok(BundleSourceResult {
                output,
                download_stats: Some(tracker.get_download_stats()),
            })
        }
    }
}

fn start_verified_bundle(
    config: &Config,
    source: BundleSource,
    options: &BundleInstallOptions,
    kind: BundleKind,
    reader_options: ReaderOptions,
) -> SystemResult<BundleReader> {
    let bundle_reader = match kind {
        BundleKind::App => {
            BundleReader::start_with_options(source, options.bundle_hash.clone(), reader_options)
                .whatever("unable to read app bundle")?
        }
        BundleKind::System => {
            BundleReader::start_with_options(source, options.bundle_hash.clone(), reader_options)
                .whatever("unable to read bundle")?
        }
    };
    let root_certs = configured_signature_roots(config, options.root_cert.as_deref());
    let allowed_key_algorithms = configured_signature_key_algorithms(config);
    let bundle_verified = options.bundle_hash.is_some()
        || verify_bundle_signature(
            &root_certs,
            allowed_key_algorithms.as_deref(),
            &bundle_reader,
        )?;
    if !bundle_verified && !options.insecure_skip_bundle_verification {
        match kind {
            BundleKind::App => {
                bail!("bundle verification failed, refusing to install app bundle")
            }
            BundleKind::System => {
                bail!("bundle verification failed, refusing to install update")
            }
        }
    }
    Ok(bundle_reader)
}

fn configured_signature_roots<'a>(
    config: &'a Config,
    explicit: Option<&'a [u8]>,
) -> Vec<SignatureRoot<'a>> {
    if let Some(explicit) = explicit {
        return vec![SignatureRoot::ExplicitCertificate(explicit)];
    }
    config
        .signatures
        .as_ref()
        .map(|config| {
            config
                .roots
                .iter()
                .map(|root| SignatureRoot::ConfiguredPath(Path::new(root)))
                .collect()
        })
        .unwrap_or_default()
}

/// Key algorithms allowed for bundle signatures, or `None` to allow all supported ones.
fn configured_signature_key_algorithms(config: &Config) -> Option<Vec<rugix_pki::KeyAlgorithm>> {
    let algorithms = config.signatures.as_ref()?.algorithms.as_ref()?;
    Some(
        algorithms
            .iter()
            .map(|algorithm| match algorithm {
                SignatureKeyAlgorithm::EcdsaP256 => rugix_pki::KeyAlgorithm::EcdsaP256,
                SignatureKeyAlgorithm::EcdsaP384 => rugix_pki::KeyAlgorithm::EcdsaP384,
                SignatureKeyAlgorithm::EcdsaP521 => rugix_pki::KeyAlgorithm::EcdsaP521,
                SignatureKeyAlgorithm::Rsa => rugix_pki::KeyAlgorithm::Rsa,
                SignatureKeyAlgorithm::Ed25519 => rugix_pki::KeyAlgorithm::Ed25519,
                SignatureKeyAlgorithm::MlDsa44 => rugix_pki::KeyAlgorithm::MlDsa44,
                SignatureKeyAlgorithm::MlDsa65 => rugix_pki::KeyAlgorithm::MlDsa65,
                SignatureKeyAlgorithm::MlDsa87 => rugix_pki::KeyAlgorithm::MlDsa87,
            })
            .collect(),
    )
}

fn verify_bundle_signature(
    root_certs: &[SignatureRoot<'_>],
    allowed_key_algorithms: Option<&[rugix_pki::KeyAlgorithm]>,
    bundle_reader: &BundleReader,
) -> SystemResult<bool> {
    if root_certs.is_empty() {
        return Ok(false);
    }
    let Some(signatures) = bundle_reader.signatures() else {
        warn!(
            root_count = root_certs.len(),
            "root certificates configured but no signatures found"
        );
        return Ok(false);
    };
    let mut verifiers = Vec::new();
    let mut root_errors = 0usize;
    for (root_index, root_cert) in root_certs.iter().enumerate() {
        let verifier: SystemResult<rugix_pki::CmsVerifier> = match root_cert {
            SignatureRoot::ConfiguredPath(path) => fs::read(path)
                .whatever("unable to read root certificate")
                .and_then(|cert_pem| {
                    rugix_pki::CmsVerifier::new(&cert_pem).whatever("unable to create CMS verifier")
                }),
            SignatureRoot::ExplicitCertificate(cert_pem) => {
                rugix_pki::CmsVerifier::new(cert_pem).whatever("unable to create CMS verifier")
            }
        };
        match verifier {
            Ok(verifier) => verifiers.push(match allowed_key_algorithms {
                Some(allowed) => verifier.with_allowed_key_algorithms(allowed),
                None => verifier,
            }),
            Err(error) => {
                root_errors += 1;
                warn!(root_index, error = ?error, "unable to load signature root");
            }
        }
    }
    info!(
        signature_count = signatures.cms_signatures.len(),
        root_count = verifiers.len(),
        "checking bundle signatures"
    );
    let mut verification_errors = 0usize;
    for (signature_index, signature) in signatures.cms_signatures.iter().enumerate() {
        let result = match rugix_pki::CmsVerifier::verify_with_any_root(&signature.raw, &verifiers)
        {
            Ok(result) => result,
            Err(error) => {
                verification_errors += 1;
                info!(signature_index, error = %error, "signature did not verify");
                continue;
            }
        };
        let signed_metadata = match decode_slice::<format::SignedMetadata>(&result.content) {
            Ok(metadata) => metadata,
            Err(error) => {
                verification_errors += 1;
                info!(signature_index, error = ?error, "signed metadata is invalid");
                continue;
            }
        };
        if signed_metadata.header_hash
            == bundle_reader.header_hash(signed_metadata.header_hash.algorithm())
        {
            info!(signature_index, "found valid signature");
            return Ok(true);
        }
    }
    warn!(
        root_errors,
        verification_errors, "no configured signature root accepted a bundle signature"
    );
    Ok(false)
}

fn requires_bundle_components(config: &Config) -> bool {
    config
        .compatibility
        .as_ref()
        .and_then(|config| config.require_bundle_components)
        .unwrap_or(false)
}

enum SignatureRoot<'a> {
    ConfiguredPath(&'a Path),
    ExplicitCertificate(&'a [u8]),
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::io::Write;

    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;

    use super::HashWriter;
    use super::ProgressCursors;
    use super::configured_signature_key_algorithms;
    use super::configured_signature_roots;
    use super::enforce_bundle_component_policy;
    use super::require_update_target;
    use super::requires_bundle_components;
    use super::verify_bundle_signature;
    use crate::config::config::Config;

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
    /// documented algorithm names are accepted.
    #[test]
    fn configured_algorithms_restrict_accepted_signatures() {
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
        let metadata = rugix_bundle::signed_metadata(&path("unsigned.rugixb")).unwrap();

        let sign = |key_algorithm: &str, prefix: &str, bundle: &str, out: &str| {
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
            let read = |name: String| std::fs::read(path(&name)).unwrap();
            let signature = rugix_pki::CmsSigner::new(
                &read(format!("{prefix}-signer.crt")),
                &read(format!("{prefix}-signer.key")),
            )
            .unwrap()
            .sign(&metadata)
            .unwrap();
            rugix_bundle::add_bundle_signature(&path(bundle), signature, &path(out)).unwrap();
        };
        sign(
            "EC -pkeyopt ec_paramgen_curve:P-256",
            "ecdsa",
            "unsigned.rugixb",
            "ecdsa.rugixb",
        );
        sign("ML-DSA-65", "ml-dsa", "ecdsa.rugixb", "both.rugixb");

        let roots = format!(
            "[signatures]\nroots = [{:?}, {:?}]\n",
            path("ecdsa-root.crt"),
            path("ml-dsa-root.crt"),
        );
        let verifies = |config: &str, bundle: &str| {
            let config: Config = toml::from_str(config).unwrap();
            let source =
                BundleSource::from_seekable(std::fs::File::open(path(bundle)).unwrap()).unwrap();
            verify_bundle_signature(
                &configured_signature_roots(&config, None),
                configured_signature_key_algorithms(&config).as_deref(),
                &BundleReader::start(source, None).unwrap(),
            )
            .unwrap()
        };
        let ml_dsa_only = format!("{roots}algorithms = [\"ml-dsa-65\", \"ml-dsa-87\"]\n");
        let all_documented = format!(
            "{roots}algorithms = [\"ecdsa-p256\", \"ecdsa-p384\", \"ecdsa-p521\", \"rsa\", \
             \"ed25519\", \"ml-dsa-44\", \"ml-dsa-65\", \"ml-dsa-87\"]\n"
        );
        assert!(verifies(&roots, "ecdsa.rugixb"));
        assert!(verifies(&all_documented, "ecdsa.rugixb"));
        assert!(!verifies(&ml_dsa_only, "ecdsa.rugixb"));
        assert!(verifies(&ml_dsa_only, "both.rugixb"));
    }
}
