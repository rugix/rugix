//! Loading the device's trust anchors from `/etc/rugix/ctrl.toml`.
//!
//! This is the only place that creates a [`TrustConfig`]. It reads the signature
//! settings, the root certificates they name, and the configured decryption keys of the
//! root-owned device configuration. Changes here change what a device trusts, so this
//! module is part of Rugix's audited critical path.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use reportify::ResultExt;
use rugix_admission::AdmissionPolicy;
use rugix_bundle::encryption::PreSharedKey;
use rugix_bundle::encryption::load_pre_shared_key;
use rugix_bundle::signature::load_device_signatures;
use rugix_bundle_core::TrustConfig;
use tracing::warn;

use crate::config::bundle_policy;
use crate::config::load_ctrl_config;
use crate::error::CtrlResult;
use crate::schema::config::Config;
use crate::schema::config::DecryptionKeyConfig;

/// Snapshot of `/etc/rugix/ctrl.toml`, from which every operation takes both its
/// configuration and its trust anchors, so that it never mixes two versions of the file.
pub(crate) struct DeviceConfiguration {
    config: Config,
}

impl DeviceConfiguration {
    /// Load the device configuration.
    pub(crate) fn load() -> CtrlResult<Self> {
        Ok(Self {
            config: load_ctrl_config()?,
        })
    }

    /// Device configuration of a test.
    #[cfg(test)]
    pub(crate) fn for_tests(config: Config) -> Self {
        Self { config }
    }

    /// The configuration.
    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    /// Admission policy that the configuration declares, including the versions and
    /// products of the bundles that the device accepts.
    pub(crate) fn admission_policy(&self) -> CtrlResult<AdmissionPolicy> {
        Ok(device_admission_policy(
            self.config
                .compatibility
                .as_ref()
                .and_then(|compatibility| compatibility.require_bundle_components)
                .unwrap_or(false),
            bundle_policy(self.config.bundle_policy.as_ref())?,
        ))
    }

    /// Load the trust anchors that the configuration declares.
    ///
    /// The root certificates and keys are read for each call, so that a running daemon
    /// picks up replaced files, as it did before, and keeps keys in memory only while
    /// an operation uses them.
    pub(crate) fn trust(&self) -> CtrlResult<TrustConfig> {
        trust_from_config(&self.config)
    }
}

/// Trust anchors of a configuration loaded in a test.
#[cfg(test)]
pub(crate) fn trust_for_tests(config: &Config) -> TrustConfig {
    trust_from_config(config).expect("test configurations declare valid trust anchors")
}

/// Authenticate a bundle in a test by the hash of the header the test built.
#[cfg(test)]
pub(crate) fn open_pinned_for_tests(
    reader: rugix_bundle::reader::BundleReader,
    hash: si_crypto_hashes::HashDigest,
) -> rugix_bundle::BundleResult<rugix_bundle::reader::AuthenticReader> {
    reader.authenticate(
        &TrustConfig::empty(),
        pinned_for_tests(hash).overrides(),
        &[],
    )
}

/// Installation that root authorized to trust the header with hash `hash`, in a test.
#[cfg(test)]
pub(crate) fn pinned_for_tests(
    hash: si_crypto_hashes::HashDigest,
) -> rugix_authorization::AuthorizedInstall {
    root_operator_for_tests()
        .authorize_install(&rugix_authorization::InstallRequest {
            bundle_hash: Some(hash),
            ..rugix_authorization::InstallRequest::default()
        })
        .unwrap()
}

/// App lifecycle permit of root that skips the compatibility check, in a test.
#[cfg(test)]
pub(crate) fn skipping_lifecycle_for_tests() -> rugix_authorization::AppLifecycle {
    root_operator_for_tests()
        .authorize_app_lifecycle(true, false)
        .unwrap()
}

/// Admit an authenticated bundle in a test without checking its compatibility.
#[cfg(test)]
pub(crate) fn admitted_for_tests(
    reader: rugix_bundle::reader::AuthenticReader,
) -> rugix_bundle::reader::AdmittedReader {
    let floor = match reader.bundle().scope().unwrap() {
        rugix_admission::Scope::App(app) => {
            Some(rugix_admission::AppFloor::loaded(&(), &app, None, None))
        }
        _ => None,
    };
    let (reader, _) = reader
        .admit::<()>(
            &AdmissionPolicy::from_device_configuration(
                false,
                rugix_admission::BundlePolicy::new(),
            ),
            None,
            floor,
            skipping_lifecycle_for_tests().admission_override(),
            None,
        )
        .unwrap()
        .unwrap_or_else(|_| unreachable!("skipped admission never rejects"));
    reader
}

/// Admit `change` of `app` in a test without checking its compatibility.
#[cfg(test)]
pub(crate) fn app_change_for_tests<'guard>(
    activation: &'guard mut crate::apps::manager::ActivationLock,
    app: &str,
    change: rugix_admission::AppChange,
) -> rugix_admission::AppChangeAdmitted<'guard, crate::apps::manager::ActivationLock> {
    let generation = match change {
        rugix_admission::AppChange::Activate(number) => {
            Some(rugix_admission::GenerationComponents::loaded(
                app,
                number,
                (),
                Vec::new(),
                rugix_admission::BundleVersions::parse(None, None, &[], true).unwrap(),
            ))
        }
        rugix_admission::AppChange::Deactivate => None,
    };
    let lifecycle = skipping_lifecycle_for_tests();
    rugix_admission::admit_app_change::<_, ()>(
        rugix_admission::Locked::loaded(
            activation,
            None,
            Some(rugix_admission::AppFloor::loaded(&(), app, None, None)),
        ),
        &AdmissionPolicy::from_device_configuration(false, rugix_admission::BundlePolicy::new()),
        app,
        change,
        generation,
        rugix_admission::AppChangeOverrides {
            compatibility: lifecycle.admission_override(),
            version: None,
        },
    )
    .unwrap()
    .unwrap_or_else(|_| unreachable!("skipped admission never rejects"))
}

/// Authority of root, in a test.
#[cfg(test)]
pub(crate) fn root_operator_for_tests() -> rugix_authorization::Authority {
    rugix_authorization::Authority::root_operator()
}

/// App lifecycle permit of root, in a test.
#[cfg(test)]
pub(crate) fn lifecycle_for_tests() -> rugix_authorization::AppLifecycle {
    root_operator_for_tests()
        .authorize_app_lifecycle(false, false)
        .unwrap()
}

/// Installation that root authorizes with `options`, in a test.
#[cfg(test)]
pub(crate) fn authorized_for_tests(
    options: &crate::operations::install::BundleInstallOptions,
) -> rugix_authorization::AuthorizedInstall {
    root_operator_for_tests()
        .authorize_install(&crate::operations::install::install_request(
            options,
            &crate::operations::install::InstallTarget::Apps,
        ))
        .unwrap()
}

/// Bundle of a test whose single payload was installed and verified.
#[cfg(test)]
pub(crate) fn verified_bundle_for_tests() -> rugix_bundle_core::VerifiedBundle {
    verified_bundle_with_delivery_for_tests("full", r#"{ type = "slot", slot = "system" }"#)
}

/// Incremental bundle of a test whose single payload was installed and verified.
#[cfg(test)]
pub(crate) fn verified_incremental_bundle_for_tests() -> rugix_bundle_core::VerifiedBundle {
    verified_bundle_with_delivery_for_tests("incremental", r#"{ type = "slot", slot = "system" }"#)
}

/// App bundle of a test for `app` whose single payload was installed and verified.
#[cfg(test)]
pub(crate) fn verified_app_bundle_for_tests(app: &str) -> rugix_bundle_core::VerifiedBundle {
    verified_bundle_with_delivery_for_tests(
        "full",
        &format!(r#"{{ type = "app-file", app = "{app}", path = "data" }}"#),
    )
}

/// Bundle of a test whose single payload with `delivery` was installed and verified.
#[cfg(test)]
fn verified_bundle_with_delivery_for_tests(
    update_type: &str,
    delivery: &str,
) -> rugix_bundle_core::VerifiedBundle {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    std::fs::create_dir_all(path("bundle/payloads")).unwrap();
    std::fs::write(path("bundle/payloads/data"), b"data").unwrap();
    std::fs::write(
        path("bundle/rugix-bundle.toml"),
        format!(
            "update-type = \"{update_type}\"\n[[payloads]]\nfilename = \"data\"\n\
             delivery = {delivery}\nblock-encoding = {{ chunker = \"fixed-4\" }}\n"
        ),
    )
    .unwrap();
    let hash = rugix_bundle::builder::pack(&path("bundle"), &path("bundle.rugixb")).unwrap();
    let source = std::fs::File::open(path("bundle.rugixb")).unwrap();
    let mut reader = rugix_bundle::reader::BundleReader::start(
        rugix_bundle::reader::BundleSource::from_seekable(source).unwrap(),
    )
    .and_then(|reader| open_pinned_for_tests(reader, hash))
    .map(admitted_for_tests)
    .unwrap();
    let target = std::fs::File::create(path("target")).unwrap();
    let payload = reader
        .next_payload()
        .unwrap()
        .unwrap()
        .decode_into(target, None, &mut |_| {})
        .unwrap()
        .payload
        .into_payload()
        .unwrap();
    assert!(reader.next_payload().unwrap().is_none());
    reader.bundle().finish(&[payload]).unwrap()
}

fn trust_from_config(config: &Config) -> CtrlResult<TrustConfig> {
    let signatures = load_device_signatures(config.signatures.as_ref())
        .whatever("unable to load signature settings")?;
    // The only clock read of bundle authentication: signer certificates must be valid
    // now.
    Ok(device_trust(
        signatures,
        configured_keys(config),
        std::time::SystemTime::now(),
    ))
}

/// Admission policy that the device configuration declares.
///
/// Pinned in `trusted-calls.toml`: its body is exactly the restricted call.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn device_admission_policy(
    require_bundle_components: bool,
    bundles: rugix_admission::BundlePolicy,
) -> AdmissionPolicy {
    AdmissionPolicy::from_device_configuration(require_bundle_components, bundles)
}

/// Trust anchors that the device configuration declares.
///
/// Pinned in `trusted-calls.toml`: its body is exactly the restricted call.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn device_trust(
    signatures: rugix_bundle_core::signatures::DeviceSignatures,
    keys: Vec<PreSharedKey>,
    verification_time: std::time::SystemTime,
) -> TrustConfig {
    TrustConfig::from_device_configuration(signatures, keys, verification_time)
}

/// Load the configured decryption keys, skipping keys that cannot be loaded.
fn configured_keys(config: &Config) -> Vec<PreSharedKey> {
    let keys = config
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.keys.as_deref())
        .unwrap_or_default();
    keys.iter()
        .filter_map(|key| match key {
            DecryptionKeyConfig::PreShared(key) => {
                let path = Path::new(&key.path);
                warn_if_accessible_by_others(path);
                load_pre_shared_key(path)
                    .inspect_err(|error| {
                        warn!(path = %key.path, ?error, "skipping decryption key that cannot be loaded");
                    })
                    .ok()
            }
        })
        .collect()
}

/// Warn if users other than the owner of a key file can access it.
fn warn_if_accessible_by_others(path: &Path) {
    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.mode() & 0o077 != 0
    {
        warn!(
            ?path,
            "decryption key is accessible by users other than its owner"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;

    use rugix_bundle::builder::Encryption;
    use rugix_bundle::builder::pack_with;
    use rugix_bundle::encryption::Cipher;
    use rugix_bundle::encryption::ContentKey;
    use rugix_bundle::encryption::PreSharedKey;
    use rugix_bundle::encryption::envelope::add_key_envelope;
    use rugix_bundle::format::KeyEnvelope;
    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;

    use super::trust_for_tests;
    use crate::config::parse_ctrl_config;

    /// Verifies that bundles must declare components only if the configuration says so.
    #[test]
    fn admission_policy_requires_components_only_if_configured() {
        let policy = |config: &str| {
            super::DeviceConfiguration::for_tests(parse_ctrl_config(config).unwrap())
                .admission_policy()
                .unwrap()
                .requires_bundle_components()
        };
        assert!(!policy(""));
        assert!(policy(
            "[compatibility]\nrequire-bundle-components = true\n"
        ));
    }

    /// Verifies that a configured pre-shared key decrypts an authentic encrypted bundle
    /// with an envelope from the request or one embedded in the bundle, also next to an
    /// invalid envelope, and that other keys and envelopes for other bundles do not.
    #[test]
    fn configured_keys_decrypt_bundles_with_matching_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        fs::create_dir_all(path("bundle/payloads")).unwrap();
        fs::write(path("bundle/payloads/data"), [7; 8192]).unwrap();
        fs::write(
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
        let hash = pack_with(&path("bundle"), &path("bundle.rugixb"), Some(&encryption)).unwrap();
        let psk = PreSharedKey::generate().unwrap();
        fs::write(path("fleet.psk"), psk.to_pem().as_bytes()).unwrap();
        let envelope = KeyEnvelope::new(&key, std::slice::from_ref(&psk))
            .unwrap()
            .encode();
        add_key_envelope(&path("bundle.rugixb"), &envelope, &path("embedded.rugixb")).unwrap();
        let other = KeyEnvelope::new(&ContentKey::generate().unwrap(), &[psk])
            .unwrap()
            .encode();

        let config = parse_ctrl_config(&format!(
            "[[encryption.keys]]\ntype = \"pre-shared\"\npath = {:?}\n",
            path("fleet.psk")
        ))
        .unwrap();
        let trust = trust_for_tests(&config);
        let decrypts =
            |trust: &rugix_bundle_core::TrustConfig, name: &str, envelopes: &[Vec<u8>]| {
                BundleReader::start(
                    BundleSource::from_seekable(File::open(path(name)).unwrap()).unwrap(),
                )
                .unwrap()
                .authenticate(trust, super::pinned_for_tests(hash).overrides(), envelopes)
                .is_ok()
            };
        for (bundle, envelopes, expected) in [
            ("bundle.rugixb", vec![envelope.clone()], true),
            (
                "bundle.rugixb",
                vec![b"invalid".to_vec(), envelope.clone()],
                true,
            ),
            ("embedded.rugixb", vec![], true),
            ("bundle.rugixb", vec![], false),
            ("bundle.rugixb", vec![other], false),
        ] {
            assert_eq!(decrypts(&trust, bundle, &envelopes), expected, "{bundle}");
        }
        let without_keys = trust_for_tests(&Default::default());
        assert!(!decrypts(&without_keys, "embedded.rugixb", &[envelope]));
    }
}
