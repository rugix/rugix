//! Trust anchors of a device and the overrides that replace or skip them.
//!
//! [`TrustConfig`] holds the signature policies and decryption keys of a device and the
//! time at which certificates must be valid. It is created only by the code that loads
//! the device's root-owned configuration, which also reads the clock, so that this crate
//! never does.
//! [`Overrides`] are explicit root decisions that replace or skip parts of the check.
//! Both constructors are restricted by the workspace's `clippy.toml`, so that the rest of
//! the code cannot widen trust by accident.

use std::time::SystemTime;

use si_crypto_hashes::HashDigest;

use crate::encryption::PreSharedKey;
use crate::signatures::DeviceSignatures;

/// Signature policies and decryption keys of a device.
pub struct TrustConfig {
    pub(crate) signatures: DeviceSignatures,
    pub(crate) keys: Vec<PreSharedKey>,
    /// Time at which signer certificates must be valid, if signatures may be checked.
    pub(crate) verification_time: Option<SystemTime>,
}

impl TrustConfig {
    /// Trust configuration without roots, policies, keys, or verification time.
    ///
    /// It accepts bundles only through a trusted header hash or skipped verification.
    pub fn empty() -> Self {
        Self {
            signatures: DeviceSignatures::none(),
            keys: Vec::new(),
            verification_time: None,
        }
    }

    /// Trust anchors loaded from the device's root-owned configuration, with the
    /// `verification_time` at which signer certificates must be valid.
    ///
    /// Only the configuration loader of Rugix Ctrl and tests may call this.
    pub fn from_device_configuration(
        signatures: DeviceSignatures,
        keys: Vec<PreSharedKey>,
        verification_time: SystemTime,
    ) -> Self {
        Self {
            signatures,
            keys,
            verification_time: Some(verification_time),
        }
    }
}

/// Explicit root decisions that replace or skip parts of bundle authentication.
///
/// [`Overrides::none`] applies the device's trust configuration unchanged. Every other
/// constructor is an explicit, named decision of root, for example a command line option
/// of Rugix Ctrl, and is restricted to the conversion points that make it.
#[derive(Debug, Default)]
pub struct Overrides {
    pub(crate) header_hash: Option<HashDigest>,
    pub(crate) root_cert: Option<Vec<u8>>,
    pub(crate) skip_verification: bool,
}

impl Overrides {
    /// No overrides: authenticate with the device's trust configuration.
    pub fn none() -> Self {
        Self::default()
    }

    /// Accept the bundle whose stored header has this hash instead of checking
    /// signatures (`--bundle-hash`).
    ///
    /// The hash must come from a source that an attacker cannot influence.
    pub fn trust_header_hash(mut self, hash: HashDigest) -> Self {
        self.header_hash = Some(hash);
        self
    }

    /// Replace the configured roots with the PEM-encoded `root_cert` (`--root-cert`).
    ///
    /// The configured CRLs still apply, and no signature counts if one of them cannot
    /// be loaded. Authentication fails if the configuration declares explicit signature
    /// policies.
    pub fn replace_roots(mut self, root_cert: Vec<u8>) -> Self {
        self.root_cert = Some(root_cert);
        self
    }

    /// Skip authentication of unencrypted bundles
    /// (`--insecure-skip-bundle-verification`).
    ///
    /// Encrypted bundles are never decrypted without authentication.
    pub fn skip_verification(mut self) -> Self {
        self.skip_verification = true;
        self
    }
}
