//! Trust anchors of a device.
//!
//! [`TrustConfig`] holds the signature policies and decryption keys of a device and the
//! time at which certificates must be valid. It is created only by the code that loads
//! the device's root-owned configuration, which also reads the clock, so that this crate
//! never does.
//! The workspace's `trusted-calls.toml` restricts its constructor, so that the rest of
//! the code cannot widen trust by accident. The overrides that replace or skip parts of
//! the check are `rugix_authorization::VerificationOverrides`, which only an
//! authorization decision creates.

use std::time::SystemTime;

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
    #[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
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
