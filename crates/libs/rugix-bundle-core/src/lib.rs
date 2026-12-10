#![forbid(unsafe_code)]
#![cfg_attr(
    dylint_lib = "trusted_calls",
    feature(register_tool),
    register_tool(trusted_calls)
)]
// `define_tags!` recurses once per bundle format tag.
#![recursion_limit = "256"]
#![warn(missing_docs)]

//! Authentication, integrity verification, and decryption of Rugix bundles.
//!
//! This crate is part of Rugix's trusted core. It decides whether anything from a bundle
//! may take effect on a device, so it is kept small and performs no I/O: callers read
//! bundle bytes and hand them in, and the crate returns decoded, authenticated, and
//! decrypted values, or an error.
//!
//! The only way to obtain payloads for installation is [`ParsedBundle::authenticate`],
//! which checks the stored header against a [`TrustConfig`] and explicit overrides
//! before it decrypts anything. An authentic bundle provides payloads only once
//! [`AuthenticBundle::admit`] admits it through `rugix-admission` as an
//! [`AdmittedBundle`]. [`ParsedBundle::inspect`] opens a bundle for tools that
//! show or unpack bundles without trusting them; its [`InspectedBundle`] cannot be used
//! where an [`AuthenticBundle`] is required.
//!
//! Installers read payloads only through the proofs that this crate creates. A
//! [`PayloadVerifier`] accepts the blocks of one payload of a bundle and returns a
//! [`VerifiedBlock`] for each block that matches its hash, which is the only block a
//! payload target accepts. Once every block matches, it returns a [`Finished`] proof: a
//! [`VerifiedPayload`] if the hash of the payload matches, or, for a delta payload, a
//! [`VerifiedPatch`], whose output a [`DeltaOutputVerifier`] checks against the
//! declared hash. Installers record or activate content only with a [`VerifiedBundle`],
//! which needs a proof for every payload of the bundle.
//!
//! - [`format`] defines the bundle format and decodes it.
//! - [`signatures`] defines signature policies and checks signatures against them.
//! - [`encryption`] defines the encryption scheme, its keys, and key envelopes.
//! - [`compression`] decompresses metadata and blocks with bounded output.
//! - [`schema`] contains the signature settings generated from the Sidex schemas.
//!
//! # Trust Boundary
//!
//! Code outside this crate reaches bundle content only through the values it creates.
//! The values that widen what a device trusts come from constructors that the
//! workspace's `trusted-calls.toml` restricts to audited places, which are reviewed
//! together with this crate:
//!
//! - [`TrustConfig::from_device_configuration`] in Rugix Ctrl's `src/trust.rs`, which
//!   loads the trust configuration from `/etc/rugix/ctrl.toml` and reads the clock for
//!   the time at which signer certificates must be valid. This crate does not read the
//!   clock itself.
//!
//! The overrides that replace or skip parts of authentication are
//! `rugix_authorization::VerificationOverrides`. Only `rugix-authorization` can create
//! them, for installations that the requester may override; this crate takes them as
//! arguments.
//!
//! Each audited place is a wrapper in Rugix Ctrl whose body is exactly the call. The
//! `trusted_calls` lint in `lints/trusted-calls` reports every other use as an error,
//! and `trusted-calls.toml` pins the callers of each wrapper by a hash of their code, so
//! that a new call or a changed caller requires a change of the policy file.
//! The lint also checks that this crate and the other core crates do not read the clock.

use byte_calc::NumBytes;
use reportify::Report;

mod bundle;
#[cfg(doctest)]
mod compile_fail;
pub mod compression;
pub mod encryption;
pub mod format;
mod payload;
pub mod schema;
pub mod signatures;
mod trust;

pub use self::bundle::AdmissionOutcome;
pub use self::bundle::AdmittedBundle;
pub use self::bundle::AuthenticBundle;
pub use self::bundle::Authentication;
pub use self::bundle::InspectedBundle;
pub use self::bundle::OpenedBundle;
pub use self::bundle::ParsedBundle;
pub use self::payload::Authentic;
pub use self::payload::DeltaOutputVerifier;
pub use self::payload::Finished;
pub use self::payload::Inspected;
pub use self::payload::PayloadVerifier;
pub use self::payload::Trust;
pub use self::payload::VerifiedBlock;
pub use self::payload::VerifiedBundle;
pub use self::payload::VerifiedPatch;
pub use self::payload::VerifiedPayload;
pub use self::trust::TrustConfig;

/// Kind of failure of a bundle operation.
///
/// Most failures, such as malformed bundles, are of kind [`BundleError::Other`]. Callers
/// that react to specific kinds, for example by fetching a corrupted download again, use
/// [`BundleError::of`] to find the most specific kind of a report, including its causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleError {
    /// Content does not match the hash that the bundle declares for it.
    Integrity,
    /// A size or resource limit was exceeded.
    Limit,
    /// Any other failure.
    Other,
}

impl BundleError {
    /// Most specific kind of the report or of its causes.
    pub fn of(report: &Report<BundleError>) -> BundleError {
        let mut kind = *report.error();
        let mut cause = report.context().cause();
        while kind == BundleError::Other
            && let Some(report) = cause
        {
            if let Some(error) = report.downcast_error::<BundleError>() {
                kind = *error;
            }
            cause = report.context().cause();
        }
        kind
    }

    /// Create a report of this kind with the given message.
    pub fn report(self, message: impl reportify::IntoText) -> Report<BundleError> {
        Report::new(self).message(message)
    }
}

impl reportify::Error for BundleError {
    fn message(&self) -> Option<&dyn std::fmt::Display> {
        None
    }
}

impl reportify::Whatever for BundleError {
    fn new() -> Self {
        BundleError::Other
    }
}

/// Result with [`BundleError`] as error type.
pub type BundleResult<T> = Result<T, Report<BundleError>>;

/// Start sequence of an update bundle.
pub const BUNDLE_MAGIC: &[u8] = &[
    0x6b, 0x50, 0x74, 0x1c, 0x40, // Start bundle.
    0x49, 0xaf, 0x64, 0x33, 0x40, // Start bundle header.
];

/// Largest encoded bundle header.
pub const BUNDLE_HEADER_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(128);

/// Largest encoded payload header, which may contain a block index.
pub const PAYLOAD_HEADER_SIZE_LIMIT: NumBytes = NumBytes::mebibytes(32);

/// Smallest limit for the size of an encoded or decoded payload block.
///
/// Bounds the memory a single block needs before its hash has been checked. See
/// [`block_size_limit`] for the limit of a given chunker.
pub const BLOCK_SIZE_LIMIT: NumBytes = NumBytes::mebibytes(64);

/// Largest encoded or decoded block of a payload divided with `chunker`.
///
/// This is [`BLOCK_SIZE_LIMIT`] unless the chunker produces larger blocks, as Casync
/// chunkers with an average block size above 16 MiB do. Then it is the chunker's largest
/// block plus what compression may add to it, so that every block a valid chunker
/// produces is accepted. The largest limit, for `casync-65535`, is about 257 MiB.
pub fn block_size_limit(chunker: &rugix_chunker::ChunkerAlgorithm) -> NumBytes {
    let largest = chunker.max_block_size();
    BLOCK_SIZE_LIMIT.max(largest + largest / 1024 + NumBytes::kibibytes(64))
}

/// Largest encoded signature section.
///
/// Signature metadata is attacker-controlled and must have a bounded parsing cost.
pub const SIGNATURES_SIZE_LIMIT: NumBytes = NumBytes::kibibytes(256);
