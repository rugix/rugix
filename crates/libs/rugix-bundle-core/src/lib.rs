#![forbid(unsafe_code)]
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
//! [`ParsedBundle`] does not expose decoded bundle content.
//! [`ParsedBundle::authenticate`] verifies the stored header against the configured trust
//! policy and explicit overrides before decrypting it and returning an
//! [`AuthenticBundle`]. Call [`ParsedBundle::inspect`] to read the header through
//! [`InspectedBundle`]. Inspection cannot produce values accepted by installers.
//! The decoder and decompressor are private. Public framing helpers locate segments
//! without decoding their contents.
//!
//! A [`PayloadVerifier`] decrypts and decompresses blocks as needed, then checks each
//! block against its declared hash before returning a [`VerifiedBlock`].
//! [`PayloadVerifier::finish`] checks the decoded payload hash and returns a
//! [`VerifiedPayload`]. For delta updates this verifies the patch. The installer uses
//! [`DeltaOutputVerifier`] to check the reconstructed output against the authenticated
//! header. It calls [`AuthenticBundle::finish`] to check one verified payload per index
//! entry, in order, before preparing a boot group or marking an app generation complete.
//!
//! - [`mod@format`] defines the bundle format, encoder, and stream framing.
//! - [`signatures`] defines signature policies and checks signatures against them.
//! - [`encryption`] defines the encryption scheme, its keys, and key envelopes.
//! - [`compression`] defines the block compression format.
//! - [`schema`] contains the signature settings generated from the Sidex schemas.
//!
//! # Trust Boundary
//!
//! Workspace Clippy lints deny calls to constructors that widen device trust. The
//! production callers document why each exception is allowed:
//!
//! - [`TrustConfig::from_device_configuration`] in Rugix Ctrl's `src/trust.rs`, which
//!   loads the trust configuration from `/etc/rugix/ctrl.toml` and reads the clock for
//!   the time at which signer certificates must be valid. This crate does not read the
//!   clock itself.
//! - [`Overrides::trust_header_hash`], [`Overrides::replace_roots`], and
//!   [`Overrides::skip_verification`] in Rugix Ctrl's
//!   `src/operations/install/overrides.rs`, which converts the verification options of
//!   root or of an admitted daemon request.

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

pub use self::bundle::AuthenticBundle;
pub use self::bundle::Authentication;
pub use self::bundle::InspectedBundle;
pub use self::bundle::OpenedBundle;
pub use self::bundle::ParsedBundle;
pub use self::bundle::Scope;
pub use self::payload::Authentic;
pub use self::payload::DeltaOutputVerifier;
pub use self::payload::Inspected;
pub use self::payload::PayloadVerifier;
pub use self::payload::Trust;
pub use self::payload::VerifiedBlock;
pub use self::payload::VerifiedPayload;
pub use self::trust::Overrides;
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
