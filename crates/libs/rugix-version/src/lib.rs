#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Rugix version information.
//!
//! The version comes from the `RUGIX_GIT_VERSION` environment variable at build time.
//! It lives in its own crate so that a changed version only rebuilds this crate.

/// Rugix Git version string.
pub const RUGIX_GIT_VERSION: &str = match option_env!("RUGIX_GIT_VERSION") {
    Some(version) => version,
    None => "unknown",
};
