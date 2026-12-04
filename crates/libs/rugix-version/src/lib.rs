#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Rugix version information.
//!
//! The version comes from the `RUGIX_GIT_VERSION` environment variable at build time.
//! Without it, or if it is empty, the version is `unknown`.
//! It lives in its own crate so that a changed version only rebuilds this crate.

/// Rugix Git version string.
pub const RUGIX_GIT_VERSION: &str = match option_env!("RUGIX_GIT_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => "unknown",
};
