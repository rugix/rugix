//! Filesystem helpers shared by Rugix's tools.
//!
//! - [`path`] validates relative paths taken from bundles, manifests, and the store, so
//!   that they cannot escape the directory they are resolved against.
//! - [`fsutils`] replaces files atomically and durably.
//! - [`mount`] mounts filesystems and unmounts them again when dropped.

pub mod fsutils;
#[cfg(target_os = "linux")]
pub mod mount;
pub mod path;
