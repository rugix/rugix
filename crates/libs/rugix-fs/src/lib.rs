//! Filesystem helpers shared by Rugix's tools.
//!
//! - [`path`] validates relative paths taken from bundles, manifests, and the store, so
//!   that they cannot escape the directory they are resolved against. This holds for a
//!   trusted root whose tree does not change between checking a path and using it.
//! - [`durable`] replaces files atomically and durably.
//! - [`mount`] mounts filesystems and unmounts them again when dropped.

#![warn(missing_docs)]

pub mod durable;
#[cfg(target_os = "linux")]
pub mod mount;
pub mod path;
