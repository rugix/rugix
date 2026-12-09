//! Bundles: opening them from their sources, decrypting them, and inspecting them
//! without installing.

pub(crate) mod decryption;
pub(crate) mod inspect;
pub(crate) mod source;

pub(crate) use inspect::inspect;
