//! Types generated from the Sidex schemas in `schemas/`.
//!
//! They define bundle manifests, Compose image contracts, and the signature settings
//! of Rugix Ctrl. Rugix Ctrl's schemas refer to them as the `rugix_bundle` bundle.

sidex::include_bundle! {
    #[allow(
        clippy::redundant_static_lifetimes,
        clippy::empty_docs,
        clippy::manual_unwrap_or_default,
        clippy::match_single_binding
    )]
    rugix_bundle as generated
}

pub use generated::*;
