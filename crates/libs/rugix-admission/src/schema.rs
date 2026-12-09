//! Types generated from the Sidex schemas in `schemas/`.

sidex::include_bundle! {
    #[allow(
        clippy::redundant_static_lifetimes,
        clippy::empty_docs,
        clippy::manual_unwrap_or_default,
        clippy::match_single_binding
    )]
    rugix_admission as generated
}

pub use generated::*;
