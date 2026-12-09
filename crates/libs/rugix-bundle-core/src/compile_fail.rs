//! Code outside this crate cannot create the values that grant trust.
//!
//! Each example below must fail to compile. The first example shows that the same
//! imports compile, so that the failures come from the forgery they attempt.
//!
//! ```
//! use rugix_bundle_core::{AuthenticBundle, Overrides, ParsedBundle, TrustConfig};
//! fn open(parsed: ParsedBundle) -> Option<AuthenticBundle> {
//!     parsed.authenticate(&TrustConfig::empty(), &Overrides::none(), &[]).ok()
//! }
//! ```
//!
//! An authenticated bundle cannot be built from an inspected one:
//!
//! ```compile_fail,E0451
//! use rugix_bundle_core::{AuthenticBundle, Authentication, InspectedBundle};
//! fn forge(inspected: InspectedBundle) -> AuthenticBundle {
//!     AuthenticBundle { opened: inspected.opened, authentication: Authentication::Skipped }
//! }
//! ```
//!
//! An inspected bundle is not accepted where an authenticated one is required:
//!
//! ```compile_fail,E0308
//! use rugix_bundle_core::{AuthenticBundle, InspectedBundle};
//! fn install(_: AuthenticBundle) {}
//! fn forge(inspected: InspectedBundle) {
//!     install(inspected);
//! }
//! ```
//!
//! Trust anchors cannot be built field by field:
//!
//! ```compile_fail,E0451
//! use rugix_bundle_core::TrustConfig;
//! fn forge() -> TrustConfig {
//!     TrustConfig { signatures: todo!(), keys: Vec::new() }
//! }
//! ```
//!
//! Overrides cannot be built field by field, only through their named constructors:
//!
//! ```compile_fail,E0451
//! use rugix_bundle_core::Overrides;
//! fn forge() -> Overrides {
//!     Overrides { header_hash: None, root_cert: None, skip_verification: true }
//! }
//! ```
//!
//! No other type can provide payloads to bundle readers:
//!
//! ```compile_fail,E0277
//! use rugix_bundle_core::OpenedBundle;
//! use rugix_bundle_core::BundleResult;
//! use rugix_bundle_core::format::{BlockEncoding, BundleHeader};
//! struct Forged;
//! impl OpenedBundle for Forged {
//!     fn payload_index_header(&self) -> BundleResult<&BundleHeader> { todo!() }
//!     fn payload_block_encoding(&self, _: usize, _: &[u8]) -> BundleResult<BlockEncoding> {
//!         todo!()
//!     }
//!     fn decrypt_block(&self, _: usize, _: u64, _: Vec<u8>) -> BundleResult<Vec<u8>> {
//!         todo!()
//!     }
//! }
//! ```
