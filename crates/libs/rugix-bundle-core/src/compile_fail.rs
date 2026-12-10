//! Code outside this crate cannot create the values that grant trust.
//!
//! Each example below must fail to compile. The first example shows that the same
//! imports compile, so that the failures come from the forgery they attempt. Struct
//! literals name every field, so that compilers report the private fields as E0451.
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
//! fn forge(_inspected: InspectedBundle) -> AuthenticBundle {
//!     AuthenticBundle { opened: todo!(), authentication: Authentication::Skipped }
//! }
//! ```
//!
//! An authentic bundle provides no payloads before it is admitted:
//!
//! ```compile_fail,E0599
//! use rugix_bundle_core::{AuthenticBundle, OpenedBundle};
//! fn read(bundle: &AuthenticBundle) {
//!     let _ = bundle.payload(0, &[]);
//! }
//! ```
//!
//! An admitted bundle cannot be built from an authentic one by hand:
//!
//! ```compile_fail,E0451
//! use rugix_admission::Scope;
//! use rugix_bundle_core::{AdmittedBundle, AuthenticBundle};
//! fn forge(bundle: AuthenticBundle) -> AdmittedBundle {
//!     AdmittedBundle { bundle, scope: Scope::System, versions: todo!() }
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
//!     TrustConfig { signatures: todo!(), keys: Vec::new(), verification_time: None }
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
//! A verified block cannot be built from arbitrary bytes:
//!
//! ```compile_fail,E0451
//! use std::marker::PhantomData;
//! use rugix_bundle_core::{Authentic, VerifiedBlock};
//! fn forge(data: &[u8]) -> VerifiedBlock<'_, Authentic> {
//!     VerifiedBlock { trust: PhantomData, index: 0, hash: data, data, compressed: None }
//! }
//! ```
//!
//! A verified payload cannot be built by hand:
//!
//! ```compile_fail,E0451
//! use std::marker::PhantomData;
//! use rugix_bundle_core::{Authentic, VerifiedPayload};
//! fn forge(hash: si_crypto_hashes::HashDigest) -> VerifiedPayload<Authentic> {
//!     VerifiedPayload {
//!         trust: PhantomData,
//!         bundle: todo!(),
//!         index: 0,
//!         hash,
//!         size: byte_calc::NumBytes::ZERO,
//!     }
//! }
//! ```
//!
//! Blocks of an inspected bundle are not accepted where authentic blocks are required:
//!
//! ```compile_fail,E0308
//! use rugix_bundle_core::{Authentic, Inspected, VerifiedBlock};
//! fn install(_: VerifiedBlock<'_, Authentic>) {}
//! fn forge(block: VerifiedBlock<'_, Inspected>) {
//!     install(block);
//! }
//! ```
//!
//! No other trust marker can be defined:
//!
//! ```compile_fail,E0277
//! enum Forged {}
//! impl rugix_bundle_core::Trust for Forged {}
//! ```
//!
//! No other type can provide payloads to bundle readers:
//!
//! ```compile_fail,E0277
//! use rugix_bundle_core::OpenedBundle;
//! use rugix_bundle_core::BundleResult;
//! use rugix_bundle_core::{Authentic, DeltaOutputVerifier, PayloadVerifier};
//! use rugix_bundle_core::format::BundleHeader;
//! struct Forged;
//! impl OpenedBundle for Forged {
//!     type Trust = Authentic;
//!     fn payload_index_header(&self) -> BundleResult<&BundleHeader> { todo!() }
//!     fn payload(&self, _: usize, _: &[u8]) -> BundleResult<PayloadVerifier<Authentic>> {
//!         todo!()
//!     }
//!     fn delta_output(&self, _: usize) -> BundleResult<DeltaOutputVerifier<Authentic>> {
//!         todo!()
//!     }
//! }
//! ```
//!
//! The patch of a delta payload is not accepted where its content is required:
//!
//! ```compile_fail,E0308
//! use rugix_bundle_core::{Authentic, VerifiedPatch, VerifiedPayload};
//! fn record(_: VerifiedPayload<Authentic>) {}
//! fn forge(patch: VerifiedPatch<Authentic>) {
//!     record(patch);
//! }
//! ```
//!
//! A verified patch cannot be made from verified content:
//!
//! ```compile_fail,E0423
//! use rugix_bundle_core::{Authentic, VerifiedPatch, VerifiedPayload};
//! fn forge(payload: VerifiedPayload<Authentic>) -> VerifiedPatch<Authentic> {
//!     VerifiedPatch(payload)
//! }
//! ```
//!
//! A verified bundle cannot be built by hand:
//!
//! ```compile_fail,E0451
//! use rugix_bundle_core::VerifiedBundle;
//! fn forge(hash: si_crypto_hashes::HashDigest) -> VerifiedBundle {
//!     VerifiedBundle { hash, scope: todo!(), versions: todo!() }
//! }
//! ```
