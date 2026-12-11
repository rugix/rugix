//! Inspects arbitrary bytes as CMS signatures and verifies them against a trusted root.
//!
//! The seed `signed-by-root.der` carries a valid signature chaining to the root in
//! `fixtures/cms-root.pem`, so mutations of it exercise the whole verification path.

#![no_main]

use std::sync::LazyLock;
use std::time::Duration;
use std::time::SystemTime;

use libfuzzer_sys::fuzz_target;
use rugix_pki::CmsVerifier;

/// Verifier trusting the root of the signed seed.
static VERIFIER: LazyLock<CmsVerifier> = LazyLock::new(|| {
    CmsVerifier::new(include_bytes!("../fixtures/cms-root.pem")).expect("the root is valid")
});

/// Fixed verification time in 2030, within the validity of the seed's certificates.
fn verification_time() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000)
}

fuzz_target!(|data: &[u8]| {
    let _ = rugix_pki::inspect_cms(data);
    let _ = VERIFIER.verify(data, verification_time());
});
