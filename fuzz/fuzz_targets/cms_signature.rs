//! Inspects arbitrary bytes as CMS signatures and verifies them against a trusted root.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rugix_pki::CmsVerifier;

/// Verifier trusting a freshly generated root certificate.
static VERIFIER: LazyLock<CmsVerifier> = LazyLock::new(|| {
    let key = rcgen::KeyPair::generate().expect("key generation succeeds");
    let cert = rcgen::CertificateParams::new(["Fuzz Root".to_string()])
        .expect("parameters are valid")
        .self_signed(&key)
        .expect("self-signing succeeds");
    CmsVerifier::new(cert.pem().as_bytes()).expect("generated root is valid")
});

fuzz_target!(|data: &[u8]| {
    let _ = rugix_pki::inspect_cms(data);
    let _ = VERIFIER.verify(data);
});
