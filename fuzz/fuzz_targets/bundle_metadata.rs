//! Parses arbitrary bytes as the stored header, signature segment, and key envelope
//! segment of a bundle, then authenticates the result against an empty trust
//! configuration and checks its signatures against the root in
//! `fixtures/cms-root.pem`.
//!
//! The first four bytes give the lengths of the signature and key envelope segments as
//! big-endian 16-bit integers. The segments follow the header at the end of the input.

#![no_main]

use std::sync::LazyLock;
use std::time::Duration;
use std::time::SystemTime;

use libfuzzer_sys::fuzz_target;
use rugix_authorization::VerificationOverrides;
use rugix_bundle_core::ParsedBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::signatures::SignaturePolicy;
use rugix_bundle_core::signatures::root_verifier;

/// Policy accepting signatures that chain to the fixture root.
static POLICY: LazyLock<[SignaturePolicy; 1]> = LazyLock::new(|| {
    [SignaturePolicy::single_signer(vec![
        root_verifier(include_bytes!("../fixtures/cms-root.pem"), None)
            .expect("the root is valid"),
    ])]
});

fuzz_target!(|data: &[u8]| {
    let [s0, s1, e0, e1, rest @ ..] = data else {
        return;
    };
    let signatures_length = usize::from(u16::from_be_bytes([*s0, *s1]));
    let envelopes_length = usize::from(u16::from_be_bytes([*e0, *e1]));
    let (rest, envelopes) = rest.split_at(rest.len().saturating_sub(envelopes_length));
    let (header, signatures) = rest.split_at(rest.len().saturating_sub(signatures_length));
    let segment = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let Ok(parsed) = ParsedBundle::parse(
        header.to_vec(),
        segment(signatures).as_deref(),
        segment(envelopes).as_deref(),
    ) else {
        return;
    };
    let inspected = ParsedBundle::parse(
        header.to_vec(),
        segment(signatures).as_deref(),
        segment(envelopes).as_deref(),
    )
    .expect("parsing is deterministic")
    .inspect();
    // A fixed time in 2030, within the validity of the fixture certificates.
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000);
    let _ = inspected.check_signatures(&*POLICY, time);
    assert!(
        parsed
            .authenticate(&TrustConfig::empty(), &VerificationOverrides::none(), &[])
            .is_err(),
        "an empty trust configuration authenticated a bundle"
    );
});
