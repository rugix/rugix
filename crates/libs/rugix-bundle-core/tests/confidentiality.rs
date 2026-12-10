//! Confidentiality: an encrypted bundle is decrypted only after its header, with the
//! commitment that selects the content key, is authentic, and only with a content key
//! that matches the commitment.

mod support;

use rugix_authorization::VerificationOverrides;
use rugix_bundle_core::Authentication;
use rugix_bundle_core::BundleError;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::encryption::ContentKey;
use rugix_bundle_core::encryption::PreSharedKey;
use si_crypto_hashes::HashAlgorithm;
use support::Authority;
use support::envelope;
use support::envelopes_segment;
use support::parse;
use support::plain_header;
use support::sealed_header_raw;
use support::signatures_segment;
use support::skipping;
use support::trust;
use support::trusting;

/// Verifies that a signed encrypted bundle is decrypted with a configured key and an
/// envelope given with the request or embedded in the bundle, and that its decrypted
/// header is the one that was sealed.
#[test]
fn authentic_bundles_are_decrypted_with_configured_keys() {
    let authority = Authority::generate();
    let key = ContentKey::generate().unwrap();
    let psk = PreSharedKey::generate().unwrap();
    let header = sealed_header_raw(&key);
    let signatures = signatures_segment(vec![authority.sign(&header)]);
    let embedded = envelopes_segment(vec![envelope(&key, &psk)]);
    let trust = trust(
        "roots = [\"/root.crt\"]",
        &[("/root.crt", &authority.root_pem)],
        vec![PreSharedKey::from_pem(psk.to_pem().as_bytes()).unwrap()],
    );

    let bundle = parse(&header, Some(&signatures), None)
        .authenticate(
            &trust,
            &VerificationOverrides::none(),
            &[envelope(&key, &psk)],
        )
        .unwrap();
    assert_eq!(bundle.header().manifest, plain_header().manifest);
    assert_eq!(bundle.hash(), HashAlgorithm::Sha256.hash(&header));

    let bundle = parse(&header, Some(&signatures), Some(&embedded))
        .authenticate(&trust, &VerificationOverrides::none(), &[])
        .unwrap();
    assert_eq!(
        bundle.authentication(),
        Authentication::Signatures { policy: 0 }
    );
}

/// Verifies that an encrypted bundle is never decrypted without authentication, also
/// when root skips verification, and that a trusted hash authenticates it.
#[test]
fn encrypted_bundles_require_authentication_before_decryption() {
    let foreign = Authority::generate();
    let key = ContentKey::generate().unwrap();
    let psk = PreSharedKey::generate().unwrap();
    let header = sealed_header_raw(&key);
    let envelopes = [envelope(&key, &psk)];
    let trust = || {
        trust(
            "roots = []",
            &[],
            vec![PreSharedKey::from_pem(psk.to_pem().as_bytes()).unwrap()],
        )
    };
    let foreign_signature = signatures_segment(vec![foreign.sign(&header)]);

    let open = |signatures: Option<&[u8]>, overrides: &VerificationOverrides| {
        parse(&header, signatures, None).authenticate(&trust(), overrides, &envelopes)
    };
    let error = |result: Result<_, _>| match result {
        Ok(_) => panic!("an unauthenticated encrypted bundle was decrypted"),
        Err(error) => format!("{error:?}"),
    };
    assert!(error(open(None, &VerificationOverrides::none())).contains("verification failed"));
    assert!(
        error(open(
            Some(&foreign_signature),
            &VerificationOverrides::none()
        ))
        .contains("verification failed")
    );
    assert!(
        error(open(None, skipping().overrides()))
            .contains("encrypted bundles require verified signatures")
    );

    let bundle = open(
        None,
        trusting(HashAlgorithm::Sha256.hash(&header)).overrides(),
    )
    .unwrap();
    assert_eq!(bundle.authentication(), Authentication::TrustedHash);
}

/// Verifies that a bundle is not decrypted without a configured key for one of its
/// envelopes, nor with an envelope of another content key, and that envelopes beyond
/// the limit are refused.
#[test]
fn decryption_requires_a_matching_envelope_and_key() {
    let key = ContentKey::generate().unwrap();
    let psk = PreSharedKey::generate().unwrap();
    let other_psk = PreSharedKey::generate().unwrap();
    let header = sealed_header_raw(&key);
    let pinned = trusting(HashAlgorithm::Sha256.hash(&header));
    let open = |keys: Vec<PreSharedKey>, envelopes: &[Vec<u8>]| {
        parse(&header, None, None).authenticate(
            &trust("roots = []", &[], keys),
            pinned.overrides(),
            envelopes,
        )
    };
    let copy = |psk: &PreSharedKey| PreSharedKey::from_pem(psk.to_pem().as_bytes()).unwrap();

    assert!(open(vec![copy(&psk)], &[envelope(&key, &psk)]).is_ok());
    assert!(open(vec![copy(&other_psk)], &[envelope(&key, &psk)]).is_err());
    assert!(open(Vec::new(), &[envelope(&key, &psk)]).is_err());
    let other_key = ContentKey::generate().unwrap();
    assert!(open(vec![copy(&psk)], &[envelope(&other_key, &psk)]).is_err());
    assert!(open(vec![copy(&psk)], &vec![envelope(&key, &psk); 17]).is_err());
}

/// Verifies that inspection decrypts only with a content key that matches the
/// commitment, and that a wrong key fails with an integrity error.
#[test]
fn inspection_decrypts_only_with_the_committed_key() {
    let key = ContentKey::generate().unwrap();
    let header = sealed_header_raw(&key);

    let mut inspected = parse(&header, None, None).inspect();
    assert!(inspected.is_sealed());
    assert!(inspected.header().is_err());
    let error = inspected
        .unseal(&ContentKey::generate().unwrap())
        .unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
    inspected.unseal(&key).unwrap();
    assert_eq!(
        inspected.header().unwrap().manifest,
        plain_header().manifest
    );

    let mut empty = parse(&header, None, None).inspect();
    assert!(empty.unseal(&key).is_ok());
    assert!(
        parse(&header, None, None)
            .authenticate(&TrustConfig::empty(), &VerificationOverrides::none(), &[])
            .is_err()
    );
}
