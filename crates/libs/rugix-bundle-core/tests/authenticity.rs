//! Authenticity: a bundle is opened for installation only if its stored header satisfies
//! a configured signature policy or has a trusted hash, or root explicitly skips the
//! check of an unencrypted bundle.

mod support;

use std::time::Duration;
use std::time::SystemTime;

use rugix_bundle_core::Authentication;
use rugix_bundle_core::BundleError;
use rugix_bundle_core::Overrides;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::signatures::MAX_CMS_SIGNATURE_SIZE;
use si_crypto_hashes::HashAlgorithm;
use support::Authority;
use support::parse;
use support::plain_header_raw;
use support::replacing_roots;
use support::signatures_segment;
use support::skipping;
use support::trust;
use support::trust_at;
use support::trusting;

/// Verifies that a signature chaining to a configured root authenticates the header it
/// signs, and that unsigned bundles, foreign signatures, signatures of another header,
/// and an empty trust configuration are rejected.
#[test]
fn headers_are_authentic_only_with_a_trusted_signature() {
    let authority = Authority::generate();
    let foreign = Authority::generate();
    let header = plain_header_raw();
    let trust = trust(
        "roots = [\"/root.crt\"]",
        &[("/root.crt", &authority.root_pem)],
        Vec::new(),
    );
    let open = |signatures: Option<Vec<u8>>, trust: &TrustConfig| {
        parse(&header, signatures.as_deref(), None).authenticate(trust, &Overrides::none(), &[])
    };

    let signed = signatures_segment(vec![authority.sign(&header)]);
    let bundle = open(Some(signed.clone()), &trust).unwrap();
    assert_eq!(
        bundle.authentication(),
        Authentication::Signatures { policy: 0 }
    );
    assert_eq!(bundle.hash(), HashAlgorithm::Sha256.hash(&header));

    assert!(open(None, &trust).is_err());
    assert!(
        open(
            Some(signatures_segment(vec![foreign.sign(&header)])),
            &trust
        )
        .is_err()
    );
    let wrong_header = signatures_segment(vec![authority.sign(b"another header")]);
    assert!(open(Some(wrong_header), &trust).is_err());
    assert!(open(Some(signed), &TrustConfig::empty()).is_err());
}

/// Verifies that a policy with two signers requires a signature for each of them and
/// that a later policy can accept a bundle that an earlier one rejects.
#[test]
fn every_signer_of_a_policy_must_sign() {
    let first = Authority::generate();
    let second = Authority::generate();
    let header = plain_header_raw();
    let roots: &[(&str, &[u8])] = &[
        ("/first.crt", &first.root_pem),
        ("/second.crt", &second.root_pem),
    ];
    let both = trust(
        "[[policies]]\nsigners = [{ roots = [\"/first.crt\"] }, { roots = [\"/second.crt\"] }]\n",
        roots,
        Vec::new(),
    );
    let either = trust(
        "[[policies]]\nsigners = [{ roots = [\"/first.crt\"] }, { roots = [\"/second.crt\"] }]\n\
         [[policies]]\nsigners = [{ roots = [\"/first.crt\"] }]\n",
        roots,
        Vec::new(),
    );
    let open = |signatures: Vec<Vec<u8>>, trust: &TrustConfig| {
        let segment = signatures_segment(signatures);
        parse(&header, Some(&segment), None)
            .authenticate(trust, &Overrides::none(), &[])
            .map(|bundle| bundle.authentication())
    };

    assert!(open(vec![first.sign(&header)], &both).is_err());
    assert_eq!(
        open(vec![first.sign(&header), second.sign(&header)], &both).unwrap(),
        Authentication::Signatures { policy: 0 }
    );
    assert_eq!(
        open(vec![first.sign(&header)], &either).unwrap(),
        Authentication::Signatures { policy: 1 }
    );
}

/// Verifies that a configured key algorithm restriction rejects signatures with other
/// key algorithms, also when a replacement root takes the place of the configured roots.
#[test]
fn key_algorithm_restrictions_apply_to_replacement_roots() {
    let authority = Authority::generate();
    let header = plain_header_raw();
    let signatures = signatures_segment(vec![authority.sign(&header)]);
    let ml_dsa_only = trust(
        "roots = [\"/root.crt\"]\nalgorithms = [\"ml-dsa-65\"]\n",
        &[("/root.crt", &authority.root_pem)],
        Vec::new(),
    );
    let open = |overrides: &Overrides| {
        parse(&header, Some(&signatures), None).authenticate(&ml_dsa_only, overrides, &[])
    };
    assert!(open(&Overrides::none()).is_err());
    assert!(open(&replacing_roots(&authority.root_pem)).is_err());

    let unrestricted = trust("roots = []", &[], Vec::new());
    let bundle = parse(&header, Some(&signatures), None)
        .authenticate(&unrestricted, &replacing_roots(&authority.root_pem), &[])
        .unwrap();
    assert_eq!(bundle.authentication(), Authentication::ReplacementRoot);
}

/// Verifies that configured CRLs reject the signatures of revoked signers, with roots,
/// with policies, and with a replacement root, that a CRL of another CA with the same
/// name does not, and that a CRL that cannot be loaded or that its configured issuer
/// did not sign rejects every signature while a trusted hash still authenticates the
/// header.
#[test]
fn crls_reject_signatures_of_revoked_signers() {
    let authority = Authority::generate();
    let other = Authority::generate();
    let header = plain_header_raw();
    let signatures = signatures_segment(vec![authority.sign(&header)]);
    let with_issued_crl = |settings: &str, crl: &[u8], issuer: &str| {
        trust(
            &format!("{settings}[[revocation]]\ncrl = \"/root.crl\"\nissuer = \"{issuer}\"\n"),
            &[
                ("/root.crt", &authority.root_pem),
                ("/other.crt", &other.root_pem),
                ("/root.crl", crl),
            ],
            Vec::new(),
        )
    };
    let with_crl = |settings: &str, crl: &[u8]| with_issued_crl(settings, crl, "/root.crt");
    let roots = "roots = [\"/root.crt\"]\n";
    let policies = "[[policies]]\nsigners = [{ roots = [\"/root.crt\"] }]\n";
    let no_roots = "roots = []\n";
    let authenticates = |trust: &TrustConfig, overrides: &Overrides| {
        parse(&header, Some(&signatures), None)
            .authenticate(trust, overrides, &[])
            .is_ok()
    };

    for (crl, accepted) in [
        (authority.crl(false), true),
        (authority.crl(true), false),
        (b"invalid".to_vec(), false),
    ] {
        for settings in [roots, policies] {
            assert_eq!(
                authenticates(&with_crl(settings, &crl), &Overrides::none()),
                accepted,
                "{settings}"
            );
        }
        assert_eq!(
            authenticates(
                &with_crl(no_roots, &crl),
                &replacing_roots(&authority.root_pem)
            ),
            accepted
        );
    }
    assert!(authenticates(
        &with_crl(roots, b"invalid"),
        &trusting(HashAlgorithm::Sha256.hash(&header))
    ));

    let other_crl = other.crl(true);
    assert!(!authenticates(
        &with_crl(roots, &other_crl),
        &Overrides::none()
    ));
    assert!(authenticates(
        &with_issued_crl(roots, &other_crl, "/other.crt"),
        &Overrides::none()
    ));
}

/// Verifies that a replacement root cannot override explicit signature policies, even
/// together with a trusted hash or a skipped check.
#[test]
fn replacement_roots_cannot_override_explicit_policies() {
    let authority = Authority::generate();
    let header = plain_header_raw();
    let signatures = signatures_segment(vec![authority.sign(&header)]);
    let policies = trust(
        "[[policies]]\nsigners = [{ roots = [\"/root.crt\"] }]\n",
        &[("/root.crt", &authority.root_pem)],
        Vec::new(),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "the test combines root decisions"
    )]
    let combined = [
        Overrides::none().replace_roots(authority.root_pem.clone()),
        Overrides::none()
            .replace_roots(authority.root_pem.clone())
            .trust_header_hash(HashAlgorithm::Sha256.hash(&header)),
        Overrides::none()
            .replace_roots(authority.root_pem.clone())
            .skip_verification(),
    ];
    for overrides in combined {
        let result =
            parse(&header, Some(&signatures), None).authenticate(&policies, &overrides, &[]);
        assert!(result.is_err());
    }
}

/// Verifies that a trusted header hash replaces the signature check and that a header
/// with another hash fails with an integrity error.
#[test]
fn trusted_hashes_replace_signatures() {
    let header = plain_header_raw();
    let bundle = parse(&header, None, None)
        .authenticate(
            &TrustConfig::empty(),
            &trusting(HashAlgorithm::Sha256.hash(&header)),
            &[],
        )
        .unwrap();
    assert_eq!(bundle.authentication(), Authentication::TrustedHash);

    let Err(error) = parse(&header, None, None).authenticate(
        &TrustConfig::empty(),
        &trusting(HashAlgorithm::Sha256.hash(b"other")),
        &[],
    ) else {
        panic!("a header with another hash was accepted");
    };
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
}

/// Verifies that root can skip the check of an unencrypted bundle explicitly.
#[test]
fn skipping_authentication_is_explicit() {
    let header = plain_header_raw();
    let bundle = parse(&header, None, None)
        .authenticate(&TrustConfig::empty(), &skipping(), &[])
        .unwrap();
    assert_eq!(bundle.authentication(), Authentication::Skipped);
}

/// Verifies that oversized signatures are ignored while the other signatures of the
/// bundle still decide, and that more than 16 signatures are rejected when parsing.
#[test]
fn signature_limits_bound_the_work_before_authentication() {
    let authority = Authority::generate();
    let header = plain_header_raw();
    let trust = trust(
        "roots = [\"/root.crt\"]",
        &[("/root.crt", &authority.root_pem)],
        Vec::new(),
    );
    let oversized = vec![0; MAX_CMS_SIGNATURE_SIZE + 1];
    let open = |signatures: Vec<Vec<u8>>| {
        let segment = signatures_segment(signatures);
        parse(&header, Some(&segment), None).authenticate(&trust, &Overrides::none(), &[])
    };
    assert!(open(vec![oversized.clone(), authority.sign(&header)]).is_ok());
    assert!(open(vec![oversized]).is_err());

    let too_many = signatures_segment(vec![authority.sign(&header); 17]);
    let Err(error) = rugix_bundle_core::ParsedBundle::parse(header, Some(&too_many), None) else {
        panic!("17 signatures were accepted");
    };
    assert_eq!(BundleError::of(&error), BundleError::Limit);
}

/// Verifies that metadata beyond the size limits is rejected before it is decoded.
#[test]
fn metadata_beyond_the_size_limits_is_rejected() {
    use rugix_bundle_core::BUNDLE_HEADER_SIZE_LIMIT;
    use rugix_bundle_core::ParsedBundle;
    use rugix_bundle_core::SIGNATURES_SIZE_LIMIT;

    let oversized = |limit: byte_calc::NumBytes| vec![0; limit.get() as usize + 1];
    let header = plain_header_raw();
    for result in [
        ParsedBundle::parse(oversized(BUNDLE_HEADER_SIZE_LIMIT), None, None),
        ParsedBundle::parse(header, Some(&oversized(SIGNATURES_SIZE_LIMIT)), None),
    ] {
        let Err(error) = result else {
            panic!("oversized metadata was accepted");
        };
        assert_eq!(BundleError::of(&error), BundleError::Limit);
    }
}

/// Verifies that signatures authenticate a header only while the signer certificate is
/// valid at the time of the trust configuration, also with a replacement root.
#[test]
fn signer_certificates_must_be_valid_at_the_trusted_time() {
    // The test certificates are valid from 1975 to 4096.
    let authority = Authority::generate();
    let header = plain_header_raw();
    let signatures = signatures_segment(vec![authority.sign(&header)]);
    let years = |years: u64| Duration::from_secs(years * 366 * 24 * 60 * 60);
    for (time, valid) in [
        (SystemTime::UNIX_EPOCH, false),
        (SystemTime::UNIX_EPOCH + years(60), true),
        (SystemTime::UNIX_EPOCH + years(2200), false),
    ] {
        let configured = trust_at(
            "roots = [\"/root.crt\"]",
            &[("/root.crt", &authority.root_pem)],
            Vec::new(),
            time,
        );
        let replaced = trust_at("roots = []", &[], Vec::new(), time);
        for (trust, overrides) in [
            (&configured, Overrides::none()),
            (&replaced, replacing_roots(&authority.root_pem)),
        ] {
            let result =
                parse(&header, Some(&signatures), None).authenticate(trust, &overrides, &[]);
            assert_eq!(result.is_ok(), valid, "{time:?}");
        }
    }
}
