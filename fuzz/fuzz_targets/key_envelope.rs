//! Decodes arbitrary bytes as a key envelope and unwraps the content key it commits to
//! with the pre-shared key in `fixtures/pre-shared-key.pem`.
//!
//! The seed `envelope.rugixk` wraps a content key for that pre-shared key, so mutations
//! of it exercise unwrapping and the commitment check.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rugix_bundle::encryption::PreSharedKey;
use rugix_bundle::encryption::envelope::resolve_content_key;
use rugix_bundle::format::BundleHeader;
use rugix_bundle::format::Bytes;
use rugix_bundle::format::KeyEnvelopes;
use rugix_bundle::format::encode;
use rugix_bundle::format::tags;
use rugix_bundle_core::ParsedBundle;
use si_crypto_hashes::HashAlgorithm;

/// Pre-shared key of the seed's recipient.
static PRE_SHARED_KEY: LazyLock<[PreSharedKey; 1]> = LazyLock::new(|| {
    [
        PreSharedKey::from_pem(include_bytes!("../fixtures/pre-shared-key.pem"))
            .expect("the key is valid"),
    ]
});

static HEADER: LazyLock<Vec<u8>> = LazyLock::new(|| {
    encode::to_vec(
        &BundleHeader {
            manifest: None,
            is_incremental: false,
            hash_algorithm: HashAlgorithm::Sha256,
            components: None,
            payload_index: Vec::new(),
            version: None,
            products: Vec::new(),
        },
        tags::BUNDLE_HEADER,
    )
});

fuzz_target!(|data: &[u8]| {
    let envelopes = encode::to_vec(
        &KeyEnvelopes {
            entries: vec![Bytes { raw: data.to_vec() }],
        },
        tags::KEY_ENVELOPES,
    );
    let Ok(parsed) = ParsedBundle::parse(HEADER.clone(), None, Some(&envelopes)) else {
        return;
    };
    let inspected = parsed.inspect();
    let Some(envelope) = inspected.key_envelopes().first() else {
        return;
    };
    let commitment = envelope
        .commitment()
        .expect("decoded envelopes have a commitment");
    if let Ok(key) = resolve_content_key(&commitment, inspected.key_envelopes(), &*PRE_SHARED_KEY) {
        assert!(
            commitment.matches(&key),
            "unwrapped key does not match its commitment"
        );
    }
});
