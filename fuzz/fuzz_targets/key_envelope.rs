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
use rugix_bundle::format::KeyEnvelope;

/// Pre-shared key of the seed's recipient.
static PRE_SHARED_KEY: LazyLock<[PreSharedKey; 1]> = LazyLock::new(|| {
    [PreSharedKey::from_pem(include_bytes!("../fixtures/pre-shared-key.pem"))
        .expect("the key is valid")]
});

fuzz_target!(|data: &[u8]| {
    let Ok(envelope) = KeyEnvelope::decode(data) else {
        return;
    };
    let commitment = envelope.commitment().expect("decoded envelopes have a commitment");
    if let Ok(key) = resolve_content_key(&commitment, &[envelope], &*PRE_SHARED_KEY) {
        assert!(commitment.matches(&key), "unwrapped key does not match its commitment");
    }
});
