//! Verifies arbitrary blocks against an arbitrary payload header.
//!
//! The first two bytes give the length of the encoded payload header as a big-endian
//! 16-bit integer. The header follows, then the blocks, each prefixed with its length
//! as a big-endian 16-bit integer. The bundle header declares the payload header by its
//! hash, so that the payload verifier accepts it, and is trusted by its own hash.
//!
//! The target asserts that every accepted block has the hash that the payload header
//! declares for it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rugix_admission::AdmissionPolicy;
use rugix_authorization::Authority;
use rugix_authorization::InstallRequest;
use rugix_bundle_core::OpenedBundle;
use rugix_bundle_core::ParsedBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::format::BundleHeader;
use rugix_bundle_core::format::Bytes;
use rugix_bundle_core::format::ExecutePayloadType;
use rugix_bundle_core::format::PayloadEntry;
use rugix_bundle_core::format::encode::to_vec;
use rugix_bundle_core::format::tags;
use si_crypto_hashes::HashAlgorithm;

fuzz_target!(|data: &[u8]| {
    let [h0, h1, rest @ ..] = data else {
        return;
    };
    let header_length = usize::from(u16::from_be_bytes([*h0, *h1])).min(rest.len());
    let (payload_header, mut blocks) = rest.split_at(header_length);
    let algorithm = HashAlgorithm::Sha256;
    let header = to_vec(
        &BundleHeader {
            manifest: None,
            is_incremental: true,
            hash_algorithm: algorithm,
            components: None,
            payload_index: vec![PayloadEntry {
                type_slot: None,
                type_execute: Some(ExecutePayloadType {
                    handler: Vec::new(),
                }),
                type_app_file: None,
                type_app_archive: None,
                header_hash: Bytes {
                    raw: algorithm.hash(payload_header).as_bytes().to_vec(),
                },
                file_hash: Bytes {
                    raw: algorithm.hash(b"").as_bytes().to_vec(),
                },
                delta_encoding: None,
            }],
            version: None,
            version_floor: None,
            products: Vec::new(),
        },
        tags::BUNDLE_HEADER,
    );
    let authorized = Authority::root_operator()
        .authorize_install(&InstallRequest {
            bundle_hash: Some(algorithm.hash(&header)),
            ..InstallRequest::default()
        })
        .expect("root may trust a bundle by its hash");
    let bundle = ParsedBundle::parse(header, None, None)
        .expect("the bundle header is valid")
        .authenticate(&TrustConfig::empty(), authorized.overrides(), &[])
        .expect("the bundle header is trusted by its hash");
    let (bundle, _) = bundle
        .admit::<()>(&AdmissionPolicy::from_device_configuration(false, rugix_admission::BundlePolicy::new()), None, None, None, None)
        .expect("the bundle header is valid")
        .unwrap_or_else(|_| panic!("a bundle without components is admitted"));
    let Ok(mut verifier) = bundle.payload(0, payload_header) else {
        return;
    };
    let hash_algorithm = verifier.block_encoding().hash_algorithm;
    let mut stored = 0;
    while let [b0, b1, rest @ ..] = blocks {
        let length = usize::from(u16::from_be_bytes([*b0, *b1])).min(rest.len());
        let (block, remaining) = rest.split_at(length);
        blocks = remaining;
        if let Ok(block) = verifier.push_stored(stored, block.to_vec()) {
            assert_eq!(block.hash(), hash_algorithm.hash(block.data()).as_bytes());
            stored += 1;
        }
    }
    let _ = verifier.finish();
});
