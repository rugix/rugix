//! Integrity: payload bytes are handed out only as blocks whose hash matches the
//! authenticated header, and a payload is complete only once all of its blocks were
//! verified and its content has the declared hash.

mod support;

use rugix_bundle_core::AdmittedBundle;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::BundleError;
use rugix_bundle_core::Finished;
use rugix_bundle_core::OpenedBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::compression::CompressionFormat;
use rugix_bundle_core::format::BlockEncoding;
use rugix_bundle_core::format::BundleHeader;
use rugix_bundle_core::format::Bytes;
use rugix_bundle_core::format::DeltaEncoding;
use rugix_bundle_core::format::DeltaEncodingFormat;
use rugix_bundle_core::format::PayloadEntry;
use rugix_bundle_core::format::PayloadHeader;
use rugix_bundle_core::format::SlotPayloadType;
use rugix_bundle_core::format::encode::to_vec;
use rugix_bundle_core::format::tags;
use si_crypto_hashes::HashAlgorithm;
use support::admitted;
use support::parse;
use support::trusting;

/// Blocks of the test payload.
const BLOCKS: [&[u8]; 3] = [b"first block", b"second block", b"third"];

/// Bundle with one payload consisting of [`BLOCKS`], authenticated by its hash, and the
/// encoded payload header.
fn bundle(payload_hash: &[u8]) -> (AdmittedBundle, Vec<u8>) {
    encoded_bundle(&BLOCKS, "casync-64", None, payload_hash, None)
}

/// Bundle with one delta payload whose patch consists of [`BLOCKS`] and whose output has
/// the hash of `output`, and the encoded payload header.
fn delta_bundle(output: &[u8]) -> (AdmittedBundle, Vec<u8>) {
    let delta_encoding = DeltaEncoding {
        format: DeltaEncodingFormat::Xdelta,
        inputs: Vec::new(),
        original_hash: HashAlgorithm::Sha256.hash(output),
    };
    encoded_bundle(
        &BLOCKS,
        "casync-64",
        None,
        &payload_hash(),
        Some(delta_encoding),
    )
}

/// Bundle with one payload consisting of `blocks`, divided with `chunker` and stored with
/// `compression`, authenticated by its hash, and the encoded payload header.
fn encoded_bundle(
    blocks: &[&[u8]],
    chunker: &str,
    compression: Option<CompressionFormat>,
    payload_hash: &[u8],
    delta_encoding: Option<DeltaEncoding>,
) -> (AdmittedBundle, Vec<u8>) {
    let algorithm = HashAlgorithm::Sha256;
    let block_hashes: Vec<u8> = blocks
        .iter()
        .flat_map(|block| algorithm.hash(block).as_bytes().to_vec())
        .collect();
    let payload_header = PayloadHeader {
        block_encoding: Some(BlockEncoding {
            chunker: chunker.parse().unwrap(),
            hash_algorithm: algorithm,
            deduplicated: false,
            compression,
            block_hashes: Bytes {
                raw: match compression {
                    Some(_) => xz(&block_hashes),
                    None => block_hashes,
                },
            },
            block_sizes: None,
        }),
    };
    let payload_header = to_vec(&payload_header, tags::PAYLOAD_HEADER);
    let header = BundleHeader {
        manifest: None,
        is_incremental: false,
        hash_algorithm: algorithm,
        components: None,
        payload_index: vec![PayloadEntry {
            type_slot: Some(SlotPayloadType {
                slot: "system".to_owned(),
            }),
            type_execute: None,
            type_app_file: None,
            type_app_archive: None,
            header_hash: Bytes {
                raw: algorithm.hash(&payload_header).as_bytes().to_vec(),
            },
            file_hash: Bytes {
                raw: payload_hash.to_vec(),
            },
            delta_encoding,
        }],
        version: None,
        version_floor: None,
        products: Vec::new(),
    };
    let header = to_vec(&header, tags::BUNDLE_HEADER);
    let bundle = parse(&header, None, None)
        .authenticate(
            &TrustConfig::empty(),
            trusting(algorithm.hash(&header)).overrides(),
            &[],
        )
        .unwrap();
    (admitted(bundle), payload_header)
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut compressed = Vec::new();
    std::io::copy(&mut xz2::read::XzEncoder::new(data, 6), &mut compressed).unwrap();
    compressed
}

fn payload_hash() -> Vec<u8> {
    HashAlgorithm::Sha256
        .hash(&BLOCKS.concat())
        .as_bytes()
        .to_vec()
}

/// Verifies that blocks are accepted in order only with their declared hash, that a
/// rejected block can be pushed again from another source, and that a complete payload
/// has its declared hash and size.
#[test]
fn blocks_are_accepted_only_with_their_hash() {
    let (bundle, payload_header) = bundle(&payload_hash());
    let mut verifier = bundle.payload(0, &payload_header).unwrap();
    assert_eq!(verifier.block_count(), 3);

    let block = verifier.push_stored(0, BLOCKS[0].to_vec()).unwrap();
    assert_eq!(block.data(), BLOCKS[0]);
    assert_eq!(block.index(), 0);

    let error = verifier
        .push_decoded(b"tampered block".to_vec())
        .unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
    let error = verifier.push_stored(1, BLOCKS[2].to_vec()).unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
    assert_eq!(verifier.next_block(), 1);
    verifier.push_decoded(BLOCKS[1].to_vec()).unwrap();
    verifier.push_stored(2, BLOCKS[2].to_vec()).unwrap();
    assert!(verifier.push_decoded(BLOCKS[2].to_vec()).is_err());

    let payload = verifier.finish().unwrap();
    assert_eq!(payload.index(), 0);
    assert_eq!(payload.size().get(), BLOCKS.concat().len() as u64);
    assert_eq!(payload.hash().as_bytes(), payload_hash());
}

/// Verifies that a payload is not complete before all of its blocks were verified.
#[test]
fn payloads_are_complete_only_with_all_blocks() {
    let (bundle, payload_header) = bundle(&payload_hash());
    let mut verifier = bundle.payload(0, &payload_header).unwrap();
    verifier.push_stored(0, BLOCKS[0].to_vec()).unwrap();
    assert!(verifier.finish().is_err());
}

/// Verifies that blocks with their declared hashes still fail if the whole payload does
/// not have its declared hash.
#[test]
fn payloads_must_have_their_declared_hash() {
    let (bundle, payload_header) = bundle(HashAlgorithm::Sha256.hash(b"other").as_bytes());
    let mut verifier = bundle.payload(0, &payload_header).unwrap();
    for (index, block) in BLOCKS.iter().enumerate() {
        verifier.push_stored(index as u64, block.to_vec()).unwrap();
    }
    let error = verifier.finish().unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
}

/// Verifies that a payload header must have the hash the bundle header declares, and
/// that payloads outside the index are rejected.
#[test]
fn payload_headers_must_match_the_bundle_header() {
    let (bundle, mut payload_header) = bundle(&payload_hash());
    assert!(bundle.payload(1, &payload_header).is_err());
    let last = payload_header.len() - 2;
    payload_header[last] ^= 1;
    let Err(error) = bundle.payload(0, &payload_header) else {
        panic!("a modified payload header was accepted");
    };
    assert_eq!(BundleError::of(&error), BundleError::Integrity);
}

/// Verifies that blocks larger than the chunker's largest block or the stored block
/// limit are rejected before they are hashed.
#[test]
fn oversized_blocks_are_rejected() {
    let (bundle, payload_header) = bundle(&payload_hash());
    let mut verifier = bundle.payload(0, &payload_header).unwrap();
    let largest = verifier.block_encoding().chunker.max_block_size().get() as usize;
    let error = verifier.push_decoded(vec![0; largest + 1]).unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Limit);
    let stored = vec![0; verifier.block_size_limit().get() as usize + 1];
    let error = verifier.push_stored(0, stored).unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Limit);
}

/// Verifies that compressed blocks decode to at most the chunker's largest block, even
/// if they have the declared hash.
#[test]
fn decompression_is_bounded_by_the_chunker() {
    for (size, accepted) in [(1024, true), (1025, false)] {
        let block = vec![0; size];
        let payload_hash = HashAlgorithm::Sha256.hash(&block);
        let (bundle, payload_header) = encoded_bundle(
            &[&block],
            "fixed-1",
            Some(CompressionFormat::Xz),
            payload_hash.as_bytes(),
            None,
        );
        let mut verifier = bundle.payload(0, &payload_header).unwrap();
        assert_eq!(verifier.push_stored(0, xz(&block)).is_ok(), accepted);
        assert_eq!(verifier.next_block(), usize::from(accepted));
    }
}

/// Pushes every block of the test payload and finishes its verifier.
fn push_all(bundle: &AdmittedBundle, payload_header: &[u8]) -> Finished<Authentic> {
    let mut verifier = bundle.payload(0, payload_header).unwrap();
    for (index, block) in BLOCKS.iter().enumerate() {
        verifier.push_stored(index as u64, block.to_vec()).unwrap();
    }
    verifier.finish().unwrap()
}

/// Verifies that the blocks of a delta payload yield only a patch, and that its output
/// is verified only with the patch of the same payload and the declared output hash.
#[test]
fn delta_output_is_verified_with_its_patch() {
    let output = b"reconstructed output";
    let (delta, payload_header) = delta_bundle(output);
    assert!(push_all(&delta, &payload_header).into_payload().is_err());

    let patch = push_all(&delta, &payload_header).into_patch().unwrap();
    let mut verifier = delta.delta_output(0).unwrap();
    verifier.update(&output[..5]);
    verifier.update(&output[5..]);
    let payload = verifier.finish(patch).unwrap();
    assert_eq!(payload.index(), 0);
    assert_eq!(payload.hash(), HashAlgorithm::Sha256.hash(output));
    assert_eq!(payload.size().get(), output.len() as u64);

    let patch = push_all(&delta, &payload_header).into_patch().unwrap();
    let mut verifier = delta.delta_output(0).unwrap();
    verifier.update(b"other output");
    let error = verifier.finish(patch).unwrap_err();
    assert_eq!(BundleError::of(&error), BundleError::Integrity);

    let (other, other_header) = delta_bundle(output);
    let patch = push_all(&other, &other_header).into_patch().unwrap();
    let mut verifier = delta.delta_output(0).unwrap();
    verifier.update(output);
    assert!(verifier.finish(patch).is_err());

    let (full, full_header) = bundle(&payload_hash());
    assert!(full.delta_output(0).is_err());
    assert!(push_all(&full, &full_header).into_patch().is_err());
}

/// Verifies that a bundle is verified only with a verified payload of the same opened
/// bundle for each of its payloads.
#[test]
fn bundles_are_verified_only_with_all_their_payloads() {
    let (opened, payload_header) = bundle(&payload_hash());
    assert!(opened.finish(&[]).is_err());
    let payload = push_all(&opened, &payload_header).into_payload().unwrap();
    let again = push_all(&opened, &payload_header).into_payload().unwrap();
    assert!(opened.finish(&[payload, again]).is_err());

    let (other, other_header) = bundle(&payload_hash());
    let foreign = push_all(&other, &other_header).into_payload().unwrap();
    assert!(opened.finish(&[foreign]).is_err());

    let payload = push_all(&opened, &payload_header).into_payload().unwrap();
    let verified = opened.finish(&[payload]).unwrap();
    assert_eq!(verified.hash(), opened.hash());
}
