//! Scope derived from the authenticated payload index.

mod support;

use rugix_bundle_core::AuthenticBundle;
use rugix_bundle_core::Scope;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::format::AppArchivePayloadType;
use rugix_bundle_core::format::BundleHeader;
use rugix_bundle_core::format::Bytes;
use rugix_bundle_core::format::PayloadEntry;
use rugix_bundle_core::format::SlotPayloadType;
use rugix_bundle_core::format::encode::to_vec;
use rugix_bundle_core::format::tags;
use si_crypto_hashes::HashAlgorithm;
use support::parse;
use support::trusting;

/// Delivery of a test payload.
enum Delivery {
    Slot,
    App(&'static str),
}

/// Authentic bundle with the given payload deliveries.
fn bundle(deliveries: &[Delivery], is_incremental: bool) -> AuthenticBundle {
    let algorithm = HashAlgorithm::Sha256;
    let entry = |delivery: &Delivery| PayloadEntry {
        type_slot: matches!(delivery, Delivery::Slot).then(|| SlotPayloadType {
            slot: "system".to_owned(),
        }),
        type_execute: None,
        type_app_file: None,
        type_app_archive: match delivery {
            Delivery::App(app) => Some(AppArchivePayloadType {
                app: (*app).to_owned(),
            }),
            Delivery::Slot => None,
        },
        header_hash: Bytes { raw: Vec::new() },
        file_hash: Bytes { raw: Vec::new() },
        delta_encoding: None,
    };
    let header = BundleHeader {
        manifest: None,
        is_incremental,
        hash_algorithm: algorithm,
        components: None,
        payload_index: deliveries.iter().map(entry).collect(),
        version: None,
        products: Vec::new(),
    };
    let header = to_vec(&header, tags::BUNDLE_HEADER);
    parse(&header, None, None)
        .authenticate(
            &TrustConfig::empty(),
            &trusting(algorithm.hash(&header)),
            &[],
        )
        .unwrap()
}

/// Verifies that the scope follows from the deliveries in the authenticated header, and
/// that bundles mixing apps and the system or several apps have none.
#[test]
fn scopes_follow_from_the_authenticated_deliveries() {
    assert_eq!(
        bundle(&[Delivery::Slot], false).scope().unwrap(),
        Scope::System
    );
    assert_eq!(
        bundle(&[Delivery::Slot], true).scope().unwrap(),
        Scope::Incremental
    );
    assert_eq!(
        bundle(&[Delivery::App("web")], false).scope().unwrap(),
        Scope::App("web".to_owned())
    );
    assert!(
        bundle(&[Delivery::Slot, Delivery::App("web")], false)
            .scope()
            .is_err()
    );
    assert!(
        bundle(&[Delivery::App("web"), Delivery::App("db")], false)
            .scope()
            .is_err()
    );
}
