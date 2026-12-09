//! Admission: payloads of an authentic bundle are available for installation only once
//! the bundle is admitted, with a scope derived from its authenticated header.

#![expect(clippy::disallowed_methods, reason = "tests choose admission policies")]

mod support;

use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::Installed;
use rugix_admission::Inventory;
use rugix_admission::Rejected;
use rugix_admission::Scope;
use rugix_bundle_core::AuthenticBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::format::AppArchivePayloadType;
use rugix_bundle_core::format::BundleComponentFile;
use rugix_bundle_core::format::BundleComponents;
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

/// Authentic bundle with payloads of `deliveries` that declares `components`.
fn bundle(
    deliveries: &[Delivery],
    is_incremental: bool,
    components: &[(&str, &str)],
) -> AuthenticBundle {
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
        components: (!components.is_empty()).then(|| BundleComponents {
            files: components
                .iter()
                .map(|(path, data)| BundleComponentFile {
                    path: (*path).to_owned(),
                    data: Bytes {
                        raw: data.as_bytes().to_vec(),
                    },
                })
                .collect(),
        }),
        payload_index: deliveries.iter().map(entry).collect(),
        version: None,
        version_floor: None,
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
        bundle(&[Delivery::Slot], false, &[]).scope().unwrap(),
        Scope::System
    );
    assert_eq!(
        bundle(&[Delivery::Slot], true, &[]).scope().unwrap(),
        Scope::Incremental
    );
    assert_eq!(
        bundle(&[Delivery::App("web")], false, &[]).scope().unwrap(),
        Scope::App("web".to_owned())
    );
    assert!(
        bundle(&[Delivery::Slot, Delivery::App("web")], false, &[])
            .scope()
            .is_err()
    );
    assert!(
        bundle(&[Delivery::App("web"), Delivery::App("db")], false, &[])
            .scope()
            .is_err()
    );
}

/// Verifies that bundles whose declared components are inconsistent are rejected, and
/// that admitted bundles keep their scope.
#[test]
fn inconsistent_bundles_are_rejected() {
    let policy = AdmissionPolicy::from_device_configuration(false);
    let installed = Installed::loaded(Inventory::<()>::default());
    let conflicting = [
        ("a.toml", "id = \"a\"\n[[claims]]\nid = \"display\"\n"),
        ("b.toml", "id = \"b\"\n[[claims]]\nid = \"display\"\n"),
    ];
    let outcome = bundle(&[Delivery::Slot], false, &conflicting)
        .admit(&policy, Some(&installed), None)
        .unwrap();
    assert!(matches!(outcome, Err(Rejected::Incompatible(_))));

    let consistent = [("a.toml", "id = \"a\"\n")];
    let Ok((admitted, Admitted::Compatible(_))) = bundle(&[Delivery::Slot], false, &consistent)
        .admit(&policy, Some(&installed), None)
        .unwrap()
    else {
        panic!("a consistent bundle was rejected");
    };
    assert_eq!(admitted.scope(), &Scope::System);

    let invalid = [("../a.toml", "id = \"a\"\n")];
    assert!(
        bundle(&[Delivery::Slot], false, &invalid)
            .admit(&policy, Some(&installed), None)
            .is_err()
    );
}
