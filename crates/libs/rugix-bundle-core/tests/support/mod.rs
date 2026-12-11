//! Bundle metadata, signatures, and trust configurations built in memory for tests.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support code"
)]

use std::collections::BTreeMap;
use std::time::SystemTime;

use rugix_bundle_core::Overrides;
use rugix_bundle_core::ParsedBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::encryption::BundleSealer;
use rugix_bundle_core::encryption::Cipher;
use rugix_bundle_core::encryption::ContentKey;
use rugix_bundle_core::encryption::PreSharedKey;
use rugix_bundle_core::encryption::SALT_SIZE;
use rugix_bundle_core::encryption::SCHEME_V1;
use rugix_bundle_core::format::BundleEncryption;
use rugix_bundle_core::format::BundleHeader;
use rugix_bundle_core::format::Bytes;
use rugix_bundle_core::format::KeyEnvelope;
use rugix_bundle_core::format::KeyEnvelopes;
use rugix_bundle_core::format::SealedBundleHeader;
use rugix_bundle_core::format::Signatures;
use rugix_bundle_core::format::SignedMetadata;
use rugix_bundle_core::format::encode::to_vec;
use rugix_bundle_core::format::tags;
use rugix_bundle_core::schema::signatures::SignaturesConfig;
use rugix_bundle_core::signatures::DeviceSignatures;
use rugix_pki::CmsSigner;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;

/// Signing authority: a root certificate and a signer it issued.
pub struct Authority {
    pub root_pem: Vec<u8>,
    pub signer: CmsSigner,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
}

/// Serial number of every signer certificate.
const SIGNER_SERIAL: u64 = 2;

impl Authority {
    pub fn generate() -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(["Test CA".to_owned()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let signer_key = rcgen::KeyPair::generate().unwrap();
        let mut signer_params = rcgen::CertificateParams::new(["Test Signer".to_owned()]).unwrap();
        signer_params.serial_number = Some(SIGNER_SERIAL.into());
        let signer = signer_params.signed_by(&signer_key, &ca, &ca_key).unwrap();
        Self {
            root_pem: ca.pem().into_bytes(),
            signer: CmsSigner::new(
                signer.pem().as_bytes(),
                signer_key.serialize_pem().as_bytes(),
            )
            .unwrap(),
            ca,
            ca_key,
        }
    }

    /// PEM-encoded CRL of the root that revokes the signer if `revoke_signer` is set.
    pub fn crl(&self, revoke_signer: bool) -> Vec<u8> {
        let revoked = rcgen::RevokedCertParams {
            serial_number: SIGNER_SERIAL.into(),
            revocation_time: rcgen::date_time_ymd(2000, 1, 1),
            reason_code: Some(rcgen::RevocationReason::KeyCompromise),
            invalidity_date: None,
        };
        rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2000, 1, 1),
            next_update: rcgen::date_time_ymd(2100, 1, 1),
            crl_number: 1u64.into(),
            issuing_distribution_point: None,
            revoked_certs: revoke_signer.then_some(revoked).into_iter().collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&self.ca, &self.ca_key)
        .unwrap()
        .pem()
        .unwrap()
        .into_bytes()
    }

    /// CMS signature over the signed metadata of the stored header `header_raw`.
    pub fn sign(&self, header_raw: &[u8]) -> Vec<u8> {
        let metadata = SignedMetadata {
            header_hash: HashAlgorithm::Sha256.hash(header_raw),
        };
        self.signer
            .sign(&to_vec(&metadata, tags::SIGNED_METADATA))
            .unwrap()
    }
}

/// Bundle header without payloads.
pub fn plain_header() -> BundleHeader {
    BundleHeader {
        manifest: Some("{}".to_owned()),
        is_incremental: false,
        hash_algorithm: HashAlgorithm::Sha256,
        components: None,
        payload_index: Vec::new(),
        version: None,
        products: Vec::new(),
    }
}

/// Encoded stored header of an unencrypted bundle.
pub fn plain_header_raw() -> Vec<u8> {
    to_vec(&plain_header(), tags::BUNDLE_HEADER)
}

/// Encoded stored header of a bundle encrypted with `key`.
pub fn sealed_header_raw(key: &ContentKey) -> Vec<u8> {
    let salt: [u8; SALT_SIZE] = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
        .expect("test bundles need a fresh salt")
        .expose();
    let sealer = BundleSealer::new(key, Cipher::Aes256Gcm, &salt).unwrap();
    let sealed = SealedBundleHeader {
        hash_algorithm: HashAlgorithm::Sha256,
        encryption: BundleEncryption {
            scheme: SCHEME_V1,
            cipher: Cipher::Aes256Gcm,
            salt: Bytes { raw: salt.to_vec() },
            key_commitment: Bytes {
                raw: key.commitment().as_bytes().to_vec(),
            },
            sealed_header: Bytes {
                raw: sealer
                    .seal_header(to_vec(&plain_header(), tags::BUNDLE_HEADER))
                    .unwrap(),
            },
        },
    };
    to_vec(&sealed, tags::BUNDLE_HEADER)
}

/// Encoded signature segment with `signatures`.
pub fn signatures_segment(signatures: Vec<Vec<u8>>) -> Vec<u8> {
    let signatures = Signatures {
        cms_signatures: signatures.into_iter().map(|raw| Bytes { raw }).collect(),
    };
    to_vec(&signatures, tags::SIGNATURES)
}

/// Encoded key envelope segment with `envelopes`.
pub fn envelopes_segment(envelopes: Vec<Vec<u8>>) -> Vec<u8> {
    let envelopes = KeyEnvelopes {
        entries: envelopes.into_iter().map(|raw| Bytes { raw }).collect(),
    };
    to_vec(&envelopes, tags::KEY_ENVELOPES)
}

/// Encoded key envelope wrapping `key` for `psk`.
pub fn envelope(key: &ContentKey, psk: &PreSharedKey) -> Vec<u8> {
    KeyEnvelope::new(key, std::slice::from_ref(psk))
        .unwrap()
        .encode()
}

/// Parse a bundle from its stored header and optional segments.
pub fn parse(header: &[u8], signatures: Option<&[u8]>, envelopes: Option<&[u8]>) -> ParsedBundle {
    ParsedBundle::parse(header.to_vec(), signatures, envelopes).unwrap()
}

/// Trust configuration with signature settings `settings` in the TOML syntax of
/// `/etc/rugix/ctrl.toml`, whose paths name the root certificates and CRLs in `files`.
pub fn trust(settings: &str, files: &[(&str, &[u8])], keys: Vec<PreSharedKey>) -> TrustConfig {
    trust_at(settings, files, keys, SystemTime::now())
}

/// Trust configuration like [`trust`] whose certificates must be valid at `time`.
#[expect(
    clippy::disallowed_methods,
    reason = "tests create their own trust anchors"
)]
pub fn trust_at(
    settings: &str,
    files: &[(&str, &[u8])],
    keys: Vec<PreSharedKey>,
    time: SystemTime,
) -> TrustConfig {
    let settings = toml::from_str::<SignaturesConfig>(settings).unwrap();
    let files = files
        .iter()
        .map(|(path, content)| ((*path).to_owned(), content.to_vec()))
        .collect::<BTreeMap<_, _>>();
    TrustConfig::from_device_configuration(
        DeviceSignatures::from_settings(Some(&settings), &files).unwrap(),
        keys,
        time,
    )
}

/// Overrides that trust the header with hash `hash`.
#[expect(
    clippy::disallowed_methods,
    reason = "tests make explicit root decisions"
)]
pub fn trusting(hash: HashDigest) -> Overrides {
    Overrides::none().trust_header_hash(hash)
}

/// Overrides that replace the configured roots with `root_pem`.
#[expect(
    clippy::disallowed_methods,
    reason = "tests make explicit root decisions"
)]
pub fn replacing_roots(root_pem: &[u8]) -> Overrides {
    Overrides::none().replace_roots(root_pem.to_vec())
}

/// Overrides that skip authentication.
#[expect(
    clippy::disallowed_methods,
    reason = "tests make explicit root decisions"
)]
pub fn skipping() -> Overrides {
    Overrides::none().skip_verification()
}
