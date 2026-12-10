//! Bundle metadata, signatures, and trust configurations built in memory for tests.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support code"
)]

use std::collections::BTreeMap;
use std::time::SystemTime;

use rugix_authorization::AuthorizedInstall;
use rugix_authorization::InstallRequest;
use rugix_bundle_core::ParsedBundle;
use rugix_bundle_core::TrustConfig;
use rugix_bundle_core::encryption::BundleSealer;
use rugix_bundle_core::encryption::Cipher;
use rugix_bundle_core::encryption::ContentKey;
use rugix_bundle_core::encryption::PreSharedKey;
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
}

impl Authority {
    pub fn generate() -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(["Test CA".to_owned()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let signer_key = rcgen::KeyPair::generate().unwrap();
        let signer = rcgen::CertificateParams::new(["Test Signer".to_owned()])
            .unwrap()
            .signed_by(&signer_key, &ca, &ca_key)
            .unwrap();
        Self {
            root_pem: ca.pem().into_bytes(),
            signer: CmsSigner::new(
                signer.pem().as_bytes(),
                signer_key.serialize_pem().as_bytes(),
            )
            .unwrap(),
        }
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
        version_floor: None,
        products: Vec::new(),
    }
}

/// Encoded stored header of an unencrypted bundle.
pub fn plain_header_raw() -> Vec<u8> {
    to_vec(&plain_header(), tags::BUNDLE_HEADER)
}

/// Encoded stored header of a bundle encrypted with `key`.
pub fn sealed_header_raw(key: &ContentKey) -> Vec<u8> {
    let salt = [0x5a; 32];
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
/// `/etc/rugix/ctrl.toml`, whose root paths name the PEM certificates in `roots`.
pub fn trust(settings: &str, roots: &[(&str, &[u8])], keys: Vec<PreSharedKey>) -> TrustConfig {
    trust_at(settings, roots, keys, SystemTime::now())
}

/// Trust configuration like [`trust`] whose certificates must be valid at `time`.
#[expect(
    clippy::disallowed_methods,
    reason = "tests create their own trust anchors"
)]
pub fn trust_at(
    settings: &str,
    roots: &[(&str, &[u8])],
    keys: Vec<PreSharedKey>,
    time: SystemTime,
) -> TrustConfig {
    let settings = toml::from_str::<SignaturesConfig>(settings).unwrap();
    let roots = roots
        .iter()
        .map(|(path, pem)| ((*path).to_owned(), pem.to_vec()))
        .collect::<BTreeMap<_, _>>();
    TrustConfig::from_device_configuration(
        DeviceSignatures::from_settings(Some(&settings), &roots).unwrap(),
        keys,
        time,
    )
}

/// Installation that root authorized to trust the header with hash `hash`.
pub fn trusting(hash: HashDigest) -> AuthorizedInstall {
    authorized(InstallRequest {
        bundle_hash: Some(hash),
        ..InstallRequest::default()
    })
}

/// Installation that root authorized as `request` describes it.
#[expect(clippy::disallowed_methods, reason = "tests act as the root operator")]
pub fn authorized(request: InstallRequest<'_>) -> AuthorizedInstall {
    rugix_authorization::Authority::root_operator()
        .authorize_install(&request)
        .unwrap()
}

/// Admit an authentic bundle on a device without installed components, with a policy
/// that does not require declared components.
#[expect(
    clippy::disallowed_methods,
    reason = "tests choose the admission policy"
)]
pub fn admitted(bundle: rugix_bundle_core::AuthenticBundle) -> rugix_bundle_core::AdmittedBundle {
    let policy = rugix_admission::AdmissionPolicy::from_device_configuration(
        false,
        rugix_admission::BundlePolicy::new(),
    );
    let (bundle, _) = bundle
        .admit::<()>(&policy, None, None, None, None)
        .unwrap()
        .unwrap_or_else(|_| panic!("the bundle is rejected"));
    bundle
}

/// Installation that root authorized to replace the configured roots with `root_pem`.
pub fn replacing_roots(root_pem: &[u8]) -> AuthorizedInstall {
    authorized(InstallRequest {
        root_cert: Some(root_pem),
        ..InstallRequest::default()
    })
}

/// Installation that root authorized to skip authentication.
pub fn skipping() -> AuthorizedInstall {
    authorized(InstallRequest {
        skip_verification: true,
        ..InstallRequest::default()
    })
}
