//! CMS signature verification with certificate chain validation.

use aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1;
use aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1;
use aws_lc_rs::signature::ED25519;
use aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256;
use aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA384;
use aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA512;
use aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256;
use aws_lc_rs::signature::RSA_PSS_2048_8192_SHA384;
use aws_lc_rs::signature::RSA_PSS_2048_8192_SHA512;
use aws_lc_rs::signature::UnparsedPublicKey;
use cms::cert::CertificateChoices;
use cms::signed_data::SignedData;
use cms::signed_data::SignerIdentifier;
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::ID_CONTENT_TYPE;
use const_oid::db::rfc5911::ID_DATA;
use const_oid::db::rfc5911::ID_MESSAGE_DIGEST;
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::db::rfc5912::ECDSA_WITH_SHA_384;
use const_oid::db::rfc5912::ID_EC_PUBLIC_KEY;
use const_oid::db::rfc5912::ID_SHA_256;
use const_oid::db::rfc5912::ID_SHA_384;
use const_oid::db::rfc5912::ID_SHA_512;
use const_oid::db::rfc5912::RSA_ENCRYPTION;
use const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION;
use const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION;
use const_oid::db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION;
use der::Decode;
use der::Encode;
use der::Tag;
use der::asn1::GeneralizedTime;
use der::asn1::OctetString;
use der::asn1::UtcTime;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::UnixTime;
use webpki::EndEntityCert;
use webpki::VerifiedPath;
use webpki::anchor_from_trusted_cert;
use x509_cert::Certificate;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::ext::pkix::KeyUsage as X509KeyUsage;

use std::time::SystemTime;

use crate::ID_ED25519;
use crate::ID_RSASSA_PSS;
use crate::ID_SIGNING_TIME;
use crate::KeyAlgorithm;
use crate::PkiError;
use crate::PkiResult;
use crate::RsaPssParams;
use crate::compute_digest;
use crate::ml_dsa::MlDsaParameterSet;
use crate::pem;
use crate::revocation::RevocationList;
use crate::revocation::check_revocation;

/// A CMS verifier that validates signatures against a trusted root certificate.
pub struct CmsVerifier {
    root_cert: Certificate,
    /// Key algorithms allowed for all signatures, or `None` to allow every supported one.
    allowed_key_algorithms: Option<Vec<KeyAlgorithm>>,
    /// Lists of revoked certificates that the chain is checked against.
    revocation_lists: Vec<RevocationList>,
}

impl CmsVerifier {
    /// Create a new CMS verifier with a PEM-encoded root certificate.
    pub fn new(root_cert_pem: &[u8]) -> PkiResult<Self> {
        let root_cert_der = pem::parse(root_cert_pem, "CERTIFICATE")?;
        Self::from_der(&root_cert_der)
    }

    /// Create a new CMS verifier from a DER-encoded root certificate.
    pub fn from_der(root_cert_der: &[u8]) -> PkiResult<Self> {
        let root_cert = Certificate::from_der(root_cert_der)
            .map_err(|e| PkiError::CertificateParse(e.to_string()))?;

        Ok(Self {
            root_cert,
            allowed_key_algorithms: None,
            revocation_lists: Vec::new(),
        })
    }

    /// Accept only signatures made with keys of the given algorithms.
    ///
    /// This applies to the CMS signature and to every certificate signature in the
    /// chain, including the root's signature on the next certificate. It does not apply
    /// to the root's self-signature, which verification does not use.
    pub fn with_allowed_key_algorithms(mut self, algorithms: &[KeyAlgorithm]) -> Self {
        self.allowed_key_algorithms = Some(algorithms.to_vec());
        self
    }

    /// With nonempty `lists`, require a CRL from every issuer and reject revoked
    /// certificates.
    ///
    /// See [`RevocationList`] for which lists apply to a certificate.
    pub fn with_revocation_lists(mut self, lists: &[RevocationList]) -> Self {
        self.revocation_lists = lists.to_vec();
        self
    }

    /// Verify a DER-encoded CMS signature.
    ///
    /// This method:
    ///
    /// 1. Parses the CMS structure
    /// 2. Verifies the signature with the signer certificate
    /// 3. Builds a chain to the root that satisfies the configured revocation checks
    /// 4. Returns the encapsulated content if verification succeeds
    ///
    /// The certificates must be valid at `time`, which the caller provides, so that this
    /// crate never reads the clock.
    pub fn verify(&self, cms_der: &[u8], time: SystemTime) -> PkiResult<VerificationResult> {
        verify_cms(
            cms_der,
            VerificationPolicy::TrustedRoot(self, unix_time(time)?),
        )
    }

    /// Verify against any configured root, decoding untrusted CMS only once.
    ///
    /// The certificates must be valid at `time`.
    pub fn verify_with_any_root(
        cms_der: &[u8],
        verifiers: &[Self],
        time: SystemTime,
    ) -> PkiResult<VerificationResult> {
        let time = unix_time(time)?;
        let signed_data = crate::decode::decode_cms(cms_der)?;
        let mut last_error = PkiError::SignatureVerification("no trusted roots provided".into());
        for verifier in verifiers {
            match verify_signed_data(
                &signed_data,
                VerificationPolicy::TrustedRoot(verifier, time),
            ) {
                Ok(result) => return Ok(result),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// Verify a DER-encoded CMS signature with certificates valid at `time` and check
    /// that the content matches expected data.
    pub fn verify_content(
        &self,
        cms_der: &[u8],
        expected_content: &[u8],
        time: SystemTime,
    ) -> PkiResult<()> {
        let result = self.verify(cms_der, time)?;
        if result.content != expected_content {
            return Err(PkiError::ContentMismatch);
        }
        Ok(())
    }
}

/// Verify CMS content using a specific PEM-encoded signer certificate.
///
/// Uses the same CMS, digest, signature, digitalSignature and codeSigning
/// key-usage checks as [CmsVerifier], and rejects CA certificates.
/// This checks possession of the signing key, but does not validate certificate
/// validity, a certificate chain, or device trust. Use [CmsVerifier] for those checks.
/// The caller must compare the returned content with the intended signed metadata.
pub fn verify_cms_with_certificate(cms_der: &[u8], signer_cert_pem: &[u8]) -> PkiResult<Vec<u8>> {
    let cert_der = pem::parse(signer_cert_pem, "CERTIFICATE")?;
    let cert =
        Certificate::from_der(&cert_der).map_err(|e| PkiError::CertificateParse(e.to_string()))?;
    Ok(verify_cms(cms_der, VerificationPolicy::SignerCertificate(&cert))?.content)
}

/// Certificate validation required by the caller.
#[derive(Clone, Copy)]
enum VerificationPolicy<'a> {
    /// A chain to the root with certificates valid at the given time.
    TrustedRoot(&'a CmsVerifier, UnixTime),
    SignerCertificate(&'a Certificate),
}

/// Convert a verification time for certificate validity checks.
fn unix_time(time: SystemTime) -> PkiResult<UnixTime> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(UnixTime::since_unix_epoch)
        .map_err(|_| PkiError::ChainValidation("verification time is before the Unix epoch".into()))
}

/// Parse and verify an encapsulated CMS message under a certificate policy.
fn verify_cms(cms_der: &[u8], policy: VerificationPolicy<'_>) -> PkiResult<VerificationResult> {
    let signed_data = crate::decode::decode_cms(cms_der)?;
    verify_signed_data(&signed_data, policy)
}

/// Apply a certificate policy to already decoded CMS.
fn verify_signed_data(
    signed_data: &SignedData,
    policy: VerificationPolicy<'_>,
) -> PkiResult<VerificationResult> {
    // Rugix signs `id-data` only, so signatures over other content types are not
    // reused for its purposes.
    if signed_data.encap_content_info.econtent_type != ID_DATA {
        return Err(PkiError::InvalidCms(format!(
            "unsupported content type {}",
            signed_data.encap_content_info.econtent_type
        )));
    }
    let econtent = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(PkiError::NoEncapsulatedContent)?;

    let content_bytes: OctetString = econtent
        .decode_as()
        .map_err(|e| PkiError::InvalidCms(format!("failed to decode content: {}", e)))?;
    let content = content_bytes.as_bytes().to_vec();

    let embedded_certs = extract_certificates(signed_data)?;
    if signed_data.signer_infos.0.is_empty() {
        return Err(PkiError::NoSignerInfo);
    }
    let mut signer_errors = Vec::new();
    for signer_info in signed_data.signer_infos.0.iter() {
        match verify_signer(policy, signed_data, &content, &embedded_certs, signer_info) {
            Ok(result) => return Ok(result),
            Err(error) => signer_errors.push(error.to_string()),
        }
    }
    Err(PkiError::SignatureVerification(format!(
        "none of {} signer infos verified: {}",
        signer_errors.len(),
        signer_errors.join("; ")
    )))
}

/// Verify one signer info with any embedded certificate it identifies.
///
/// Several certificates can match, for example, certificates of the same key issued
/// by an old and a new CA during a rotation.
fn verify_signer(
    policy: VerificationPolicy<'_>,
    signed_data: &SignedData,
    content: &[u8],
    embedded_certs: &[Certificate],
    signer_info: &cms::signed_data::SignerInfo,
) -> PkiResult<VerificationResult> {
    let mut errors = Vec::new();
    for signer_cert in signer_certificates(embedded_certs, &signer_info.sid)? {
        match verify_signer_certificate(
            policy,
            signed_data,
            content,
            embedded_certs,
            signer_info,
            signer_cert,
        ) {
            Ok(result) => return Ok(result),
            Err(error) => errors.push(error),
        }
    }
    if errors.len() == 1 {
        return Err(errors.remove(0));
    }
    Err(PkiError::SignatureVerification(format!(
        "none of {} matching signer certificates verified: {}",
        errors.len(),
        errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    )))
}

/// Verify one signer info with the given signer certificate.
fn verify_signer_certificate(
    policy: VerificationPolicy<'_>,
    signed_data: &SignedData,
    content: &[u8],
    embedded_certs: &[Certificate],
    signer_info: &cms::signed_data::SignerInfo,
    signer_cert: &Certificate,
) -> PkiResult<VerificationResult> {
    let signer_cert_der = signer_cert
        .to_der()
        .map_err(|e| PkiError::DerParse(e.to_string()))?;

    validate_end_entity_key_usage(signer_cert)?;

    if let VerificationPolicy::TrustedRoot(
        CmsVerifier {
            allowed_key_algorithms: Some(allowed),
            ..
        },
        _,
    ) = policy
    {
        let spki = &signer_cert.tbs_certificate.subject_public_key_info;
        if !KeyAlgorithm::allows_spki(allowed, spki)
            .map_err(|e| PkiError::DerParse(e.to_string()))?
        {
            return Err(PkiError::SignatureVerification(format!(
                "signer key algorithm {} is not allowed",
                spki.algorithm.oid
            )));
        }
    }

    // RFC 5652 Section 5.3: The digest algorithm used by the signer should be
    // among those listed in the SignedData digestAlgorithms set.
    if !signed_data
        .digest_algorithms
        .iter()
        .any(|alg| alg.oid == signer_info.digest_alg.oid)
    {
        return Err(PkiError::InvalidCms(
            "signer digest algorithm not listed in SignedData digestAlgorithms".to_owned(),
        ));
    }

    if let Some(signed_attrs) = &signer_info.signed_attrs {
        // RFC 5652 Section 5.6: if signed attributes are present, the content-type
        // attribute value MUST match SignedData encapContentInfo eContentType.
        verify_content_type_attribute(signed_attrs, signed_data.encap_content_info.econtent_type)
            .map_err(PkiError::InvalidCms)?;
    }

    verify_cms_signature(content, signer_info, signer_cert)?;

    let chain_der = match policy {
        VerificationPolicy::TrustedRoot(verifier, time) => {
            validate_certificate_chain(&signer_cert_der, embedded_certs, verifier, time)?
        }
        VerificationPolicy::SignerCertificate(expected) => {
            if signer_cert != expected {
                return Err(PkiError::SignatureVerification(
                    "signer certificate does not match expected certificate".into(),
                ));
            }
            Vec::new()
        }
    };

    let signing_time = signer_info
        .signed_attrs
        .as_ref()
        .and_then(extract_signing_time_attribute);

    Ok(VerificationResult {
        content: content.to_vec(),
        signer_certificate: signer_cert_der,
        certificate_chain: chain_der,
        signing_time,
    })
}

/// Result of successful CMS verification.
#[derive(Debug)]
pub struct VerificationResult {
    /// The extracted encapsulated content.
    pub content: Vec<u8>,
    /// The signer certificate (DER-encoded).
    pub signer_certificate: Vec<u8>,
    /// The certificate chain from signer to root (inclusive, DER-encoded).
    pub certificate_chain: Vec<Vec<u8>>,
    /// The claimed signing time from the signing-time attribute, if present.
    pub signing_time: Option<SystemTime>,
}

/// Extract all certificates from a SignedData structure.
pub(crate) fn extract_certificates(signed_data: &SignedData) -> PkiResult<Vec<Certificate>> {
    let certs_opt = signed_data.certificates.as_ref();
    let Some(certs) = certs_opt else {
        return Err(PkiError::NoCertificates);
    };

    let mut certificates = Vec::new();
    for cert_choice in certs.0.iter() {
        match cert_choice {
            CertificateChoices::Certificate(cert) => {
                let cert_der = cert
                    .to_der()
                    .map_err(|e| PkiError::CertificateParse(e.to_string()))?;
                let parsed_cert = Certificate::from_der(&cert_der)
                    .map_err(|e| PkiError::CertificateParse(e.to_string()))?;
                certificates.push(parsed_cert);
            }
            _ => continue,
        }
    }

    if certificates.is_empty() {
        return Err(PkiError::NoCertificates);
    }

    Ok(certificates)
}

/// Find the first embedded certificate that the signer identifier names.
pub(crate) fn find_signer_certificate<'a>(
    certificates: &'a [Certificate],
    signer_id: &SignerIdentifier,
) -> PkiResult<&'a Certificate> {
    Ok(signer_certificates(certificates, signer_id)?[0])
}

/// Find all embedded certificates that the signer identifier names, failing if there
/// is none.
fn signer_certificates<'a>(
    certificates: &'a [Certificate],
    signer_id: &SignerIdentifier,
) -> PkiResult<Vec<&'a Certificate>> {
    let mut matching = Vec::new();
    for cert in certificates {
        let matches = match signer_id {
            SignerIdentifier::IssuerAndSerialNumber(issuer_and_serial) => {
                cert.tbs_certificate.issuer == issuer_and_serial.issuer
                    && cert.tbs_certificate.serial_number == issuer_and_serial.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => cert
                .tbs_certificate
                .get::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
                .map_err(|error| PkiError::CertificateParse(error.to_string()))?
                .is_some_and(|(_, cert_ski)| cert_ski.0 == ski.0),
        };
        if matches {
            matching.push(cert);
        }
    }
    if matching.is_empty() {
        return Err(PkiError::ChainValidation(match signer_id {
            SignerIdentifier::IssuerAndSerialNumber(_) => {
                "signer certificate not found in embedded certificates".into()
            }
            SignerIdentifier::SubjectKeyIdentifier(_) => {
                "signer certificate matching SubjectKeyIdentifier not found".into()
            }
        }));
    }
    Ok(matching)
}

/// Build a chain to the root of `verifier`. With CRLs configured, require coverage
/// from every issuer and reject any chain containing a revoked certificate.
///
/// With allowed key algorithms, every certificate signature in the chain must be made
/// with a key of one of these algorithms.
fn validate_certificate_chain(
    signer_cert_der: &[u8],
    embedded_certs: &[Certificate],
    verifier: &CmsVerifier,
    time: UnixTime,
) -> PkiResult<Vec<Vec<u8>>> {
    let root_der = verifier
        .root_cert
        .to_der()
        .map_err(|e| PkiError::DerParse(e.to_string()))?;

    let root_cert_der = CertificateDer::from_slice(&root_der);
    let trust_anchor = anchor_from_trusted_cert(&root_cert_der)
        .map_err(|e| PkiError::ChainValidation(format!("invalid trust anchor: {e:?}")))?;

    let signer_cert_der = CertificateDer::from_slice(signer_cert_der);
    let end_entity = EndEntityCert::try_from(&signer_cert_der)
        .map_err(|e| PkiError::ChainValidation(format!("invalid signer certificate: {e:?}")))?;

    let intermediates_der = collect_intermediate_certs(embedded_certs, signer_cert_der.as_ref())?;
    let intermediate_refs: Vec<CertificateDer<'_>> = intermediates_der
        .iter()
        .map(|der| CertificateDer::from_slice(der))
        .collect();

    let usage = webpki::KeyUsage::required_if_present(
        const_oid::db::rfc5280::ID_KP_CODE_SIGNING.as_bytes(),
    );

    let verification_algorithms = match verifier.allowed_key_algorithms.as_deref() {
        Some(allowed) => KeyAlgorithm::chain_verification_algorithms(allowed),
        None => webpki::ALL_VERIFICATION_ALGS.to_vec(),
    };

    let trust_anchors = [trust_anchor];
    let check_path_revocation = |path: &VerifiedPath<'_>| {
        check_revocation(&verifier.revocation_lists, path, &verifier.root_cert)
    };
    let verified_path = end_entity
        .verify_for_usage(
            &verification_algorithms,
            &trust_anchors,
            &intermediate_refs,
            time,
            usage,
            None,
            if verifier.revocation_lists.is_empty() {
                None
            } else {
                Some(&check_path_revocation)
            },
        )
        .map_err(|e| PkiError::ChainValidation(format!("chain validation failed: {e:?}")))?;

    let mut chain = Vec::new();
    chain.push(signer_cert_der.to_vec());

    for intermediate in verified_path.intermediate_certificates() {
        chain.push(intermediate.der().as_ref().to_vec());
    }

    chain.push(root_der);

    Ok(chain)
}

/// Collect intermediate certificates from the embedded certificates.
fn collect_intermediate_certs(
    embedded_certs: &[Certificate],
    signer_cert_der: &[u8],
) -> PkiResult<Vec<Vec<u8>>> {
    let mut intermediates = Vec::new();
    for cert in embedded_certs {
        let der = cert
            .to_der()
            .map_err(|e| PkiError::DerParse(e.to_string()))?;
        if der == signer_cert_der {
            continue;
        }
        if is_ca_certificate(cert)? {
            intermediates.push(der);
        }
    }
    Ok(intermediates)
}

/// Check if a certificate is a CA certificate.
fn is_ca_certificate(cert: &Certificate) -> PkiResult<bool> {
    match cert.tbs_certificate.get::<BasicConstraints>() {
        Ok(Some((_, constraints))) => Ok(constraints.ca),
        Ok(None) => Ok(false),
        Err(e) => Err(PkiError::ChainValidation(format!(
            "failed to decode basic constraints: {e}"
        ))),
    }
}

/// Validate that the end-entity certificate is valid for digital signatures.
pub(crate) fn validate_end_entity_key_usage(cert: &Certificate) -> PkiResult<()> {
    if is_ca_certificate(cert)? {
        return Err(PkiError::ChainValidation(
            "signer certificate must not be a CA".into(),
        ));
    }
    match cert.tbs_certificate.get::<ExtendedKeyUsage>() {
        Ok(Some((_, usage)))
            if !usage
                .0
                .contains(&const_oid::db::rfc5280::ID_KP_CODE_SIGNING) =>
        {
            return Err(PkiError::ChainValidation(
                "signer certificate not valid for code signing".into(),
            ));
        }
        Err(error) => return Err(PkiError::CertificateParse(error.to_string())),
        _ => {}
    }

    match cert.tbs_certificate.get::<X509KeyUsage>() {
        Ok(Some((_critical, usage))) => {
            if !usage.digital_signature() {
                return Err(PkiError::ChainValidation(
                    "end-entity certificate not valid for digital signatures".into(),
                ));
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(e) => Err(PkiError::ChainValidation(format!(
            "failed to decode key usage: {e}"
        ))),
    }
}

/// Verify the CMS signature on the content.
///
/// This handles both cases:
///
/// - Without signed attributes: signature is over the content directly
/// - With signed attributes: signature is over the DER-encoded signed attributes
fn verify_cms_signature(
    content: &[u8],
    signer_info: &cms::signed_data::SignerInfo,
    signer_cert: &Certificate,
) -> PkiResult<()> {
    let signature_bytes = signer_info.signature.as_bytes();
    let sig_alg = &signer_info.signature_algorithm.oid;
    let digest_alg = &signer_info.digest_alg.oid;

    if matches!(
        *sig_alg,
        ECDSA_WITH_SHA_256 | ECDSA_WITH_SHA_384 | ID_ED25519
    ) && signer_info.signature_algorithm.parameters.is_some()
    {
        return Err(PkiError::SignatureVerification(
            "ECDSA and Ed25519 signature parameters must be absent".into(),
        ));
    }
    validate_null_or_absent(signer_info.digest_alg.parameters.as_ref())
        .map_err(PkiError::SignatureVerification)?;
    let resolved_sig_alg = if *sig_alg == RSA_ENCRYPTION {
        // RFC 3370 section 3.2 declares the digest separately for rsaEncryption.
        if signer_info.signature_algorithm.parameters.is_none() {
            return Err(PkiError::SignatureVerification(
                "rsaEncryption parameters must be NULL".into(),
            ));
        }
        match *digest_alg {
            ID_SHA_256 => SHA_256_WITH_RSA_ENCRYPTION,
            ID_SHA_384 => SHA_384_WITH_RSA_ENCRYPTION,
            ID_SHA_512 => SHA_512_WITH_RSA_ENCRYPTION,
            _ => {
                return Err(PkiError::SignatureVerification(
                    "unsupported RSA digest algorithm".into(),
                ));
            }
        }
    } else {
        *sig_alg
    };

    let digest_matches = if let Some(parameter_set) = MlDsaParameterSet::from_oid(sig_alg) {
        if signer_info.signature_algorithm.parameters.is_some() {
            return Err(PkiError::SignatureVerification(
                "ML-DSA signature parameters must be absent".into(),
            ));
        }
        parameter_set.accepts_digest(digest_alg)
    } else {
        let expected_digest = match resolved_sig_alg {
            SHA_256_WITH_RSA_ENCRYPTION | ECDSA_WITH_SHA_256 => ID_SHA_256,
            SHA_384_WITH_RSA_ENCRYPTION | ECDSA_WITH_SHA_384 => ID_SHA_384,
            SHA_512_WITH_RSA_ENCRYPTION | ID_ED25519 => ID_SHA_512,
            ID_RSASSA_PSS => {
                let params = signer_info
                    .signature_algorithm
                    .parameters
                    .as_ref()
                    .ok_or_else(|| {
                        PkiError::SignatureVerification("missing RSA-PSS parameters".into())
                    })?;
                let pss = params
                    .decode_as::<RsaPssParams>()
                    .map_err(|e| PkiError::SignatureVerification(e.to_string()))?;
                extract_pss_hash_oid(pss.hash_algorithm.as_ref())
                    .map_err(PkiError::SignatureVerification)?
            }
            _ => {
                return Err(PkiError::SignatureVerification(
                    "unsupported signature algorithm".into(),
                ));
            }
        };
        *digest_alg == expected_digest
    };
    if !digest_matches {
        return Err(PkiError::SignatureVerification(
            "signature and digest algorithms do not match".into(),
        ));
    }
    if matches!(
        resolved_sig_alg,
        SHA_256_WITH_RSA_ENCRYPTION | SHA_384_WITH_RSA_ENCRYPTION | SHA_512_WITH_RSA_ENCRYPTION
    ) {
        validate_null_or_absent(signer_info.signature_algorithm.parameters.as_ref())
            .map_err(PkiError::SignatureVerification)?;
    }

    let signer_spki = &signer_cert.tbs_certificate.subject_public_key_info;
    let public_key_der = signer_spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| PkiError::SignatureVerification("public key has unused bits".into()))?;

    let data_to_verify = if let Some(signed_attrs) = &signer_info.signed_attrs {
        // When signed attributes are present, the signature is over the DER encoding
        // of the signed attributes as a SET (not the IMPLICIT [0] used in the CMS structure)
        let content_digest = compute_digest(content, digest_alg).ok_or_else(|| {
            PkiError::SignatureVerification(format!("unsupported digest algorithm: {}", digest_alg))
        })?;

        verify_message_digest_attribute(signed_attrs, &content_digest)
            .map_err(PkiError::SignatureVerification)?;

        encode_signed_attrs_as_set(signed_attrs).map_err(PkiError::SignatureVerification)?
    } else {
        content.to_vec()
    };

    verify_signature_with_algorithm_params(
        &data_to_verify,
        signature_bytes,
        public_key_der,
        &resolved_sig_alg,
        signer_spki,
        signer_info.signature_algorithm.parameters.as_ref(),
    )
    .map_err(PkiError::SignatureVerification)
}

/// Verify the message-digest attribute matches the content digest.
fn verify_message_digest_attribute(
    signed_attrs: &cms::signed_data::SignedAttributes,
    expected_digest: &[u8],
) -> Result<(), String> {
    let mut found = false;
    for attr in signed_attrs.iter() {
        if attr.oid == ID_MESSAGE_DIGEST {
            if found {
                return Err("message-digest attribute appears multiple times".to_owned());
            }
            // RFC 5652 Section 11.2: there MUST be a single attribute value.
            if attr.values.len() != 1 {
                return Err(format!(
                    "message-digest attribute must have exactly one value, got {}",
                    attr.values.len()
                ));
            }
            let digest = attr
                .values
                .iter()
                .next()
                .unwrap()
                .decode_as::<OctetString>()
                .map_err(|_| "message-digest attribute has invalid format".to_owned())?;
            if digest.as_bytes() != expected_digest {
                return Err("message-digest attribute does not match content".to_owned());
            }
            found = true;
        }
    }
    if found {
        Ok(())
    } else {
        Err("message-digest attribute not found in signed attributes".to_owned())
    }
}

/// Verify the content-type attribute matches the expected content type.
fn verify_content_type_attribute(
    signed_attrs: &cms::signed_data::SignedAttributes,
    expected_content_type: ObjectIdentifier,
) -> Result<(), String> {
    let mut found = false;
    for attr in signed_attrs.iter() {
        if attr.oid == ID_CONTENT_TYPE {
            if found {
                return Err("content-type attribute appears multiple times".into());
            }
            // RFC 5652 Section 11.1: there MUST be a single attribute value.
            if attr.values.len() != 1 {
                return Err(format!(
                    "content-type attribute must have exactly one value, got {}",
                    attr.values.len()
                ));
            }
            let oid = attr
                .values
                .iter()
                .next()
                .unwrap()
                .decode_as::<ObjectIdentifier>()
                .map_err(|_| "content-type attribute has invalid format".to_owned())?;
            if oid != expected_content_type {
                return Err("content-type attribute does not match".into());
            }
            found = true;
        }
    }
    if found {
        Ok(())
    } else {
        Err("content-type attribute not found in signed attributes".into())
    }
}

/// Extract the signing-time attribute value from signed attributes, if present.
///
/// Handles both UTCTime and GeneralizedTime encodings per RFC 5652 Section 11.3.
fn extract_signing_time_attribute(
    signed_attrs: &cms::signed_data::SignedAttributes,
) -> Option<SystemTime> {
    for attr in signed_attrs.iter() {
        if attr.oid == ID_SIGNING_TIME {
            for value in attr.values.iter() {
                if let Ok(utc_time) = value.decode_as::<UtcTime>() {
                    return Some(utc_time.to_system_time());
                }
                if let Ok(gen_time) = value.decode_as::<GeneralizedTime>() {
                    return Some(gen_time.to_system_time());
                }
            }
        }
    }
    None
}

/// Re-encode signed attributes as a SET instead of IMPLICIT [0].
///
/// CMS encodes signed attributes with IMPLICIT [0] tag (0xA0), but signatures
/// are computed over the SET encoding (0x31 tag).
fn encode_signed_attrs_as_set(
    signed_attrs: &cms::signed_data::SignedAttributes,
) -> Result<Vec<u8>, String> {
    let original_der = signed_attrs
        .to_der()
        .map_err(|e| format!("failed to encode signed attrs: {}", e))?;

    let mut result = original_der;
    if !result.is_empty() && result[0] == 0xA0 {
        result[0] = Tag::Set.into();
    }

    Ok(result)
}

/// Verify a signature using the appropriate algorithm, with optional signature algorithm
/// parameters.
fn verify_signature_with_algorithm_params(
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
    sig_alg_oid: &ObjectIdentifier,
    spki: &x509_cert::spki::SubjectPublicKeyInfoOwned,
    sig_alg_params: Option<&der::Any>,
) -> Result<(), String> {
    let key_alg = &spki.algorithm.oid;

    if *key_alg == ID_EC_PUBLIC_KEY {
        let params = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or("missing EC parameters")?;

        let curve_oid = params
            .decode_as::<ObjectIdentifier>()
            .map_err(|e| format!("invalid EC parameters: {}", e))?;

        if curve_oid == const_oid::db::rfc5912::SECP_256_R_1 {
            if *sig_alg_oid != ECDSA_WITH_SHA_256 {
                return Err(format!(
                    "algorithm mismatch: P-256 key with {} signature",
                    sig_alg_oid
                ));
            }
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key);
            key.verify(data, signature)
                .map_err(|e| format!("ECDSA P-256 verification failed: {}", e))
        } else if curve_oid == const_oid::db::rfc5912::SECP_384_R_1 {
            if *sig_alg_oid != ECDSA_WITH_SHA_384 {
                return Err(format!(
                    "algorithm mismatch: P-384 key with {} signature",
                    sig_alg_oid
                ));
            }
            let key = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, public_key);
            key.verify(data, signature)
                .map_err(|e| format!("ECDSA P-384 verification failed: {}", e))
        } else {
            Err(format!("unsupported EC curve: {}", curve_oid))
        }
    } else if *key_alg == RSA_ENCRYPTION {
        let algorithm: &dyn aws_lc_rs::signature::VerificationAlgorithm =
            if *sig_alg_oid == SHA_256_WITH_RSA_ENCRYPTION {
                &RSA_PKCS1_2048_8192_SHA256
            } else if *sig_alg_oid == SHA_384_WITH_RSA_ENCRYPTION {
                &RSA_PKCS1_2048_8192_SHA384
            } else if *sig_alg_oid == SHA_512_WITH_RSA_ENCRYPTION {
                &RSA_PKCS1_2048_8192_SHA512
            } else if *sig_alg_oid == ID_RSASSA_PSS {
                determine_rsa_pss_algorithm(sig_alg_params)?
            } else {
                return Err(format!(
                    "unsupported RSA signature algorithm: {}",
                    sig_alg_oid
                ));
            };

        // RSA verification requires the full SPKI DER, not just the key bytes.
        let spki_der = spki
            .to_der()
            .map_err(|e| format!("failed to encode SPKI: {}", e))?;
        let key = UnparsedPublicKey::new(algorithm, &spki_der);
        key.verify(data, signature)
            .map_err(|e| format!("RSA verification failed: {}", e))
    } else if *key_alg == ID_ED25519 {
        if *sig_alg_oid != ID_ED25519 {
            return Err(format!(
                "algorithm mismatch: Ed25519 key with {} signature",
                sig_alg_oid
            ));
        }
        if spki.algorithm.parameters.is_some() {
            return Err("Ed25519 key parameters must be absent".into());
        }
        let key = UnparsedPublicKey::new(&ED25519, public_key);
        key.verify(data, signature)
            .map_err(|e| format!("Ed25519 verification failed: {}", e))
    } else if let Some(parameter_set) = MlDsaParameterSet::from_oid(key_alg) {
        if sig_alg_oid != key_alg {
            return Err(format!(
                "algorithm mismatch: {} key with {} signature",
                key_alg, sig_alg_oid
            ));
        }
        if spki.algorithm.parameters.is_some() {
            return Err("ML-DSA key parameters must be absent".into());
        }
        let key = UnparsedPublicKey::new(parameter_set.verification_algorithm(), public_key);
        key.verify(data, signature)
            .map_err(|e| format!("ML-DSA verification failed: {}", e))
    } else {
        Err(format!("unsupported key algorithm: {}", key_alg))
    }
}

/// Determine the RSA-PSS verification algorithm from signature algorithm parameters.
///
/// Require explicit supported hashes, matching MGF1, and a digest-sized salt.
fn determine_rsa_pss_algorithm(
    sig_alg_params: Option<&der::Any>,
) -> Result<&'static dyn aws_lc_rs::signature::VerificationAlgorithm, String> {
    let params = sig_alg_params.ok_or("missing RSA-PSS parameters")?;
    let pss_params = params
        .decode_as::<RsaPssParams>()
        .map_err(|e| format!("failed to decode RSA-PSS parameters: {e}"))?;

    let hash_oid = extract_pss_hash_oid(pss_params.hash_algorithm.as_ref())?;
    let mgf_oid = extract_pss_mgf_hash_oid(pss_params.mask_gen_algorithm.as_ref())?;

    if hash_oid != mgf_oid {
        return Err("RSA-PSS parameters require matching hash and MGF1 hash".into());
    }

    let salt_length = pss_params
        .salt_length
        .ok_or("RSA-PSS parameters missing salt length")?;

    let (expected_salt_len, algorithm) = if hash_oid == ID_SHA_256 {
        (32u8, &RSA_PSS_2048_8192_SHA256)
    } else if hash_oid == ID_SHA_384 {
        (48u8, &RSA_PSS_2048_8192_SHA384)
    } else if hash_oid == ID_SHA_512 {
        (64u8, &RSA_PSS_2048_8192_SHA512)
    } else {
        return Err(format!("unsupported RSA-PSS hash algorithm: {}", hash_oid));
    };

    if salt_length != expected_salt_len {
        return Err(format!("unsupported RSA-PSS salt length: {}", salt_length));
    }

    if let Some(trailer) = pss_params.trailer_field
        && trailer != 1
    {
        return Err(format!("unsupported RSA-PSS trailer field: {}", trailer));
    }

    Ok(algorithm)
}

/// Extract the hash OID from the hash algorithm in RSA-PSS.
fn extract_pss_hash_oid(
    hash_alg: Option<&spki::AlgorithmIdentifierOwned>,
) -> Result<ObjectIdentifier, String> {
    let alg = hash_alg.ok_or("RSA-PSS parameters missing hash algorithm")?;
    // RFC 4055 section 2.1 accepts both encodings of SHA-2 parameters.
    validate_null_or_absent(alg.parameters.as_ref())?;
    Ok(alg.oid)
}

/// Extract the hash OID from the MGF1 parameters in RSA-PSS.
fn extract_pss_mgf_hash_oid(
    mgf_alg: Option<&spki::AlgorithmIdentifierOwned>,
) -> Result<ObjectIdentifier, String> {
    let mgf = mgf_alg.ok_or("RSA-PSS parameters missing MGF1")?;
    if mgf.oid != const_oid::db::rfc5912::ID_MGF_1 {
        return Err("RSA-PSS mask generation algorithm must be MGF1".into());
    }
    let params = mgf
        .parameters
        .as_ref()
        .ok_or("RSA-PSS MGF1 parameters missing")?;
    let hash_alg = params
        .decode_as::<spki::AlgorithmIdentifierOwned>()
        .map_err(|e| format!("failed to decode MGF1 hash: {e}"))?;
    extract_pss_hash_oid(Some(&hash_alg))
}

/// Accept only absent parameters or a correctly encoded ASN.1 NULL.
fn validate_null_or_absent(params: Option<&der::Any>) -> Result<(), String> {
    if let Some(params) = params {
        params
            .decode_as::<der::asn1::Null>()
            .map_err(|_| "algorithm parameters must be NULL or absent".to_owned())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that both verification modes reject a signature by a CA certificate or a
    /// certificate restricted to other usages, which signers refuse to create.
    #[test]
    fn ineligible_signer_certificates_are_rejected() {
        use rcgen::BasicConstraints;
        use rcgen::CertificateParams;
        use rcgen::ExtendedKeyUsagePurpose;
        use rcgen::IsCa;
        use rcgen::KeyPair;
        use rcgen::KeyUsagePurpose;

        let root_key = KeyPair::generate().unwrap();
        let mut root = CertificateParams::new(vec!["Root".into()]).unwrap();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = root.self_signed(&root_key).unwrap();
        for (ca, eku) in [
            (true, ExtendedKeyUsagePurpose::CodeSigning),
            (false, ExtendedKeyUsagePurpose::ServerAuth),
        ] {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["Signer".into()]).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            if ca {
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages.push(KeyUsagePurpose::KeyCertSign);
            }
            params.extended_key_usages = vec![eku];
            let cert = params.signed_by(&key, &root, &root_key).unwrap();
            let builder =
                crate::CmsSignerBuilder::new(cert.pem().as_bytes(), key.serialize_pem().as_bytes())
                    .unwrap();
            let cms = crate::CmsSigner::from_builder_unchecked(builder)
                .unwrap()
                .sign(b"metadata")
                .unwrap();
            assert!(verify_cms_with_certificate(&cms, cert.pem().as_bytes()).is_err());
            assert!(
                CmsVerifier::new(root.pem().as_bytes())
                    .unwrap()
                    .verify(
                        &cms,
                        std::time::SystemTime::UNIX_EPOCH
                            + std::time::Duration::from_secs(1_800_000_000)
                    )
                    .is_err()
            );
        }
    }

    /// PSS accepts both hash encodings but rejects missing, malformed, or unsupported
    /// fields.
    #[test]
    fn pss_parameter_profile() {
        let hash = spki::AlgorithmIdentifierOwned {
            oid: ID_SHA_256,
            parameters: None,
        };
        let valid = RsaPssParams {
            hash_algorithm: Some(hash.clone()),
            mask_gen_algorithm: Some(spki::AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::ID_MGF_1,
                parameters: Some(der::Any::encode_from(&hash).unwrap()),
            }),
            salt_length: Some(32),
            trailer_field: None,
        };
        for hash_null in [false, true] {
            for mgf_null in [false, true] {
                let mut params = valid.clone();
                if hash_null {
                    params.hash_algorithm.as_mut().unwrap().parameters = Some(der::Any::null());
                }
                let mut mgf_hash = hash.clone();
                if mgf_null {
                    mgf_hash.parameters = Some(der::Any::null());
                }
                params.mask_gen_algorithm.as_mut().unwrap().parameters =
                    Some(der::Any::encode_from(&mgf_hash).unwrap());
                let encoded = der::Any::encode_from(&params).unwrap();
                assert!(determine_rsa_pss_algorithm(Some(&encoded)).is_ok());
            }
        }
        assert!(determine_rsa_pss_algorithm(None).is_err());
        for mutation in 0..10 {
            let mut params = valid.clone();
            match mutation {
                0 => params.hash_algorithm = None,
                1 => params.mask_gen_algorithm = None,
                2 => params.salt_length = None,
                3 => params.trailer_field = Some(2),
                4 => {
                    params.hash_algorithm.as_mut().unwrap().parameters =
                        Some(der::Any::encode_from(&OctetString::new(vec![]).unwrap()).unwrap())
                }
                5 => {
                    params.hash_algorithm.as_mut().unwrap().parameters =
                        Some(der::Any::new(Tag::Null, vec![0]).unwrap())
                }
                6 => params.mask_gen_algorithm.as_mut().unwrap().parameters = None,
                7 => {
                    params.mask_gen_algorithm.as_mut().unwrap().parameters = Some(der::Any::null())
                }
                8 => params.mask_gen_algorithm.as_mut().unwrap().oid = RSA_ENCRYPTION,
                9 => {
                    let mut mgf_hash = hash.clone();
                    mgf_hash.parameters =
                        Some(der::Any::encode_from(&OctetString::new(vec![]).unwrap()).unwrap());
                    params.mask_gen_algorithm.as_mut().unwrap().parameters =
                        Some(der::Any::encode_from(&mgf_hash).unwrap());
                }
                _ => unreachable!(),
            }
            let encoded = der::Any::encode_from(&params).unwrap();
            assert!(
                determine_rsa_pss_algorithm(Some(&encoded)).is_err(),
                "mutation={mutation}"
            );
        }
    }
}
