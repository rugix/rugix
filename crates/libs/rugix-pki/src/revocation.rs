//! Direct certificate revocation lists (CRLs) for CMS signature verification.
//!
//! When configured, every signer and intermediate certificate needs a CRL signed by
//! the key that issued it. We check all matching lists because webpki's built-in check
//! picks the first authoritative list by name and scope. Several CAs can share a name
//! during rotation, and a device can carry several lists from one CA.
//!
//! We ignore nextUpdate so that offline devices can still install updates. A listed
//! certificate stays revoked as long as any authenticated list includes it.

use std::sync::Arc;

use der::Decode;
use der::Encode;
use der::Reader;
use der::SliceReader;
use der::asn1::AnyRef;
use der::asn1::BitStringRef;
use rustls_pki_types::SignatureVerificationAlgorithm;
use rustls_pki_types::SubjectPublicKeyInfoDer;
use webpki::Cert;
use webpki::CertRevocationList;
use webpki::OwnedCertRevocationList;
use webpki::RawPublicKeyEntity;
use webpki::VerifiedPath;
use x509_cert::Certificate;
use x509_cert::ext::pkix::KeyUsage;

use crate::PkiError;
use crate::PkiResult;
use crate::pem;

/// A parsed CRL. The verifier authenticates it against the issuer in each candidate
/// chain before using it.
///
/// A list covers a certificate only if it names the issuer and verifies with the
/// key that issued the certificate. If present, the issuer's key usage must allow
/// certificate and CRL signing. All matching lists apply regardless of `nextUpdate`.
#[derive(Clone)]
pub struct RevocationList {
    inner: Arc<ParsedList>,
}

/// Content and signature of a revocation list.
struct ParsedList {
    crl: CertRevocationList<'static>,
    /// DER-encoded `tbsCertList`, which the signature covers.
    tbs_cert_list: Vec<u8>,
    signature: Vec<u8>,
    /// Supported algorithms with the list's signature algorithm, one for each key type.
    verification_algorithms: Vec<&'static dyn SignatureVerificationAlgorithm>,
}

impl RevocationList {
    /// Parse a complete version 2 CRL in PEM (label `X509 CRL`) or DER encoding.
    /// Scoped, indirect and delta CRLs cannot establish coverage for an entire issuer.
    pub fn new(crl: &[u8]) -> PkiResult<Self> {
        let invalid = PkiError::InvalidRevocationList;
        let der = match pem::parse(crl, "X509 CRL") {
            Ok(der) => der,
            // A DER-encoded CRL is an ASN.1 sequence.
            Err(_) if crl.first() == Some(&0x30) => crl.to_vec(),
            Err(error) => return Err(error),
        };
        let crl = CertRevocationList::from(
            OwnedCertRevocationList::from_der(&der)
                .map_err(|error| invalid(format!("{error:?}")))?,
        );
        if crl.issuing_distribution_point().is_some() {
            return Err(invalid(
                "expected a complete CRL without an issuing distribution point".into(),
            ));
        }
        let (tbs_cert_list, signature_algorithm, signature) =
            decode_signed_parts(&der).map_err(|error| invalid(error.to_string()))?;
        let verification_algorithms = webpki::ALL_VERIFICATION_ALGS
            .iter()
            .copied()
            .filter(|candidate| candidate.signature_alg_id().as_ref() == signature_algorithm)
            .collect::<Vec<_>>();
        if verification_algorithms.is_empty() {
            return Err(invalid("unsupported signature algorithm".into()));
        }
        let list = ParsedList {
            crl,
            tbs_cert_list,
            signature,
            verification_algorithms,
        };
        Ok(Self {
            inner: Arc::new(list),
        })
    }
}

impl ParsedList {
    /// Whether the list's signature verifies with `key`.
    fn is_signed_by(&self, key: &RawPublicKeyEntity<'_>) -> bool {
        self.verification_algorithms.iter().any(|algorithm| {
            key.verify_signature(*algorithm, &self.tbs_cert_list, &self.signature)
                .is_ok()
        })
    }
}

/// Check one candidate path. Returning an error lets webpki try another chain.
pub(crate) fn check_revocation(
    lists: &[RevocationList],
    path: &VerifiedPath<'_>,
    root: &Certificate,
) -> Result<(), webpki::Error> {
    let mut cert = &**path.end_entity();
    for intermediate in path.intermediate_certificates() {
        let issuer = Certificate::from_der(intermediate.der().as_ref())
            .map_err(|_| webpki::Error::BadDer)?;
        check_certificate(lists, cert, &issuer)?;
        cert = intermediate;
    }
    check_certificate(lists, cert, root)
}

/// Require at least one authenticated list for this issuer and honor all of them.
fn check_certificate(
    lists: &[RevocationList],
    cert: &Cert<'_>,
    issuer: &Certificate,
) -> Result<(), webpki::Error> {
    let issuer = &issuer.tbs_certificate;
    if let Some((_, usage)) = issuer
        .get::<KeyUsage>()
        .map_err(|_| webpki::Error::BadDer)?
        && !(usage.key_cert_sign() && usage.crl_sign())
    {
        return Err(webpki::Error::IssuerNotCrlSigner);
    }
    let spki = SubjectPublicKeyInfoDer::from(
        issuer
            .subject_public_key_info
            .to_der()
            .map_err(|_| webpki::Error::BadDer)?,
    );
    let key = RawPublicKeyEntity::try_from(&spki)?;
    let mut covered = false;
    for list in lists {
        let list = &list.inner;
        if list.crl.issuer() != cert.issuer() || !list.is_signed_by(&key) {
            continue;
        }
        covered = true;
        if list.crl.find_serial(cert.serial())?.is_some() {
            return Err(webpki::Error::CertRevoked);
        }
    }
    if !covered {
        return Err(webpki::Error::UnknownRevocationStatus);
    }
    Ok(())
}

/// Decode the DER-encoded `tbsCertList`, the contents of the signature's
/// `AlgorithmIdentifier`, and the signature of a DER-encoded CRL that webpki has
/// parsed, which rejects signatures with unused bits.
fn decode_signed_parts(der: &[u8]) -> der::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut reader = SliceReader::new(der)?;
    let parts = reader.sequence(|list| {
        let tbs_cert_list = list.tlv_bytes()?.to_vec();
        let signature_algorithm = AnyRef::decode(list)?.value().to_vec();
        let signature = BitStringRef::decode(list)?.raw_bytes().to_vec();
        Ok((tbs_cert_list, signature_algorithm, signature))
    })?;
    reader.finish(parts)
}
