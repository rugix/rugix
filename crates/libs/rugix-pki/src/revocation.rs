//! Certificate revocation lists (CRLs) that verifiers check certificate chains against.
//!
//! A [`RevocationList`] is an X.509 CRL as defined in
//! [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-5), authenticated when it is
//! created: its signature must verify with the key of one of the CA certificates that
//! the caller trusts to issue CRLs. A damaged list or a list signed with the wrong key
//! therefore fails to load instead of silently revoking nothing.
//!
//! A [`CmsVerifier`] with revocation lists rejects a certificate chain if one of its
//! certificates, other than the root, is listed by a list of its issuer. A list is the
//! issuer's if it names the issuer and its signature verifies with the issuer's key in
//! the chain, so that the lists of CAs with the same name do not apply to each other's
//! certificates. If the embedded certificates form several chains to the root, a chain
//! without revoked certificates suffices. Certificates whose issuer has no list are
//! accepted.
//!
//! A list applies regardless of its next update time. An outdated list still revokes the
//! certificates it lists, and a device that stays offline must not stop accepting updates
//! once its lists are outdated. Serial numbers are unique per issuer, so a listed serial
//! number revokes the certificate regardless of the scope that the list declares for
//! itself.
//!
//! [`CmsVerifier`]: crate::CmsVerifier

use std::iter;
use std::sync::Arc;

use der::Decode;
use der::Encode;
use der::Reader;
use der::SliceReader;
use der::Tag;
use der::asn1::AnyRef;
use der::asn1::BitStringRef;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::SignatureVerificationAlgorithm;
use rustls_pki_types::SubjectPublicKeyInfoDer;
use rustls_pki_types::TrustAnchor;
use webpki::Cert;
use webpki::CertRevocationList;
use webpki::OwnedCertRevocationList;
use webpki::RawPublicKeyEntity;
use webpki::VerifiedPath;
use webpki::anchor_from_trusted_cert;

use crate::PkiError;
use crate::PkiResult;
use crate::pem;

/// Authenticated certificate revocation list that a verifier checks certificate chains
/// against.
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
    /// Parse a version 2 CRL in PEM encoding with the label `X509 CRL` or in DER
    /// encoding, and authenticate it with `issuers`, the PEM-encoded certificates of
    /// the CAs that may have issued it.
    ///
    /// Fails if no certificate of `issuers` whose subject is the CRL's issuer has the key
    /// that signed it. Certificates that cannot be parsed are skipped. Delta CRLs,
    /// indirect CRLs, CRLs partitioned by revocation reason, and unsupported signature
    /// algorithms are rejected.
    pub fn new(crl: &[u8], issuers: &[&[u8]]) -> PkiResult<Self> {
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
        if !issuers.iter().any(|issuer| list.is_issued_by(issuer)) {
            return Err(invalid(
                "no given CA certificate with the CRL's issuer name has the key that signed it"
                    .into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(list),
        })
    }

    /// Whether the list is a list of the issuer of `cert`, whose key is `issuer_key`, and
    /// lists `cert`.
    ///
    /// The signature is checked last, as it is the most expensive check.
    fn revokes(&self, cert: &Cert<'_>, issuer_key: &RawPublicKeyEntity<'_>) -> bool {
        let list = &*self.inner;
        list.crl.issuer() == cert.issuer()
            && list
                .crl
                .find_serial(cert.serial())
                .expect("owned lists parse their entries when they are created")
                .is_some()
            && list.is_signed_by(issuer_key)
    }
}

impl ParsedList {
    /// Whether the PEM-encoded certificate `issuer` has the list's issuer name and the
    /// key that signed it.
    fn is_issued_by(&self, issuer: &[u8]) -> bool {
        let Ok(issuer) = pem::parse(issuer, "CERTIFICATE") else {
            return false;
        };
        let issuer = CertificateDer::from(issuer);
        let Ok(anchor) = anchor_from_trusted_cert(&issuer) else {
            return false;
        };
        let Ok(issuer_spki) = anchor_spki(&anchor) else {
            return false;
        };
        let Ok(issuer_key) = RawPublicKeyEntity::try_from(&issuer_spki) else {
            return false;
        };
        anchor.subject.as_ref() == self.crl.issuer() && self.is_signed_by(&issuer_key)
    }

    /// Whether the list's signature verifies with `key`.
    fn is_signed_by(&self, key: &RawPublicKeyEntity<'_>) -> bool {
        self.verification_algorithms.iter().any(|algorithm| {
            key.verify_signature(*algorithm, &self.tbs_cert_list, &self.signature)
                .is_ok()
        })
    }
}

/// Check that no list in `lists` revokes a certificate of `path`.
///
/// Webpki calls this for every candidate path and continues with the next candidate if
/// it fails.
pub(crate) fn check_revocation(
    lists: &[RevocationList],
    path: &VerifiedPath<'_>,
) -> Result<(), webpki::Error> {
    // Webpki orders the intermediates from the end entity's issuer to the anchor.
    let certs = iter::once(&**path.end_entity()).chain(path.intermediate_certificates());
    let issuer_spkis = path
        .intermediate_certificates()
        .map(|cert| Ok(cert.subject_public_key_info()))
        .chain(iter::once(anchor_spki(path.anchor())));
    for (cert, issuer_spki) in certs.zip(issuer_spkis) {
        let issuer_spki = issuer_spki?;
        let issuer_key = RawPublicKeyEntity::try_from(&issuer_spki)?;
        if lists.iter().any(|list| list.revokes(cert, &issuer_key)) {
            return Err(webpki::Error::CertRevoked);
        }
    }
    Ok(())
}

/// DER-encoded subject public key info of `anchor`, whose value webpki keeps without its
/// `SEQUENCE` header.
fn anchor_spki(
    anchor: &TrustAnchor<'_>,
) -> Result<SubjectPublicKeyInfoDer<'static>, webpki::Error> {
    AnyRef::new(Tag::Sequence, anchor.subject_public_key_info.as_ref())
        .and_then(|key| key.to_der())
        .map(SubjectPublicKeyInfoDer::from)
        .map_err(|_| webpki::Error::BadDer)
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
