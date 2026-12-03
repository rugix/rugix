//! ML-DSA (FIPS 204) parameter sets and their CMS profile.
//!
//! Rugix uses ML-DSA in pure mode with an empty context string, as specified for CMS in
//! [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html). Certificates encode ML-DSA
//! public keys as specified in [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html).

use aws_lc_rs::signature::ML_DSA_44;
use aws_lc_rs::signature::ML_DSA_44_SIGNING;
use aws_lc_rs::signature::ML_DSA_65;
use aws_lc_rs::signature::ML_DSA_65_SIGNING;
use aws_lc_rs::signature::ML_DSA_87;
use aws_lc_rs::signature::ML_DSA_87_SIGNING;
use aws_lc_rs::signature::PqdsaSigningAlgorithm;
use aws_lc_rs::signature::PqdsaVerificationAlgorithm;
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5912::ID_SHA_256;
use const_oid::db::rfc5912::ID_SHA_384;
use const_oid::db::rfc5912::ID_SHA_512;

use crate::SignatureAlgorithm;

/// OID for ML-DSA-44 (2.16.840.1.101.3.4.3.17).
const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");

/// OID for ML-DSA-65 (2.16.840.1.101.3.4.3.18).
const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

/// OID for ML-DSA-87 (2.16.840.1.101.3.4.3.19).
const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// ML-DSA parameter set.
///
/// The same OID identifies both the public key algorithm and the signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MlDsaParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Look up the parameter set identified by a key or signature algorithm OID.
    pub(crate) fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        match *oid {
            ID_ML_DSA_44 => Some(Self::MlDsa44),
            ID_ML_DSA_65 => Some(Self::MlDsa65),
            ID_ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// OID identifying the parameter set.
    pub(crate) fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa44 => ID_ML_DSA_44,
            Self::MlDsa65 => ID_ML_DSA_65,
            Self::MlDsa87 => ID_ML_DSA_87,
        }
    }

    /// Check whether a CMS digest algorithm is strong enough for the parameter set.
    ///
    /// RFC 9882 Section 3.3 lists the digests matching each parameter set's security
    /// strength. Rugix supports the SHA-2 subset of that list.
    pub(crate) fn accepts_digest(self, digest_oid: &ObjectIdentifier) -> bool {
        match self {
            Self::MlDsa44 => matches!(*digest_oid, ID_SHA_256 | ID_SHA_384 | ID_SHA_512),
            Self::MlDsa65 => matches!(*digest_oid, ID_SHA_384 | ID_SHA_512),
            Self::MlDsa87 => *digest_oid == ID_SHA_512,
        }
    }

    pub(crate) fn signing_algorithm(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44_SIGNING,
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    pub(crate) fn verification_algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44,
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }

    pub(crate) fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44 => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }
}
