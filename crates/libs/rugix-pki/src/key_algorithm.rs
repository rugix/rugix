//! Public key algorithms that verification can be restricted to.

use std::fmt;
use std::str::FromStr;

use rustls_pki_types::AlgorithmIdentifier;
use rustls_pki_types::SignatureVerificationAlgorithm;
use rustls_pki_types::alg_id;

/// Public key algorithm of a signing key.
///
/// Restricting verification to a set of key algorithms with
/// [`CmsVerifier::with_allowed_key_algorithms`](crate::CmsVerifier::with_allowed_key_algorithms)
/// applies to the CMS signature and to every certificate signature in the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// ECDSA with a P-256 key.
    EcdsaP256,
    /// ECDSA with a P-384 key.
    EcdsaP384,
    /// ECDSA with a P-521 key.
    ///
    /// Only CA certificates can use P-521 keys. CMS signatures with P-521 keys are
    /// unsupported.
    EcdsaP521,
    /// RSA with PKCS#1 v1.5 or PSS padding.
    Rsa,
    /// Ed25519.
    Ed25519,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl KeyAlgorithm {
    /// Name of the key algorithm, as used in Rugix Ctrl's configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP521 => "ecdsa-p521",
            Self::Rsa => "rsa",
            Self::Ed25519 => "ed25519",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    /// Check whether a subject public key info uses one of the given key algorithms.
    pub(crate) fn allows_spki(
        allowed: &[Self],
        spki: &spki::SubjectPublicKeyInfoOwned,
    ) -> der::Result<bool> {
        let algorithm = der::Any::encode_from(&spki.algorithm)?;
        Ok(Self::allows(allowed, algorithm.value()))
    }

    /// Select the certificate chain signature algorithms that use one of the given keys.
    pub(crate) fn chain_verification_algorithms(
        allowed: &[Self],
    ) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
        webpki::ALL_VERIFICATION_ALGS
            .iter()
            .copied()
            .filter(|algorithm| Self::allows(allowed, algorithm.public_key_alg_id().as_ref()))
            .collect()
    }

    /// Check whether DER-encoded `AlgorithmIdentifier` contents match an allowed key.
    fn allows(allowed: &[Self], alg_id: &[u8]) -> bool {
        allowed
            .iter()
            .any(|key_algorithm| key_algorithm.alg_id().as_ref() == alg_id)
    }

    /// DER-encoded contents of the key's `AlgorithmIdentifier`.
    fn alg_id(self) -> AlgorithmIdentifier {
        match self {
            Self::EcdsaP256 => alg_id::ECDSA_P256,
            Self::EcdsaP384 => alg_id::ECDSA_P384,
            Self::EcdsaP521 => alg_id::ECDSA_P521,
            Self::Rsa => alg_id::RSA_ENCRYPTION,
            Self::Ed25519 => alg_id::ED25519,
            Self::MlDsa44 => alg_id::ML_DSA_44,
            Self::MlDsa65 => alg_id::ML_DSA_65,
            Self::MlDsa87 => alg_id::ML_DSA_87,
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for KeyAlgorithm {
    type Err = UnknownKeyAlgorithmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        [
            Self::EcdsaP256,
            Self::EcdsaP384,
            Self::EcdsaP521,
            Self::Rsa,
            Self::Ed25519,
            Self::MlDsa44,
            Self::MlDsa65,
            Self::MlDsa87,
        ]
        .into_iter()
        .find(|algorithm| algorithm.name() == s)
        .ok_or(UnknownKeyAlgorithmError(()))
    }
}

/// Error parsing a [`KeyAlgorithm`] from an unknown name.
#[derive(Debug, thiserror::Error)]
#[error("unknown key algorithm")]
pub struct UnknownKeyAlgorithmError(());
