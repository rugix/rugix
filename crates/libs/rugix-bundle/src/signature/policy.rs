//! Signature policies, which decide the signatures that a bundle must carry.
//!
//! A [`SignaturePolicy`] requires a signature from each of its signers. A
//! [`SignerRequirement`] is matched by a signature that verifies against one of its
//! roots, each a [`CmsVerifier`] with the key algorithms it accepts.
//!
//! [`load_policies`] loads the policies that Rugix Ctrl's signature settings declare.
//! [`validate_signatures_config`] checks these settings when a configuration is
//! loaded, and [`parse_ctrl_signatures_config`] reads and checks them from a Rugix Ctrl
//! configuration file.

use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_pki::CmsVerifier;
use rugix_pki::KeyAlgorithm;
use sidex::decode::PathSegment;
use tracing::warn;

use crate::BundleResult;
use crate::schema::signatures::CtrlSignaturesConfig;
use crate::schema::signatures::SignatureKeyAlgorithm;
use crate::schema::signatures::SignaturesConfig;

/// Signatures that a bundle must carry to be accepted.
///
/// A policy has at least one signer.
pub struct SignaturePolicy {
    pub(crate) signers: Vec<SignerRequirement>,
}

impl SignaturePolicy {
    /// Create a policy requiring one signature that verifies against one of `roots`.
    pub fn single_signer(roots: Vec<CmsVerifier>) -> Self {
        Self {
            signers: vec![SignerRequirement { roots }],
        }
    }
}

/// Signer whose signature a [`SignaturePolicy`] requires.
pub struct SignerRequirement {
    pub(crate) roots: Vec<CmsVerifier>,
}

/// Load the policies that signature settings declare.
///
/// Root certificates that cannot be loaded are skipped with a warning, so a signer
/// without loadable roots matches no signature.
pub fn load_policies(config: &SignaturesConfig) -> BundleResult<Vec<SignaturePolicy>> {
    check_settings(config)?;
    let Some(policies) = &config.policies else {
        let roots = config.roots.as_deref().unwrap_or_default();
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        return Ok(vec![SignaturePolicy::single_signer(load_roots(
            roots,
            config.algorithms.as_deref(),
        ))]);
    };
    Ok(policies
        .iter()
        .map(|policy| SignaturePolicy {
            signers: policy
                .signers
                .iter()
                .map(|signer| SignerRequirement {
                    roots: load_roots(&signer.roots, signer.algorithms.as_deref()),
                })
                .collect(),
        })
        .collect())
}

/// Create a verifier for a PEM-encoded root certificate.
///
/// With `algorithms`, the verifier accepts only signatures with these key algorithms.
pub fn root_verifier(
    cert_pem: &[u8],
    algorithms: Option<&[SignatureKeyAlgorithm]>,
) -> BundleResult<CmsVerifier> {
    let verifier = CmsVerifier::new(cert_pem).whatever("unable to parse root certificate")?;
    Ok(match algorithms {
        Some(algorithms) => verifier.with_allowed_key_algorithms(
            &algorithms.iter().map(pki_key_algorithm).collect::<Vec<_>>(),
        ),
        None => verifier,
    })
}

/// Read the signature settings of a Rugix Ctrl configuration file and validate them.
pub fn parse_ctrl_signatures_config(toml: &str) -> BundleResult<Option<SignaturesConfig>> {
    let (config, unknown_fields) =
        sidex::formats::toml::from_str_with_unknown::<CtrlSignaturesConfig>(toml)
            .whatever("unable to parse configuration file")?;
    validate_signatures_config(config.signatures.as_ref(), &unknown_fields)?;
    Ok(config.signatures)
}

/// Validate the signature settings of a Rugix Ctrl configuration.
///
/// `unknown_fields` are the unknown fields of the whole configuration. Unknown
/// signature settings are rejected: later versions may add settings that restrict
/// which bundles a policy accepts, and by ignoring them, this version would accept
/// bundles that the configuration rejects. Also rejected are settings that contradict
/// each other or that would accept every signed bundle, such as a policy without
/// signers.
pub fn validate_signatures_config(
    config: Option<&SignaturesConfig>,
    unknown_fields: &[sidex::decode::Path],
) -> BundleResult<()> {
    let unsupported = unknown_fields
        .iter()
        .filter(|field| {
            matches!(field.segments().first(), Some(PathSegment::Key(key)) if &**key == "signatures")
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !unsupported.is_empty() {
        bail!("unsupported signature settings: {}", unsupported.join(", "));
    }
    match config {
        Some(config) => check_settings(config),
        None => Ok(()),
    }
}

/// Check the validation rules of the schema and the combination of settings.
fn check_settings(config: &SignaturesConfig) -> BundleResult<()> {
    sidex::validation::validate(config).whatever("invalid signature settings")?;
    if config.policies.is_some() && (config.roots.is_some() || config.algorithms.is_some()) {
        bail!("signature settings `roots` and `algorithms` cannot be combined with `policies`");
    }
    if config.algorithms.is_some() && config.roots.is_none() {
        bail!("signature setting `algorithms` requires `roots`");
    }
    Ok(())
}

/// Load root certificates, skipping those that cannot be loaded with a warning.
fn load_roots<P: AsRef<Path>>(
    paths: &[P],
    algorithms: Option<&[SignatureKeyAlgorithm]>,
) -> Vec<CmsVerifier> {
    paths
        .iter()
        .filter_map(|path| {
            let path = path.as_ref();
            let verifier = std::fs::read(path)
                .whatever("unable to read root certificate")
                .and_then(|cert_pem| root_verifier(&cert_pem, algorithms));
            match verifier {
                Ok(verifier) => Some(verifier),
                Err(error) => {
                    warn!(root = %path.display(), error = ?error, "unable to load signature root");
                    None
                }
            }
        })
        .collect()
}

/// Key algorithm of `rugix-pki` that a configured algorithm names.
fn pki_key_algorithm(algorithm: &SignatureKeyAlgorithm) -> KeyAlgorithm {
    match algorithm {
        SignatureKeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP256,
        SignatureKeyAlgorithm::EcdsaP384 => KeyAlgorithm::EcdsaP384,
        SignatureKeyAlgorithm::EcdsaP521 => KeyAlgorithm::EcdsaP521,
        SignatureKeyAlgorithm::Rsa => KeyAlgorithm::Rsa,
        SignatureKeyAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
        SignatureKeyAlgorithm::MlDsa44 => KeyAlgorithm::MlDsa44,
        SignatureKeyAlgorithm::MlDsa65 => KeyAlgorithm::MlDsa65,
        SignatureKeyAlgorithm::MlDsa87 => KeyAlgorithm::MlDsa87,
    }
}
