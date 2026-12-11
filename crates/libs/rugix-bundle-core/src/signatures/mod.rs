//! Signature policies, the device settings that declare them, and signature checks.
//!
//! A bundle signature is a CMS signature over the bundle's signed metadata, which
//! contains the hash of the stored bundle header. A [`SignaturePolicy`] requires a
//! signature from each of its signers. A [`SignerRequirement`] is matched by a signature
//! that verifies against one of its roots, each a [`CmsVerifier`] with the key
//! algorithms it accepts.
//!
//! [`DeviceSignatures::from_settings`] turns the signature settings of a device
//! configuration and the root certificates, certificate revocation lists (CRLs), and
//! CRL issuer certificates they name into policies. It performs no I/O: the caller reads
//! the files listed by [`DeviceSignatures::file_paths`]. Each CRL is bound to the root
//! or CRL issuer that signed it, and the chains to every root are checked against all
//! CRLs.
//!
//! Signatures larger than [`MAX_CMS_SIGNATURE_SIZE`] are ignored with a warning, so that
//! the limit can be raised later without making bundles that carry larger signatures
//! invalid for this version. Other signatures of such a bundle are still checked.

use std::collections::BTreeMap;

use reportify::ResultExt;
use reportify::bail;
use rugix_pki::CmsVerifier;
use rugix_pki::KeyAlgorithm;
use rugix_pki::RevocationList;
use sidex::decode::PathSegment;
use tracing::warn;

use crate::BundleResult;
use crate::schema::signatures::SignatureKeyAlgorithm;
use crate::schema::signatures::SignaturesConfig;

mod check;

pub use self::check::MAX_CMS_SIGNATURE_SIZE;
pub use self::check::SignatureCheck;
pub use self::check::SignatureFailure;
pub use self::check::UnmatchedSigner;
pub(crate) use self::check::check_signatures;
pub use self::check::exceeds_size_limit;
pub use self::check::signed_header_hash;
pub use self::check::validate_signatures;

/// Signatures that a bundle must carry to satisfy a policy.
pub struct SignaturePolicy {
    signers: Vec<SignerRequirement>,
}

impl SignaturePolicy {
    /// Create a policy requiring a signature for each of `signers`.
    pub fn new(signers: Vec<SignerRequirement>) -> Self {
        Self { signers }
    }

    /// Create a policy requiring one signature that verifies against one of `roots`.
    pub fn single_signer(roots: Vec<CmsVerifier>) -> Self {
        Self::new(vec![SignerRequirement::new(roots)])
    }
}

/// Signer whose signature a [`SignaturePolicy`] requires.
pub struct SignerRequirement {
    roots: Vec<CmsVerifier>,
}

impl SignerRequirement {
    /// Create a signer whose signature must verify against one of `roots`.
    pub fn new(roots: Vec<CmsVerifier>) -> Self {
        Self { roots }
    }
}

/// Signature policies declared by the signature settings of a device.
pub struct DeviceSignatures {
    policies: Vec<SignaturePolicy>,
    /// Whether the settings declare explicit `policies`, which a replacement root must
    /// not override.
    explicit_policies: bool,
    /// Key algorithms that the `roots` setting allows, which a replacement root keeps.
    root_algorithms: Option<Vec<SignatureKeyAlgorithm>>,
    /// CRLs that the chains to every root, including a replacement root, are checked
    /// against, or `None` if a configured CRL cannot be loaded, which makes every root
    /// unusable.
    revocation_lists: Option<Vec<RevocationList>>,
}

impl DeviceSignatures {
    /// Policies of signature settings, with the root certificates, CRLs, and CRL issuer
    /// certificates in `files` by the paths that the settings name.
    ///
    /// Roots that are missing from `files` or cannot be parsed are skipped with a
    /// warning, so a signer without usable roots matches no signature. Each CRL must be
    /// signed by a root or a CRL issuer with the CRL's issuer name. If a CRL is missing,
    /// cannot be parsed, or is not signed by such a certificate, every root is skipped,
    /// so that no signature counts without the check that the CRL would make. Without
    /// settings, there are no policies and no bundle is accepted by its signatures.
    pub fn from_settings(
        settings: Option<&SignaturesConfig>,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> BundleResult<Self> {
        let Some(settings) = settings else {
            return Ok(Self::none());
        };
        check_settings(settings)?;
        let revocation_lists = load_revocation_lists(settings, files);
        let load = |paths: &[sidex::types::Str], algorithms: Option<&[SignatureKeyAlgorithm]>| {
            let Some(revocation_lists) = &revocation_lists else {
                return Vec::new();
            };
            paths
                .iter()
                .filter_map(|path| {
                    let path: &str = path;
                    let verifier = match files.get(path) {
                        Some(pem) => root_verifier(pem, algorithms, revocation_lists),
                        None => Err(reportify::whatever!("root certificate is not available")),
                    };
                    verifier
                        .inspect_err(|error| {
                            warn!(root = %path, ?error, "unable to load signature root");
                        })
                        .ok()
                })
                .collect::<Vec<_>>()
        };
        let policies = match &settings.policies {
            Some(policies) => policies
                .iter()
                .map(|policy| {
                    SignaturePolicy::new(
                        policy
                            .signers
                            .iter()
                            .map(|signer| {
                                SignerRequirement::new(load(
                                    &signer.roots,
                                    signer.algorithms.as_deref(),
                                ))
                            })
                            .collect(),
                    )
                })
                .collect(),
            None => {
                let paths = settings.roots.as_deref().unwrap_or_default();
                if paths.is_empty() {
                    Vec::new()
                } else {
                    vec![SignaturePolicy::single_signer(load(
                        paths,
                        settings.algorithms.as_deref(),
                    ))]
                }
            }
        };
        Ok(Self {
            policies,
            explicit_policies: settings.policies.is_some(),
            root_algorithms: settings.algorithms.as_deref().map(<[_]>::to_vec),
            revocation_lists,
        })
    }

    /// No signature settings, which accept no bundle by its signatures.
    pub(crate) fn none() -> Self {
        Self {
            policies: Vec::new(),
            explicit_policies: false,
            root_algorithms: None,
            revocation_lists: Some(Vec::new()),
        }
    }

    /// Paths of the root certificates, CRLs, and CRL issuer certificates that the
    /// settings name.
    pub fn file_paths(settings: &SignaturesConfig) -> Vec<&str> {
        root_paths(settings)
            .chain(settings.crls.iter().flatten().map(|path| &**path))
            .chain(settings.crl_issuers.iter().flatten().map(|path| &**path))
            .collect()
    }

    /// The declared policies.
    pub fn policies(&self) -> &[SignaturePolicy] {
        &self.policies
    }

    /// Take the declared policies, for example to check signatures during inspection.
    pub fn into_policies(self) -> Vec<SignaturePolicy> {
        self.policies
    }

    /// Policies with the configured roots replaced by `root_pem`.
    ///
    /// The replacement keeps the key algorithms of the `roots` setting and the CRLs.
    /// Fails if the settings declare explicit policies, which may require several
    /// signatures, or if a configured CRL cannot be loaded.
    pub(crate) fn with_replaced_root(&self, root_pem: &[u8]) -> BundleResult<Vec<SignaturePolicy>> {
        self.check_root_replacement()?;
        let Some(revocation_lists) = &self.revocation_lists else {
            bail!("a configured CRL cannot be loaded");
        };
        let root = root_verifier(root_pem, self.root_algorithms.as_deref(), revocation_lists)
            .whatever("invalid root certificate")?;
        Ok(vec![SignaturePolicy::single_signer(vec![root])])
    }

    /// Fail if a replacement root would override explicit policies.
    pub(crate) fn check_root_replacement(&self) -> BundleResult<()> {
        if self.explicit_policies {
            bail!("an explicit root certificate cannot be used with configured signature policies");
        }
        Ok(())
    }
}

/// Create a verifier for a PEM-encoded root certificate that checks chains against
/// `revocation_lists`.
///
/// With `algorithms`, the verifier accepts only signatures with these key algorithms.
pub fn root_verifier(
    cert_pem: &[u8],
    algorithms: Option<&[SignatureKeyAlgorithm]>,
    revocation_lists: &[RevocationList],
) -> BundleResult<CmsVerifier> {
    let verifier = CmsVerifier::new(cert_pem)
        .whatever("unable to parse root certificate")?
        .with_revocation_lists(revocation_lists);
    Ok(match algorithms {
        Some(algorithms) => verifier.with_allowed_key_algorithms(
            &algorithms.iter().map(pki_key_algorithm).collect::<Vec<_>>(),
        ),
        None => verifier,
    })
}

/// Paths of the root certificates of the `roots` setting and of all policies.
fn root_paths(settings: &SignaturesConfig) -> impl Iterator<Item = &str> {
    let policy_roots = settings
        .policies
        .iter()
        .flatten()
        .flat_map(|policy| &policy.signers)
        .flat_map(|signer| &signer.roots);
    settings
        .roots
        .iter()
        .flatten()
        .chain(policy_roots)
        .map(|path| &**path)
}

/// Parse the CRLs of `settings` from `files` and authenticate them with the roots and
/// CRL issuers, or `None` with a warning if a CRL is missing or cannot be loaded.
fn load_revocation_lists(
    settings: &SignaturesConfig,
    files: &BTreeMap<String, Vec<u8>>,
) -> Option<Vec<RevocationList>> {
    for path in settings.crl_issuers.iter().flatten() {
        let path: &str = path;
        // Unusable roots are reported when their verifiers are created.
        if let Some(cert) = files.get(path)
            && let Err(error) = CmsVerifier::new(cert)
        {
            warn!(crl_issuer = %path, ?error, "unable to parse CRL issuer certificate");
        }
    }
    let issuers = root_paths(settings)
        .chain(settings.crl_issuers.iter().flatten().map(|path| &**path))
        .filter_map(|path| files.get(path).map(Vec::as_slice))
        .collect::<Vec<_>>();
    settings
        .crls
        .iter()
        .flatten()
        .map(|path| {
            let path: &str = path;
            let list: BundleResult<RevocationList> = match files.get(path) {
                Some(crl) => RevocationList::new(crl, &issuers).whatever("unable to load CRL"),
                None => Err(reportify::whatever!("CRL is not available")),
            };
            list.inspect_err(|error| {
                warn!(crl = %path, ?error, "unable to load CRL, no signature counts");
            })
            .ok()
        })
        .collect()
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
