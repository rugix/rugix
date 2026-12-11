//! Check of bundle signatures against signature policies.

use std::time::SystemTime;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_pki::CmsVerifier;
use tracing::warn;

use super::SignaturePolicy;
use super::SignerRequirement;
use crate::BundleError;
use crate::BundleResult;
use crate::format;
use crate::format::Bytes;
use crate::format::Signatures;
use crate::format::decode::decode_slice;

/// Maximum DER-encoded size of a CMS signature that is checked.
///
/// Post-quantum signatures need tens of KiB with their certificates, for example,
/// about 36 KB for ML-DSA-87 with three intermediate certificates. Larger signatures
/// are ignored.
pub const MAX_CMS_SIGNATURE_SIZE: usize = 64 * 1024;

/// Largest number of CMS signatures in a bundle.
const MAX_CMS_SIGNATURES: usize = 16;

const SIGNATURE_SIZE_EXCEEDED: &str = "CMS signature exceeds the 64 KiB size limit and is ignored";

/// Outcome of checking a bundle's signatures.
#[derive(Debug)]
pub enum SignatureCheck {
    /// The signatures satisfy a policy.
    Verified {
        /// Index of the satisfied policy.
        policy: usize,
        /// Index of the signature accepted for each of the policy's signers.
        signatures: Vec<usize>,
    },
    /// The bundle has no signatures.
    Unsigned,
    /// The signatures satisfy no policy.
    Rejected {
        /// Signers of the policies that no signature matches.
        unmatched: Vec<UnmatchedSigner>,
    },
}

/// Signer of a policy that no signature matches.
#[derive(Debug)]
pub struct UnmatchedSigner {
    /// Index of the policy.
    pub policy: usize,
    /// Index of the signer within the policy.
    pub signer: usize,
    /// Why each signature was rejected for the signer.
    pub failures: Vec<SignatureFailure>,
}

/// Reason for rejecting one signature.
#[derive(Debug)]
pub struct SignatureFailure {
    /// Index of the rejected signature.
    pub signature: usize,
    /// Why the signature was rejected.
    pub error: Report<BundleError>,
}

/// Whether a signature exceeds [`MAX_CMS_SIGNATURE_SIZE`] and is therefore ignored.
pub fn exceeds_size_limit(signature: &[u8]) -> bool {
    signature.len() > MAX_CMS_SIGNATURE_SIZE
}

/// Bound the number of cryptographic attempts.
///
/// The size of each signature is not checked here, as signature checks ignore
/// signatures that exceed [`MAX_CMS_SIGNATURE_SIZE`].
pub fn validate_signatures(signatures: &Signatures) -> BundleResult<()> {
    if signatures.cms_signatures.len() > MAX_CMS_SIGNATURES {
        return Err(BundleError::Limit.report("bundle exceeds the 16 CMS signature limit"));
    }
    Ok(())
}

/// Check the `signatures` of the stored header `header_raw` against `policies` with
/// certificates valid at `time`.
///
/// One signature can match several signers, also of the same policy.
pub(crate) fn check_signatures(
    header_raw: &[u8],
    signatures: Option<&Signatures>,
    policies: &[SignaturePolicy],
    time: SystemTime,
) -> SignatureCheck {
    let Some(signatures) = signatures else {
        return SignatureCheck::Unsigned;
    };
    for (index, signature) in signatures.cms_signatures.iter().enumerate() {
        if exceeds_size_limit(&signature.raw) {
            warn!(
                signature = index,
                size = signature.raw.len(),
                "ignoring CMS signature that exceeds the 64 KiB size limit"
            );
        }
    }
    let mut unmatched = Vec::new();
    for (policy_index, policy) in policies.iter().enumerate() {
        let mut matched = Vec::new();
        let mut policy_unmatched = Vec::new();
        for (signer_index, signer) in policy.signers.iter().enumerate() {
            match find_matching_signature(header_raw, &signatures.cms_signatures, signer, time) {
                Ok(signature) => matched.push(signature),
                Err(failures) => policy_unmatched.push(UnmatchedSigner {
                    policy: policy_index,
                    signer: signer_index,
                    failures,
                }),
            }
        }
        if policy_unmatched.is_empty() {
            return SignatureCheck::Verified {
                policy: policy_index,
                signatures: matched,
            };
        }
        unmatched.extend(policy_unmatched);
    }
    SignatureCheck::Rejected { unmatched }
}

/// Find the first signature that matches the signer, or why each signature does not.
fn find_matching_signature(
    header_raw: &[u8],
    signatures: &[Bytes],
    signer: &SignerRequirement,
    time: SystemTime,
) -> Result<usize, Vec<SignatureFailure>> {
    let mut failures = Vec::new();
    for (index, signature) in signatures.iter().enumerate() {
        if exceeds_size_limit(&signature.raw) {
            failures.push(SignatureFailure {
                signature: index,
                error: BundleError::Limit.report(SIGNATURE_SIZE_EXCEEDED),
            });
            continue;
        }
        match check_signature(header_raw, &signature.raw, &signer.roots, time) {
            Ok(()) => return Ok(index),
            Err(error) => failures.push(SignatureFailure {
                signature: index,
                error,
            }),
        }
    }
    Err(failures)
}

/// Read the bundle header hash from CMS signed content.
pub fn signed_header_hash(content: &[u8]) -> BundleResult<si_crypto_hashes::HashDigest> {
    Ok(decode_slice::<format::SignedMetadata>(content)?.header_hash)
}

/// Check that one CMS signature verifies against a root and covers the bundle header.
fn check_signature(
    header_raw: &[u8],
    signature: &[u8],
    roots: &[CmsVerifier],
    time: SystemTime,
) -> BundleResult<()> {
    let verified = CmsVerifier::verify_with_any_root(signature, roots, time)
        .whatever("signature does not verify against any trusted root")?;
    let hash = signed_header_hash(&verified.content).whatever("signed metadata is invalid")?;
    if hash != hash.algorithm().hash(header_raw) {
        bail!("signature covers a different bundle header");
    }
    Ok(())
}
