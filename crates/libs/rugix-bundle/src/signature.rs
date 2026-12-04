//! Verification of bundle signatures.
//!
//! A bundle signature is a CMS signature over the bundle's signed metadata, which
//! contains the hash of the bundle header. [`check_signatures`] accepts a bundle if one
//! of its signatures verifies against one of the given trust roots and covers the header
//! the reader has read. Each [`CmsVerifier`] holds one root together with the key
//! algorithms it accepts, so restricting algorithms applies to every root.
//!
//! Rugix Ctrl and Rugix Bundler both use this check, so a bundle that the bundler
//! accepts is accepted by devices configured with the same roots and algorithms.

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_pki::CmsVerifier;

use crate::BundleError;
use crate::BundleResult;
use crate::format;
use crate::format::decode::decode_slice;
use crate::reader::BundleReader;

/// Outcome of checking a bundle's signatures.
#[derive(Debug)]
#[non_exhaustive]
pub enum SignatureCheck {
    /// A signature from one of the roots covers the bundle header.
    Verified {
        /// Index of the accepted signature.
        signature: usize,
    },
    /// The bundle has no signatures.
    Unsigned,
    /// No signature verifies against the roots and covers the bundle header.
    Rejected {
        /// Why each signature was rejected.
        failures: Vec<SignatureFailure>,
    },
}

impl SignatureCheck {
    /// Whether a signature has been accepted.
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

/// Reason for rejecting one signature.
#[derive(Debug)]
pub struct SignatureFailure {
    /// Index of the rejected signature.
    pub signature: usize,
    /// Why the signature was rejected.
    pub error: Report<BundleError>,
}

/// Check the signatures of the bundle `reader` against the given trust roots.
pub fn check_signatures(reader: &BundleReader, roots: &[CmsVerifier]) -> SignatureCheck {
    let Some(signatures) = reader.signatures() else {
        return SignatureCheck::Unsigned;
    };
    let mut failures = Vec::new();
    for (index, signature) in signatures.cms_signatures.iter().enumerate() {
        match check_signature(reader, &signature.raw, roots) {
            Ok(()) => return SignatureCheck::Verified { signature: index },
            Err(error) => failures.push(SignatureFailure {
                signature: index,
                error,
            }),
        }
    }
    SignatureCheck::Rejected { failures }
}

/// Check that one CMS signature verifies against a root and covers the bundle header.
fn check_signature(
    reader: &BundleReader,
    signature: &[u8],
    roots: &[CmsVerifier],
) -> BundleResult<()> {
    let verified = CmsVerifier::verify_with_any_root(signature, roots)
        .whatever("signature does not verify against any trusted root")?;
    let metadata = decode_slice::<format::SignedMetadata>(&verified.content)
        .whatever("signed metadata is invalid")?;
    if metadata.header_hash != reader.header_hash(metadata.header_hash.algorithm()) {
        bail!("signature covers a different bundle header");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;

    use rugix_pki::CmsSigner;
    use rugix_pki::CmsVerifier;
    use rugix_pki::KeyAlgorithm;

    use super::SignatureCheck;
    use super::check_signatures;
    use crate::reader::BundleReader;
    use crate::reader::BundleSource;

    /// Certificate and key in PEM format.
    struct Pem {
        cert: Vec<u8>,
        key: Vec<u8>,
    }

    /// Create a CA certificate and a signer certificate and key issued by it.
    fn pki() -> (Vec<u8>, Pem) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = rcgen::CertificateParams::new(["Test CA".to_string()])
            .unwrap()
            .self_signed(&ca_key)
            .unwrap();
        let signer_key = rcgen::KeyPair::generate().unwrap();
        let signer_cert = rcgen::CertificateParams::new(["Test Signer".to_string()])
            .unwrap()
            .signed_by(&signer_key, &ca_cert, &ca_key)
            .unwrap();
        (
            ca_cert.pem().into_bytes(),
            Pem {
                cert: signer_cert.pem().into_bytes(),
                key: signer_key.serialize_pem().into_bytes(),
            },
        )
    }

    fn check(bundle: &std::path::Path, roots: &[CmsVerifier]) -> SignatureCheck {
        let source = BundleSource::from_seekable(File::open(bundle).unwrap()).unwrap();
        check_signatures(&BundleReader::start(source, None).unwrap(), roots)
    }

    /// Verifies that a signature is recognized as signing only its own bundle, that it is
    /// accepted only by its root and only with an allowed key algorithm, and that
    /// unsigned bundles are reported as such.
    #[test]
    fn signatures_are_checked_against_roots_and_algorithms() {
        let directory = tempfile::tempdir().unwrap();
        let bundle_dir = directory.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        fs::write(bundle_dir.join("payloads/file"), b"payload").unwrap();
        fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"file\"\n\
             delivery = { type = \"app-file\", app = \"example\", path = \"file\" }\n",
        )
        .unwrap();
        let unsigned = directory.path().join("unsigned.rugixb");
        crate::builder::pack(&bundle_dir, &unsigned).unwrap();
        let (ca, signer) = pki();
        let (other_ca, _) = pki();
        let signature = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&crate::signed_metadata(&unsigned).unwrap())
            .unwrap();
        let signed = directory.path().join("signed.rugixb");
        crate::add_bundle_signature(&unsigned, signature, &signed).unwrap();
        fs::write(bundle_dir.join("payloads/file"), b"other payload").unwrap();
        let other = directory.path().join("other.rugixb");
        crate::builder::pack(&bundle_dir, &other).unwrap();
        let other_signature = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&crate::signed_metadata(&other).unwrap())
            .unwrap();
        crate::check_signed_bundle(&other, &other_signature).unwrap();
        assert!(crate::check_signed_bundle(&unsigned, &other_signature).is_err());

        let root = || CmsVerifier::new(&ca).unwrap();
        let other_root = || CmsVerifier::new(&other_ca).unwrap();
        assert!(matches!(
            check(&signed, &[other_root(), root()]),
            SignatureCheck::Verified { signature: 0 }
        ));
        assert!(matches!(
            check(&signed, &[other_root()]),
            SignatureCheck::Rejected { failures } if failures.len() == 1
        ));
        let post_quantum_only = root().with_allowed_key_algorithms(&[KeyAlgorithm::MlDsa65]);
        assert!(matches!(
            check(&signed, &[post_quantum_only]),
            SignatureCheck::Rejected { .. }
        ));
        assert!(matches!(
            check(&unsigned, &[root()]),
            SignatureCheck::Unsigned
        ));
    }
}
