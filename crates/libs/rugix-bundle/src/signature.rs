//! Creation and verification of bundle signatures.
//!
//! A bundle signature is a CMS signature over the bundle's signed metadata, which
//! contains the hash of the bundle header. [`check_signatures`] accepts a bundle if one
//! of its signatures verifies against one of the given trust roots and covers the header
//! the reader has read. Each [`CmsVerifier`] holds one root together with the key
//! algorithms it accepts, so restricting algorithms applies to every root.
//!
//! Rugix Ctrl and Rugix Bundler both use this check, so a bundle that the bundler
//! accepts is accepted by devices configured with the same roots and algorithms.
//!
//! External signers sign the [`signed_metadata`] of a bundle. [`check_matches_bundle`]
//! checks that a signature signs a given bundle and [`add_signature`] appends it.

use std::io::BufReader;
use std::path::Path;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_pki::CmsVerifier;

use crate::BUNDLE_HEADER_SIZE_LIMIT;
use crate::BundleError;
use crate::BundleResult;
use crate::SIGNATURES_SIZE_LIMIT;
use crate::atomic_output;
use crate::bundle_hash;
use crate::format;
use crate::format::Bytes;
use crate::format::SignedMetadata;
use crate::format::decode::decode_slice;
use crate::format::stlv::SeekReader;
use crate::format::stlv::write_segment_start;
use crate::paths_refer_to_same_file;
use crate::reader::BundleReader;
use crate::reader::expect_start;
use crate::reader::read_into_vec;
use crate::reader::read_optional_metadata;
use crate::reader::read_until_start;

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

/// Maximum DER-encoded CMS message size accepted in a bundle signature section.
pub const MAX_CMS_SIGNATURE_SIZE: usize = 16 * 1024;
const MAX_CMS_SIGNATURES: usize = 16;

/// Encode the header hash as the metadata to be signed by an external signer.
pub fn signed_metadata(bundle: &Path) -> BundleResult<Vec<u8>> {
    let hash = bundle_hash(bundle)?;
    let metadata = SignedMetadata { header_hash: hash };
    Ok(format::encode::to_vec(
        &metadata,
        format::tags::SIGNED_METADATA,
    ))
}

/// Check that an externally produced CMS signature signs the header of `bundle`.
///
/// This does not verify the signature itself or its certificates, which
/// [`check_signatures`] does. Run it before [`add_signature`] to catch
/// a signature of the wrong bundle.
pub fn check_matches_bundle(bundle: &Path, signature: &[u8]) -> BundleResult<()> {
    if signature.len() > MAX_CMS_SIGNATURE_SIZE {
        return Err(BundleError::Limit.report("CMS signature exceeds the 16 KiB size limit"));
    }
    let inspection = rugix_pki::inspect_cms(signature).whatever("invalid CMS signature")?;
    let Some(content) = inspection.content else {
        reportify::bail!("CMS signature has no signed content");
    };
    let metadata = decode_slice::<SignedMetadata>(&content)?;
    if metadata.header_hash != bundle_hash(bundle)? {
        reportify::bail!("signature does not sign this bundle");
    }
    Ok(())
}

/// Append an externally produced CMS signature and atomically write a bundle copy.
///
/// The input and output must refer to different files. Existing signatures, optional
/// metadata unknown to this version, and encoded payloads are preserved; this function
/// stores the supplied signature without checking it. See [`check_matches_bundle`].
pub fn add_signature(bundle: &Path, signature: Vec<u8>, out: &Path) -> BundleResult<()> {
    if paths_refer_to_same_file(bundle, out)? {
        reportify::bail!("input and output bundle must be different files");
    }
    let bundle_file =
        BufReader::new(std::fs::File::open(bundle).whatever("unable to open bundle file")?);
    let mut source = SeekReader::new(bundle_file)?;
    let _ = expect_start(&mut source, format::tags::BUNDLE)?;
    // Copy the header and unknown optional metadata as is.
    let mut leading_metadata = Vec::new();
    let start = read_until_start(
        &mut source,
        format::tags::BUNDLE_HEADER,
        Some(&mut leading_metadata),
    )?;
    let mut header_bytes = Vec::new();
    read_into_vec(
        &mut source,
        &mut header_bytes,
        start,
        BUNDLE_HEADER_SIZE_LIMIT,
    )?;
    let mut trailing_metadata = Vec::new();
    let mut signatures =
        read_optional_metadata(&mut source, Some(&mut trailing_metadata))?.unwrap_or_default();
    signatures.cms_signatures.push(Bytes { raw: signature });
    validate_signatures(&signatures)?;
    let signature_bytes = format::encode::to_vec(&signatures, format::tags::SIGNATURES);
    if signature_bytes.len() as u64 > SIGNATURES_SIZE_LIMIT.get() {
        return Err(BundleError::Limit.report("signature section exceeds the 256 KiB size limit"));
    }
    atomic_output(out, |bundle_file| {
        write_segment_start(bundle_file, format::tags::BUNDLE)
            .whatever("unable to write bundle root")?;
        bundle_file
            .write_all(&leading_metadata)
            .whatever("unable to write bundle metadata")?;
        bundle_file
            .write_all(&header_bytes)
            .whatever("unable to write bundle header")?;
        bundle_file
            .write_all(&signature_bytes)
            .whatever("unable to write signatures")?;
        bundle_file
            .write_all(&trailing_metadata)
            .whatever("unable to write bundle metadata")?;
        // At this point, we are in the payloads section in the source file.
        write_segment_start(bundle_file, format::tags::PAYLOADS)
            .whatever("unable to write payload section")?;
        // Closing tags are copied as well.
        std::io::copy(&mut source.into_inner(), bundle_file)
            .whatever("unable to copy bundle data")?;
        Ok(())
    })
}

/// Bound per-signature parsing work and the number of cryptographic attempts.
pub(crate) fn validate_signatures(signatures: &format::Signatures) -> BundleResult<()> {
    if signatures.cms_signatures.len() > MAX_CMS_SIGNATURES {
        return Err(BundleError::Limit.report("bundle exceeds the 16 CMS signature limit"));
    }
    if signatures
        .cms_signatures
        .iter()
        .any(|signature| signature.raw.len() > MAX_CMS_SIGNATURE_SIZE)
    {
        return Err(BundleError::Limit.report("CMS signature exceeds the 16 KiB size limit"));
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
            .sign(&super::signed_metadata(&unsigned).unwrap())
            .unwrap();
        let signed = directory.path().join("signed.rugixb");
        super::add_signature(&unsigned, signature, &signed).unwrap();
        fs::write(bundle_dir.join("payloads/file"), b"other payload").unwrap();
        let other = directory.path().join("other.rugixb");
        crate::builder::pack(&bundle_dir, &other).unwrap();
        let other_signature = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&super::signed_metadata(&other).unwrap())
            .unwrap();
        super::check_matches_bundle(&other, &other_signature).unwrap();
        assert!(super::check_matches_bundle(&unsigned, &other_signature).is_err());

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

    /// Verifies that adding a signature keeps optional metadata unknown to this version.
    #[test]
    fn signing_keeps_unknown_optional_metadata() {
        use crate::BUNDLE_HEADER_SIZE_LIMIT;
        use crate::format::stlv::Tag;
        use crate::format::stlv::write_segment_start;
        use crate::format::stlv::write_value;
        use crate::format::tags;
        use crate::reader::read_into_vec;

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
        let packed = directory.path().join("packed.rugixb");
        crate::builder::pack(&bundle_dir, &packed).unwrap();
        let bytes = fs::read(&packed).unwrap();
        let mut root = Vec::new();
        write_segment_start(&mut root, tags::BUNDLE).unwrap();
        let mut rest = &bytes[root.len()..];
        let mut header = Vec::new();
        let head = crate::reader::expect_start(&mut rest, tags::BUNDLE_HEADER).unwrap();
        read_into_vec(&mut rest, &mut header, head, BUNDLE_HEADER_SIZE_LIMIT).unwrap();
        let mut leading = Vec::new();
        write_value(&mut leading, Tag::from_bytes([0x80, 0, 0, 1]), b"leading").unwrap();
        let mut trailing = Vec::new();
        write_value(&mut trailing, Tag::from_bytes([0x80, 0, 0, 2]), b"trailing").unwrap();
        let extended = directory.path().join("extended.rugixb");
        fs::write(
            &extended,
            [&root, &leading, &header, &trailing, rest].concat(),
        )
        .unwrap();

        let (_, signer) = pki();
        let signature = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&super::signed_metadata(&extended).unwrap())
            .unwrap();
        let signed = directory.path().join("signed.rugixb");
        super::add_signature(&extended, signature, &signed).unwrap();
        let signed_bytes = fs::read(&signed).unwrap();
        for atom in [&leading, &trailing] {
            assert!(
                signed_bytes
                    .windows(atom.len())
                    .any(|window| window == &atom[..])
            );
        }
        let source = BundleSource::from_seekable(File::open(&signed).unwrap()).unwrap();
        let reader = BundleReader::start(source, None).unwrap();
        assert_eq!(reader.signatures().unwrap().cms_signatures.len(), 1);
    }
}
