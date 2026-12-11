//! Signing bundles and loading signature settings.
//!
//! A bundle signature is a CMS signature over the bundle's signed metadata, which
//! contains the hash of the bundle header. Signature policies and the check of
//! signatures against them belong to the trusted core, see
//! [`rugix_bundle_core::signatures`]. Rugix Ctrl and Rugix Bundler both use that check,
//! so a bundle that the bundler accepts is accepted by devices configured with the same
//! signature settings.
//!
//! External signers sign the [`signed_metadata`] of a bundle. [`check_matches_bundle`]
//! checks that a signature signs a given bundle and [`add_signature`] appends it.
//! [`load_device_signatures`] reads the root certificates, certificate revocation lists
//! (CRLs), and CRL issuer certificates that signature settings name.

use std::collections::BTreeMap;
use std::path::Path;

use reportify::ResultExt;
use rugix_bundle_core::schema::signatures::CtrlSignaturesConfig;
use rugix_bundle_core::schema::signatures::SignaturesConfig;
#[doc(inline)]
pub use rugix_bundle_core::signatures::*;
use tracing::warn;

use crate::BundleError;
use crate::BundleResult;
use crate::bundle_hash;
use crate::format;
use crate::format::Bytes;
use crate::format::SignedMetadata;
use crate::metadata::rewrite_optional_metadata;

/// Read the root certificates, CRLs, and CRL issuer certificates that `settings` name
/// and create the device's policies.
///
/// Files that cannot be read are treated as missing, see
/// [`DeviceSignatures::from_settings`].
pub fn load_device_signatures(
    settings: Option<&SignaturesConfig>,
) -> BundleResult<DeviceSignatures> {
    let mut files = BTreeMap::new();
    for path in settings
        .map(DeviceSignatures::file_paths)
        .unwrap_or_default()
    {
        match std::fs::read(path) {
            Ok(content) => {
                files.insert(path.to_owned(), content);
            }
            Err(error) => warn!(%path, ?error, "unable to read signature settings file"),
        }
    }
    DeviceSignatures::from_settings(settings, &files)
}

/// Read the signature settings of a Rugix Ctrl configuration file and validate them.
pub fn parse_ctrl_signatures_config(toml: &str) -> BundleResult<Option<SignaturesConfig>> {
    let (config, unknown_fields) =
        sidex::formats::toml::from_str_with_unknown::<CtrlSignaturesConfig>(toml)
            .whatever("unable to parse configuration file")?;
    validate_signatures_config(config.signatures.as_ref(), &unknown_fields)?;
    Ok(config.signatures)
}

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
    if exceeds_size_limit(signature) {
        return Err(BundleError::Limit.report("CMS signature exceeds the 64 KiB size limit"));
    }
    let inspection = rugix_pki::inspect_cms(signature).whatever("invalid CMS signature")?;
    let Some(content) = inspection.content else {
        reportify::bail!("CMS signature has no signed content");
    };
    if signed_header_hash(&content)? != bundle_hash(bundle)? {
        reportify::bail!("signature does not sign this bundle");
    }
    Ok(())
}

/// Append an externally produced CMS signature and atomically write a bundle copy.
///
/// The input and output must refer to different files. Existing signatures, optional
/// metadata unknown to this version, and encoded payloads are preserved; this function
/// stores the supplied signature without checking it, also if it exceeds
/// [`MAX_CMS_SIGNATURE_SIZE`]. See [`check_matches_bundle`].
pub fn add_signature(bundle: &Path, signature: Vec<u8>, out: &Path) -> BundleResult<()> {
    rewrite_optional_metadata(bundle, out, |_, metadata| {
        metadata
            .signatures
            .get_or_insert_with(Default::default)
            .cms_signatures
            .push(Bytes { raw: signature });
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;

    use rugix_pki::CmsSigner;
    use rugix_pki::CmsVerifier;
    use rugix_pki::KeyAlgorithm;

    use super::SignatureCheck;
    use super::SignaturePolicy;
    use super::SignerRequirement;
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

    fn check(bundle: &std::path::Path, policies: &[SignaturePolicy]) -> SignatureCheck {
        let source = BundleSource::from_seekable(File::open(bundle).unwrap()).unwrap();
        BundleReader::start(source)
            .unwrap()
            .inspect()
            .bundle()
            .check_signatures(policies, std::time::SystemTime::now())
    }

    /// Verifies that a signature is recognized as signing only its own bundle, that it is
    /// accepted only by its root and only with an allowed key algorithm, and that
    /// unsigned bundles are reported as such. A policy with two signers requires a
    /// signature from each, one signature can match both, and a later policy can accept
    /// a bundle that an earlier one rejects.
    #[test]
    fn signatures_are_checked_against_policies() {
        let directory = tempfile::tempdir().unwrap();
        let bundle_dir = directory.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        fs::write(bundle_dir.join("payloads/file"), b"payload").unwrap();
        fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"file\"\n\
             delivery = { type = \"app-file\", app = \"example\", path = \"file\" }\n\
             block-encoding = { chunker = \"fixed-64\" }\n",
        )
        .unwrap();
        let unsigned = directory.path().join("unsigned.rugixb");
        crate::builder::pack(&bundle_dir, &unsigned).unwrap();
        let (ca, signer) = pki();
        let (other_ca, other_signer) = pki();
        let sign = |signer: &Pem, bundle: &std::path::Path, out: &str| {
            let signature = CmsSigner::new(&signer.cert, &signer.key)
                .unwrap()
                .sign(&super::signed_metadata(bundle).unwrap())
                .unwrap();
            let out = directory.path().join(out);
            super::add_signature(bundle, signature, &out).unwrap();
            out
        };
        let signed = sign(&signer, &unsigned, "signed.rugixb");
        let cosigned = sign(&other_signer, &signed, "cosigned.rugixb");
        fs::write(bundle_dir.join("payloads/file"), b"other payload").unwrap();
        let other = directory.path().join("other.rugixb");
        crate::builder::pack(&bundle_dir, &other).unwrap();
        let other_signature = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&super::signed_metadata(&other).unwrap())
            .unwrap();
        super::check_matches_bundle(&other, &other_signature).unwrap();
        assert!(super::check_matches_bundle(&unsigned, &other_signature).is_err());
        let mismatched = directory.path().join("mismatched.rugixb");
        super::add_signature(&unsigned, other_signature, &mismatched).unwrap();

        let root = || CmsVerifier::new(&ca).unwrap();
        let other_root = || CmsVerifier::new(&other_ca).unwrap();
        let single = |roots| SignaturePolicy::single_signer(roots);
        assert!(matches!(
            check(&signed, &[single(vec![other_root(), root()])]),
            SignatureCheck::Verified { policy: 0, signatures } if signatures == [0]
        ));
        assert!(matches!(
            check(&signed, &[single(vec![other_root()])]),
            SignatureCheck::Rejected { unmatched } if unmatched[0].failures.len() == 1
        ));
        let post_quantum_only = root().with_allowed_key_algorithms(&[KeyAlgorithm::MlDsa65]);
        assert!(matches!(
            check(&signed, &[single(vec![post_quantum_only])]),
            SignatureCheck::Rejected { .. }
        ));
        assert!(matches!(
            check(&unsigned, &[single(vec![root()])]),
            SignatureCheck::Unsigned
        ));
        assert!(matches!(
            check(&mismatched, &[single(vec![root()])]),
            SignatureCheck::Rejected { unmatched } if format!("{:?}", unmatched[0].failures[0].error)
                .contains("signature covers a different bundle header")
        ));

        let two_signer_policy = || {
            SignaturePolicy::new(vec![
                SignerRequirement::new(vec![root()]),
                SignerRequirement::new(vec![other_root()]),
            ])
        };
        assert!(matches!(
            check(&signed, &[two_signer_policy()]),
            SignatureCheck::Rejected { unmatched }
                if unmatched.len() == 1 && unmatched[0].signer == 1
        ));
        assert!(matches!(
            check(&cosigned, &[two_signer_policy()]),
            SignatureCheck::Verified { policy: 0, signatures } if signatures == [0, 1]
        ));
        assert!(matches!(
            check(&signed, &[two_signer_policy(), single(vec![root()])]),
            SignatureCheck::Verified { policy: 1, .. }
        ));
        let overlapping = SignaturePolicy::new(vec![
            SignerRequirement::new(vec![root()]),
            SignerRequirement::new(vec![other_root(), root()]),
        ]);
        assert!(matches!(
            check(&signed, &[overlapping]),
            SignatureCheck::Verified { signatures, .. } if signatures == [0, 0]
        ));
    }

    /// Verifies that a signature exceeding the size limit is ignored, whether it comes
    /// before or after a valid signature, and that a bundle whose only signature is
    /// ignored satisfies no policy.
    #[test]
    fn oversized_signatures_are_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let bundle_dir = directory.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        fs::write(bundle_dir.join("payloads/file"), b"payload").unwrap();
        fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"file\"\n\
             delivery = { type = \"app-file\", app = \"example\", path = \"file\" }\n\
             block-encoding = { chunker = \"fixed-64\" }\n",
        )
        .unwrap();
        let unsigned = directory.path().join("unsigned.rugixb");
        crate::builder::pack(&bundle_dir, &unsigned).unwrap();
        let (ca, signer) = pki();
        let valid = CmsSigner::new(&signer.cert, &signer.key)
            .unwrap()
            .sign(&super::signed_metadata(&unsigned).unwrap())
            .unwrap();
        let oversized = vec![0; super::MAX_CMS_SIGNATURE_SIZE + 1];
        assert!(super::check_matches_bundle(&unsigned, &oversized).is_err());
        let sign = |bundle: &std::path::Path, signatures: Vec<Vec<u8>>, out: &str| {
            let mut input = bundle.to_path_buf();
            for (index, signature) in signatures.into_iter().enumerate() {
                let output = directory.path().join(format!("{out}-{index}.rugixb"));
                super::add_signature(&input, signature, &output).unwrap();
                input = output;
            }
            input
        };
        let policy = || {
            [SignaturePolicy::single_signer(vec![
                CmsVerifier::new(&ca).unwrap(),
            ])]
        };
        let oversized_first = sign(&unsigned, vec![oversized.clone(), valid.clone()], "first");
        assert!(matches!(
            check(&oversized_first, &policy()),
            SignatureCheck::Verified { policy: 0, signatures } if signatures == [1]
        ));
        let oversized_last = sign(&unsigned, vec![valid, oversized.clone()], "last");
        assert!(matches!(
            check(&oversized_last, &policy()),
            SignatureCheck::Verified { policy: 0, signatures } if signatures == [0]
        ));
        let only_oversized = sign(&unsigned, vec![oversized], "only");
        match check(&only_oversized, &policy()) {
            SignatureCheck::Rejected { unmatched } => {
                let failure = &unmatched[0].failures[0];
                assert_eq!(
                    crate::BundleError::of(&failure.error),
                    crate::BundleError::Limit
                );
                assert!(format!("{:?}", failure.error).contains("is ignored"));
            }
            check => panic!("unexpected signature check: {check:?}"),
        }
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
             delivery = { type = \"app-file\", app = \"example\", path = \"file\" }\n\
             block-encoding = { chunker = \"fixed-64\" }\n",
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
        let reader = BundleReader::start(source).unwrap().inspect();
        assert_eq!(
            reader.bundle().signatures().unwrap().cms_signatures.len(),
            1
        );
    }
}
