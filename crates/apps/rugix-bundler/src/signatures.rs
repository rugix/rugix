//! Signing bundles and verifying their signatures.

use std::fs::File;
use std::io::Read;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::signature::SignatureCheck;
use rugix_bundle::signature::add_signature;
use rugix_bundle::signature::check_matches_bundle;
use rugix_bundle::signature::check_signatures;
use rugix_bundle::signature::signed_metadata;

use crate::args::SignaturesCmd;

/// Run a `signatures` subcommand.
pub(crate) fn run(cmd: SignaturesCmd) -> BundleResult<()> {
    match cmd {
        SignaturesCmd::Add {
            bundle,
            signature,
            out,
        } => {
            let mut signature_bytes = Vec::new();
            File::open(&signature)
                .whatever("unable to open signature")?
                .take((rugix_bundle::signature::MAX_CMS_SIGNATURE_SIZE + 1) as u64)
                .read_to_end(&mut signature_bytes)
                .whatever("unable to read signature")?;
            check_matches_bundle(&bundle, &signature_bytes)?;
            add_signature(&bundle, signature_bytes, &out)?;
        }
        SignaturesCmd::List { bundle } => {
            let source = BundleSource::from_seekable(
                File::open(&bundle).whatever("unable to open bundle")?,
            )?;
            let reader = BundleReader::start(source, None)?;
            if let Some(signatures) = reader.signatures() {
                for (idx, signature) in signatures.cms_signatures.iter().enumerate() {
                    println!("CMS Signature {} (length={})", idx, signature.raw.len());
                }
            } else {
                println!("No signatures found");
            }
        }
        SignaturesCmd::Prepare { bundle, out } => {
            let metadata = signed_metadata(&bundle)?;
            std::fs::write(out, metadata).whatever("unable to write metadata")?;
        }
        SignaturesCmd::Sign {
            certs,
            bundle,
            cert,
            key,
            out,
        } => {
            let metadata = signed_metadata(&bundle)?;
            let cert_pem = std::fs::read(&cert).whatever("unable to read signer certificate")?;
            let key_pem = std::fs::read(&key).whatever("unable to read private key")?;
            let mut builder = rugix_pki::CmsSignerBuilder::new(&cert_pem, &key_pem)
                .whatever("unable to create CMS signer")?;
            for cert in certs {
                let cert_pem =
                    std::fs::read(&cert).whatever("unable to read intermediate certificate")?;
                builder = builder
                    .with_intermediate_cert(&cert_pem)
                    .whatever("unable to add intermediate certificate")?;
            }
            let signer = builder.build().whatever("unable to build CMS signer")?;
            let signature = signer.sign(&metadata).whatever("unable to sign bundle")?;
            add_signature(&bundle, signature, &out)?;
        }
        SignaturesCmd::Verify {
            algorithms,
            bundle,
            certs,
        } => {
            let source = BundleSource::from_seekable(
                File::open(&bundle).whatever("unable to open bundle")?,
            )?;
            let reader = BundleReader::start(source, None)?;
            let mut roots = Vec::new();
            for cert in &certs {
                let cert_pem = std::fs::read(cert)
                    .whatever_with(|_| format!("unable to read root certificate {cert:?}"))?;
                let verifier = rugix_pki::CmsVerifier::new(&cert_pem)
                    .whatever("unable to create CMS verifier")?;
                roots.push(if algorithms.is_empty() {
                    verifier
                } else {
                    verifier.with_allowed_key_algorithms(&algorithms)
                });
            }
            match check_signatures(&reader, &roots) {
                SignatureCheck::Verified { signature } => {
                    println!("Signature {signature} is valid.");
                }
                SignatureCheck::Rejected { failures } => {
                    for failure in failures {
                        eprintln!("Signature {}: {:?}", failure.signature, failure.error);
                    }
                    bail!("no valid signature found");
                }
                _ => bail!("no signatures found"),
            }
        }
    }
    Ok(())
}
