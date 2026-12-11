//! Signing bundles and verifying their signatures.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::BundleResult;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::signature::SignatureCheck;
use rugix_bundle::signature::SignaturePolicy;
use rugix_bundle::signature::add_signature;
use rugix_bundle::signature::check_matches_bundle;
use rugix_bundle::signature::load_device_signatures;
use rugix_bundle::signature::parse_ctrl_signatures_config;
use rugix_bundle::signature::signed_metadata;
use rugix_pki::CmsVerifier;
use rugix_pki::RevocationList;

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
            let reader = BundleReader::start(source)?.inspect();
            if let Some(signatures) = reader.bundle().signatures() {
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
                .whatever("unable to create CMS signer")?
                .with_signing_time(std::time::SystemTime::now());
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
            crls,
            crl_issuers,
            config,
            bundle,
            certs,
        } => {
            let policies = match config {
                Some(config) => load_config_policies(&config)?,
                None => {
                    let issuers = certs
                        .iter()
                        .chain(&crl_issuers)
                        .map(|path| {
                            std::fs::read(path)
                                .whatever_with(|_| format!("unable to read certificate {path:?}"))
                        })
                        .collect::<BundleResult<Vec<_>>>()?;
                    let revocation_lists = load_revocation_lists(&crls, &issuers)?;
                    vec![SignaturePolicy::single_signer(load_root_verifiers(
                        &certs,
                        &algorithms,
                        &revocation_lists,
                    )?)]
                }
            };
            let source = BundleSource::from_seekable(
                File::open(&bundle).whatever("unable to open bundle")?,
            )?;
            let reader = BundleReader::start(source)?.inspect();
            match reader
                .bundle()
                .check_signatures(&policies, std::time::SystemTime::now())
            {
                SignatureCheck::Verified { policy, signatures } => {
                    println!("Policy {policy} is satisfied by signatures {signatures:?}.");
                }
                SignatureCheck::Rejected { unmatched } => {
                    for signer in unmatched {
                        for failure in signer.failures {
                            eprintln!(
                                "Policy {}, signer {}, signature {}: {:?}",
                                signer.policy, signer.signer, failure.signature, failure.error
                            );
                        }
                    }
                    bail!("signatures satisfy no policy");
                }
                SignatureCheck::Unsigned => bail!("no signatures found"),
            }
        }
    }
    Ok(())
}

/// Load the signature policies of a Rugix Ctrl configuration file.
fn load_config_policies(path: &Path) -> BundleResult<Vec<SignaturePolicy>> {
    let config = std::fs::read_to_string(path).whatever("unable to read configuration file")?;
    let Some(signatures) = parse_ctrl_signatures_config(&config)? else {
        bail!("configuration file has no signature settings");
    };
    let policies = load_device_signatures(Some(&signatures))?.into_policies();
    if policies.is_empty() {
        bail!("configuration file has no signature roots or policies");
    }
    Ok(policies)
}

/// Create verifiers for root certificates, restricted to `algorithms` unless empty, that
/// check chains against `revocation_lists`.
fn load_root_verifiers(
    certs: &[PathBuf],
    algorithms: &[rugix_pki::KeyAlgorithm],
    revocation_lists: &[RevocationList],
) -> BundleResult<Vec<CmsVerifier>> {
    let mut roots = Vec::new();
    for cert in certs {
        let cert_pem = std::fs::read(cert)
            .whatever_with(|_| format!("unable to read root certificate {cert:?}"))?;
        let verifier = CmsVerifier::new(&cert_pem)
            .whatever_with(|_| format!("unable to parse root certificate {cert:?}"))?
            .with_revocation_lists(revocation_lists);
        roots.push(if algorithms.is_empty() {
            verifier
        } else {
            verifier.with_allowed_key_algorithms(algorithms)
        });
    }
    Ok(roots)
}

/// Load the certificate revocation lists at `paths` and authenticate them with
/// `issuers`, the PEM-encoded certificates of the CAs that may have issued them.
fn load_revocation_lists(
    paths: &[PathBuf],
    issuers: &[Vec<u8>],
) -> BundleResult<Vec<RevocationList>> {
    let issuers = issuers.iter().map(Vec::as_slice).collect::<Vec<_>>();
    paths
        .iter()
        .map(|path| {
            let crl =
                std::fs::read(path).whatever_with(|_| format!("unable to read CRL {path:?}"))?;
            RevocationList::new(&crl, &issuers)
                .whatever_with(|_| format!("unable to load CRL {path:?}"))
        })
        .collect()
}
