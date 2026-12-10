//! Inspect bundle metadata from files, forward streams, or HTTP without installing it.

use reportify::ResultExt;
use reportify::bail;
use rugix_authorization::VerificationOverrides;
use rugix_bundle::encryption::Cipher;
use rugix_bundle::format;
use rugix_bundle::format::PayloadDelivery;
use rugix_bundle::format::decode::decode_slice;
use rugix_bundle::reader::BundleReader;
use rugix_bundle_core::ParsedBundle;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use tracing::warn;

use crate::bundle::source::BundleInput;
use crate::bundle::source::InstallSource;
use crate::bundle::source::with_bundle_source;
use crate::components::bundle_component_declarations;
use crate::components::component_output;
use crate::error::CtrlResult;
use crate::schema::bundle::BundleAppArchiveDeliveryOutput;
use crate::schema::bundle::BundleAppFileDeliveryOutput;
use crate::schema::bundle::BundleCipherOutput;
use crate::schema::bundle::BundleComponentOutput;
use crate::schema::bundle::BundleDeliveryOutput;
use crate::schema::bundle::BundleDeltaInputOutput;
use crate::schema::bundle::BundleDeltaOutput;
use crate::schema::bundle::BundleEncryptionOutput;
use crate::schema::bundle::BundleExecuteDeliveryOutput;
use crate::schema::bundle::BundleInspectOutput;
use crate::schema::bundle::BundleManifestOutput;
use crate::schema::bundle::BundlePayloadOutput;
use crate::schema::bundle::BundleSignatureOutput;
use crate::schema::bundle::BundleSlotDeliveryOutput;
use crate::schema::bundle::BundleUpdateTypeOutput;

/// Inspect metadata without verifying signatures.
///
/// An encrypted bundle is decrypted with the keys of the device configuration and a
/// content key from `key_envelopes` or from the envelopes embedded in the bundle, but
/// only if its signatures satisfy the signature settings of the device configuration.
/// Otherwise, the key commitment that selects the content key would not be authentic.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn inspect(
    source: InstallSource,
    input: BundleInput,
    key_envelopes: &[Vec<u8>],
) -> CtrlResult<BundleInspectOutput> {
    let cancellation = Default::default();
    with_bundle_source(
        source,
        input,
        &Default::default(),
        &cancellation,
        |source, _, options| {
            let reader = BundleReader::start_with_options(source, options)
                .whatever("unable to read bundle")?;
            let parsed = reader.parsed();
            let encryption = encryption_output(parsed);
            let header_hash = parsed.header_hash(parsed.hash_algorithm());
            let signatures = parsed
                .signatures()
                .map(|signatures| {
                    signatures
                        .cms_signatures
                        .iter()
                        .map(|signature| signature_output(parsed, &signature.raw))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let output = if parsed.is_encrypted() {
                let reader = reader
                    .authenticate(
                        &crate::trust::DeviceConfiguration::load()?.trust()?,
                        &VerificationOverrides::none(),
                        key_envelopes,
                    )
                    .whatever(
                        "encrypted bundles are decrypted only if their signatures satisfy the \
                        signature settings",
                    )?;
                inspect_header(reader.bundle().header(), header_hash, signatures)?
            } else {
                let reader = reader.inspect();
                let header = reader.header().whatever("unable to read bundle header")?;
                inspect_header(header, header_hash, signatures)?
            };
            Ok(output.with_encryption(encryption))
        },
    )
    .map(|result| result.output)
}

/// Describe declared payloads using only the bundle header and signatures.
fn inspect_header(
    header: &format::BundleHeader,
    header_hash: HashDigest,
    signatures: Vec<BundleSignatureOutput>,
) -> CtrlResult<BundleInspectOutput> {
    let manifest = header.manifest.as_deref().and_then(|manifest| {
        manifest_output(manifest)
            .message("unable to inspect embedded bundle manifest")
            .log_warning()
    });
    let algorithm = header.hash_algorithm;
    let update_type = if header.is_incremental {
        BundleUpdateTypeOutput::Incremental
    } else {
        BundleUpdateTypeOutput::Full
    };
    let components = header
        .components
        .as_ref()
        .map(|components| {
            bundle_component_declarations(components).map(|components| {
                components
                    .into_iter()
                    .map(|(path, component)| {
                        BundleComponentOutput::new(path, component_output(&component))
                    })
                    .collect::<Vec<_>>()
            })
        })
        .transpose()?;
    let payloads = header
        .payload_index
        .iter()
        .map(|entry| {
            let delta = entry.delta_encoding.as_ref().map(|delta| {
                BundleDeltaOutput::new(
                    delta
                        .inputs
                        .iter()
                        .map(|input| {
                            BundleDeltaInputOutput::new(
                                input.hashes.iter().cloned().map(Into::into).collect(),
                            )
                        })
                        .collect(),
                    delta.original_hash.into(),
                )
            });
            Ok(BundlePayloadOutput::new(
                delivery_output(entry)?,
                payload_digest(algorithm, &entry.header_hash.raw)?.into(),
                payload_digest(algorithm, &entry.file_hash.raw)?.into(),
            )
            .with_delta(delta))
        })
        .collect::<CtrlResult<Vec<_>>>()?;
    Ok(BundleInspectOutput::new(
        header_hash.into(),
        algorithm.into(),
        update_type,
        payloads.into(),
        signatures.into(),
    )
    .with_components(components.map(Into::into))
    .with_manifest(manifest)
    .with_version(header.version.as_deref().map(Into::into))
    .with_version_floor(header.version_floor.as_deref().map(Into::into))
    .with_products((!header.products.is_empty()).then(|| {
        header
            .products
            .iter()
            .map(|product| product.as_str().into())
            .collect()
    })))
}

/// Describe the encryption of an encrypted bundle.
fn encryption_output(parsed: &ParsedBundle) -> Option<BundleEncryptionOutput> {
    let encryption = parsed.encryption()?;
    let commitment = parsed.key_commitment()?;
    Some(BundleEncryptionOutput::new(
        encryption.scheme,
        match encryption.cipher {
            Cipher::Aes256Gcm => BundleCipherOutput::Aes256Gcm,
            Cipher::ChaCha20Poly1305 => BundleCipherOutput::ChaCha20Poly1305,
        },
        commitment.to_string(),
        parsed.key_envelopes().len() as u32,
    ))
}

/// Decode the embedded object without interpreting manifest fields or encoding settings.
fn manifest_output(manifest: &str) -> CtrlResult<BundleManifestOutput> {
    sidex::formats::json::from_str(manifest).whatever("invalid manifest JSON object")
}

/// Attach the bundle's hash algorithm to a declared payload digest.
fn payload_digest(algorithm: HashAlgorithm, bytes: &[u8]) -> CtrlResult<HashDigest> {
    HashDigest::new(algorithm, bytes).whatever("invalid payload digest")
}

/// Require one delivery mechanism and convert it to the public inspection format.
fn delivery_output(entry: &format::PayloadEntry) -> CtrlResult<BundleDeliveryOutput> {
    Ok(match entry.delivery() {
        Some(PayloadDelivery::Slot(slot)) => {
            BundleDeliveryOutput::Slot(BundleSlotDeliveryOutput::new(slot.slot.clone()))
        }
        Some(PayloadDelivery::Execute(execute)) => {
            BundleDeliveryOutput::Execute(BundleExecuteDeliveryOutput::new(
                execute.handler.iter().cloned().map(Into::into).collect(),
            ))
        }
        Some(PayloadDelivery::AppFile(file)) => BundleDeliveryOutput::AppFile(
            BundleAppFileDeliveryOutput::new(file.app.clone(), file.path.clone())
                .with_mode(file.mode)
                .with_store(file.store),
        ),
        Some(PayloadDelivery::AppArchive(archive)) => BundleDeliveryOutput::AppArchive(
            BundleAppArchiveDeliveryOutput::new(archive.app.clone()),
        ),
        None => bail!("payload must declare exactly one delivery mechanism"),
    })
}

/// Preserve usable metadata and diagnostics even when a signature is malformed.
fn signature_output(parsed: &ParsedBundle, bytes: &[u8]) -> BundleSignatureOutput {
    if rugix_bundle::signature::exceeds_size_limit(bytes) {
        return BundleSignatureOutput::new(Default::default()).with_error(Some(
            "signature exceeds the 64 KiB size limit and is ignored".into(),
        ));
    }
    let inspection = match rugix_pki::inspect_cms(bytes) {
        Ok(inspection) => inspection,
        Err(error) => {
            return BundleSignatureOutput::new(Default::default())
                .with_error(Some(error.to_string().into()));
        }
    };
    let mut errors = inspection.errors;
    let header_matches = inspection.content.as_ref().and_then(|content| {
        match decode_slice::<format::SignedMetadata>(content) {
            Ok(metadata) => {
                Some(metadata.header_hash == parsed.header_hash(metadata.header_hash.algorithm()))
            }
            Err(error) => {
                errors.push(format!("unable to read signed bundle metadata: {error}"));
                None
            }
        }
    });
    BundleSignatureOutput::new(
        inspection
            .signer_subjects
            .into_iter()
            .map(Into::into)
            .collect(),
    )
    .with_header_matches(header_matches)
    .with_error(if errors.is_empty() {
        None
    } else {
        Some(errors.join("; ").into())
    })
}
