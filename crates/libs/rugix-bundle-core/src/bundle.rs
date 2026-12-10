//! Parsing, authentication, and decryption of bundle metadata.
//!
//! [`ParsedBundle::parse`] decodes the stored header and the unsigned metadata that the
//! caller located in a bundle. From there, two paths lead on:
//!
//! - [`ParsedBundle::authenticate`] checks the header against the device's trust
//!   configuration and decrypts it, yielding an [`AuthenticBundle`]. This is the only way
//!   to obtain payloads for installation.
//! - [`ParsedBundle::inspect`] yields an [`InspectedBundle`] for tools that show or
//!   unpack bundles without trusting them. Nothing converts it into an
//!   [`AuthenticBundle`].

use std::sync::Arc;

use byte_calc::ByteLen;
use byte_calc::NumBytes;
use std::time::SystemTime;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::AppFloor;
use rugix_admission::BundleVersions;
use rugix_admission::ComponentSource;
use rugix_admission::Installed;
use rugix_admission::Rejected;
use rugix_admission::Scope;
use rugix_admission::admit;
use rugix_admission::declared_components;
use rugix_admission::needs_installed;
use rugix_authorization::AdmissionOverride;
use rugix_authorization::VerificationOverrides;
use rugix_authorization::VersionOverride;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use tracing::info;
use tracing::warn;

use crate::BUNDLE_HEADER_SIZE_LIMIT;
use crate::BundleError;
use crate::BundleResult;
use crate::SIGNATURES_SIZE_LIMIT;
use crate::encryption::BundleKeys;
use crate::encryption::ContentKey;
use crate::encryption::KeyCommitment;
use crate::encryption::check_encryption;
use crate::encryption::envelope::KEY_ENVELOPES_SIZE_LIMIT;
use crate::encryption::envelope::MAX_EMBEDDED_KEY_ENVELOPES;
use crate::encryption::envelope::decode_embedded;
use crate::encryption::envelope::resolve_content_key;
use crate::encryption::envelope::validate_embedded;
use crate::format::BundleEncryption;
use crate::format::BundleHeader;
use crate::format::KeyEnvelope;
use crate::format::KeyEnvelopes;
use crate::format::PayloadDelivery;
use crate::format::PayloadEntry;
use crate::format::PayloadHeader;
use crate::format::SealedPayloadHeader;
use crate::format::Signatures;
use crate::format::StoredBundleHeader;
use crate::format::decode::decode_slice;
use crate::payload::Authentic;
use crate::payload::BundleId;
use crate::payload::DeltaOutputVerifier;
use crate::payload::Inspected;
use crate::payload::PayloadVerifier;
use crate::payload::Trust;
use crate::payload::VerifiedBundle;
use crate::payload::VerifiedPayload;
use crate::signatures::SignatureCheck;
use crate::signatures::SignaturePolicy;
use crate::signatures::check_signatures;
use crate::signatures::validate_signatures;
use crate::trust::TrustConfig;

/// Bundle metadata as stored, before authentication.
pub struct ParsedBundle {
    header_raw: Vec<u8>,
    hash_algorithm: HashAlgorithm,
    header: Option<BundleHeader>,
    encryption: Option<(BundleEncryption, KeyCommitment)>,
    signatures: Option<Signatures>,
    envelopes: Vec<KeyEnvelope>,
}

impl ParsedBundle {
    /// Decode the stored header `header_raw` and the encoded signature and key envelope
    /// segments, if the bundle has them.
    pub fn parse(
        header_raw: Vec<u8>,
        signatures: Option<&[u8]>,
        key_envelopes: Option<&[u8]>,
    ) -> BundleResult<Self> {
        let limit = |what: &str, bytes: &[u8], limit: NumBytes| {
            if bytes.byte_len() > limit {
                return Err(BundleError::Limit.report(format!("{what} exceeds the {limit} limit")));
            }
            Ok(())
        };
        limit("bundle header", &header_raw, BUNDLE_HEADER_SIZE_LIMIT)?;
        limit(
            "signature section",
            signatures.unwrap_or_default(),
            SIGNATURES_SIZE_LIMIT,
        )?;
        limit(
            "key envelope section",
            key_envelopes.unwrap_or_default(),
            KEY_ENVELOPES_SIZE_LIMIT,
        )?;
        let stored = StoredBundleHeader::decode(&header_raw)?;
        let hash_algorithm = stored.hash_algorithm();
        let (header, encryption) = match stored {
            StoredBundleHeader::Plain(header) => (Some(header), None),
            StoredBundleHeader::Sealed(header) => {
                let commitment = check_encryption(&header.encryption)?;
                (None, Some((header.encryption, commitment)))
            }
        };
        let signatures = signatures
            .map(|bytes| {
                let signatures = decode_slice::<Signatures>(bytes)?;
                validate_signatures(&signatures)?;
                Ok::<_, reportify::Report<BundleError>>(signatures)
            })
            .transpose()?;
        let envelopes = key_envelopes
            .map(|bytes| {
                let envelopes = decode_slice::<KeyEnvelopes>(bytes)?;
                validate_embedded(&envelopes)?;
                Ok::<_, reportify::Report<BundleError>>(decode_embedded(&envelopes))
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            header_raw,
            hash_algorithm,
            header,
            encryption,
            signatures,
            envelopes,
        })
    }

    /// Whether the bundle is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// Encryption parameters of an encrypted bundle.
    pub fn encryption(&self) -> Option<&BundleEncryption> {
        self.encryption.as_ref().map(|(encryption, _)| encryption)
    }

    /// Commitment to the content key of an encrypted bundle.
    pub fn key_commitment(&self) -> Option<KeyCommitment> {
        self.encryption.as_ref().map(|(_, commitment)| *commitment)
    }

    /// Valid key envelopes embedded in the bundle.
    pub fn key_envelopes(&self) -> &[KeyEnvelope] {
        &self.envelopes
    }

    /// Embedded signatures, not yet checked.
    pub fn signatures(&self) -> Option<&Signatures> {
        self.signatures.as_ref()
    }

    /// Hash of the stored header with `algorithm`.
    pub fn header_hash(&self, algorithm: HashAlgorithm) -> HashDigest {
        algorithm.hash(&self.header_raw)
    }

    /// Hash algorithm the bundle declares.
    pub fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash_algorithm
    }

    /// Authenticate the header with `trust` and `overrides`, then decrypt it.
    ///
    /// The header is authentic if it has the hash trusted by `overrides`, or else if its
    /// signatures satisfy one of the configured policies, or the replacement root of
    /// `overrides`. Only unencrypted bundles can skip authentication with `overrides`.
    /// An encrypted bundle is decrypted only once its header, with the key commitment
    /// that selects the content key, is authentic. The content key is unwrapped from
    /// `extra_envelopes` or the bundle's embedded envelopes with the configured keys.
    pub fn authenticate(
        self,
        trust: &TrustConfig,
        overrides: &VerificationOverrides,
        extra_envelopes: &[Vec<u8>],
    ) -> BundleResult<AuthenticBundle> {
        if overrides.root_cert().is_some() {
            trust.signatures.check_root_replacement()?;
        }
        let authentication = if let Some(expected) = overrides.header_hash() {
            if expected.algorithm().hash(&self.header_raw) != *expected {
                return Err(BundleError::Integrity.report("invalid header hash"));
            }
            Some(Authentication::TrustedHash)
        } else if self.is_encrypted() || !overrides.skips_verification() {
            let time = trust.verification_time;
            match overrides.root_cert() {
                Some(root) => self
                    .verify_signatures(&trust.signatures.with_replaced_root(root)?, time)
                    .map(|_| Authentication::ReplacementRoot),
                None => self.verify_signatures(trust.signatures.policies(), time),
            }
        } else {
            None
        };
        let authentication = match authentication {
            Some(authentication) => authentication,
            None if !overrides.skips_verification() => bail!("bundle verification failed"),
            None if self.is_encrypted() => bail!(
                "encrypted bundles require verified signatures or a bundle hash, refusing to \
                decrypt the bundle"
            ),
            None => {
                warn!("skipping bundle verification as explicitly requested");
                Authentication::Skipped
            }
        };
        let mut opened = OpenedHeader::from_parsed(self);
        if let Some(commitment) = opened.commitment {
            let content_key =
                resolve_device_key(trust, &commitment, &opened.envelopes, extra_envelopes)?;
            opened
                .unseal(&content_key)
                .whatever("unable to decrypt bundle")?;
            info!(%commitment, "decrypted bundle header");
        }
        Ok(AuthenticBundle {
            opened,
            authentication,
        })
    }

    /// Inspect the bundle without authenticating it.
    pub fn inspect(self) -> InspectedBundle {
        InspectedBundle {
            signatures: self.signatures.clone(),
            opened: OpenedHeader::from_parsed(self),
        }
    }

    /// Check the signatures against `policies` with certificates valid at `time` and log
    /// the outcome.
    fn verify_signatures(
        &self,
        policies: &[SignaturePolicy],
        time: Option<SystemTime>,
    ) -> Option<Authentication> {
        if policies.is_empty() {
            warn!("no signature roots or policies configured");
            return None;
        }
        let Some(time) = time else {
            warn!("no verification time for signer certificates");
            return None;
        };
        info!(policy_count = policies.len(), "checking bundle signatures");
        match check_signatures(&self.header_raw, self.signatures.as_ref(), policies, time) {
            SignatureCheck::Verified { policy, signatures } => {
                info!(policy, ?signatures, "bundle signatures satisfy policy");
                Some(Authentication::Signatures { policy })
            }
            SignatureCheck::Rejected { unmatched } => {
                for signer in &unmatched {
                    for failure in &signer.failures {
                        info!(
                            policy = signer.policy,
                            signer = signer.signer,
                            signature = failure.signature,
                            error = ?failure.error,
                            "signature does not match signer"
                        );
                    }
                }
                warn!("bundle signatures satisfy no signature policy");
                None
            }
            SignatureCheck::Unsigned => {
                warn!("signature policies configured but no signatures found");
                None
            }
        }
    }
}

/// How the header of an [`AuthenticBundle`] was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authentication {
    /// Signatures satisfy the configured policy with this index.
    Signatures {
        /// Index of the satisfied policy.
        policy: usize,
    },
    /// A signature chains to the root that an explicit override put in place of the
    /// configured roots.
    ReplacementRoot,
    /// The header has the hash trusted by an explicit override.
    TrustedHash,
    /// Authentication of an unencrypted bundle was skipped by an explicit override.
    Skipped,
}

/// Bundle whose header has been authenticated and, if encrypted, decrypted.
///
/// Created only by [`ParsedBundle::authenticate`].
pub struct AuthenticBundle {
    opened: OpenedHeader,
    authentication: Authentication,
}

impl AuthenticBundle {
    /// The authenticated, decrypted bundle header.
    pub fn header(&self) -> &BundleHeader {
        self.opened.header()
    }

    /// Hash of the stored header, with the algorithm the bundle declares.
    pub fn hash(&self) -> HashDigest {
        self.opened.hash()
    }

    /// How the header was accepted.
    pub fn authentication(&self) -> Authentication {
        self.authentication
    }

    /// What installing the bundle changes, derived from the deliveries of its payloads.
    ///
    /// Fails for bundles that mix app and system payloads, install payloads of several
    /// apps, or contain a payload without exactly one delivery.
    pub fn scope(&self) -> BundleResult<Scope> {
        let header = self.header();
        let mut app = None;
        let mut system = false;
        for (index, entry) in header.payload_index.iter().enumerate() {
            let name = match entry.delivery() {
                None => bail!("payload {index} must declare exactly one delivery"),
                Some(PayloadDelivery::Slot(_) | PayloadDelivery::Execute(_)) => {
                    system = true;
                    continue;
                }
                Some(PayloadDelivery::AppFile(file)) => &file.app,
                Some(PayloadDelivery::AppArchive(archive)) => &archive.app,
            };
            match app {
                Some(app) if app != name => {
                    bail!("bundle installs more than one app ({app:?} and {name:?})")
                }
                _ => app = Some(name),
            }
        }
        match (app, system) {
            (Some(_), true) => bail!("bundle mixes app and system payloads"),
            (Some(app), false) => Ok(Scope::App(app.clone())),
            (None, _) if header.is_incremental => Ok(Scope::Incremental),
            (None, _) => Ok(Scope::System),
        }
    }

    /// Whether admitting the bundle needs the installed components, see
    /// [`needs_installed`](rugix_admission::needs_installed).
    pub fn needs_installed(
        &self,
        policy: &AdmissionPolicy,
        skip: Option<&AdmissionOverride>,
    ) -> BundleResult<bool> {
        Ok(needs_installed(
            policy,
            &self.scope()?,
            self.header().components.is_some(),
            skip,
        ))
    }

    /// Versions and products that the bundle declares.
    ///
    /// Fails if the declarations are invalid, see [`BundleVersions::parse`].
    pub fn versions(&self) -> BundleResult<BundleVersions> {
        let header = self.header();
        BundleVersions::parse(
            header.version.as_deref(),
            header.version_floor.as_deref(),
            &header.products,
            matches!(self.scope()?, Scope::App(_)),
        )
        .whatever("invalid version or products in the bundle header")
    }

    /// Decide whether the bundle may be installed on a device with the `installed`
    /// components and the admission `policy`, and, for an app bundle, the `floor` of its
    /// app.
    ///
    /// `version_skip` skips the comparison with the minimum version, and `skip` the
    /// compatibility check. The installed components are needed only if
    /// [`AuthenticBundle::needs_installed`] says so. Only an admitted bundle provides its
    /// payloads for installation.
    pub fn admit<S: ComponentSource>(
        self,
        policy: &AdmissionPolicy,
        installed: Option<&Installed<S>>,
        floor: Option<AppFloor<'_>>,
        skip: Option<&AdmissionOverride>,
        version_skip: Option<&VersionOverride>,
    ) -> BundleResult<AdmissionOutcome<S>> {
        let scope = self.scope()?;
        let versions = self.versions()?;
        let declared = self
            .header()
            .components
            .as_ref()
            .map(|components| {
                let files = components
                    .files
                    .iter()
                    .map(|file| (file.path.as_str(), file.data.raw.as_slice()))
                    .collect::<Vec<_>>();
                declared_components(&files)
            })
            .transpose()
            .whatever("invalid bundle component metadata")?;
        Ok(admit(
            policy,
            installed,
            floor,
            &scope,
            &versions,
            declared.as_deref(),
            skip,
            version_skip,
        )
        .whatever("unable to decide on the admission of the bundle")?
        .map(|admitted| {
            (
                AdmittedBundle {
                    bundle: self,
                    scope,
                    versions,
                },
                admitted,
            )
        }))
    }
}

/// Admitted bundle with how it was admitted, or why it was rejected.
pub type AdmissionOutcome<S> = Result<(AdmittedBundle, Admitted<S>), Rejected<S>>;

/// Authentic bundle whose installation was admitted.
///
/// Created only by [`AuthenticBundle::admit`]. Installers read payloads only from
/// admitted bundles.
pub struct AdmittedBundle {
    bundle: AuthenticBundle,
    scope: Scope,
    versions: BundleVersions,
}

impl AdmittedBundle {
    /// The authenticated, decrypted bundle header.
    pub fn header(&self) -> &BundleHeader {
        self.bundle.header()
    }

    /// Hash of the stored header, with the algorithm the bundle declares.
    pub fn hash(&self) -> HashDigest {
        self.bundle.hash()
    }

    /// How the header was accepted.
    pub fn authentication(&self) -> Authentication {
        self.bundle.authentication()
    }

    /// What installing the bundle changes.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Check that `payloads` are the verified payloads of this bundle, one for each
    /// payload and in order.
    pub fn finish(&self, payloads: &[VerifiedPayload<Authentic>]) -> BundleResult<VerifiedBundle> {
        VerifiedBundle::new(
            self.bundle.opened.id,
            self.hash(),
            self.scope.clone(),
            self.versions.clone(),
            self.header().payload_index.len(),
            payloads,
        )
    }
}

/// Bundle opened for inspection, without authentication.
pub struct InspectedBundle {
    opened: OpenedHeader,
    signatures: Option<Signatures>,
}

impl InspectedBundle {
    /// The bundle header, unless the bundle is encrypted and not unsealed.
    pub fn header(&self) -> BundleResult<&BundleHeader> {
        self.opened
            .header
            .as_ref()
            .ok_or_else(|| whatever!("bundle is encrypted, its content key is required"))
    }

    /// Stored header bytes, whose hash is the bundle hash.
    pub fn header_raw(&self) -> &[u8] {
        &self.opened.header_raw
    }

    /// Hash of the stored header with `algorithm`.
    pub fn header_hash(&self, algorithm: HashAlgorithm) -> HashDigest {
        algorithm.hash(&self.opened.header_raw)
    }

    /// Hash algorithm the bundle declares.
    pub fn hash_algorithm(&self) -> HashAlgorithm {
        self.opened.hash_algorithm
    }

    /// Embedded signatures.
    pub fn signatures(&self) -> Option<&Signatures> {
        self.signatures.as_ref()
    }

    /// Check the embedded signatures against `policies` with certificates valid at
    /// `time`.
    pub fn check_signatures(
        &self,
        policies: &[SignaturePolicy],
        time: SystemTime,
    ) -> SignatureCheck {
        check_signatures(
            &self.opened.header_raw,
            self.signatures.as_ref(),
            policies,
            time,
        )
    }

    /// Encryption parameters of an encrypted bundle.
    pub fn encryption(&self) -> Option<&BundleEncryption> {
        self.opened.encryption.as_ref()
    }

    /// Commitment to the content key of an encrypted bundle.
    pub fn key_commitment(&self) -> Option<KeyCommitment> {
        self.opened.commitment
    }

    /// Valid key envelopes embedded in the bundle.
    pub fn key_envelopes(&self) -> &[KeyEnvelope] {
        &self.opened.envelopes
    }

    /// Whether the bundle is encrypted and its header has not been decrypted.
    pub fn is_sealed(&self) -> bool {
        self.opened.header.is_none()
    }

    /// Decrypt an encrypted bundle with an explicitly given content key.
    pub fn unseal(&mut self, key: &ContentKey) -> BundleResult<()> {
        self.opened.unseal(key)
    }
}

/// Access to the payloads of an opened bundle.
///
/// Implemented by [`AuthenticBundle`] and [`InspectedBundle`] only, so that bundle
/// readers can share their plumbing while installers name [`AuthenticBundle`].
pub trait OpenedBundle: sealed::Sealed {
    /// Trust marker of the bundle's blocks and payloads.
    type Trust: Trust;

    /// Header of a bundle whose payloads are read.
    fn payload_index_header(&self) -> BundleResult<&BundleHeader>;

    /// Check the encoded header of payload `index` against the bundle header, decrypt it
    /// if the bundle is encrypted, and create the verifier of the payload's blocks.
    ///
    /// Fails for payloads without a block encoding, whose blocks cannot be verified.
    fn payload(
        &self,
        index: usize,
        encoded_header: &[u8],
    ) -> BundleResult<PayloadVerifier<Self::Trust>>;

    /// Create the verifier of the output of delta payload `index`.
    fn delta_output(&self, index: usize) -> BundleResult<DeltaOutputVerifier<Self::Trust>>;
}

impl OpenedBundle for AdmittedBundle {
    type Trust = Authentic;

    fn payload_index_header(&self) -> BundleResult<&BundleHeader> {
        Ok(self.header())
    }

    fn payload(
        &self,
        index: usize,
        encoded_header: &[u8],
    ) -> BundleResult<PayloadVerifier<Authentic>> {
        self.bundle.opened.payload(index, encoded_header)
    }

    fn delta_output(&self, index: usize) -> BundleResult<DeltaOutputVerifier<Authentic>> {
        self.bundle.opened.delta_output(index)
    }
}

impl OpenedBundle for InspectedBundle {
    type Trust = Inspected;

    fn payload_index_header(&self) -> BundleResult<&BundleHeader> {
        self.header()
    }

    fn payload(
        &self,
        index: usize,
        encoded_header: &[u8],
    ) -> BundleResult<PayloadVerifier<Inspected>> {
        self.opened.payload(index, encoded_header)
    }

    fn delta_output(&self, index: usize) -> BundleResult<DeltaOutputVerifier<Inspected>> {
        self.opened.delta_output(index)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::AdmittedBundle {}
    impl Sealed for super::InspectedBundle {}
}

/// Stored header with its decoded or decrypted content and the keys of an encrypted
/// bundle.
struct OpenedHeader {
    id: BundleId,
    header_raw: Vec<u8>,
    hash_algorithm: HashAlgorithm,
    header: Option<BundleHeader>,
    encryption: Option<BundleEncryption>,
    commitment: Option<KeyCommitment>,
    envelopes: Vec<KeyEnvelope>,
    keys: Option<Arc<BundleKeys>>,
}

impl OpenedHeader {
    fn from_parsed(parsed: ParsedBundle) -> Self {
        let (encryption, commitment) = match parsed.encryption {
            Some((encryption, commitment)) => (Some(encryption), Some(commitment)),
            None => (None, None),
        };
        Self {
            id: BundleId::next(),
            header_raw: parsed.header_raw,
            hash_algorithm: parsed.hash_algorithm,
            header: parsed.header,
            encryption,
            commitment,
            envelopes: parsed.envelopes,
            keys: None,
        }
    }

    fn header(&self) -> &BundleHeader {
        self.header
            .as_ref()
            .expect("opened bundles are decrypted before their header is read")
    }

    fn hash(&self) -> HashDigest {
        self.hash_algorithm.hash(&self.header_raw)
    }

    /// Decrypt the header with `key`, which must match the commitment.
    fn unseal(&mut self, key: &ContentKey) -> BundleResult<()> {
        let (Some(encryption), Some(commitment)) = (&self.encryption, &self.commitment) else {
            bail!("bundle is not encrypted");
        };
        if !commitment.matches(key) {
            return Err(BundleError::Integrity.report("content key does not match the bundle"));
        }
        let keys = BundleKeys::derive(key, encryption.cipher, &encryption.salt.raw)?;
        let header =
            decode_slice::<BundleHeader>(&keys.open_header(encryption.sealed_header.raw.clone())?)?;
        if header.hash_algorithm != self.hash_algorithm {
            bail!("sealed bundle header uses a different hash algorithm");
        }
        self.header = Some(header);
        self.keys = Some(Arc::new(keys));
        Ok(())
    }

    fn entry(&self, index: usize) -> BundleResult<(&BundleHeader, &PayloadEntry)> {
        let Some(header) = &self.header else {
            bail!("bundle is encrypted, its content key is required");
        };
        let entry = header
            .payload_index
            .get(index)
            .ok_or_else(|| whatever!("payload {index} is not in the bundle header"))?;
        Ok((header, entry))
    }

    fn delta_output<T: Trust>(&self, index: usize) -> BundleResult<DeltaOutputVerifier<T>> {
        let (_, entry) = self.entry(index)?;
        let Some(delta_encoding) = &entry.delta_encoding else {
            bail!("payload {index} is not a delta payload");
        };
        Ok(DeltaOutputVerifier::new(
            self.id,
            index,
            delta_encoding.original_hash,
        ))
    }

    fn payload<T: Trust>(&self, index: usize, encoded: &[u8]) -> BundleResult<PayloadVerifier<T>> {
        let (header, entry) = self.entry(index)?;
        if header.hash_algorithm.hash(encoded).as_bytes() != entry.header_hash.raw {
            return Err(BundleError::Integrity.report("invalid payload header hash"));
        }
        let payload_header = match &self.keys {
            Some(keys) => {
                let sealed = decode_slice::<SealedPayloadHeader>(encoded)?;
                decode_slice::<PayloadHeader>(&keys.open_payload_header(index, sealed.sealed.raw)?)?
            }
            None => decode_slice::<PayloadHeader>(encoded)?,
        };
        // Every block is verified before it is used, which requires a block encoding.
        let Some(block_encoding) = payload_header.block_encoding else {
            bail!(
                "payload {index} has no block encoding, which this version does not \
                support; rebuild the bundle with `block-encoding` set for every payload"
            );
        };
        // Encryption changes the size of every block, so a fixed block size cannot locate
        // encrypted blocks.
        if self.keys.is_some() && block_encoding.block_sizes.is_none() {
            bail!("encrypted payloads must use a block encoding with block sizes");
        }
        PayloadVerifier::new(
            self.id,
            index,
            entry.delta_encoding.is_some(),
            self.keys.clone(),
            block_encoding,
            header.hash_algorithm,
            entry.file_hash.raw.clone(),
        )
    }
}

/// Unwrap the content key with `commitment` with the device's keys.
fn resolve_device_key(
    trust: &TrustConfig,
    commitment: &KeyCommitment,
    embedded: &[KeyEnvelope],
    extra_envelopes: &[Vec<u8>],
) -> BundleResult<ContentKey> {
    if extra_envelopes.len() > MAX_EMBEDDED_KEY_ENVELOPES {
        bail!("at most {MAX_EMBEDDED_KEY_ENVELOPES} key envelopes may be given");
    }
    let mut envelopes = extra_envelopes
        .iter()
        .filter_map(|envelope| {
            KeyEnvelope::decode(envelope)
                .inspect_err(|error| warn!(?error, "skipping invalid key envelope"))
                .ok()
        })
        .collect::<Vec<_>>();
    envelopes.extend(embedded.iter().cloned());
    resolve_content_key(commitment, &envelopes, &trust.keys)
        .whatever("unable to obtain the content key of the encrypted bundle")
}
