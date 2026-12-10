//! Low-level implementation of the bundle format and its structures.
//!
//! The bundle format is based on the *STLV encoding* specified and implemented in
//! [`stlv`].

use std::io::Write;
use std::io::{self};

use reportify::ResultExt;
use reportify::bail;

use crate::compression::CompressionFormat;
use crate::encryption::Cipher;
use byte_calc::NumBytes;
use rugix_chunker::ChunkerAlgorithm;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;

use crate::BundleResult;
use crate::format::stlv::Read as StlvRead;

use self::decode::Decode;
use self::decode::Decoder;
use self::decode::decode_slice;
use self::encode::Encode;
use self::macros::define_struct;
use self::stlv::AtomHead;
use self::stlv::Tag;
use self::stlv::write_atom_head;
use self::stlv::write_value;

mod macros;

pub(crate) mod decode;
pub mod encode;
pub mod stlv;
pub mod tags;

define_struct! {
    /// Bundle header.
    pub struct BundleHeader {
        /// Optional bundle manifest (JSON-encoded).
        pub manifest[BUNDLE_HEADER_MANIFEST]: Option<String>,
        /// Indicates whether the update is incremental.
        pub is_incremental[BUNDLE_HEADER_IS_INCREMENTAL]: bool,
        /// Hash algorithm to secure the bundle.
        pub hash_algorithm[BUNDLE_HEADER_HASH_ALGORITHM]: HashAlgorithm,
        /// Optional component metadata declared by the bundle.
        pub components[BUNDLE_HEADER_COMPONENTS]: Option<BundleComponents>,
        /// Payload index.
        pub payload_index[BUNDLE_HEADER_PAYLOAD_INDEX]: Vec<PayloadEntry>,
        /// Version of the bundle's line: the system's for system updates, its app's for
        /// app bundles.
        ///
        /// Older readers skip this optional field.
        pub version[BUNDLE_HEADER_VERSION]: Option<String>,
        /// Products that the bundle is built for.
        ///
        /// Older readers skip this optional field.
        pub products[BUNDLE_HEADER_PRODUCT]: Vec<String>,
    }
}

define_struct! {
    /// Component metadata declared by a bundle.
    pub struct BundleComponents {
        /// Component metadata files.
        pub files[BUNDLE_COMPONENTS_FILE]: Vec<BundleComponentFile>,
    }
}

impl BundleComponents {
    /// Create bundle-declared component metadata.
    pub fn new(files: Vec<BundleComponentFile>) -> Self {
        Self { files }
    }
}

define_struct! {
    /// Component metadata file declared by a bundle.
    pub struct BundleComponentFile {
        /// Path relative to the bundle's `components` directory.
        pub path[BUNDLE_COMPONENT_FILE_PATH]: String,
        /// Raw file data.
        pub data[BUNDLE_COMPONENT_FILE_DATA]: Bytes,
    }
}

impl BundleComponentFile {
    /// Create a bundle-declared component metadata file.
    pub fn new(path: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            data: Bytes { raw: data.into() },
        }
    }
}

define_struct! {
    /// Entry in the payload index of a bundle.
    pub struct PayloadEntry {
        /// Slot delivery. Read deliveries through [`PayloadEntry::delivery`].
        pub type_slot[PAYLOAD_ENTRY_TYPE_SLOT]: Option<SlotPayloadType>,
        /// Handler delivery. Read deliveries through [`PayloadEntry::delivery`].
        pub type_execute[PAYLOAD_ENTRY_TYPE_EXECUTE]: Option<ExecutePayloadType>,
        /// App file delivery. Read deliveries through [`PayloadEntry::delivery`].
        pub type_app_file[PAYLOAD_ENTRY_TYPE_APP_FILE]: Option<AppFilePayloadType>,
        /// App archive delivery. Read deliveries through [`PayloadEntry::delivery`].
        pub type_app_archive[PAYLOAD_ENTRY_TYPE_APP_ARCHIVE]: Option<AppArchivePayloadType>,
        /// Hash of the payload header.
        pub header_hash[PAYLOAD_ENTRY_HEADER_HASH]: Bytes,
        /// Hash of the payload file.
        pub file_hash[PAYLOAD_ENTRY_FILE_HASH]: Bytes,
        /// Delta encoding.
        pub delta_encoding[PAYLOAD_ENTRY_DELTA_ENCODING]: Option<DeltaEncoding>,
    }
}

/// How a payload is delivered to the device.
#[derive(Debug, Clone, Copy)]
pub enum PayloadDelivery<'entry> {
    /// Install the payload into a slot.
    Slot(&'entry SlotPayloadType),
    /// Pass the payload to a handler command.
    Execute(&'entry ExecutePayloadType),
    /// Install the payload as a file of an app.
    AppFile(&'entry AppFilePayloadType),
    /// Install the payload as an archive of an app.
    AppArchive(&'entry AppArchivePayloadType),
}

impl PayloadEntry {
    /// How the payload is delivered, or `None` unless it declares exactly one delivery.
    pub fn delivery(&self) -> Option<PayloadDelivery<'_>> {
        match (
            &self.type_slot,
            &self.type_execute,
            &self.type_app_file,
            &self.type_app_archive,
        ) {
            (Some(slot), None, None, None) => Some(PayloadDelivery::Slot(slot)),
            (None, Some(execute), None, None) => Some(PayloadDelivery::Execute(execute)),
            (None, None, Some(file), None) => Some(PayloadDelivery::AppFile(file)),
            (None, None, None, Some(archive)) => Some(PayloadDelivery::AppArchive(archive)),
            _ => None,
        }
    }
}

define_struct! {
    pub struct DeltaEncoding {
        pub format[DELTA_ENCODING_FORMAT]: DeltaEncodingFormat,
        pub inputs[DELTA_ENCODING_INPUT]: Vec<DeltaEncodingInput>,
        pub original_hash[DELTA_ENCODING_ORIGINAL_HASH]: HashDigest,
    }
}

define_struct! {
    pub struct DeltaEncodingInput {
        pub hashes[DELTA_ENCODING_INPUT_HASH]: Vec<HashDigest>,
    }
}

impl Decode for HashDigest {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        String::decode(decoder, atom)?
            .parse::<Self>()
            .whatever("invalid hash digest")
    }
}

impl Encode for HashDigest {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(writer, tag, self.to_string().as_bytes())
    }
}

define_struct! {
    /// Slot payload type: content installed into a slot.
    pub struct SlotPayloadType {
        pub slot[PAYLOAD_TYPE_SLOT_SLOT]: String,
    }
}

define_struct! {
    /// Execute payload type: content streamed into an update handler.
    pub struct ExecutePayloadType {
        pub handler[PAYLOAD_TYPE_EXECUTE_HANDLER]: Vec<String>,
    }
}

define_struct! {
    /// App file payload type: a single file written to a generation directory.
    pub struct AppFilePayloadType {
        /// App name.
        pub app[PAYLOAD_TYPE_APP_FILE_APP]: String,
        /// Relative path within the generation directory.
        pub path[PAYLOAD_TYPE_APP_FILE_PATH]: String,
        /// Unix file mode (e.g., 0o755 for executables).
        pub mode[PAYLOAD_TYPE_APP_FILE_MODE]: Option<u32>,
        /// Whether to keep the file in the content-addressed store.
        ///
        /// Older readers skip this optional field and write the file instead.
        pub store[PAYLOAD_TYPE_APP_FILE_STORE]: Option<bool>,
    }
}

define_struct! {
    /// App archive payload type: a tar archive extracted into a generation directory.
    pub struct AppArchivePayloadType {
        /// App name.
        pub app[PAYLOAD_TYPE_APP_ARCHIVE_APP]: String,
    }
}

define_struct! {
    /// Header of a payload.
    pub struct PayloadHeader {
        /// Block encoding.
        pub block_encoding[PAYLOAD_HEADER_BLOCK_ENCODING]: Option<BlockEncoding>,
    }
}

define_struct! {
    /// Signatures.
    #[derive(Default)]
    pub struct Signatures {
        /// Embedded CMS signatures.
        pub cms_signatures[SIGNATURES_CMS_SIGNATURE]: Vec<Bytes>,
    }
}

define_struct! {
    /// Payload block encoding.
    pub struct BlockEncoding {
        /// Chunker used for the encoding.
        pub chunker[BLOCK_ENCODING_CHUNKER]: ChunkerAlgorithm,
        /// Hash algorithm.
        pub hash_algorithm[BLOCK_ENCODING_HASH_ALGORITHM]: HashAlgorithm,
        /// Whether blocks have been deduplicated.
        pub deduplicated[BLOCK_ENCODING_DEDUPLICATED]: bool,
        pub compression[BLOCK_ENCODING_COMPRESSION]: Option<CompressionFormat>,
        /// Block index.
        pub block_hashes[BLOCK_ENCODING_BLOCK_HASHES]: Bytes,
        /// Block sizes.
        pub block_sizes[BLOCK_ENCODING_BLOCK_SIZES]: Option<Bytes>,
    }
}

define_struct! {
    /// Encoded block index.
    pub struct BlockIndex {
        pub chunker[BLOCK_INDEX_CHUNKER]: ChunkerAlgorithm,
        pub hash_algorithm[BLOCK_INDEX_HASH_ALGORITHM]: HashAlgorithm,
        pub block_hashes[BLOCK_INDEX_BLOCK_HASHES]: Bytes,
        pub block_sizes[BLOCK_INDEX_BLOCK_SIZES]: Bytes,
    }
}

impl BlockIndex {
    /// Decode exactly one standalone block-index file.
    pub fn decode_file(bytes: &[u8]) -> BundleResult<Self> {
        let mut decoder = Decoder::new(bytes, 32, NumBytes::new(bytes.len() as u64));
        let atom = decoder.next_atom_head()?;
        if !atom.is_start() || atom.tag() != tags::BLOCK_INDEX {
            bail!("expected a block index, found {atom:?}");
        }
        let index = Self::decode(&mut decoder, atom)?;
        if !decoder.into_inner().is_empty() {
            bail!("block index is followed by trailing bytes");
        }
        Ok(index)
    }
}

define_struct! {
    pub struct SignedMetadata {
        pub header_hash[SIGNED_METADATA_HEADER_HASH]: HashDigest,
    }
}

define_struct! {
    /// Header of an encrypted bundle.
    ///
    /// The [`BundleHeader`] of the bundle is encrypted into
    /// [`BundleEncryption::sealed_header`].
    pub struct SealedBundleHeader {
        /// Hash algorithm of the bundle header hash.
        pub hash_algorithm[BUNDLE_HEADER_HASH_ALGORITHM]: HashAlgorithm,
        /// Encryption parameters and the encrypted bundle header.
        pub encryption[BUNDLE_HEADER_ENCRYPTION]: BundleEncryption,
    }
}

define_struct! {
    /// Encryption parameters of an encrypted bundle.
    ///
    /// See [`crate::encryption`] for their meaning.
    pub struct BundleEncryption {
        /// Encryption scheme.
        pub scheme[ENCRYPTION_SCHEME]: u32,
        /// Cipher.
        pub cipher[ENCRYPTION_CIPHER]: Cipher,
        /// Random salt of the key derivation.
        pub salt[ENCRYPTION_SALT]: Bytes,
        /// Commitment to the content key.
        pub key_commitment[ENCRYPTION_KEY_COMMITMENT]: Bytes,
        /// Encrypted bundle header.
        pub sealed_header[ENCRYPTION_SEALED_HEADER]: Bytes,
    }
}

define_struct! {
    /// Payload header of an encrypted bundle, which encrypts a [`PayloadHeader`].
    pub struct SealedPayloadHeader {
        /// Encrypted payload header.
        pub sealed[PAYLOAD_HEADER_SEALED]: Bytes,
    }
}

define_struct! {
    /// Key envelopes embedded in a bundle.
    #[derive(Default)]
    pub struct KeyEnvelopes {
        /// Encoded key envelopes, each as stored in a key envelope file.
        pub entries[KEY_ENVELOPES_ENTRY]: Vec<Bytes>,
    }
}

define_struct! {
    /// Key envelope, wrapping a content key for recipients.
    pub struct KeyEnvelope {
        /// Format version of the envelope.
        pub version[KEY_ENVELOPE_VERSION]: u32,
        /// Commitment to the wrapped content key.
        pub key_commitment[KEY_ENVELOPE_KEY_COMMITMENT]: Bytes,
        /// Recipients holding a pre-shared key.
        pub psk_recipients[KEY_ENVELOPE_PSK_RECIPIENT]: Vec<PskRecipient>,
    }
}

define_struct! {
    /// Recipient of a key envelope holding a pre-shared key.
    pub struct PskRecipient {
        /// Identifier of the pre-shared key.
        pub key_id[PSK_RECIPIENT_KEY_ID]: Bytes,
        /// Content key wrapped with the pre-shared key.
        pub wrapped_key[PSK_RECIPIENT_WRAPPED_KEY]: Bytes,
    }
}

/// Bundle header as stored in a bundle, in the clear or sealed.
#[derive(Debug, Clone)]
pub(crate) enum StoredBundleHeader {
    /// Header of an unencrypted bundle.
    Plain(BundleHeader),
    /// Header of an encrypted bundle.
    Sealed(SealedBundleHeader),
}

impl StoredBundleHeader {
    /// Decode an encoded bundle header segment.
    pub(crate) fn decode(bytes: &[u8]) -> BundleResult<Self> {
        if segment_contains(bytes, tags::BUNDLE_HEADER_ENCRYPTION)? {
            decode_slice(bytes).map(Self::Sealed)
        } else {
            decode_slice(bytes).map(Self::Plain)
        }
    }

    /// Hash algorithm of the bundle header hash.
    pub(crate) fn hash_algorithm(&self) -> HashAlgorithm {
        match self {
            Self::Plain(header) => header.hash_algorithm,
            Self::Sealed(header) => header.hash_algorithm,
        }
    }
}

/// Whether the encoded segment `bytes` directly contains an atom with `tag`.
fn segment_contains(bytes: &[u8], tag: Tag) -> BundleResult<bool> {
    let mut decoder = Decoder::new(bytes, 32, NumBytes::new(bytes.len() as u64));
    let AtomHead::Start { tag: segment } = decoder.next_atom_head()? else {
        bail!("expected segment");
    };
    loop {
        match decoder.next_atom_head()? {
            AtomHead::End { tag: end } if end == segment => return Ok(false),
            atom if atom.tag() == tag => return Ok(true),
            atom => decoder.skip(atom)?,
        }
    }
}

/// Encodable and decodable bytes.
#[derive(Debug, Clone)]
pub struct Bytes {
    /// Raw byte vector.
    pub raw: Vec<u8>,
}

impl Encode for Bytes {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(writer, tag, &self.raw)
    }
}

impl Decode for Bytes {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        if !atom.is_value() {
            bail!("cannot decode `Bytes` from segment");
        }
        Ok(Self {
            raw: decoder.read_value()?,
        })
    }
}

impl Encode for HashAlgorithm {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(
            writer,
            tag,
            match self {
                HashAlgorithm::Sha512_256 => "sha512-256".as_bytes(),
                _ => self.name().as_bytes(),
            },
        )
    }
}

impl Decode for HashAlgorithm {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        String::decode(decoder, atom)?
            .parse::<Self>()
            .whatever("unknown hash algorithm")
    }
}

/// Encoding of a static delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaEncodingFormat {
    /// Xdelta.
    Xdelta,
}

impl Encode for DeltaEncodingFormat {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(
            writer,
            tag,
            match self {
                DeltaEncodingFormat::Xdelta => b"xdelta",
            },
        )
    }
}

impl Decode for DeltaEncodingFormat {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        match String::decode(decoder, atom)?.as_str() {
            "xdelta" => Ok(Self::Xdelta),
            format => bail!("unknown delta encoding format '{format}'"),
        }
    }
}

impl Encode for ChunkerAlgorithm {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(writer, tag, self.to_string().as_bytes())
    }
}

impl Decode for ChunkerAlgorithm {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        String::decode(decoder, atom)?
            .parse::<Self>()
            .whatever("unknown chunker algorithm")
    }
}

impl Encode for Cipher {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(writer, tag, self.as_str().as_bytes())
    }
}

impl Decode for Cipher {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        String::decode(decoder, atom)?
            .parse::<Self>()
            .whatever("unknown cipher")
    }
}

impl Encode for CompressionFormat {
    fn encode(&self, writer: &mut dyn Write, tag: Tag) -> io::Result<()> {
        write_value(writer, tag, self.as_str().as_bytes())
    }
}

impl Decode for CompressionFormat {
    fn decode<S: StlvRead>(decoder: &mut Decoder<S>, atom: AtomHead) -> BundleResult<Self> {
        String::decode(decoder, atom)?
            .parse::<Self>()
            .whatever("unknown compression format")
    }
}

#[cfg(test)]
mod tests {
    use super::Bytes;
    use super::ExecutePayloadType;
    use super::PayloadDelivery;
    use super::PayloadEntry;
    use super::SlotPayloadType;

    fn entry(slot: bool, execute: bool) -> PayloadEntry {
        PayloadEntry {
            type_slot: slot.then(|| SlotPayloadType {
                slot: "rootfs".to_owned(),
            }),
            type_execute: execute.then(|| ExecutePayloadType {
                handler: vec!["true".to_owned()],
            }),
            type_app_file: None,
            type_app_archive: None,
            header_hash: Bytes { raw: Vec::new() },
            file_hash: Bytes { raw: Vec::new() },
            delta_encoding: None,
        }
    }

    /// Verifies that a delivery is reported only if an entry declares exactly one.
    #[test]
    fn entries_declare_exactly_one_delivery() {
        assert!(matches!(
            entry(true, false).delivery(),
            Some(PayloadDelivery::Slot(slot)) if slot.slot == "rootfs"
        ));
        assert!(matches!(
            entry(false, true).delivery(),
            Some(PayloadDelivery::Execute(_))
        ));
        assert!(entry(false, false).delivery().is_none());
        assert!(entry(true, true).delivery().is_none());
    }

    mod versions {
        use std::io::Write;
        use std::io::{self};

        use reportify::bail;
        use si_crypto_hashes::HashAlgorithm;

        use super::super::BundleComponents;
        use super::super::BundleHeader;
        use super::super::PayloadEntry;
        use super::super::decode::Decoder;
        use super::super::decode::decode_slice;
        use super::super::encode::Encode;
        use super::super::encode::to_vec;
        use super::super::macros::define_struct;
        use super::super::stlv::AtomHead;
        use super::super::stlv::Read as StlvRead;
        use super::super::stlv::Tag;
        use super::super::stlv::write_atom_head;
        use super::super::tags;
        use crate::BundleResult;

        define_struct! {
            /// Bundle header as Rugix Ctrl 1.5.1 decodes it.
            pub struct LegacyBundleHeader {
                pub manifest[BUNDLE_HEADER_MANIFEST]: Option<String>,
                pub is_incremental[BUNDLE_HEADER_IS_INCREMENTAL]: bool,
                pub hash_algorithm[BUNDLE_HEADER_HASH_ALGORITHM]: HashAlgorithm,
                pub components[BUNDLE_HEADER_COMPONENTS]: Option<BundleComponents>,
                pub payload_index[BUNDLE_HEADER_PAYLOAD_INDEX]: Vec<PayloadEntry>,
            }
        }

        fn header() -> BundleHeader {
            BundleHeader {
                manifest: None,
                is_incremental: false,
                hash_algorithm: HashAlgorithm::Sha256,
                components: None,
                payload_index: Vec::new(),
                version: Some("2.1.0".to_owned()),
                products: vec!["gateway".to_owned(), "panel".to_owned()],
            }
        }

        /// Verifies that the version fields survive encoding and decoding.
        #[test]
        fn version_fields_round_trip() {
            let encoded = to_vec(&header(), tags::BUNDLE_HEADER);
            let decoded = decode_slice::<BundleHeader>(&encoded).unwrap();
            assert_eq!(decoded.version.as_deref(), Some("2.1.0"));
            assert_eq!(decoded.products, ["gateway", "panel"]);
        }

        /// Verifies that the version fields are compatible with the header format of
        /// Rugix Ctrl 1.5.1: a reader with only its fields skips them, so that
        /// versioned bundles stay installable on older devices.
        #[test]
        fn older_readers_skip_version_fields() {
            let encoded = to_vec(&header(), tags::BUNDLE_HEADER);
            let legacy = decode_slice::<LegacyBundleHeader>(&encoded).unwrap();
            assert!(!legacy.is_incremental);
            assert!(legacy.payload_index.is_empty());
        }

        /// Verifies that a header declaring its version twice is refused rather than
        /// read with either version.
        #[test]
        fn repeated_versions_are_refused() {
            let mut encoded = Vec::new();
            write_atom_head(
                &mut encoded,
                AtomHead::Start {
                    tag: tags::BUNDLE_HEADER,
                },
            )
            .unwrap();
            false
                .encode(&mut encoded, tags::BUNDLE_HEADER_IS_INCREMENTAL)
                .unwrap();
            HashAlgorithm::Sha256
                .encode(&mut encoded, tags::BUNDLE_HEADER_HASH_ALGORITHM)
                .unwrap();
            for version in ["1.0.0", "2.0.0"] {
                version
                    .to_owned()
                    .encode(&mut encoded, tags::BUNDLE_HEADER_VERSION)
                    .unwrap();
            }
            write_atom_head(
                &mut encoded,
                AtomHead::End {
                    tag: tags::BUNDLE_HEADER,
                },
            )
            .unwrap();
            assert!(decode_slice::<BundleHeader>(&encoded).is_err());
        }
    }
}
