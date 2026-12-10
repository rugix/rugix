//! Consume Rugix bundles and deliver verified payload bytes without staging a
//! complete bundle.
//!
//! [`BundleReader`] owns a [`BundleSource`] and reads the bundle's metadata. Opening the
//! bundle through the trusted core yields a [`PayloadsReader`], which lends one
//! [`PayloadReader`] at a time.
//! [`PayloadTarget`] receives decoded output, [`StoredBlockProvider`] supplies local
//! reuse candidates, and [`BundleProgress`] reports logical consumption progress.
//!
//! # Consuming a Bundle
//!
//! Supply a [`BundleSource`] to [`BundleReader::start`], open the bundle with
//! [`BundleReader::authenticate`] or [`BundleReader::inspect`], and consume each
//! [`PayloadReader`] through [`PayloadReader::decode_into`] or
//! [`PayloadReader::skip`] before requesting the next payload. Successful
//! consumption of the final payload also validates the closing bundle framing.
//!
//! ```
//! use std::fs::{File, OpenOptions};
//! use reportify::ResultExt;
//! use rugix_bundle::BundleResult;
//! use rugix_bundle::reader::{BundleReader, BundleSource};
//! use rugix_admission::{AdmissionPolicy, BundlePolicy};
//! use rugix_authorization::{Authority, InstallRequest};
//! use rugix_bundle_core::TrustConfig;
//! # fn main() -> BundleResult<()> {
//! # let temporary = tempfile::tempdir().whatever("unable to create example directory")?;
//! # let directory = temporary.path();
//! # std::fs::create_dir(directory.join("payloads")).whatever("unable to create payload directory")?;
//! # std::fs::write(directory.join("payloads/example.img"), b"example payload").whatever("unable to write example payload")?;
//! # std::fs::write(directory.join("rugix-bundle.toml"), r#"
//! # update-type = "full"
//! # [[payloads]]
//! # filename = "example.img"
//! # delivery = { type = "slot", slot = "example" }
//! # block-encoding = { chunker = "fixed-64" }
//! # "#).whatever("unable to write example manifest")?;
//! # let bundle_path = directory.join("example.rugixb");
//! # let expected_hash = rugix_bundle::builder::pack(directory, &bundle_path)?;
//! # let output_directory = directory;
//! let source = BundleSource::from_seekable(
//!     File::open(bundle_path).whatever("unable to open bundle")?,
//! )?;
//! // Root trusts the bundle with the expected hash.
//! let request = InstallRequest {
//!     bundle_hash: Some(expected_hash),
//!     ..InstallRequest::default()
//! };
//! let authorized = Authority::root_operator()
//!     .authorize_install(&request)
//!     .whatever("unable to authorize the installation")?;
//! let bundle = BundleReader::start(source)?.authenticate(
//!     &TrustConfig::empty(),
//!     authorized.overrides(),
//!     &[],
//! )?;
//! // Admit the bundle, which declares no components.
//! let policy = AdmissionPolicy::from_device_configuration(false, BundlePolicy::new());
//! let Ok((mut bundle, _)) = bundle.admit::<()>(&policy, None, None, None, None)? else {
//!     panic!("the bundle is incompatible");
//! };
//!
//! let mut payloads = Vec::new();
//! while let Some(payload) = bundle.next_payload()? {
//!     let target = OpenOptions::new()
//!         .create(true).truncate(true).read(true).write(true)
//!         .open(output_directory.join(format!("payload-{}.img", payload.idx())))
//!         .whatever("unable to open payload target")?;
//!     let decoded = payload.decode_into(target, None, &mut |progress| {
//!         println!("consumed {}", progress.bytes_read);
//!     })?;
//!     println!("installed {}", decoded.payload.size());
//!     payloads.push(decoded.payload.into_payload()?);
//! }
//! // Proof that every payload of the bundle was verified.
//! let verified = bundle.bundle().finish(&payloads)?;
//! # let _ = verified;
//! # Ok(())
//! # }
//! ```
//!
//! [`BundleReader::authenticate`] checks the header against the device's trust
//! configuration in the trusted core, [`rugix_bundle_core`], before any payload can be
//! read. Installers accept only the resulting [`AuthenticReader`]. Readers opened with
//! [`BundleReader::inspect`] check payloads only against the bundle's own header.
//!
//! # Sources and Ownership
//!
//! [`BundleSource::RangeSource`] owns a shareable [`RangeSource`]. It opens
//! independent readers for half-open encoded byte ranges; concurrent reads keep
//! separate positions. [`BundleSource::StreamSource`] owns one forward reader.
//! [`BundleSource::from_seekable`] adapts files and other seekable inputs by
//! serializing seek/read pairs while preserving each range reader's position.
//!
//! The bundle reader owns its source and its private buffered parser position.
//! Sequential reading and skipping are implementation details of [`format::stlv`].
//! Payload acquisition obtains range access internally, independently of framing.
//! HTTP support belongs in a source backend: its connection pool, capability
//! probe, transport retries, and traffic counters stay outside this crate.
//!
//! # Reader Pipeline
//!
//! Block-encoded payload consumption proceeds through these stages:
//!
//! 1. **Parse and validate metadata.** The reader checks the payload header against its
//!    hash in the bundle header. Block hashes, compression, and encoded sizes describe
//!    how payload bytes must be interpreted.
//! 2. **Plan acquisition.** Encoded intervals are fixed before fetching starts. Physical
//!    sizes must exactly cover the payload. A [`StoredBlockProvider`] supplies local
//!    candidates; deduplicated entries refer to earlier output. Consecutive missing bytes
//!    are combined into requests bounded by [`ReaderOptions::max_range_size`] (1 MiB by
//!    default).
//! 3. **Fetch ahead.** Up to [`ReaderOptions::concurrency`] blocking worker threads (four
//!    by default) acquire independent ranges while the installation thread handles
//!    earlier blocks. Each request has a private result slot, so responses can finish in
//!    any order.
//! 4. **Resolve and verify the next block.** The installation thread verifies local
//!    candidates, decompresses downloaded bytes, and checks decoded block hashes. A
//!    rejected local candidate requests its original encoded interval through a priority
//!    queue. Rejected downloads can request two replacements. Duplicate blocks are read
//!    from previously written target offsets and verified.
//! 5. **Write in order.** Only a verified decoded block is passed to
//!    [`PayloadTarget::write_block`], together with its compressed bundle bytes when it
//!    was transferred compressed. The same bytes update the payload hash and the decoded
//!    block index. Writing, hashing, decompression, and target reads stay on the
//!    installation thread while workers continue downloading.
//! 6. **Finish consumption.** The parser resumes at the encoded payload end. The reader
//!    checks the complete decoded payload hash, finalizes the target, and validates
//!    closing framing before returning [`DecodedPayloadInfo`].
//!
//! A forward stream follows the same logical order with sequential acquisition.
//! Local candidates are verified before their original stream bytes are drained,
//! so rejected candidates can still use those incoming bytes. Stream corruption
//! fails consumption because an earlier interval cannot be requested again.
//!
//! Payloads without a block encoding are rejected: every byte that reaches a target
//! must be verified first.
//!
//! # Progress, Bounds, and Failures
//!
//! [`BundleProgress`] reports the logical encoded position reached after writes
//! and an optional total source length. It does not count overlapping downloads
//! or replacement requests. [`BundleReader::with_size_hint`] supplies a known
//! transport length for a forward stream.
//!
//! [`BundleReader::start_with_options`] accepts [`ReaderOptions`] to tune concurrency
//! and the maximum range size. Lookahead retains at most `concurrency` responses
//! plus one separate fallback response, each bounded by `max_range_size`. Defaults
//! retain at most four 1 MiB responses plus one 1 MiB fallback response. Metadata,
//! the current encoded and decoded block, and codec workspace are additional.
//! Large encoded blocks are assembled from several bounded requests.
//!
//! The first worker failure stops scheduling and cancels the source. An
//! unfinished fetcher clears queued jobs and joins its workers. Successful
//! consumption joins workers without canceling the source, allowing subsequent
//! payloads to be read. Backends must support cancellation or bound blocking I/O
//! so shutdown can finish. A consumption error aborts the operation; target writes
//! already completed remain the caller's responsibility.
//!
//! A [`PayloadTarget`] supplies ordered writes, optional reads for deduplication,
//! and finalization. The implementation for [`std::fs::File`] supports target
//! reads and flushes and synchronizes the file during finalization. Boot selection,
//! rollback policy, signature validation, and application activation belong to
//! the installer.

use std::fs::File;
use std::io::Seek;
use std::io::Write;

use byte_calc::ByteLen;
use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_admission::AdmissionPolicy;
use rugix_admission::Admitted;
use rugix_admission::AppFloor;
use rugix_admission::ComponentSource;
use rugix_admission::Installed;
use rugix_admission::Rejected;
use rugix_authorization::AdmissionOverride;
use rugix_authorization::VerificationOverrides;
use rugix_authorization::VersionOverride;
use rugix_bundle_core::AdmittedBundle;
use rugix_bundle_core::AuthenticBundle;
use rugix_bundle_core::DeltaOutputVerifier;
use rugix_bundle_core::Finished;
use rugix_bundle_core::InspectedBundle;
use rugix_bundle_core::OpenedBundle;
use rugix_bundle_core::ParsedBundle;
use rugix_bundle_core::PayloadVerifier;
use rugix_bundle_core::TrustConfig;
#[doc(inline)]
pub use rugix_bundle_core::VerifiedBlock;

use crate::BUNDLE_HEADER_SIZE_LIMIT;
use crate::BundleError;
use crate::BundleResult;
use crate::PAYLOAD_HEADER_SIZE_LIMIT;
use crate::encryption::ContentKey;
use crate::format::stlv::AtomHead;
use crate::format::stlv::Read as StlvRead;
use crate::format::stlv::Tag;
use crate::format::stlv::read_atom_head;
use crate::format::stlv::skip;
use crate::format::stlv::write_atom_head;
use crate::format::tags;
use crate::format::{self};
use crate::metadata::read_optional_metadata;

mod block_fetcher;
mod block_provider;
mod cursor;
mod options;
mod range_fetcher;
mod source;

#[doc(inline)]
pub use block_provider::StoredBlock;
#[doc(inline)]
pub use block_provider::StoredBlockProvider;
#[doc(inline)]
pub use options::ReaderOptions;
#[doc(inline)]
pub use source::BundleSource;
#[doc(inline)]
pub use source::RangeSource;
#[doc(inline)]
pub use source::SourceReader;

use block_fetcher::BlockFetcher;
use cursor::Cursor;

/// Own a bundle source whose metadata has been read but not yet authenticated.
///
/// [`BundleReader::authenticate`] authenticates and decrypts the bundle with the device's
/// trust configuration and yields an [`AuthenticReader`], the only reader whose payloads
/// installers accept. [`BundleReader::inspect`] yields an [`InspectionReader`] for tools
/// that show or unpack bundles without trusting them.
pub struct BundleReader {
    cursor: Cursor,
    options: ReaderOptions,
    parsed: ParsedBundle,
}

impl BundleReader {
    /// Own the input and parse its metadata.
    pub fn start(source: BundleSource) -> BundleResult<Self> {
        Self::start_with_options(source, ReaderOptions::default())
    }

    /// Start consumption with explicit range concurrency and size limits.
    ///
    /// Limits apply to framing and payload reads from range sources. Forward
    /// streams remain sequential. Invalid response-buffer sizes return an error.
    pub fn start_with_options(source: BundleSource, options: ReaderOptions) -> BundleResult<Self> {
        options.validate()?;
        let mut source = Cursor::new(source, options.max_range_size);
        let _ = expect_start(&mut source, tags::BUNDLE)?;
        let mut bundle_header = Vec::new();
        let header_head = skip_until_start(&mut source, tags::BUNDLE_HEADER)?;
        read_into_vec(
            &mut source,
            &mut bundle_header,
            header_head,
            BUNDLE_HEADER_SIZE_LIMIT,
        )?;
        let metadata = read_optional_metadata(&mut source, None)?;
        // At this point, we are in the payloads section.
        let parsed = ParsedBundle::parse(
            bundle_header,
            metadata.signatures.as_deref(),
            metadata.key_envelopes.as_deref(),
        )?;
        Ok(Self {
            cursor: source,
            options,
            parsed,
        })
    }

    /// Supply a transport's known length for progress on a forward stream.
    pub fn with_size_hint(mut self, total: Option<NumBytes>) -> Self {
        self.cursor.set_size_hint(total);
        self
    }

    /// Logical parser position, distinct from actual transport traffic.
    pub fn progress(&self) -> BundleProgress {
        self.cursor.progress()
    }

    /// Unauthenticated metadata, for example whether the bundle is encrypted.
    pub fn parsed(&self) -> &ParsedBundle {
        &self.parsed
    }

    /// Authenticate the bundle with the device's trust configuration and decrypt it.
    ///
    /// See [`ParsedBundle::authenticate`].
    pub fn authenticate(
        self,
        trust: &TrustConfig,
        overrides: &VerificationOverrides,
        extra_envelopes: &[Vec<u8>],
    ) -> BundleResult<AuthenticReader> {
        let bundle = self
            .parsed
            .authenticate(trust, overrides, extra_envelopes)?;
        Ok(PayloadsReader::new(self.cursor, self.options, bundle))
    }

    /// Open the bundle for inspection without authenticating it.
    pub fn inspect(self) -> InspectionReader {
        PayloadsReader::new(self.cursor, self.options, self.parsed.inspect())
    }
}

/// Reader of an authenticated bundle, which must be admitted before its payloads can be
/// installed.
pub type AuthenticReader = PayloadsReader<AuthenticBundle>;

/// Reader of an admitted bundle, whose payloads can be installed.
pub type AdmittedReader = PayloadsReader<AdmittedBundle>;

/// Reader of an admitted bundle with how it was admitted, or why it was rejected.
pub type ReaderAdmission<S> = Result<(AdmittedReader, Admitted<S>), Rejected<S>>;

/// Reader of a bundle opened for inspection, without authentication.
pub type InspectionReader = PayloadsReader<InspectedBundle>;

/// Own an opened bundle and consume its verified payloads in order.
pub struct PayloadsReader<B> {
    cursor: Cursor,
    options: ReaderOptions,
    bundle: B,
    next_payload: usize,
    finished: bool,
    /// Whether a payload was returned but not consumed completely, or reading failed.
    ///
    /// The reader's position within the bundle is then unknown, so it reads no further
    /// payloads.
    mid_payload: bool,
}

impl<B> PayloadsReader<B> {
    fn new(cursor: Cursor, options: ReaderOptions, bundle: B) -> Self {
        Self {
            cursor,
            options,
            bundle,
            next_payload: 0,
            finished: false,
            mid_payload: false,
        }
    }

    /// Supply a transport's known length for progress on a forward stream.
    pub fn with_size_hint(mut self, total: Option<NumBytes>) -> Self {
        self.cursor.set_size_hint(total);
        self
    }

    /// Logical parser position, distinct from actual transport traffic.
    pub fn progress(&self) -> BundleProgress {
        self.cursor.progress()
    }

    /// The opened bundle.
    pub fn bundle(&self) -> &B {
        &self.bundle
    }
}

impl AuthenticReader {
    /// The authenticated, decrypted bundle header.
    pub fn authentic_header(&self) -> &format::BundleHeader {
        self.bundle.header()
    }

    /// Decide whether the bundle may be installed, see [`AuthenticBundle::admit`].
    ///
    /// Only the reader of an admitted bundle reads payloads for installation.
    pub fn admit<S: ComponentSource>(
        self,
        policy: &AdmissionPolicy,
        installed: Option<&Installed<S>>,
        floor: Option<AppFloor<'_>>,
        skip: Option<&AdmissionOverride>,
        version_skip: Option<&VersionOverride>,
    ) -> BundleResult<ReaderAdmission<S>> {
        let Self {
            cursor,
            options,
            bundle,
            next_payload,
            finished,
            mid_payload,
        } = self;
        Ok(bundle
            .admit(policy, installed, floor, skip, version_skip)?
            .map(|(bundle, admitted)| {
                (
                    PayloadsReader {
                        cursor,
                        options,
                        bundle,
                        next_payload,
                        finished,
                        mid_payload,
                    },
                    admitted,
                )
            }))
    }
}

impl<B: OpenedBundle> PayloadsReader<B> {
    /// Decoded bundle metadata, including the ordered payload index.
    ///
    /// Fails for an inspected encrypted bundle until it is unsealed.
    pub fn header(&self) -> BundleResult<&format::BundleHeader> {
        self.bundle.payload_index_header()
    }

    /// Header of a bundle whose payloads are read.
    fn readable_header(&self) -> &format::BundleHeader {
        self.bundle
            .payload_index_header()
            .expect("payloads are only read from bundles with a readable header")
    }

    /// Parse the next payload header, checking its declared header hash.
    ///
    /// Consume or skip the returned payload before requesting another. A result of
    /// `None` also verifies that all declared payloads and closing framing were read.
    ///
    /// Fails if the previous payload was not consumed completely or reading it failed.
    pub fn next_payload(&mut self) -> BundleResult<Option<PayloadReader<'_, B>>> {
        if self.mid_payload {
            bail!("the previous payload was not consumed completely");
        }
        let payload_count = self.bundle.payload_index_header()?.payload_index.len();
        self.mid_payload = true;
        if self.next_payload >= payload_count {
            self.finish_payloads()?;
            self.mid_payload = false;
            return Ok(None);
        }
        let this_payload = self.next_payload;
        self.next_payload += 1;
        let _ = expect_start(&mut self.cursor, tags::PAYLOAD)?;
        let header_atom = skip_until_start(&mut self.cursor, tags::PAYLOAD_HEADER)?;
        let mut header_bytes = Vec::new();
        read_into_vec(
            &mut self.cursor,
            &mut header_bytes,
            header_atom,
            PAYLOAD_HEADER_SIZE_LIMIT,
        )?;
        let verifier = self.bundle.payload(this_payload, &header_bytes)?;
        let remaining_data = skip_until_value(&mut self.cursor, tags::PAYLOAD_DATA)?;
        Ok(Some(PayloadReader {
            idx: this_payload,
            reader: self,
            verifier,
            remaining_data,
        }))
    }

    fn finish_payloads(&mut self) -> BundleResult<()> {
        if self.finished {
            return Ok(());
        }
        skip_until_end(&mut self.cursor, tags::PAYLOADS)?;
        skip_until_end(&mut self.cursor, tags::BUNDLE)?;
        if read_atom_head(&mut self.cursor)?.is_some() {
            bail!("bundle contains trailing atoms after the root segment");
        }
        self.finished = true;
        Ok(())
    }
}

impl InspectionReader {
    /// Decrypt an inspected encrypted bundle with an explicitly given content key.
    pub fn unseal(&mut self, key: &ContentKey) -> BundleResult<()> {
        self.bundle.unseal(key)
    }
}

/// Position reached while consuming a bundle.
#[derive(Debug, Clone, Copy)]
pub struct BundleProgress {
    /// Logical encoded position reached by completed writes or framing reads.
    pub bytes_read: NumBytes,
    /// Source length, if provided by the backend or a size hint.
    pub bytes_total: Option<NumBytes>,
}

/// One pending payload, borrowing its bundle until consumed or skipped.
#[must_use = "consume or skip the payload before reading the next one"]
pub struct PayloadReader<'r, B: OpenedBundle> {
    idx: usize,
    reader: &'r mut PayloadsReader<B>,
    verifier: PayloadVerifier<B::Trust>,
    remaining_data: NumBytes,
}

impl<B: OpenedBundle> PayloadReader<'_, B> {
    /// The containing bundle reader and its metadata.
    pub fn reader(&self) -> &PayloadsReader<B> {
        self.reader
    }

    /// Position of this payload in the bundle's ordered index.
    pub fn idx(&self) -> usize {
        self.idx
    }

    /// Verified block encoding of the payload.
    pub fn block_encoding(&self) -> &format::BlockEncoding {
        self.verifier.block_encoding()
    }

    /// Whether decoding the payload reads earlier blocks back from its target.
    ///
    /// This is the case for deduplicated payloads with repeated blocks. They need a
    /// target that implements [`PayloadTarget::read_block`]. Check this before starting
    /// a target that acts on its input as it arrives, such as an update handler.
    pub fn reads_back_blocks(&self) -> bool {
        let encoding = self.verifier.block_encoding();
        if !encoding.deduplicated {
            return false;
        }
        let mut seen = std::collections::HashSet::new();
        !self
            .verifier
            .block_hashes()
            .chunks(encoding.hash_algorithm.hash_size())
            .all(|hash| seen.insert(hash))
    }

    /// Delivery metadata and decoded payload hash from the bundle index.
    pub fn entry(&self) -> &format::PayloadEntry {
        &self.reader.readable_header().payload_index[self.idx]
    }

    /// Verifier of the output of this delta payload, the content its patch produces.
    pub fn delta_output(&self) -> BundleResult<DeltaOutputVerifier<B::Trust>> {
        self.reader.bundle.delta_output(self.idx)
    }

    /// Discard this payload's encoded bytes and validate its closing framing.
    ///
    /// Skipping does not verify the decoded payload hash. Streams drain the bytes;
    /// range sources advance the private parser position without downloading them.
    pub fn skip(self) -> BundleResult<()> {
        self.reader.cursor.skip(self.remaining_data)?;
        skip_until_end(&mut self.reader.cursor, tags::PAYLOAD)?;
        if self.reader.next_payload >= self.reader.readable_header().payload_index.len() {
            self.reader.finish_payloads()?;
        }
        self.reader.mid_payload = false;
        Ok(())
    }

    /// Resolve decoded bytes, write them in order, and return the verified payload.
    ///
    /// Every block is verified before it is written. Local block candidates
    /// are read through `provider`; rejected candidates fall back to bundle bytes.
    /// Progress is reported after writes. The target is finalized after complete
    /// payload-hash verification and closing-framing validation, so that it sees the end
    /// of a payload only if the payload is valid. Any failure aborts consumption; earlier
    /// writes can remain.
    pub fn decode_into<T: PayloadTarget<B::Trust>, F: FnMut(&BundleProgress)>(
        mut self,
        mut target: T,
        provider: Option<&dyn StoredBlockProvider>,
        progress: &mut F,
    ) -> BundleResult<DecodedPayload<B::Trust>> {
        let mut verifier = self.verifier;
        let mut fetcher = BlockFetcher::new(
            &mut self.reader.cursor,
            &verifier,
            self.remaining_data,
            provider,
            self.reader.options,
        )?;
        while let Some(block) = fetcher.next(&mut verifier, &mut target)? {
            target.write_block(&block)?;
            progress(&fetcher.progress());
        }
        self.remaining_data = NumBytes::ZERO;
        let block_index = fetcher.finish(&verifier)?;
        let payload = verifier.finish()?;
        // The target sees the end of the payload only after its closing framing and, for
        // the last payload, that of the bundle are valid.
        skip_until_end(&mut self.reader.cursor, tags::PAYLOAD)?;
        if self.reader.next_payload >= self.reader.readable_header().payload_index.len() {
            self.reader.finish_payloads()?;
        }
        target.finalize(&payload)?;
        self.reader.mid_payload = false;
        Ok(DecodedPayload {
            payload,
            block_index,
        })
    }
}

/// Fully consumed and finalized payload.
pub struct DecodedPayload<T> {
    /// The verified content, or the verified patch of a delta payload.
    pub payload: Finished<T>,
    /// Block index of the decoded blocks, derived from the verified block hashes.
    pub block_index: crate::block_encoding::block_index::BlockIndex,
}

/// Ordered output for verified payload blocks and optional reads for deduplication.
///
/// Targets receive only [`VerifiedBlock`]s, which the trusted core creates once a block
/// has the hash that the bundle declares for it. The trust marker `T` is
/// [`Authentic`](rugix_bundle_core::Authentic) for installers and
/// [`Inspected`](rugix_bundle_core::Inspected) for inspection tools.
///
/// Targets that support deduplication must read previously written bytes at offsets
/// relative to the beginning of the decoded payload. The file implementation uses
/// file offset zero as that beginning.
pub trait PayloadTarget<T>: Sized {
    /// Write one verified block.
    ///
    /// Targets that keep blocks compressed can reuse the block's compressed bytes, which
    /// the core decompressed to the verified data.
    fn write_block(&mut self, block: &VerifiedBlock<'_, T>) -> BundleResult<()>;

    /// Replace `buffer` with exactly `size` previously written bytes at `offset`.
    ///
    /// The bytes are verified again before they are used. The default implementation
    /// rejects deduplicated payloads.
    #[expect(unused_variables)]
    fn read_block(
        &mut self,
        offset: NumBytes,
        size: NumBytes,
        buffer: &mut Vec<u8>,
    ) -> BundleResult<()> {
        bail!("target does not support reading blocks");
    }

    /// Complete output once `payload` is verified. Files flush and synchronize here.
    #[expect(unused_variables)]
    fn finalize(self, payload: &Finished<T>) -> BundleResult<()> {
        Ok(())
    }
}

impl<T> PayloadTarget<T> for File {
    fn write_block(&mut self, block: &VerifiedBlock<'_, T>) -> BundleResult<()> {
        self.write_all(block.data())
            .whatever("unable to write to target")
    }

    fn read_block(
        &mut self,
        offset: NumBytes,
        size: NumBytes,
        buffer: &mut Vec<u8>,
    ) -> BundleResult<()> {
        let current_position = self
            .stream_position()
            .whatever("unable to get writing position")?;
        self.seek(std::io::SeekFrom::Start(offset.get()))
            .whatever("unable to seek")?;
        buffer.resize(
            usize::try_from(size).whatever("block size does not fit into usize")?,
            0,
        );
        std::io::Read::read_exact(self, buffer).whatever("unable to read")?;
        self.seek(std::io::SeekFrom::Start(current_position))
            .whatever("unable to seek")?;
        Ok(())
    }

    fn finalize(mut self, _payload: &Finished<T>) -> BundleResult<()> {
        self.flush().whatever("unable to flush payload target")?;
        self.sync_all()
            .whatever("unable to synchronize payload target")
    }
}

/// Read the segment or value starting with `head` into `output`.
///
/// Fails if `output` would grow beyond `limit` bytes.
pub(crate) fn read_into_vec(
    source: &mut dyn StlvRead,
    output: &mut Vec<u8>,
    head: AtomHead,
    limit: NumBytes,
) -> BundleResult<()> {
    read_into_vec_at_depth(source, output, head, limit, 0)
}

fn read_into_vec_at_depth(
    source: &mut dyn StlvRead,
    output: &mut Vec<u8>,
    head: AtomHead,
    limit: NumBytes,
    depth: usize,
) -> BundleResult<()> {
    const MAX_NESTING_DEPTH: usize = 64;
    if depth > MAX_NESTING_DEPTH {
        return Err(
            BundleError::Limit.report(format!("STLV nesting depth exceeds {MAX_NESTING_DEPTH}"))
        );
    }
    write_buffered_atom_head(output, head, limit)?;
    match head {
        AtomHead::Value { length, .. } => {
            if output.byte_len() + length <= limit {
                let offset = output.len();
                let length = usize::try_from(length.get())
                    .whatever("STLV value length does not fit into memory")?;
                let end = offset
                    .checked_add(length)
                    .ok_or_else(|| whatever!("STLV value length overflows memory size"))?;
                output.resize(end, 0);
                source
                    .read_exact(&mut output[offset..])
                    .whatever("unable to read value")?;
            } else {
                return Err(BundleError::Limit.report("value too long"));
            }
        }
        AtomHead::Start { tag: start_tag } => loop {
            let inner = expect_atom_head(source)?;
            match inner {
                atom @ AtomHead::End { tag } if tag == start_tag => {
                    write_buffered_atom_head(output, atom, limit)?;
                    break;
                }
                atom => {
                    read_into_vec_at_depth(source, output, atom, limit, depth + 1)?;
                }
            }
        },
        AtomHead::End { tag } => {
            bail!("unbalanced segment end with tag {tag}");
        }
    }
    Ok(())
}

/// Append an atom head to `output`, which must not grow beyond `limit`.
fn write_buffered_atom_head(
    output: &mut Vec<u8>,
    head: AtomHead,
    limit: NumBytes,
) -> BundleResult<()> {
    write_atom_head(output, head).whatever("unable to buffer STLV atom")?;
    if output.byte_len() > limit {
        return Err(BundleError::Limit.report(format!("STLV atoms exceed the {limit} limit")));
    }
    Ok(())
}

/// Skip atoms until reaching a segment start with the given tag.
#[track_caller]
pub(crate) fn skip_until_start(source: &mut dyn StlvRead, tag: Tag) -> BundleResult<AtomHead> {
    read_until_start(source, tag, None)
}

/// Read atoms until reaching a segment start with the given tag.
///
/// Appends the optional atoms before it to `unknown` if given, instead of skipping them.
pub(crate) fn read_until_start(
    source: &mut dyn StlvRead,
    tag: Tag,
    mut unknown: Option<&mut Vec<u8>>,
) -> BundleResult<AtomHead> {
    loop {
        let head = expect_atom_head(source)?;
        if head.is_start() && head.tag() == tag {
            break Ok(head);
        }
        skip_optional(source, head, unknown.as_deref_mut())?;
    }
}

/// Skip an optional atom, or append it to `unknown` if given.
///
/// Fails for a required atom, and if `unknown` would grow beyond the size limit of a
/// bundle header.
pub(crate) fn skip_optional(
    source: &mut dyn StlvRead,
    head: AtomHead,
    unknown: Option<&mut Vec<u8>>,
) -> BundleResult<()> {
    if tags::is_required(head.tag()) {
        bail!("found unexpected required tag {}", head.tag());
    }
    match unknown {
        Some(unknown) => read_into_vec(source, unknown, head, BUNDLE_HEADER_SIZE_LIMIT),
        None => skip(source, head),
    }
}

/// Skip atoms until reaching a segment end with the given tag.
#[track_caller]
pub(crate) fn skip_until_end(source: &mut dyn StlvRead, tag: Tag) -> BundleResult<()> {
    loop {
        let head = expect_atom_head(source)?;
        if head.is_end() && head.tag() == tag {
            break Ok(());
        }
        if tags::is_required(head.tag()) {
            bail!("found unexpected required tag {}", head.tag());
        }
        skip(source, head)?;
    }
}

/// Skip atoms until reaching a value with the given tag.
#[track_caller]
pub(crate) fn skip_until_value(source: &mut dyn StlvRead, tag: Tag) -> BundleResult<NumBytes> {
    loop {
        let head = expect_atom_head(source)?;
        if let AtomHead::Value {
            tag: value_tag,
            length,
        } = head
            && value_tag == tag
        {
            break Ok(length);
        }
        if tags::is_required(head.tag()) {
            bail!("found unexpected required tag {}", head.tag());
        }
        skip(source, head)?;
    }
}

/// Expect a segment start.
#[track_caller]
pub(crate) fn expect_start(source: &mut dyn StlvRead, tag: Tag) -> BundleResult<AtomHead> {
    match expect_atom_head(source)? {
        atom @ AtomHead::Start { tag: start_tag, .. } if start_tag == tag => Ok(atom),
        atom => bail!("expected start of {tag}, found {atom:?}"),
    }
}

/// Expect the head of an atom.
#[track_caller]
pub(crate) fn expect_atom_head(source: &mut dyn StlvRead) -> BundleResult<AtomHead> {
    read_atom_head(source)
        .and_then(|head| head.ok_or_else(|| whatever!("unexpected end of bundle, expected atom")))
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBytes;
    use si_crypto_hashes::HashAlgorithm;

    use crate::BundleError;
    use crate::format;
    use crate::format::stlv::AtomHead;
    use crate::format::stlv::write_atom_head;
    use crate::format::stlv::write_segment_end;
    use crate::format::stlv::write_segment_start;
    use crate::format::tags;

    use super::BundleReader;
    use super::BundleSource;
    use super::read_into_vec;

    fn stream(bytes: &[u8]) -> BundleSource {
        BundleSource::StreamSource(Box::new(std::io::Cursor::new(bytes.to_vec())))
    }

    fn empty_header() -> format::BundleHeader {
        format::BundleHeader {
            manifest: None,
            is_incremental: false,
            hash_algorithm: HashAlgorithm::Sha256,
            components: None,
            payload_index: Vec::new(),
            version: None,
            version_floor: None,
            products: Vec::new(),
        }
    }

    /// Resource limits apply while reading signature metadata, before CMS decoding.
    /// Verifies that buffered segments count towards the limit with every atom, so that
    /// empty segments cannot grow the buffer without bound.
    #[test]
    fn buffered_segments_are_bounded_by_their_atoms() {
        let mut flood = Vec::new();
        for _ in 0..10_000 {
            write_segment_start(&mut flood, tags::BUNDLE_HEADER).unwrap();
            write_segment_end(&mut flood, tags::BUNDLE_HEADER).unwrap();
        }
        write_segment_end(&mut flood, tags::BUNDLE).unwrap();
        let mut output = Vec::new();
        let error = read_into_vec(
            &mut flood.as_slice(),
            &mut output,
            AtomHead::Start { tag: tags::BUNDLE },
            NumBytes::kibibytes(1),
        )
        .unwrap_err();
        assert!(matches!(error.error(), BundleError::Limit), "{error:?}");
        assert!(output.len() <= 1024 + 16);
    }

    #[test]
    fn signature_metadata_resource_limits() {
        let max_size = crate::signature::MAX_CMS_SIGNATURE_SIZE;
        for (count, size, accepted) in [
            (16, 16, true),
            (17, 0, false),
            (1, max_size, true),
            // Signatures that exceed the size limit are ignored when they are checked.
            (1, max_size + 1, true),
            // The signature section is limited to 256 KiB.
            (3, max_size, true),
            (4, max_size, false),
            (16, 16384, false),
        ] {
            let signatures = format::Signatures {
                cms_signatures: (0..count)
                    .map(|_| format::Bytes { raw: vec![0; size] })
                    .collect(),
            };
            let mut bytes = Vec::new();
            write_segment_start(&mut bytes, tags::BUNDLE).unwrap();
            bytes.extend(format::encode::to_vec(&empty_header(), tags::BUNDLE_HEADER));
            bytes.extend(format::encode::to_vec(&signatures, tags::SIGNATURES));
            write_segment_start(&mut bytes, tags::PAYLOADS).unwrap();
            match BundleReader::start(stream(&bytes)).map(BundleReader::inspect) {
                Ok(_) => assert!(accepted, "count={count} size={size}"),
                Err(error) => {
                    assert!(!accepted, "count={count} size={size}");
                    assert_eq!(BundleError::of(&error), BundleError::Limit);
                }
            }
        }
    }

    /// Verifies that tampered payloads and headers fail with integrity errors.
    #[test]
    fn tampering_is_reported_as_an_integrity_error() {
        let directory = tempfile::tempdir().unwrap();
        let bundle_dir = directory.path().join("bundle");
        std::fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        std::fs::write(bundle_dir.join("payloads/file"), [0x5a; 8192]).unwrap();
        std::fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            "update-type = \"full\"\n[[payloads]]\nfilename = \"file\"\n\
             delivery = { type = \"app-file\", app = \"example\", path = \"file\" }\n\
             block-encoding = { chunker = \"fixed-4\" }\n",
        )
        .unwrap();
        let bundle = directory.path().join("bundle.rugixb");
        let header_hash = crate::builder::pack(&bundle_dir, &bundle).unwrap();
        let mut bytes = std::fs::read(&bundle).unwrap();

        let wrong_hash = HashAlgorithm::Sha256.hash(b"other");
        let Err(error) = BundleReader::start(stream(&bytes))
            .and_then(|reader| crate::testing::open_pinned(reader, wrong_hash))
        else {
            panic!("a wrong header hash must be rejected");
        };
        assert_eq!(BundleError::of(&error), BundleError::Integrity);

        let payload = bytes
            .windows(4096)
            .position(|window| window == [0x5a; 4096])
            .unwrap();
        bytes[payload + 100] ^= 0xff;
        let mut reader = BundleReader::start(stream(&bytes))
            .and_then(|reader| crate::testing::open_pinned(reader, header_hash))
            .unwrap();
        let payload = reader.next_payload().unwrap().unwrap();
        let output = tempfile::tempfile().unwrap();
        let Err(error) = payload.decode_into(output, None, &mut |_| {}) else {
            panic!("a tampered payload must be rejected");
        };
        assert_eq!(BundleError::of(&error), BundleError::Integrity);
        assert!(
            reader.next_payload().is_err(),
            "a reader must not continue after a failed payload"
        );

        let mut reader = BundleReader::start(stream(&bytes))
            .and_then(|reader| crate::testing::open_pinned(reader, header_hash))
            .unwrap();
        drop(reader.next_payload().unwrap().unwrap());
        assert!(
            reader.next_payload().is_err(),
            "a reader must not continue after an unconsumed payload"
        );
    }

    #[test]
    fn bundle_reader_requires_the_bundle_root_segment() {
        let mut bytes = Vec::new();
        write_segment_start(&mut bytes, tags::BUNDLE_HEADER).unwrap();
        bytes.extend(format::encode::to_vec(&empty_header(), tags::BUNDLE_HEADER));
        write_segment_start(&mut bytes, tags::PAYLOADS).unwrap();

        assert!(
            BundleReader::start(stream(&bytes))
                .map(BundleReader::inspect)
                .is_err()
        );
    }

    #[test]
    fn bundle_reader_requires_each_payload_segment() {
        let payload_header = format::PayloadHeader {
            block_encoding: None,
        };
        let header_bytes = format::encode::to_vec(&payload_header, tags::PAYLOAD_HEADER);
        let hash_algorithm = HashAlgorithm::Sha256;
        let entry = format::PayloadEntry {
            type_slot: None,
            type_execute: None,
            type_app_file: None,
            type_app_archive: None,
            header_hash: format::Bytes {
                raw: hash_algorithm.hash(&header_bytes).as_bytes().to_vec(),
            },
            file_hash: format::Bytes {
                raw: hash_algorithm.hash(&[]).as_bytes().to_vec(),
            },
            delta_encoding: None,
        };
        let mut bytes = Vec::new();
        write_segment_start(&mut bytes, tags::PAYLOAD_HEADER).unwrap();
        bytes.extend(header_bytes);
        write_atom_head(
            &mut bytes,
            AtomHead::Value {
                tag: tags::PAYLOAD_DATA,
                length: NumBytes::ZERO,
            },
        )
        .unwrap();
        let mut header = empty_header();
        header.payload_index.push(entry);
        let parsed = rugix_bundle_core::ParsedBundle::parse(
            format::encode::to_vec(&header, tags::BUNDLE_HEADER),
            None,
            None,
        )
        .unwrap();
        let mut reader = super::PayloadsReader::new(
            super::Cursor::new(
                stream(&bytes),
                super::ReaderOptions::default().max_range_size,
            ),
            super::ReaderOptions::default(),
            parsed.inspect(),
        );

        assert!(reader.next_payload().is_err());
    }

    /// Verifies that a payload without a block encoding is rejected before any of its
    /// bytes can be decoded.
    #[test]
    fn payloads_without_block_encoding_are_rejected() {
        let payload_header = format::PayloadHeader {
            block_encoding: None,
        };
        let header_bytes = format::encode::to_vec(&payload_header, tags::PAYLOAD_HEADER);
        let hash_algorithm = HashAlgorithm::Sha256;
        let mut header = empty_header();
        header.payload_index.push(format::PayloadEntry {
            type_slot: None,
            type_execute: None,
            type_app_file: None,
            type_app_archive: None,
            header_hash: format::Bytes {
                raw: hash_algorithm.hash(&header_bytes).as_bytes().to_vec(),
            },
            file_hash: format::Bytes {
                raw: hash_algorithm.hash(b"payload").as_bytes().to_vec(),
            },
            delta_encoding: None,
        });
        let mut bytes = Vec::new();
        write_segment_start(&mut bytes, tags::BUNDLE).unwrap();
        bytes.extend(format::encode::to_vec(&header, tags::BUNDLE_HEADER));
        write_segment_start(&mut bytes, tags::PAYLOADS).unwrap();
        write_segment_start(&mut bytes, tags::PAYLOAD).unwrap();
        bytes.extend(header_bytes);
        crate::format::stlv::write_value(&mut bytes, tags::PAYLOAD_DATA, b"payload").unwrap();
        write_segment_end(&mut bytes, tags::PAYLOAD).unwrap();
        write_segment_end(&mut bytes, tags::PAYLOADS).unwrap();
        write_segment_end(&mut bytes, tags::BUNDLE).unwrap();

        let mut reader = BundleReader::start(stream(&bytes))
            .map(BundleReader::inspect)
            .unwrap();
        let Err(error) = reader.next_payload() else {
            panic!("a payload without block encoding must be rejected");
        };
        assert!(format!("{error:?}").contains("has no block encoding"));
    }

    #[test]
    fn bundle_reader_rejects_more_payloads_than_the_header_declares() {
        let mut bytes = Vec::new();
        write_segment_start(&mut bytes, tags::BUNDLE).unwrap();
        bytes.extend(format::encode::to_vec(&empty_header(), tags::BUNDLE_HEADER));
        write_segment_start(&mut bytes, tags::PAYLOADS).unwrap();
        write_segment_start(&mut bytes, tags::PAYLOAD).unwrap();
        write_segment_end(&mut bytes, tags::PAYLOAD).unwrap();
        write_segment_end(&mut bytes, tags::PAYLOADS).unwrap();
        write_segment_end(&mut bytes, tags::BUNDLE).unwrap();

        let mut reader = BundleReader::start(stream(&bytes))
            .map(BundleReader::inspect)
            .unwrap();
        assert!(reader.next_payload().is_err());
    }

    #[test]
    fn optional_tags_are_skipped_but_unknown_required_tags_are_rejected() {
        fn bundle_with_metadata(tag: crate::format::stlv::Tag) -> Vec<u8> {
            let mut bytes = Vec::new();
            write_segment_start(&mut bytes, tags::BUNDLE).unwrap();
            bytes.extend(format::encode::to_vec(&empty_header(), tags::BUNDLE_HEADER));
            write_atom_head(
                &mut bytes,
                AtomHead::Value {
                    tag,
                    length: NumBytes::ZERO,
                },
            )
            .unwrap();
            write_segment_start(&mut bytes, tags::PAYLOADS).unwrap();
            write_segment_end(&mut bytes, tags::PAYLOADS).unwrap();
            write_segment_end(&mut bytes, tags::BUNDLE).unwrap();
            bytes
        }

        let optional = crate::format::stlv::Tag::from_bytes([0x80, 1, 2, 3]);
        let required = crate::format::stlv::Tag::from_bytes([0x01, 1, 2, 3]);
        let bytes = bundle_with_metadata(optional);
        assert!(
            BundleReader::start(stream(&bytes))
                .map(BundleReader::inspect)
                .is_ok()
        );
        let bytes = bundle_with_metadata(required);
        assert!(
            BundleReader::start(stream(&bytes))
                .map(BundleReader::inspect)
                .is_err()
        );
    }

    #[test]
    fn malformed_and_truncated_bundle_corpus_returns_errors() {
        fn read_all(bytes: &[u8]) -> crate::BundleResult<()> {
            let mut reader = BundleReader::start(stream(bytes)).map(BundleReader::inspect)?;
            while let Some(payload) = reader.next_payload()? {
                payload.skip()?;
            }
            Ok(())
        }

        let mut root_only = Vec::new();
        write_segment_start(&mut root_only, tags::BUNDLE).unwrap();

        let mut missing_closing_segments = Vec::new();
        write_segment_start(&mut missing_closing_segments, tags::BUNDLE).unwrap();
        missing_closing_segments
            .extend(format::encode::to_vec(&empty_header(), tags::BUNDLE_HEADER));
        write_segment_start(&mut missing_closing_segments, tags::PAYLOADS).unwrap();

        for malformed in [
            Vec::new(),
            vec![0x01, 0x02],
            root_only,
            missing_closing_segments,
        ] {
            assert!(read_all(&malformed).is_err(), "accepted {malformed:02x?}");
        }
    }
}
