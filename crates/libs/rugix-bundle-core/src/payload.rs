//! Verification of payload blocks against the authenticated bundle header.
//!
//! A [`PayloadVerifier`] is created for one payload from its encoded header, which must
//! have the hash that the bundle header declares for it. The caller fetches the
//! payload's blocks in order and pushes them into the verifier:
//!
//! - [`PayloadVerifier::push_stored`] takes a block as stored in the bundle. The verifier
//!   decrypts it if the bundle is encrypted, decompresses it with its output bounded by
//!   the largest block of the payload's chunker, and checks its hash.
//! - [`PayloadVerifier::push_decoded`] takes decoded bytes from elsewhere, such as a
//!   local copy of the block or a block that was written before, and checks their hash.
//!
//! Each accepted block is returned as a [`VerifiedBlock`], the only value that payload
//! targets accept. A rejected block leaves the verifier unchanged, so that the caller can
//! push the block again from another source. [`PayloadVerifier::finish`] checks that all
//! blocks were pushed and that the complete payload has the hash declared for it.
//!
//! The blocks of a delta payload encode a patch. Finishing them yields a
//! [`VerifiedPatch`], which only a [`DeltaOutputVerifier`] accepts: the caller applies
//! the patch, feeds the output to the output verifier, and obtains the
//! [`VerifiedPayload`] once the output has the hash that the bundle header declares for
//! it.
//!
//! A [`VerifiedBundle`] proves that every payload of one opened bundle was verified.
//!
//! The trust marker `T` is [`Authentic`] for payloads of an
//! [`AuthenticBundle`](crate::AuthenticBundle) and [`Inspected`] for payloads of an
//! [`InspectedBundle`](crate::InspectedBundle), so that blocks of inspected bundles
//! cannot be passed where authentic ones are required.

use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use byte_calc::ByteLen;
use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use rugix_admission::BundleVersions;
use rugix_admission::Scope;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use si_crypto_hashes::Hasher;

use crate::BundleError;
use crate::BundleResult;
use crate::PAYLOAD_HEADER_SIZE_LIMIT;
use crate::block_size_limit;
use crate::compression::CompressionFormat;
use crate::compression::decompress;
use crate::encryption::BundleKeys;
use crate::format::BlockEncoding;

/// Trust marker of blocks and payloads of an authenticated bundle.
#[derive(Debug)]
pub enum Authentic {}

/// Trust marker of blocks and payloads of a bundle opened for inspection.
#[derive(Debug)]
pub enum Inspected {}

/// Trust marker, either [`Authentic`] or [`Inspected`].
pub trait Trust: sealed::Sealed {}

impl Trust for Authentic {}

impl Trust for Inspected {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Authentic {}
    impl Sealed for super::Inspected {}
}

/// Identity of one opened bundle, so that proofs of one bundle are not taken for proofs
/// of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BundleId(u64);

impl BundleId {
    /// Identity of a newly opened bundle.
    pub(crate) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Verifier of the blocks of one payload.
pub struct PayloadVerifier<T> {
    trust: PhantomData<T>,
    bundle: BundleId,
    index: usize,
    is_delta: bool,
    keys: Option<Arc<BundleKeys>>,
    encoding: BlockEncoding,
    block_hashes: Vec<u8>,
    block_sizes: Option<Vec<u8>>,
    block_size_limit: NumBytes,
    decoded_size_limit: NumBytes,
    payload_hasher: Hasher,
    expected_hash: Vec<u8>,
    next_block: usize,
    size: NumBytes,
    current: Vec<u8>,
    current_compressed: Option<(CompressionFormat, Vec<u8>)>,
}

impl<T: Trust> PayloadVerifier<T> {
    /// Create the verifier of payload `index` with its verified block encoding.
    pub(crate) fn new(
        bundle: BundleId,
        index: usize,
        is_delta: bool,
        keys: Option<Arc<BundleKeys>>,
        encoding: BlockEncoding,
        payload_hash_algorithm: HashAlgorithm,
        expected_hash: Vec<u8>,
    ) -> BundleResult<Self> {
        let metadata = |bytes: &[u8]| match encoding.compression {
            Some(format) => decompress(format, bytes, PAYLOAD_HEADER_SIZE_LIMIT.get() as usize)
                .whatever("unable to decompress block metadata"),
            None => Ok(bytes.to_vec()),
        };
        let block_hashes = metadata(&encoding.block_hashes.raw)?;
        let block_sizes = encoding
            .block_sizes
            .as_ref()
            .map(|sizes| metadata(&sizes.raw))
            .transpose()?;
        if !block_hashes
            .len()
            .is_multiple_of(encoding.hash_algorithm.hash_size())
        {
            bail!("block-hash metadata length is not a multiple of the hash size");
        }
        if block_sizes
            .as_ref()
            .is_some_and(|sizes| !sizes.len().is_multiple_of(4))
        {
            bail!("block-size metadata length is not a multiple of four");
        }
        Ok(Self {
            trust: PhantomData,
            bundle,
            index,
            is_delta,
            keys,
            block_size_limit: block_size_limit(&encoding.chunker),
            decoded_size_limit: encoding.chunker.max_block_size(),
            encoding,
            block_hashes,
            block_sizes,
            payload_hasher: payload_hash_algorithm.hasher(),
            expected_hash,
            next_block: 0,
            size: NumBytes::ZERO,
            current: Vec::new(),
            current_compressed: None,
        })
    }

    /// Verified block encoding of the payload.
    pub fn block_encoding(&self) -> &BlockEncoding {
        &self.encoding
    }

    /// Concatenated hashes of the decoded blocks, in order.
    pub fn block_hashes(&self) -> &[u8] {
        &self.block_hashes
    }

    /// Big-endian 32-bit sizes of the stored blocks, if the payload declares them.
    pub fn block_sizes(&self) -> Option<&[u8]> {
        self.block_sizes.as_deref()
    }

    /// Number of blocks of the decoded payload.
    pub fn block_count(&self) -> usize {
        self.block_hashes.len() / self.encoding.hash_algorithm.hash_size()
    }

    /// Largest stored block of the payload.
    pub fn block_size_limit(&self) -> NumBytes {
        self.block_size_limit
    }

    /// Index of the next block to push.
    pub fn next_block(&self) -> usize {
        self.next_block
    }

    /// The block accepted last, if any.
    ///
    /// Lets the plumbing hand the block to its target after a push it retried.
    pub fn last_block(&self) -> Option<VerifiedBlock<'_, T>> {
        let block = self.next_block.checked_sub(1)?;
        let hash_size = self.encoding.hash_algorithm.hash_size();
        Some(VerifiedBlock {
            trust: PhantomData,
            index: block,
            hash: &self.block_hashes[block * hash_size..(block + 1) * hash_size],
            data: &self.current,
            compressed: self
                .current_compressed
                .as_ref()
                .map(|(format, bytes)| (*format, bytes.as_slice())),
        })
    }

    /// Decrypt, decompress, and check the next block from its bytes as stored in the
    /// bundle, where it is the stored block with index `stored`.
    ///
    /// On failure, the verifier expects the same block again.
    pub fn push_stored(
        &mut self,
        stored: u64,
        bytes: Vec<u8>,
    ) -> BundleResult<VerifiedBlock<'_, T>> {
        check_size(bytes.byte_len(), self.block_size_limit)?;
        let bytes = match &self.keys {
            Some(keys) => keys.open_block(self.index, stored, bytes)?,
            None => bytes,
        };
        let (data, compressed) = match self.encoding.compression {
            Some(format) => {
                let data = decompress(format, &bytes, self.decoded_size_limit.get() as usize)
                    .whatever("unable to decompress block")?;
                (data, Some((format, bytes)))
            }
            None => (bytes, None),
        };
        self.accept(data, compressed)
    }

    /// Check decoded bytes of the next block that come from outside the bundle, for
    /// example from a local copy of the block.
    ///
    /// On failure, the verifier expects the same block again.
    pub fn push_decoded(&mut self, data: Vec<u8>) -> BundleResult<VerifiedBlock<'_, T>> {
        self.accept(data, None)
    }

    /// Check that every block was pushed and that the payload has its declared hash.
    ///
    /// The result is a [`VerifiedPatch`] for a delta payload.
    pub fn finish(self) -> BundleResult<Finished<T>> {
        if self.next_block != self.block_count() {
            bail!(
                "payload {} ended after {} of its {} blocks",
                self.index,
                self.next_block,
                self.block_count()
            );
        }
        let hash = self.payload_hasher.finalize();
        if hash.as_bytes() != self.expected_hash {
            return Err(BundleError::Integrity.report("payload hash mismatch"));
        }
        let payload = VerifiedPayload {
            trust: PhantomData,
            bundle: self.bundle,
            index: self.index,
            hash,
            size: self.size,
        };
        Ok(if self.is_delta {
            Finished::Patch(VerifiedPatch(payload))
        } else {
            Finished::Payload(payload)
        })
    }

    /// Accept `data` as the next block if it has the block's hash.
    fn accept(
        &mut self,
        data: Vec<u8>,
        compressed: Option<(CompressionFormat, Vec<u8>)>,
    ) -> BundleResult<VerifiedBlock<'_, T>> {
        check_size(data.byte_len(), self.decoded_size_limit)?;
        let hash_size = self.encoding.hash_algorithm.hash_size();
        let Some(expected) = self
            .block_hashes
            .get(self.next_block * hash_size..(self.next_block + 1) * hash_size)
        else {
            bail!("payload {} has no further blocks", self.index);
        };
        if self.encoding.hash_algorithm.hash(&data).as_bytes() != expected {
            return Err(BundleError::Integrity.report("invalid block hash"));
        }
        self.payload_hasher.update(&data);
        self.size += data.byte_len();
        self.current = data;
        self.current_compressed = compressed;
        self.next_block += 1;
        Ok(self
            .last_block()
            .expect("a block was accepted right before"))
    }
}

fn check_size(size: NumBytes, limit: NumBytes) -> BundleResult<()> {
    if size > limit {
        return Err(BundleError::Limit.report(format!("block of {size} exceeds the {limit} limit")));
    }
    Ok(())
}

/// Block whose decoded bytes have the hash that the bundle declares for it.
///
/// Created only by a [`PayloadVerifier`].
#[derive(Debug, Clone, Copy)]
pub struct VerifiedBlock<'block, T> {
    trust: PhantomData<T>,
    index: usize,
    hash: &'block [u8],
    data: &'block [u8],
    compressed: Option<(CompressionFormat, &'block [u8])>,
}

impl<'block, T> VerifiedBlock<'block, T> {
    /// Index of the block within its payload.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Hash of the decoded block.
    pub fn hash(&self) -> &'block [u8] {
        self.hash
    }

    /// Decoded bytes of the block.
    pub fn data(&self) -> &'block [u8] {
        self.data
    }

    /// Compressed bytes of the block, which decode to [`VerifiedBlock::data`].
    ///
    /// These are the bytes stored in the bundle, after decryption if the bundle is
    /// encrypted.
    ///
    /// Absent for uncompressed payloads and for blocks pushed decoded.
    pub fn compressed(&self) -> Option<(CompressionFormat, &'block [u8])> {
        self.compressed
    }
}

/// Outcome of [`PayloadVerifier::finish`].
#[derive(Debug)]
pub enum Finished<T> {
    /// The payload's content.
    Payload(VerifiedPayload<T>),
    /// The patch of a delta payload, whose output still needs to be verified.
    Patch(VerifiedPatch<T>),
}

impl<T> Finished<T> {
    /// Index of the payload within its bundle.
    pub fn index(&self) -> usize {
        self.decoded().index
    }

    /// Hash of the decoded blocks, the content or the patch.
    pub fn hash(&self) -> HashDigest {
        self.decoded().hash
    }

    /// Size of the decoded blocks, the content or the patch.
    pub fn size(&self) -> NumBytes {
        self.decoded().size
    }

    /// The verified content, failing for a delta payload.
    pub fn into_payload(self) -> BundleResult<VerifiedPayload<T>> {
        match self {
            Finished::Payload(payload) => Ok(payload),
            Finished::Patch(patch) => bail!("payload {} is a delta payload", patch.0.index),
        }
    }

    /// The verified patch, failing for a payload that is not a delta payload.
    pub fn into_patch(self) -> BundleResult<VerifiedPatch<T>> {
        match self {
            Finished::Patch(patch) => Ok(patch),
            Finished::Payload(payload) => bail!("payload {} is not a delta payload", payload.index),
        }
    }

    fn decoded(&self) -> &VerifiedPayload<T> {
        match self {
            Finished::Payload(payload) => payload,
            Finished::Patch(patch) => &patch.0,
        }
    }
}

/// Patch of a delta payload whose blocks were all verified and which has its declared
/// hash.
///
/// Accepted only by [`DeltaOutputVerifier::finish`].
#[derive(Debug)]
pub struct VerifiedPatch<T>(VerifiedPayload<T>);

/// Verifier of the output of a delta payload, the content that applying its patch
/// produces.
///
/// Created by [`OpenedBundle::delta_output`](crate::OpenedBundle::delta_output).
pub struct DeltaOutputVerifier<T> {
    trust: PhantomData<T>,
    bundle: BundleId,
    index: usize,
    hasher: Hasher,
    expected_hash: HashDigest,
    size: NumBytes,
}

impl<T> DeltaOutputVerifier<T> {
    pub(crate) fn new(bundle: BundleId, index: usize, expected_hash: HashDigest) -> Self {
        Self {
            trust: PhantomData,
            bundle,
            index,
            hasher: expected_hash.algorithm().hasher(),
            expected_hash,
            size: NumBytes::ZERO,
        }
    }

    /// Feed the next bytes of the output.
    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.size += bytes.byte_len();
    }

    /// Check that the output has its declared hash and that `patch` is the verified patch
    /// of the same payload.
    pub fn finish(self, patch: VerifiedPatch<T>) -> BundleResult<VerifiedPayload<T>> {
        if patch.0.bundle != self.bundle || patch.0.index != self.index {
            bail!("patch belongs to another payload");
        }
        let hash = self.hasher.finalize();
        if hash != self.expected_hash {
            return Err(BundleError::Integrity.report("delta output hash mismatch"));
        }
        Ok(VerifiedPayload {
            trust: PhantomData,
            bundle: self.bundle,
            index: self.index,
            hash,
            size: self.size,
        })
    }
}

/// Payload whose content was verified: its blocks have their declared hashes and its
/// content has its declared hash.
///
/// For a delta payload, the blocks are those of the patch, which was verified like any
/// other payload, and the content is the output of applying the patch, which has the
/// hash declared for it. The output itself has no per-block hashes.
///
/// Created only by [`PayloadVerifier::finish`] and, for delta payloads, by
/// [`DeltaOutputVerifier::finish`].
#[derive(Debug)]
pub struct VerifiedPayload<T> {
    trust: PhantomData<T>,
    bundle: BundleId,
    index: usize,
    hash: HashDigest,
    size: NumBytes,
}

impl<T> VerifiedPayload<T> {
    /// Index of the payload within its bundle.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Hash of the decoded payload.
    pub fn hash(&self) -> HashDigest {
        self.hash
    }

    /// Size of the decoded payload.
    pub fn size(&self) -> NumBytes {
        self.size
    }
}

/// Admitted bundle whose payloads were all verified.
///
/// Created only by [`AdmittedBundle::finish`](crate::AdmittedBundle::finish).
#[derive(Debug)]
pub struct VerifiedBundle {
    hash: HashDigest,
    scope: Scope,
    versions: BundleVersions,
}

impl VerifiedBundle {
    /// Check that `payloads` are the verified payloads of the bundle `bundle`, which has
    /// `count` payloads, each exactly once and in order.
    pub(crate) fn new(
        bundle: BundleId,
        hash: HashDigest,
        scope: Scope,
        versions: BundleVersions,
        count: usize,
        payloads: &[VerifiedPayload<Authentic>],
    ) -> BundleResult<Self> {
        if payloads.len() != count {
            bail!("{} of the {count} payloads were verified", payloads.len());
        }
        for (index, payload) in payloads.iter().enumerate() {
            if payload.bundle != bundle || payload.index != index {
                bail!("verified payload {index} belongs to another payload");
            }
        }
        Ok(Self {
            hash,
            scope,
            versions,
        })
    }

    /// Hash of the bundle header.
    pub fn hash(&self) -> HashDigest {
        self.hash
    }

    /// Version, floor, and products that the bundle's authenticated header declares.
    pub fn versions(&self) -> &BundleVersions {
        &self.versions
    }

    /// What installing the bundle changed.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
}

impl rugix_authorization::InstalledBundle for VerifiedBundle {
    fn target(&self) -> rugix_authorization::Target<'_> {
        self.scope.target()
    }
}
