//! Provides the [`BlockIndex`] data structure.

use std::borrow::Cow;
use std::io::BufRead;
use std::io::BufReader;
use std::path::Path;

use byte_calc::ByteLen;
use byte_calc::NumBytes;

use reportify::ResultExt;
use reportify::bail;
use rugix_chunker::AnyChunker;
use rugix_chunker::Chunker;
use rugix_chunker::ChunkerAlgorithm;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use si_crypto_hashes::Hasher;

use crate::BundleResult;
use crate::format;
use crate::format::decode::Decode;
use crate::format::decode::Decoder;
use crate::format::encode::Encode;
use crate::manifest::BlockEncoding;

/// Block hashes of a payload, borrowed from its header.
pub(crate) struct RawBlockIndex<'hashes> {
    hashes: Cow<'hashes, [u8]>,
    hash_algorithm: HashAlgorithm,
}

impl<'hashes> RawBlockIndex<'hashes> {
    pub(crate) fn new(hashes: &'hashes [u8], hash_algorithm: HashAlgorithm) -> Self {
        Self {
            hashes: Cow::Borrowed(hashes),
            hash_algorithm,
        }
    }

    pub(crate) fn block_hash(&self, block: BlockId) -> &[u8] {
        let start = block.raw * self.hash_algorithm.hash_size();
        let end = (block.raw + 1) * self.hash_algorithm.hash_size();
        &self.hashes[start..end]
    }
}

/// Build a block index for the provided payload file and hash its content.
pub(crate) fn index_for_block_encoding(
    block_encoding: &BlockEncoding,
    payload_file: &Path,
    hash_algorithm: HashAlgorithm,
) -> BundleResult<(BlockIndex, HashDigest)> {
    let index_config = BlockIndexConfig {
        hash_algorithm: block_encoding
            .hash_algorithm
            .map_or(si_crypto_hashes::HashAlgorithm::Sha512_256, |algorithm| {
                algorithm.0
            }),
        chunker: block_encoding.chunker.clone(),
    };
    compute_block_index_and_hash(index_config, payload_file, hash_algorithm)
}

/// Compute the block index of a payload file with the given configuration.
pub fn compute_block_index(
    index_config: BlockIndexConfig,
    payload_file: &Path,
) -> BundleResult<BlockIndex> {
    let mut index_builder = BlockIndexBuilder::new(index_config.clone())?;
    read_file(payload_file, |bytes| index_builder.process(bytes))?;
    Ok(index_builder.finalize())
}

/// Compute the block index of a payload file and the hash of its content in one pass.
pub(crate) fn compute_block_index_and_hash(
    index_config: BlockIndexConfig,
    payload_file: &Path,
    hash_algorithm: HashAlgorithm,
) -> BundleResult<(BlockIndex, HashDigest)> {
    let mut index_builder = BlockIndexBuilder::new(index_config.clone())?;
    let mut hasher = hash_algorithm.hasher();
    read_file(payload_file, |bytes| {
        index_builder.process(bytes);
        hasher.update(bytes);
    })?;
    Ok((index_builder.finalize(), hasher.finalize()))
}

/// Pass the content of a file to `process` piece by piece.
fn read_file(path: &Path, mut process: impl FnMut(&[u8])) -> BundleResult<()> {
    let mut file =
        BufReader::new(std::fs::File::open(path).whatever("unable to open payload file")?);
    loop {
        let buffer = file.fill_buf().whatever("unable to read payload file")?;
        if buffer.is_empty() {
            return Ok(());
        }
        process(buffer);
        let consumed = buffer.len();
        file.consume(consumed);
    }
}

/// Id of a block in a [`BlockIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BlockId {
    /// Raw block number.
    pub(crate) raw: usize,
}

/// Entry of a block in a [`BlockIndex`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct BlockIndexEntry<'idx> {
    /// Raw hash of the block.
    pub hash: &'idx [u8],
    /// Offset of the block.
    pub offset: NumBytes,
    /// Size of the block.
    pub size: NumBytes,
}

/// Block index: the hashes and sizes of the consecutive blocks of a payload.
///
/// [`BlockIndex::encode`] and [`BlockIndex::decode`] convert it to and from the
/// persisted block index format. Decoding checks that the index has one hash and one
/// size per block.
#[derive(Debug, Clone)]
pub struct BlockIndex {
    /// Configuration of the block index.
    config: BlockIndexConfig,
    /// Block hashes.
    hashes: Vec<u8>,
    /// Block offsets.
    offsets: Vec<NumBytes>,
    /// Block sizes.
    sizes: Vec<NumBytes>,
}

pub(crate) fn encode_block_sizes(sizes: impl Iterator<Item = u32>) -> Vec<u8> {
    let (lower_bound, _) = sizes.size_hint();
    let mut buffer = Vec::with_capacity(lower_bound * 4);
    for size in sizes {
        buffer.extend_from_slice(&size.to_be_bytes());
    }
    buffer
}

impl BlockIndex {
    /// Create an empty block index with the given configuration.
    fn new(config: BlockIndexConfig) -> Self {
        Self {
            config,
            hashes: Vec::new(),
            offsets: Vec::new(),
            sizes: Vec::new(),
        }
    }

    /// Create an index from the concatenated hashes and the sizes of consecutive blocks.
    ///
    /// # Errors
    ///
    /// Fails if `hashes` does not hold exactly one hash of the configured algorithm per
    /// size, or if a block is larger than the format allows, 4 GiB.
    pub fn from_blocks(
        config: BlockIndexConfig,
        hashes: Vec<u8>,
        sizes: Vec<NumBytes>,
    ) -> BundleResult<Self> {
        let hash_size = config.hash_algorithm.hash_size();
        if !hashes.len().is_multiple_of(hash_size) || hashes.len() / hash_size != sizes.len() {
            bail!("block index must have one hash per block");
        }
        if sizes.iter().any(|size| size.get() > u64::from(u32::MAX)) {
            bail!("block index has a block larger than 4 GiB");
        }
        let mut offsets = Vec::with_capacity(sizes.len());
        let mut offset = NumBytes::ZERO;
        for size in &sizes {
            offsets.push(offset);
            let Some(next) = offset.checked_add(*size) else {
                bail!("block index exceeds the largest supported payload");
            };
            offset = next;
        }
        Ok(Self {
            config,
            hashes,
            offsets,
            sizes,
        })
    }

    /// Decode an index encoded with [`BlockIndex::encode`].
    ///
    /// # Errors
    ///
    /// Fails if `bytes` is not exactly one encoded block index or the index does not
    /// have exactly one hash and one size per block.
    pub fn decode(mut bytes: &[u8]) -> BundleResult<Self> {
        // Atoms cannot claim more bytes than there are, which bounds allocations.
        let limit = NumBytes::new(bytes.len() as u64);
        let mut decoder = Decoder::new(&mut bytes, 32, limit);
        let atom = decoder.next_atom_head()?;
        if !atom.is_start() || atom.tag() != format::tags::BLOCK_INDEX {
            bail!("expected a block index, found {atom:?}");
        }
        let raw = format::BlockIndex::decode(&mut decoder, atom)?;
        if !bytes.is_empty() {
            bail!("block index is followed by trailing bytes");
        }
        let (sizes, rest) = raw.block_sizes.raw.as_chunks::<4>();
        if !rest.is_empty() {
            bail!("block index sizes must be 4 bytes each");
        }
        let sizes = sizes
            .iter()
            .map(|size| NumBytes::new(u32::from_be_bytes(*size).into()))
            .collect();
        Self::from_blocks(
            BlockIndexConfig {
                hash_algorithm: raw.hash_algorithm,
                chunker: raw.chunker,
            },
            raw.block_hashes.raw,
            sizes,
        )
    }

    /// Number of blocks in the index.
    pub fn num_blocks(&self) -> usize {
        self.sizes.len()
    }

    /// Total size of the blocks.
    pub fn size(&self) -> NumBytes {
        self.sizes.iter().copied().sum()
    }

    /// Entry of the block at `index` in payload order, if it exists.
    pub fn get(&self, index: usize) -> Option<BlockIndexEntry<'_>> {
        (index < self.num_blocks()).then(|| self.entry(BlockId { raw: index }))
    }

    /// Entries of the blocks in payload order.
    pub fn entries(&self) -> impl Iterator<Item = BlockIndexEntry<'_>> {
        self.iter().map(|block| self.entry(block))
    }

    /// Encode the index in the persisted block index format.
    pub fn encode(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        let index_struct = format::BlockIndex {
            chunker: self.config.chunker.clone(),
            hash_algorithm: self.config.hash_algorithm,
            block_hashes: format::Bytes {
                raw: self.hashes.clone(),
            },
            block_sizes: format::Bytes {
                raw: encode_block_sizes(self.sizes.iter().map(|size| size.get() as u32)),
            },
        };
        index_struct
            .encode(&mut buffer, format::tags::BLOCK_INDEX)
            .expect("writing to a vector does not fail");
        buffer
    }

    /// Convert the index into a raw hash vector.
    pub(crate) fn into_hashes_vec(self) -> Vec<u8> {
        self.hashes
    }

    /// Configuration of the block index.
    pub fn config(&self) -> &BlockIndexConfig {
        &self.config
    }

    /// Retrieve the raw hash of the given block.
    pub(crate) fn block_hash(&self, block: BlockId) -> &[u8] {
        let start = block.raw * self.config.hash_algorithm.hash_size();
        let end = (block.raw + 1) * self.config.hash_algorithm.hash_size();
        &self.hashes[start..end]
    }

    /// Retrieve the offset of the given block.
    pub(crate) fn block_offset(&self, block: BlockId) -> NumBytes {
        self.offsets[block.raw]
    }

    /// Retrieve the size of the given block.
    pub(crate) fn block_size(&self, block: BlockId) -> NumBytes {
        self.sizes[block.raw]
    }

    /// Retrieve the entry for the given block.
    pub(crate) fn entry(&self, block: BlockId) -> BlockIndexEntry<'_> {
        BlockIndexEntry {
            hash: self.block_hash(block),
            offset: self.block_offset(block),
            size: self.block_size(block),
        }
    }

    /// Iterate over the block ids.
    pub(crate) fn iter(&self) -> impl Iterator<Item = BlockId> {
        (0..self.offsets.len()).map(|idx| BlockId { raw: idx })
    }

    /// Push a new entry into the index.
    ///
    /// # Panics
    ///
    /// Panics when the hash size of the entry does not match the hash size of the index's
    /// hash algorithm.
    fn push(&mut self, entry: BlockIndexEntry) -> BlockId {
        assert_eq!(
            entry.hash.len(),
            self.config.hash_algorithm.hash_size(),
            "invalid hash size in entry"
        );
        let idx = BlockId {
            raw: self.offsets.len(),
        };
        self.hashes.extend_from_slice(entry.hash);
        self.offsets.push(entry.offset);
        self.sizes.push(entry.size);
        idx
    }
}

/// Block index configuration.
#[derive(Debug, Clone)]
pub struct BlockIndexConfig {
    /// Hash algorithm to use.
    pub hash_algorithm: HashAlgorithm,
    /// Chunker configuration.
    pub chunker: ChunkerAlgorithm,
}

/// Block index builder.
#[derive(Debug)]
pub struct BlockIndexBuilder {
    /// Hasher for the computing the hash of the pending block.
    hasher: Hasher,
    /// Chunker to determine the block boundaries.
    chunker: AnyChunker,
    /// Block index being built.
    index: BlockIndex,
    /// Offset of the pending block in the byte stream.
    pending_block_offset: NumBytes,
    /// Current size of the pending block in the byte stream.
    pending_block_size: NumBytes,
}

impl BlockIndexBuilder {
    /// Create a new block index builder with the given configuration.
    pub fn new(config: BlockIndexConfig) -> BundleResult<Self> {
        Ok(Self {
            hasher: config.hash_algorithm.hasher(),
            chunker: config
                .chunker
                .chunker()
                .whatever("unable to create chunker")?,
            index: BlockIndex::new(config),
            pending_block_offset: NumBytes::ZERO,
            pending_block_size: NumBytes::ZERO,
        })
    }

    /// Process the provided input.
    pub fn process(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let boundary = self.chunker.scan(input);
            let offset = boundary.unwrap_or(input.len());
            let chunk = &input[..offset];
            self.hasher.update(chunk);
            self.pending_block_size += chunk.byte_len();
            if boundary.is_some() {
                self.finalize_block();
            }
            input = &input[offset..];
        }
    }

    /// Finalize and return the index.
    pub fn finalize(mut self) -> BlockIndex {
        if !self.pending_block_size.is_zero() {
            self.finalize_block();
        }
        self.index
    }

    /// Finalize the current block.
    fn finalize_block(&mut self) {
        let hasher = self.index.config.hash_algorithm.hasher();
        let hash = std::mem::replace(&mut self.hasher, hasher).finalize();
        let entry = BlockIndexEntry {
            hash: hash.as_bytes(),
            offset: self.pending_block_offset,
            size: self.pending_block_size,
        };
        self.index.push(entry);
        self.pending_block_offset += self.pending_block_size;
        self.pending_block_size = NumBytes::ZERO;
    }
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBytes;
    use rugix_chunker::ChunkerAlgorithm;
    use si_crypto_hashes::HashAlgorithm;

    use super::BlockIndex;
    use super::BlockIndexBuilder;
    use super::BlockIndexConfig;
    use crate::format;
    use crate::format::encode::Encode;

    fn config() -> BlockIndexConfig {
        BlockIndexConfig {
            hash_algorithm: HashAlgorithm::Sha256,
            chunker: ChunkerAlgorithm::Fixed { block_size_kib: 4 },
        }
    }

    /// Verifies that an index round-trips through its encoding with offsets restored.
    #[test]
    fn indices_round_trip_through_their_encoding() {
        let hashes = [
            HashAlgorithm::Sha256.hash(b"a"),
            HashAlgorithm::Sha256.hash(b"b"),
        ]
        .iter()
        .flat_map(|hash| hash.as_bytes().to_vec())
        .collect();
        let sizes = vec![NumBytes::new(4096), NumBytes::new(100)];
        let index = BlockIndex::from_blocks(config(), hashes, sizes).unwrap();
        let decoded = BlockIndex::decode(&index.encode()).unwrap();
        assert_eq!(decoded.num_blocks(), 2);
        assert_eq!(decoded.size(), NumBytes::new(4196));
        let last = decoded.get(1).unwrap();
        assert_eq!(last.offset, NumBytes::new(4096));
        assert_eq!(last.hash, HashAlgorithm::Sha256.hash(b"b").as_bytes());
        assert!(decoded.get(2).is_none());
        assert_eq!(decoded.encode(), index.encode());
    }

    /// Index of 4196 bytes, `i % 251` for byte `i`, as encoded by Rugix before
    /// [`BlockIndex::decode`] existed. Stores derive object IDs from these bytes, so the
    /// encoding must not change.
    const LEGACY_INDEX: &str = "1ae50c8e405cdf21b08766697865642d341d92a0808673686132353655e547d8\
        c0d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca188b48ae5fbe3bbaff\
        d24c1b769740ee4747c7584d885788bd1cedd3dc0e98d54668c5ba8800001000000000641ae50c8e00";

    fn legacy_index() -> Vec<u8> {
        (0..LEGACY_INDEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&LEGACY_INDEX[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Verifies that indices are encoded and decoded as by earlier Rugix versions.
    #[test]
    fn indices_keep_their_encoding() {
        let payload: Vec<u8> = (0..4196u32).map(|i| (i % 251) as u8).collect();
        let mut builder = BlockIndexBuilder::new(config()).unwrap();
        builder.process(&payload);
        assert_eq!(builder.finalize().encode(), legacy_index());
        let decoded = BlockIndex::decode(&legacy_index()).unwrap();
        assert_eq!(decoded.num_blocks(), 2);
        assert_eq!(decoded.size(), NumBytes::new(4196));
    }

    /// Verifies that anything other than exactly one block index is rejected.
    #[test]
    fn other_segments_are_rejected() {
        let raw: format::BlockIndex = format::decode::decode_slice(&legacy_index()).unwrap();
        let mut other_tag = Vec::new();
        raw.encode(&mut other_tag, format::tags::BUNDLE_HEADER)
            .unwrap();
        assert!(BlockIndex::decode(&other_tag).is_err());
        let mut trailing = legacy_index();
        trailing.push(0);
        assert!(BlockIndex::decode(&trailing).is_err());
    }

    /// Verifies that an index whose value claims more bytes than it has is rejected
    /// before anything is allocated for the value.
    #[test]
    fn truncated_indices_are_rejected() {
        let mut truncated = Vec::new();
        format::stlv::write_segment_start(&mut truncated, format::tags::BLOCK_INDEX).unwrap();
        format::stlv::write_atom_head(
            &mut truncated,
            format::stlv::AtomHead::Value {
                tag: format::tags::BLOCK_INDEX_BLOCK_HASHES,
                length: NumBytes::new(1 << 60),
            },
        )
        .unwrap();
        assert!(BlockIndex::decode(&truncated).is_err());
        let legacy = legacy_index();
        for length in 0..legacy.len() {
            assert!(BlockIndex::decode(&legacy[..length]).is_err());
        }
    }

    /// Verifies that indices without exactly one hash per size are rejected.
    #[test]
    fn indices_with_mismatched_blocks_are_rejected() {
        let hashes = HashAlgorithm::Sha256.hash(b"a").as_bytes().to_vec();
        assert!(BlockIndex::from_blocks(config(), hashes.clone(), vec![]).is_err());
        assert!(
            BlockIndex::from_blocks(config(), hashes[1..].to_vec(), vec![NumBytes::new(1)])
                .is_err()
        );
        assert!(
            BlockIndex::from_blocks(
                config(),
                hashes,
                vec![NumBytes::new(u64::from(u32::MAX) + 1)]
            )
            .is_err()
        );
    }
}
