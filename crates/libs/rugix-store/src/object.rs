//! Objects: block indices describing the chunks of stored files.

use std::fs;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::block_encoding::block_index::BlockIndex;
use rugix_bundle::block_encoding::block_index::BlockIndexConfig;
use rugix_bundle::block_encoding::block_index::BlockIndexEntry;
use rugix_chunker::ChunkerAlgorithm;
use si_crypto_hashes::HashAlgorithm;

use crate::ObjectId;
use crate::StoreResult;
use crate::layout::Layout;

/// Stored file described by the hashes and sizes of its chunks.
#[derive(Debug, Clone)]
pub(crate) struct Object {
    index: BlockIndex,
}

impl Object {
    pub(crate) fn new(
        chunker: ChunkerAlgorithm,
        algorithm: HashAlgorithm,
        hashes: Vec<u8>,
        sizes: &[u32],
    ) -> StoreResult<Self> {
        let config = BlockIndexConfig {
            hash_algorithm: algorithm,
            chunker,
        };
        let sizes = sizes
            .iter()
            .map(|size| NumBytes::new((*size).into()))
            .collect();
        let index = BlockIndex::from_blocks(config, hashes, sizes)
            .whatever("unable to build object block index")?;
        Ok(Self { index })
    }

    /// Load and verify a committed object.
    pub(crate) fn load(layout: &Layout, id: &ObjectId) -> StoreResult<Self> {
        let path = layout.object_path(id);
        let bytes = fs::read(&path).whatever_with(|_| format!("unable to read object {id}"))?;
        if id.algorithm().hash(&bytes).as_bytes() != id.as_bytes() {
            bail!("object {id} does not match its ID");
        }
        let index =
            BlockIndex::decode(&bytes).whatever_with(|_| format!("object {id} is malformed"))?;
        if index.config().hash_algorithm != id.algorithm() {
            bail!("object {id} is malformed");
        }
        let object = Self { index };
        let limit = object.chunk_size_limit();
        if object.index.entries().any(|entry| entry.size > limit) {
            bail!("object {id} has a chunk exceeding the {limit} limit");
        }
        Ok(object)
    }

    /// Encode the object and compute its ID.
    pub(crate) fn encode(&self) -> (ObjectId, Vec<u8>) {
        let bytes = self.index.encode();
        (self.algorithm().hash(&bytes), bytes)
    }

    pub(crate) fn algorithm(&self) -> HashAlgorithm {
        self.index.config().hash_algorithm
    }

    /// Largest chunk of the object's chunker.
    ///
    /// Bounds the memory reading a single chunk needs before its hash has been checked.
    pub(crate) fn chunk_size_limit(&self) -> NumBytes {
        rugix_bundle::block_size_limit(&self.index.config().chunker)
    }

    /// Hash and size of the chunk at `index` in content order.
    pub(crate) fn chunk(&self, index: usize) -> Option<(&[u8], u32)> {
        self.index.get(index).map(chunk_of)
    }

    /// Hashes and sizes of the object's chunks in content order.
    pub(crate) fn chunks(&self) -> impl Iterator<Item = (&[u8], u32)> {
        self.index.entries().map(chunk_of)
    }

    /// Size of the object's content.
    pub(crate) fn size(&self) -> NumBytes {
        self.index.size()
    }
}

/// Hash and size of a chunk, whose size the block index format bounds to `u32`.
fn chunk_of(entry: BlockIndexEntry<'_>) -> (&[u8], u32) {
    let size = u32::try_from(entry.size.get()).expect("block index sizes fit into u32");
    (entry.hash, size)
}
