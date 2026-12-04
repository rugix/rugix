//! Provides the [`BlockTable`] data structure.

use std::hash::BuildHasher;

use hashbrown::DefaultHashBuilder;
use hashbrown::HashTable;
use hashbrown::hash_table;

use super::block_index::BlockId;
use super::block_index::BlockIndex;
use super::block_index::RawBlockIndex;

/// Block table.
#[derive(Debug)]
pub struct BlockTable {
    /// Block hash table.
    table: HashTable<BlockId>,
    /// Hasher for the hash table.
    hasher: DefaultHashBuilder,
}

impl BlockTable {
    /// Create an empty block table.
    pub fn new() -> Self {
        Self {
            table: HashTable::new(),
            hasher: DefaultHashBuilder::default(),
        }
    }

    /// Block of `index` with the given hash, if any.
    pub fn get_raw(&self, index: &RawBlockIndex, hash: &[u8]) -> Option<BlockId> {
        let block_hash = self.hasher.hash_one(hash);
        self.table
            .find(block_hash, |other| hash == index.block_hash(*other))
            .cloned()
    }

    /// Insert a block of `index`, returning whether a block with its hash was absent.
    pub fn insert_raw(&mut self, index: &RawBlockIndex, block: BlockId) -> bool {
        let block_hash = self.hasher.hash_one(index.block_hash(block));
        match self.table.entry(
            block_hash,
            |other| index.block_hash(block) == index.block_hash(*other),
            |other| self.hasher.hash_one(index.block_hash(*other)),
        ) {
            hash_table::Entry::Occupied(_) => false,
            hash_table::Entry::Vacant(entry) => {
                entry.insert(block);
                true
            }
        }
    }

    /// Insert a block into the table.
    pub fn insert(&mut self, index: &BlockIndex, block: BlockId) -> bool {
        let block_hash = self.hasher.hash_one(index.block_hash(block));
        match self.table.entry(
            block_hash,
            |other| index.block_hash(block) == index.block_hash(*other),
            |other| self.hasher.hash_one(index.block_hash(*other)),
        ) {
            hash_table::Entry::Occupied(_) => false,
            hash_table::Entry::Vacant(entry) => {
                entry.insert(block);
                true
            }
        }
    }
}
