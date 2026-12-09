//! Payload database: the states and block indices of installed payloads of slots and
//! app generations, and the lookup of their blocks for delta updates.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::Path;
use std::path::PathBuf;

use byte_calc::NumBytes;
use hashbrown::DefaultHashBuilder;
use hashbrown::HashTable;
use reportify::ResultExt;
use rugix_bundle::block_encoding::block_index::BlockIndex;
use rugix_bundle::block_encoding::block_index::BlockIndexConfig;
use rugix_bundle::block_encoding::block_index::compute_block_index;
use rugix_bundle::manifest::ChunkerAlgorithm;
use rugix_bundle::reader::StoredBlock;
use rugix_bundle::reader::StoredBlockProvider;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::VerifiedPayload;
use rugix_store::Store;
use rugix_store::StoreBlockProvider;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use tracing::warn;

use crate::error::CtrlResult;
use crate::paths::DATA_SLOTS_DIR;
use crate::paths::MOUNT_POINT_DATA;
use crate::paths::VAR_SLOTS_DIR;

/// State of an installed payload in a slot or an app generation.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadState {
    /// Hashes of the payload.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub hashes: HashMap<HashAlgorithm, HashDigest>,
    /// Size of the payload, which is the defined part of a slot's block device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<NumBytes>,
    /// When the payload was installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<jiff::Timestamp>,
}

impl PayloadState {
    /// State of an installed payload with its verified hash and size.
    pub fn recorded(payload: &VerifiedPayload<Authentic>) -> Self {
        Self {
            hashes: [(payload.hash().algorithm(), payload.hash())]
                .into_iter()
                .collect(),
            size: Some(payload.size()),
            updated_at: Some(jiff::Timestamp::now()),
        }
    }
}

/// Stored block index.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredBlockIndex {
    /// Chunker algorithm.
    pub chunker_algorithm: ChunkerAlgorithm,
    /// Hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Path to the file containing the index.
    pub index_file: PathBuf,
}

/// Local block candidates from indexed files and the store.
pub struct BlockProvider {
    chunker_algorithm: ChunkerAlgorithm,
    hash_algorithm: HashAlgorithm,
    table: HashTable<(usize, usize)>,
    table_hasher: DefaultHashBuilder,
    hashes: Vec<u8>,
    dimensions: Vec<(NumBytes, NumBytes)>,
    files: Vec<PathBuf>,
    store: Option<StoreBlockProvider>,
}

impl BlockProvider {
    pub fn new(chunker_algorithm: ChunkerAlgorithm, hash_algorithm: HashAlgorithm) -> Self {
        Self {
            chunker_algorithm,
            hash_algorithm,
            table: HashTable::new(),
            table_hasher: DefaultHashBuilder::default(),
            hashes: Vec::new(),
            dimensions: Vec::new(),
            files: Vec::new(),
            store: None,
        }
    }

    /// Also offer the chunks of `store` with a matching hash algorithm.
    ///
    /// Holds a shared lock on the store until the provider is dropped. Stored chunks
    /// only save downloads, so an inaccessible store is logged and skipped.
    pub fn add_store(&mut self, store: &Store) {
        match store.block_provider(self.hash_algorithm) {
            Ok(provider) => self.store = Some(provider),
            Err(error) => warn!("unable to offer stored chunks as local blocks: {error:?}"),
        }
    }

    pub fn add_slot(&mut self, slot_name: &str, slot_file: PathBuf) -> CtrlResult<()> {
        self.add_indices(&get_stored_indices(slot_name)?, slot_file)
    }

    pub fn add_indices(
        &mut self,
        indices: &[StoredBlockIndex],
        data_file: PathBuf,
    ) -> CtrlResult<()> {
        for stored in indices {
            if stored.hash_algorithm != self.hash_algorithm {
                continue;
            }
            if stored.chunker_algorithm != self.chunker_algorithm {
                continue;
            }
            let bytes = std::fs::read(&stored.index_file).whatever("unable to read index file")?;
            let index = match BlockIndex::decode(&bytes) {
                Ok(index) => index,
                Err(error) => {
                    warn!(path = ?stored.index_file, "ignoring invalid block index: {error:#}");
                    continue;
                }
            };
            let config = index.config();
            if config.hash_algorithm != self.hash_algorithm
                || config.chunker != self.chunker_algorithm
            {
                warn!(
                    path = ?stored.index_file,
                    "ignoring block index whose algorithms do not match its file name",
                );
                continue;
            }
            let file_idx = self.files.len();
            self.files.push(data_file);
            let first_block_idx = self.dimensions.len();
            for (block, entry) in (first_block_idx..).zip(index.entries()) {
                self.hashes.extend_from_slice(entry.hash);
                self.dimensions.push((entry.offset, entry.size));
                let table_hash = self.table_hasher.hash_one(self.get_hash(block));
                self.table
                    .entry(
                        table_hash,
                        |(other, _)| {
                            self.hashes[*other * self.hash_algorithm.hash_size()
                                ..(*other + 1) * self.hash_algorithm.hash_size()]
                                == self.hashes[block * self.hash_algorithm.hash_size()
                                    ..(block + 1) * self.hash_algorithm.hash_size()]
                        },
                        |(other, _)| {
                            self.table_hasher.hash_one(
                                &self.hashes[*other * self.hash_algorithm.hash_size()
                                    ..(*other + 1) * self.hash_algorithm.hash_size()],
                            )
                        },
                    )
                    .or_insert_with(|| (block, file_idx));
            }
            break;
        }
        Ok(())
    }

    fn get_hash(&self, block: usize) -> &[u8] {
        &self.hashes
            [block * self.hash_algorithm.hash_size()..(block + 1) * self.hash_algorithm.hash_size()]
    }
}

impl StoredBlockProvider for BlockProvider {
    fn query(&self, hash: &[u8]) -> Option<StoredBlock> {
        let table_hash = self.table_hasher.hash_one(hash);
        self.table
            .find(table_hash, |(block, _)| self.get_hash(*block) == hash)
            .map(|(block, file)| StoredBlock {
                file: self.files[*file].clone(),
                offset: self.dimensions[*block].0,
                size: self.dimensions[*block].1,
                compression: None,
            })
            .or_else(|| self.store.as_ref()?.query(hash))
    }
}

/// Erase the recorded state of a slot durably, before its content changes.
pub fn erase(slot_name: &str) -> CtrlResult<()> {
    let slot_dir = db_dir().join(slot_name);
    match std::fs::remove_dir_all(&slot_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).whatever("unable to erase slot metadata"),
    }
    // Synchronizing even if the state is already gone completes an earlier erasure whose
    // synchronization failed.
    let parent = slot_dir.parent().expect("slot names are relative paths");
    match std::fs::File::open(parent) {
        Ok(directory) => directory
            .sync_all()
            .whatever("unable to synchronize slot metadata directory"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).whatever("unable to open slot metadata directory"),
    }
}

/// Store a block index included with an installed payload.
pub fn store_index(slot_name: &str, block_index: &BlockIndex) -> CtrlResult<()> {
    store_index_in(db_dir(), slot_name, block_index)
}

/// Compute and store a block index for a slot.
pub fn add_index(
    slot_name: &str,
    slot_file: &Path,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> CtrlResult<()> {
    add_index_in(
        db_dir(),
        slot_name,
        slot_file,
        chunker_algorithm,
        hash_algorithm,
    )
}

/// Compute and store a block index if a slot does not have a matching index.
pub fn ensure_index(
    slot_name: &str,
    slot_file: &Path,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> CtrlResult<()> {
    ensure_index_in(
        db_dir(),
        slot_name,
        slot_file,
        chunker_algorithm,
        hash_algorithm,
    )
}

/// Get the stored block indices.
pub fn get_stored_indices(slot: &str) -> CtrlResult<Vec<StoredBlockIndex>> {
    let slot_dir = db_dir().join(slot);
    let mut indices = Vec::new();
    if slot_dir.exists() {
        for dir_entry in std::fs::read_dir(&slot_dir).whatever("unable to list index directory")? {
            let dir_entry = dir_entry.whatever("unable to list indices directory")?;
            let filename = dir_entry.file_name();
            let filename = filename.to_string_lossy();
            let Some(name) = filename.strip_suffix(".rugix-block-index") else {
                continue;
            };
            let Some((chunker_algorithm, hash_algorithm)) = name.split_once('_') else {
                warn!("invalid filename for block index: {filename:?}");
                continue;
            };
            let Ok(chunker_algorithm) = chunker_algorithm.parse() else {
                warn!("invalid chunker algorithm: {chunker_algorithm:?}");
                continue;
            };
            let Ok(hash_algorithm) = hash_algorithm.parse() else {
                warn!("invalid hash algorithm: {hash_algorithm:?}");
                continue;
            };
            indices.push(StoredBlockIndex {
                chunker_algorithm,
                hash_algorithm,
                index_file: dir_entry.path(),
            })
        }
    }
    Ok(indices)
}

/// Compute and save a block index for an app-file payload in a generation directory.
///
/// Indices are stored at:
/// `<gen_dir>/.rugix/block-indices/<payload_path>/<chunker>_<hash>.rugix-block-index`
pub fn add_app_file_index(
    gen_dir: &Path,
    payload_path: &str,
    data_file: &Path,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> CtrlResult<()> {
    let path = gen_dir
        .join(".rugix/block-indices")
        .join(payload_path)
        .join(format!(
            "{chunker_algorithm}_{hash_algorithm:#}.rugix-block-index"
        ));
    let index_config = BlockIndexConfig {
        hash_algorithm: *hash_algorithm,
        chunker: chunker_algorithm.clone(),
    };
    let block_index =
        compute_block_index(index_config, data_file).whatever("unable to compute block index")?;
    rugix_fs::durable::atomic_write(&path, &block_index.encode())
        .whatever("unable to write block index")
}

/// Get stored block indices for an app-file payload in a generation directory.
pub fn get_app_file_indices(
    gen_dir: &Path,
    payload_path: &str,
) -> CtrlResult<Vec<StoredBlockIndex>> {
    let index_dir = gen_dir.join(".rugix/block-indices").join(payload_path);
    let mut indices = Vec::new();
    if !index_dir.exists() {
        return Ok(indices);
    }
    for dir_entry in
        std::fs::read_dir(&index_dir).whatever("unable to list block index directory")?
    {
        let dir_entry = dir_entry.whatever("unable to list block index directory")?;
        let filename = dir_entry.file_name();
        let filename = filename.to_string_lossy();
        let Some(name) = filename.strip_suffix(".rugix-block-index") else {
            continue;
        };
        let Some((chunker_algorithm, hash_algorithm)) = name.split_once('_') else {
            warn!("invalid filename for block index: {filename:?}");
            continue;
        };
        let Ok(chunker_algorithm) = chunker_algorithm.parse() else {
            warn!("invalid chunker algorithm: {chunker_algorithm:?}");
            continue;
        };
        let Ok(hash_algorithm) = hash_algorithm.parse() else {
            warn!("invalid hash algorithm: {hash_algorithm:?}");
            continue;
        };
        indices.push(StoredBlockIndex {
            chunker_algorithm,
            hash_algorithm,
            index_file: dir_entry.path(),
        });
    }
    Ok(indices)
}

/// Get the stored block state.
pub fn get_stored_state(slot: &str) -> CtrlResult<Option<PayloadState>> {
    let slot_dir = db_dir().join(slot);
    let state_file = slot_dir.join("state.json");
    if !state_file.exists() {
        return Ok(None);
    }
    let state_json =
        std::fs::read_to_string(&state_file).whatever("unable to read slot state file")?;
    Ok(Some(
        serde_json::from_str(&state_json).whatever("unable to decode slot state")?,
    ))
}

/// Save the slot state.
///
/// The content hash and size, which select the slot as a delta source, are recorded only
/// if the slot keeps its content.
pub fn save_slot_state(
    slot: &str,
    payload: &VerifiedPayload<Authentic>,
    keeps_content: bool,
) -> CtrlResult<()> {
    let state = if keeps_content {
        PayloadState::recorded(payload)
    } else {
        PayloadState {
            updated_at: Some(jiff::Timestamp::now()),
            ..PayloadState::default()
        }
    };
    let state_json = serde_json::to_string(&state).whatever("unable to encode slot state")?;
    rugix_fs::durable::atomic_write(
        &db_dir().join(slot).join("state.json"),
        state_json.as_bytes(),
    )
    .whatever("unable to write slot state")?;
    Ok(())
}

/// Directory with the slot database.
pub fn db_dir() -> &'static Path {
    if Path::new(MOUNT_POINT_DATA).exists() {
        Path::new(DATA_SLOTS_DIR)
    } else {
        Path::new(VAR_SLOTS_DIR)
    }
}

fn store_index_in(db_root: &Path, slot_name: &str, block_index: &BlockIndex) -> CtrlResult<()> {
    let config = block_index.config();
    write_index(
        db_root,
        slot_name,
        &config.chunker,
        &config.hash_algorithm,
        &block_index.encode(),
    )
}

fn add_index_in(
    db_root: &Path,
    slot_name: &str,
    slot_file: &Path,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> CtrlResult<()> {
    let index_config = BlockIndexConfig {
        hash_algorithm: *hash_algorithm,
        chunker: chunker_algorithm.clone(),
    };
    let block_index =
        compute_block_index(index_config, slot_file).whatever("unable to compute block index")?;
    write_index(
        db_root,
        slot_name,
        chunker_algorithm,
        hash_algorithm,
        &block_index.encode(),
    )
}

fn ensure_index_in(
    db_root: &Path,
    slot_name: &str,
    slot_file: &Path,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> CtrlResult<()> {
    if index_path(db_root, slot_name, chunker_algorithm, hash_algorithm).exists() {
        return Ok(());
    }
    add_index_in(
        db_root,
        slot_name,
        slot_file,
        chunker_algorithm,
        hash_algorithm,
    )
}

fn write_index(
    db_root: &Path,
    slot_name: &str,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
    bytes: &[u8],
) -> CtrlResult<()> {
    let slot_dir = db_root.join(slot_name);
    std::fs::create_dir_all(&slot_dir).whatever("unable to create block index directory")?;
    rugix_fs::durable::atomic_write(
        &index_path(db_root, slot_name, chunker_algorithm, hash_algorithm),
        bytes,
    )
    .whatever("unable to write block index")?;
    Ok(())
}

fn index_path(
    db_root: &Path,
    slot_name: &str,
    chunker_algorithm: &ChunkerAlgorithm,
    hash_algorithm: &HashAlgorithm,
) -> PathBuf {
    db_root.join(format!(
        "{slot_name}/{chunker_algorithm}_{hash_algorithm:#}.rugix-block-index"
    ))
}

#[cfg(test)]
mod tests {
    use rugix_bundle::block_encoding::block_index::BlockIndex;
    use rugix_bundle::block_encoding::block_index::BlockIndexConfig;
    use rugix_bundle::manifest::ChunkerAlgorithm;
    use rugix_bundle::reader::StoredBlockProvider;
    use si_crypto_hashes::HashAlgorithm;

    use super::BlockProvider;
    use super::StoredBlockIndex;
    use super::compute_block_index;
    use super::ensure_index_in;
    use super::index_path;
    use super::store_index_in;

    /// Verifies that only indices whose content matches their file name offer blocks.
    #[test]
    fn indices_with_other_algorithms_are_skipped() {
        let tempdir = tempfile::tempdir().unwrap();
        let data_file = tempdir.path().join("data.img");
        std::fs::write(&data_file, vec![0x5a; 4096]).unwrap();
        let chunker = ChunkerAlgorithm::Fixed { block_size_kib: 4 };
        let write_index = |name: &str, hash_algorithm| {
            let config = BlockIndexConfig {
                chunker: chunker.clone(),
                hash_algorithm,
            };
            let index_file = tempdir.path().join(name);
            let index = compute_block_index(config, &data_file).unwrap();
            std::fs::write(&index_file, index.encode()).unwrap();
            StoredBlockIndex {
                chunker_algorithm: chunker.clone(),
                hash_algorithm: HashAlgorithm::Sha256,
                index_file,
            }
        };
        let mislabeled = write_index("mislabeled", HashAlgorithm::Sha512);
        let matching = write_index("matching", HashAlgorithm::Sha256);
        let block_hash = HashAlgorithm::Sha256.hash(&[0x5a; 4096]);

        let mut provider = BlockProvider::new(chunker.clone(), HashAlgorithm::Sha256);
        provider
            .add_indices(std::slice::from_ref(&mislabeled), data_file.clone())
            .unwrap();
        assert!(provider.query(block_hash.as_bytes()).is_none());

        provider
            .add_indices(&[mislabeled, matching], data_file)
            .unwrap();
        assert!(provider.query(block_hash.as_bytes()).is_some());
    }

    /// Verifies that an index delivered with a payload is stored without recomputation.
    #[test]
    fn delivered_block_index_is_stored_verbatim() {
        let tempdir = tempfile::tempdir().unwrap();
        let chunker = ChunkerAlgorithm::Fixed { block_size_kib: 4 };
        let hash_algorithm = HashAlgorithm::Sha256;
        let slot_file = tempdir.path().join("system-b.img");
        std::fs::write(&slot_file, vec![0x5a; 4096]).unwrap();
        let encoded = compute_block_index(
            BlockIndexConfig {
                chunker: chunker.clone(),
                hash_algorithm,
            },
            &slot_file,
        )
        .unwrap()
        .encode();
        let block_index = BlockIndex::decode(&encoded).unwrap();

        store_index_in(tempdir.path(), "system-b", &block_index).unwrap();

        let stored = std::fs::read(index_path(
            tempdir.path(),
            "system-b",
            &chunker,
            &hash_algorithm,
        ))
        .unwrap();
        assert_eq!(stored, encoded);
    }

    /// Verifies that a missing matching index is computed once from existing slot data.
    #[test]
    fn missing_block_index_is_computed_without_replacing_an_existing_index() {
        let tempdir = tempfile::tempdir().unwrap();
        let slot_file = tempdir.path().join("system-a.img");
        std::fs::write(&slot_file, vec![0x3c; 8192]).unwrap();
        let chunker = ChunkerAlgorithm::Fixed { block_size_kib: 4 };
        let hash_algorithm = HashAlgorithm::Sha256;
        let index_config = BlockIndexConfig {
            chunker: chunker.clone(),
            hash_algorithm,
        };
        let expected = compute_block_index(index_config, &slot_file)
            .unwrap()
            .encode();

        ensure_index_in(
            tempdir.path(),
            "system-a",
            &slot_file,
            &chunker,
            &hash_algorithm,
        )
        .unwrap();
        let stored_path = index_path(tempdir.path(), "system-a", &chunker, &hash_algorithm);
        assert_eq!(std::fs::read(&stored_path).unwrap(), expected);

        std::fs::write(&slot_file, vec![0xa5; 8192]).unwrap();
        ensure_index_in(
            tempdir.path(),
            "system-a",
            &slot_file,
            &chunker,
            &hash_algorithm,
        )
        .unwrap();
        assert_eq!(std::fs::read(stored_path).unwrap(), expected);
    }
}
