//! Adding files to the store.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::fs::File;
use std::io;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::BundleResult;
use rugix_bundle::compression::CompressionFormat;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle::reader::VerifiedBlock;
use rugix_chunker::AnyChunker;
use rugix_chunker::Chunker;
use rugix_chunker::ChunkerAlgorithm;
use si_crypto_hashes::HashAlgorithm;
use tempfile::TempDir;
use tracing::debug;
use tracing::warn;

use crate::ObjectId;
use crate::RefName;
use crate::StoreResult;
use crate::chunk;
use crate::layout::CHUNK_COMPRESSIONS;
use crate::layout::Layout;
use crate::layout::LockMode;
use crate::layout::StoreLock;
use crate::object::Object;

/// Adds one file to the store.
///
/// Write the content either as bundle blocks, through the [`PayloadTarget`]
/// implementation, or as a byte stream, through [`Write`]. Do not mix both. The
/// stream is split with the writer's chunker. [`ObjectWriter::commit`] makes the
/// file durable and names it with a ref. Dropping the writer without committing
/// discards staged data.
///
/// After a failed write, the writer no longer knows which part of the content it
/// holds. It then rejects further writes and refuses to commit.
pub struct ObjectWriter {
    layout: Layout,
    staging: TempDir,
    chunker_algorithm: ChunkerAlgorithm,
    chunker: AnyChunker,
    /// Largest chunk of the writer's chunker.
    chunk_size_limit: NumBytes,
    algorithm: HashAlgorithm,
    /// Bytes of the current stream chunk.
    pending: Vec<u8>,
    hashes: Vec<u8>,
    sizes: Vec<u32>,
    /// Offset of each chunk in the content, for reading back duplicate blocks.
    offsets: Vec<u64>,
    size: u64,
    /// Chunks staged by this writer, by hash.
    staged: HashMap<Vec<u8>, StagedChunk>,
    /// Committed chunks this writer reuses and has checked to be intact, by hash.
    verified: HashSet<Vec<u8>>,
    /// Whether a write has failed.
    failed: bool,
    // Fields are dropped in order, so the lock is released only after the staging
    // directory is removed, which garbage collection would otherwise race.
    _lock: StoreLock,
}

/// Chunk written to the staging directory.
struct StagedChunk {
    path: PathBuf,
    compression: Option<CompressionFormat>,
    /// Corrupt committed chunk with the same hash, which the staged chunk replaces.
    replaces: Option<CorruptChunk>,
}

/// State of a committed chunk.
enum CommittedChunk {
    Intact,
    Missing,
    Corrupt(CorruptChunk),
}

/// Committed chunk file whose content is wrong.
struct CorruptChunk {
    path: PathBuf,
    /// Inode of the file, which tells it apart from a later replacement.
    inode: u64,
}

impl ObjectWriter {
    pub(crate) fn new(
        layout: Layout,
        chunker_algorithm: ChunkerAlgorithm,
        algorithm: HashAlgorithm,
    ) -> StoreResult<Self> {
        let lock = layout.create_and_lock(LockMode::Shared)?;
        let tmp_dir = layout.tmp_dir();
        fs::create_dir_all(&tmp_dir).whatever("unable to create store staging directory")?;
        let staging = tempfile::Builder::new()
            .prefix("write-")
            .tempdir_in(&tmp_dir)
            .whatever("unable to create store staging directory")?;
        let chunker = chunker_algorithm
            .chunker()
            .whatever("invalid chunker configuration")?;
        Ok(Self {
            layout,
            staging,
            chunk_size_limit: rugix_bundle::block_size_limit(&chunker_algorithm),
            chunker_algorithm,
            chunker,
            algorithm,
            pending: Vec::new(),
            hashes: Vec::new(),
            sizes: Vec::new(),
            offsets: Vec::new(),
            size: 0,
            staged: HashMap::new(),
            verified: HashSet::new(),
            failed: false,
            _lock: lock,
        })
    }

    /// Make the file durable, point the ref `name` at it, and return its object ID.
    ///
    /// Replaces an existing ref of the same name.
    #[tracing::instrument(level = "debug", skip(self), fields(name = %name))]
    pub fn commit(mut self, name: &RefName) -> StoreResult<ObjectId> {
        if self.failed {
            bail!("unable to commit object after a failed write");
        }
        if !self.pending.is_empty() {
            self.add_pending_chunk()?;
        }
        let object = Object::new(
            self.chunker_algorithm.clone(),
            self.algorithm,
            std::mem::take(&mut self.hashes),
            &self.sizes,
        )?;
        let (id, encoded) = object.encode();
        let staged_object = self.staging.path().join("object");
        fs::write(&staged_object, &encoded).whatever("unable to stage object")?;
        self.layout.sync()?;
        for (hash, staged) in &self.staged {
            let path = self
                .layout
                .chunk_path(self.algorithm, hash, staged.compression);
            move_into_place(&staged.path, &path).whatever("unable to commit chunk")?;
        }
        move_into_place(&staged_object, &self.layout.object_path(&id))
            .whatever("unable to commit object")?;
        self.layout.sync()?;
        // A corrupt chunk with another compression would shadow its replacement. Remove
        // it only now that the replacement is durable, so the chunk is never missing, and
        // only if it is still the file found corrupt, not another writer's replacement.
        for (hash, staged) in &self.staged {
            let path = self
                .layout
                .chunk_path(self.algorithm, hash, staged.compression);
            if let Some(corrupt) = &staged.replaces
                && corrupt.path != path
            {
                remove_if_unchanged(corrupt).whatever("unable to remove corrupt chunk")?;
            }
        }
        self.layout.write_ref(name, &id, self.staging.path())?;
        debug!(object = %id, chunks = self.sizes.len(), new_chunks = self.staged.len(), "committed object");
        Ok(id)
    }

    /// Run a write operation and remember whether it failed.
    fn track_failure<T>(&mut self, op: impl FnOnce(&mut Self) -> StoreResult<T>) -> StoreResult<T> {
        if self.failed {
            bail!("unable to write to store after a failed write");
        }
        let result = op(self);
        self.failed = result.is_err();
        result
    }

    /// Record the pending bytes of the stream as a chunk.
    fn add_pending_chunk(&mut self) -> StoreResult<()> {
        let data = std::mem::take(&mut self.pending);
        let hash = self.algorithm.hash(&data);
        self.add_chunk(hash.as_bytes(), &data, None)
    }

    /// Record a chunk of the content and stage it unless the store has it already.
    ///
    /// A committed chunk is read back once per writer before the writer relies on it,
    /// which costs a read and decompression per reused chunk. If its content is wrong,
    /// the writer stages the incoming bytes to replace it. If it cannot be read, the
    /// write fails, as the chunk may well be intact.
    fn add_chunk(
        &mut self,
        hash: &[u8],
        data: &[u8],
        compressed: Option<(CompressionFormat, &[u8])>,
    ) -> StoreResult<()> {
        if data.len() as u64 > self.chunk_size_limit.get() {
            bail!(
                "chunk of {} bytes exceeds the {} limit",
                data.len(),
                self.chunk_size_limit
            );
        }
        let size = u32::try_from(data.len()).expect("the chunk size limit fits into `u32`");
        if !self.staged.contains_key(hash) && !self.verified.contains(hash) {
            match self.check_committed_chunk(hash, size)? {
                CommittedChunk::Intact => {
                    self.verified.insert(hash.to_vec());
                }
                CommittedChunk::Missing => self.stage_chunk(hash, data, compressed, None)?,
                CommittedChunk::Corrupt(corrupt) => {
                    self.stage_chunk(hash, data, compressed, Some(corrupt))?
                }
            }
        }
        self.hashes.extend_from_slice(hash);
        self.sizes.push(size);
        self.offsets.push(self.size);
        self.size += u64::from(size);
        Ok(())
    }

    /// Check the committed chunk with the given hash that readers would use.
    fn check_committed_chunk(&self, hash: &[u8], size: u32) -> StoreResult<CommittedChunk> {
        let Some((path, compression)) = self.layout.find_chunk(self.algorithm, hash) else {
            return Ok(CommittedChunk::Missing);
        };
        let file = match File::open(&path) {
            Ok(file) => file,
            // Another writer removed a corrupt file after publishing its replacement.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(CommittedChunk::Missing);
            }
            Err(error) => {
                return Err(error).whatever_with(|_| format!("unable to open chunk {path:?}"));
            }
        };
        let inode = file
            .metadata()
            .whatever_with(|_| format!("unable to read metadata of chunk {path:?}"))?
            .ino();
        match chunk::check(file, &path, compression, self.algorithm, hash, size)? {
            Ok(_) => Ok(CommittedChunk::Intact),
            Err(error) => {
                warn!(path = %path.display(), "replacing corrupt chunk: {error}");
                Ok(CommittedChunk::Corrupt(CorruptChunk { path, inode }))
            }
        }
    }

    /// Write a chunk to the staging directory.
    fn stage_chunk(
        &mut self,
        hash: &[u8],
        data: &[u8],
        compressed: Option<(CompressionFormat, &[u8])>,
        replaces: Option<CorruptChunk>,
    ) -> StoreResult<()> {
        let (bytes, compression) = match compressed {
            Some((format, bytes))
                if CHUNK_COMPRESSIONS.contains(&Some(format)) && bytes.len() < data.len() =>
            {
                (bytes.to_vec(), Some(format))
            }
            _ => chunk::compress(data)?,
        };
        let mut path = self.staging.path().join(hex::encode(hash));
        if let Some(compression) = compression {
            path.set_extension(compression.as_str());
        }
        fs::write(&path, bytes).whatever("unable to stage chunk")?;
        self.staged.insert(
            hash.to_vec(),
            StagedChunk {
                path,
                compression,
                replaces,
            },
        );
        Ok(())
    }

    /// Read back the content of the chunk at `offset`.
    fn read_chunk_at(&self, offset: u64) -> StoreResult<Vec<u8>> {
        let Ok(chunk) = self.offsets.binary_search(&offset) else {
            bail!("no chunk starts at offset {offset}");
        };
        let size = self.algorithm.hash_size();
        let hash = &self.hashes[chunk * size..(chunk + 1) * size];
        let (path, compression) = match self.staged.get(hash) {
            Some(staged) => (staged.path.clone(), staged.compression),
            None => self
                .layout
                .find_chunk(self.algorithm, hash)
                .ok_or_else(|| whatever!("chunk at offset {offset} is missing"))?,
        };
        chunk::read(
            &path,
            compression,
            self.algorithm,
            hash,
            self.sizes[chunk],
            self.chunk_size_limit,
        )
    }
}

impl Write for ObjectWriter {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other(
                "unable to write to store after a failed write",
            ));
        }
        let written = bytes.len();
        while !bytes.is_empty() {
            let boundary = self.chunker.scan(bytes);
            let end = boundary.unwrap_or(bytes.len());
            self.pending.extend_from_slice(&bytes[..end]);
            bytes = &bytes[end..];
            if boundary.is_some() {
                self.track_failure(Self::add_pending_chunk)
                    .map_err(|error| io::Error::other(format!("{error:?}")))?;
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PayloadTarget for &mut ObjectWriter {
    fn write(&mut self, bytes: &[u8]) -> BundleResult<()> {
        self.write_all(bytes).whatever("unable to write to store")
    }

    fn write_block(&mut self, block: &VerifiedBlock<'_>) -> BundleResult<()> {
        self.track_failure(|writer| {
            if !writer.pending.is_empty() {
                bail!("unable to write a block after an incomplete stream chunk");
            }
            writer.add_chunk(
                block.hash,
                block.data,
                block
                    .compressed
                    .map(|compressed| (compressed.format, compressed.bytes)),
            )
        })
        .whatever("unable to write block to store")
    }

    fn read_block(
        &mut self,
        offset: NumBytes,
        size: NumBytes,
        buffer: &mut Vec<u8>,
    ) -> BundleResult<()> {
        *buffer = self
            .read_chunk_at(offset.get())
            .whatever("unable to read block from store")?;
        if buffer.len() as u64 != size.get() {
            bail!("stored block at offset {offset} has an unexpected size");
        }
        Ok(())
    }
}

/// Rename a file into place, creating its parent directory.
///
/// Unlike [`rugix_fs::durable::atomic_write`], this does not synchronize anything.
/// Committing a writer synchronizes the store's filesystem once before and once after
/// moving all its files into place, instead of once per file.
fn move_into_place(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to.parent().expect("store files are in subdirectories"))?;
    fs::rename(from, to)
}

/// Remove a corrupt chunk file unless another file has taken its place or it is gone.
///
/// Another writer could still replace the file between the check and the removal.
/// Removing that replacement is safe, as this writer's own replacement under the other
/// name is already durable.
fn remove_if_unchanged(corrupt: &CorruptChunk) -> io::Result<()> {
    let result = fs::symlink_metadata(&corrupt.path).and_then(|metadata| {
        if metadata.ino() == corrupt.inode {
            fs::remove_file(&corrupt.path)
        } else {
            Ok(())
        }
    });
    match result {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
