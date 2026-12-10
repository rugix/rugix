#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Content-addressed file store that deduplicates and compresses chunks.
//!
//! A [`Store`] keeps files as lists of chunks. Chunks are named after the hash of
//! their content, so a chunk shared by several files, generations, or owners is
//! stored once. Each chunk is compressed on its own, which keeps random access to a
//! stored file cheap.
//!
//! - [`Store::writer`] creates an [`ObjectWriter`] that adds a file to the store and
//!   names it with a ref. The writer is also a bundle [`PayloadTarget`], so it keeps
//!   compressed bundle blocks as they arrive.
//! - [`Store::open`] reads a stored file through an [`ObjectReader`].
//! - [`Store::block_provider`] offers stored chunks as local block candidates when
//!   installing a bundle.
//! - [`Store::gc`] removes refs its caller no longer needs and deletes everything that no
//!   remaining ref reaches.
//!
//! # Layout
//!
//! ```text
//! <root>/
//!   lock
//!   tmp/
//!   chunks/<hash-algorithm>/<xx>/<hash>[.xz]
//!   objects/<hash-algorithm>/<xx>/<hash>
//!   refs/<name>
//! ```
//!
//! `<xx>` is the first byte of the hash in hex.
//!
//! - A **chunk** holds a block of file content, named after the hash of its uncompressed
//!   bytes. The suffix records its compression.
//! - An **object** describes one stored file as a [block index]: how the file was chunked
//!   and the hashes and sizes of its chunks. Its name, the [`ObjectId`], is the hash of
//!   the encoded index.
//! - A **ref** is a file containing an object ID. Owners name their files with refs in
//!   their own namespace, for example `apps/<app>/<generation>/<path>`.
//!
//! # Consistency
//!
//! Writers stage new chunks and the object in a private directory under `tmp/`.
//! Committing synchronizes the file system, moves chunks and the object into place,
//! synchronizes again, and then writes the ref atomically. A chunk or object in
//! place therefore always has durable content, and a crash leaves at most
//! unreferenced data behind.
//!
//! Writers, readers, and block providers hold a shared lock on `lock`. Garbage
//! collection holds it exclusively, so it never deletes data in use and can empty
//! `tmp/`. Writers hold the lock until their ref is written, so garbage collection
//! sees every ref of a finished writer and none of an unfinished one. Everything
//! reachable from a ref that the caller retains survives garbage collection.
//! Resolving, listing, and removing refs needs no lock, because refs are replaced
//! atomically and removing a ref only makes data eligible for deletion.
//!
//! [`PayloadTarget`]: rugix_bundle::reader::PayloadTarget
//! [block index]: rugix_bundle::block_encoding::block_index::BlockIndex

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use byte_calc::NumBytes;
use reportify::Report;
use reportify::ResultExt;
use rugix_chunker::ChunkerAlgorithm;
use rugix_fs::path::ValidatedRelativePath;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;

use crate::layout::Layout;
use crate::layout::LockMode;
use crate::object::Object;

mod chunk;
mod layout;
mod maintenance;
mod object;
mod provider;
mod reader;
mod writer;

pub use maintenance::GcSummary;
pub use maintenance::StoreInfo;
pub use provider::StoreBlockProvider;
pub use reader::ObjectReader;
pub use writer::ObjectWriter;

reportify::new_whatever_type! {
    /// Error accessing a store.
    pub StoreError
}

/// Result with [`StoreError`] as error type.
pub type StoreResult<T> = Result<T, Report<StoreError>>;

/// Name of a stored object: the hash of its encoded block index.
pub type ObjectId = HashDigest;

/// Name of a ref, a relative path below `refs/`.
pub type RefName = ValidatedRelativePath;

/// Chunker used for files that do not arrive as blocks of a bundle.
pub const DEFAULT_CHUNKER: ChunkerAlgorithm = ChunkerAlgorithm::Casync {
    avg_block_size_kib: 64,
};

/// Hash algorithm used for files that do not arrive as blocks of a bundle.
pub const DEFAULT_HASH_ALGORITHM: HashAlgorithm = HashAlgorithm::Sha512_256;

/// Content-addressed file store rooted at a directory.
///
/// Creating a store does not touch the file system. Directories are created when
/// the first file is added.
#[derive(Debug, Clone)]
pub struct Store {
    layout: Layout,
}

impl Store {
    /// Create a handle for the store at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            layout: Layout::new(root.into()),
        }
    }

    /// Start adding a file that is split with `chunker` and hashed with `hash_algorithm`.
    ///
    /// Use the chunker and hash algorithm of a bundle payload when writing its blocks
    /// through the writer's [`PayloadTarget`](rugix_bundle::reader::PayloadTarget)
    /// implementation.
    pub fn writer(
        &self,
        chunker: ChunkerAlgorithm,
        hash_algorithm: HashAlgorithm,
    ) -> StoreResult<ObjectWriter> {
        ObjectWriter::new(self.layout.clone(), chunker, hash_algorithm)
    }

    /// Open a stored object for reading.
    ///
    /// Garbage collection may delete an object that no ref names between resolving a ref
    /// and opening the object. Opening then fails.
    pub fn open(&self, object: &ObjectId) -> StoreResult<ObjectReader> {
        let lock = self.layout.lock(LockMode::Shared)?;
        let object = Object::load(&self.layout, object)?;
        Ok(ObjectReader::new(self.layout.clone(), lock, object))
    }

    /// Offer stored chunks hashed with `hash_algorithm` as local block candidates.
    pub fn block_provider(&self, hash_algorithm: HashAlgorithm) -> StoreResult<StoreBlockProvider> {
        StoreBlockProvider::new(&self.layout, hash_algorithm)
    }

    /// Resolve a ref to the object it names.
    ///
    /// Returns `None` if no ref has this name, including when refs exist below it.
    pub fn resolve(&self, name: &RefName) -> StoreResult<Option<ObjectId>> {
        match fs::read_to_string(self.layout.ref_path(name)) {
            Ok(content) => Ok(Some(layout::parse_ref(&content)?)),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::IsADirectory
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error).whatever("unable to read ref"),
        }
    }

    /// List the refs at or below `prefix`, or all refs, ordered by name.
    pub fn list(&self, prefix: Option<&RefName>) -> StoreResult<Vec<StoreRef>> {
        Ok(self
            .layout
            .refs(prefix)?
            .into_iter()
            .map(|(name, object)| StoreRef { name, object })
            .collect())
    }

    /// Size of the content of a stored object.
    ///
    /// Takes no lock, so it fails if garbage collection deletes the object concurrently.
    pub fn size(&self, object: &ObjectId) -> StoreResult<NumBytes> {
        Ok(Object::load(&self.layout, object)?.size())
    }

    /// Remove the ref `name` or all refs below it.
    ///
    /// The data stays in the store until the next [garbage collection](Self::gc).
    pub fn remove(&self, name: &RefName) -> StoreResult<()> {
        self.layout.remove_refs(name)
    }

    /// Remove the refs for which `retain` returns `false`, then delete all objects and
    /// chunks that no remaining ref reaches, and empty `tmp/`.
    ///
    /// `retain` sees the name of each ref while no writer is alive. Waits until no
    /// writer, reader, or block provider is alive. Calling this while holding one of
    /// them in the same process therefore never returns.
    ///
    /// Fails without deleting objects or chunks if a remaining ref is invalid or names a
    /// missing or invalid object. Collection then stays blocked until that ref is
    /// removed.
    pub fn gc(&self, retain: impl Fn(&RefName) -> bool) -> StoreResult<GcSummary> {
        maintenance::collect(&self.layout, retain)
    }

    /// Check that all referenced objects and their chunks are intact.
    ///
    /// Returns a description of every problem found.
    pub fn verify(&self) -> StoreResult<Vec<String>> {
        maintenance::verify(&self.layout)
    }

    /// Summarize the contents of the store.
    pub fn info(&self) -> StoreResult<StoreInfo> {
        maintenance::info(&self.layout)
    }
}

/// Ref together with the object it names.
#[derive(Debug, Clone)]
pub struct StoreRef {
    /// Name of the ref.
    pub name: RefName,
    /// Object the ref names.
    pub object: ObjectId,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::File;
    use std::io::Read;
    use std::io::Write;

    use rugix_bundle::compression::CompressionFormat;
    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;
    use rugix_bundle::reader::StoredBlockProvider;

    use super::DEFAULT_CHUNKER;
    use super::DEFAULT_HASH_ALGORITHM;
    use super::RefName;
    use super::Store;

    /// Deterministic bytes that do not compress.
    fn random_bytes(seed: u64, length: usize) -> Vec<u8> {
        let mut state = seed;
        (0..length)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect()
    }

    fn name(name: &str) -> RefName {
        RefName::new(name).unwrap()
    }

    fn write(store: &Store, ref_name: &str, data: &[u8]) {
        let mut writer = store
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        writer.write_all(data).unwrap();
        writer.commit(&name(ref_name)).unwrap();
    }

    fn read(store: &Store, ref_name: &str) -> Vec<u8> {
        let object = store.resolve(&name(ref_name)).unwrap().unwrap();
        let mut data = Vec::new();
        store.open(&object).unwrap().read_to_end(&mut data).unwrap();
        data
    }

    /// Verifies that files share stored chunks and read back intact, and that garbage
    /// collection deletes exactly the data no retained ref reaches, including data of
    /// interrupted writers.
    #[test]
    fn shared_chunks_are_stored_once_and_collected_when_unreferenced() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        let first = random_bytes(1, 1024 * 1024);
        let second = [first.as_slice(), &random_bytes(2, 256 * 1024)].concat();
        write(&store, "a/file", &first);
        write(&store, "b/file", &second);
        write(&store, "empty", &[]);
        let mut uncommitted = store
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        uncommitted.write_all(&random_bytes(3, 256 * 1024)).unwrap();
        drop(uncommitted);
        let crashed = directory.path().join("store/tmp/write-crashed");
        fs::create_dir_all(&crashed).unwrap();
        fs::write(crashed.join("chunk"), b"staged").unwrap();

        let info = store.info().unwrap();
        assert_eq!(info.refs, 3);
        assert_eq!(
            info.referenced_size.get(),
            (first.len() + second.len()) as u64
        );
        // Random bytes do not compress, so only deduplication saves space. Only the
        // final chunk of the first file, at most 256 KiB, is not shared.
        assert!(info.stored_size.get() < (second.len() + 320 * 1024) as u64);
        assert_eq!(read(&store, "a/file"), first);
        assert_eq!(read(&store, "b/file"), second);
        assert!(read(&store, "empty").is_empty());

        let summary = store.gc(|name| name.as_str() != "a/file").unwrap();
        assert_eq!((summary.removed_refs, summary.removed_objects), (1, 1));
        assert!(!crashed.exists());
        assert!(!directory.path().join("store/refs/a").exists());
        assert_eq!(read(&store, "b/file"), second);
        assert!(store.verify().unwrap().is_empty());

        store.remove(&name("b")).unwrap();
        store.remove(&name("empty")).unwrap();
        store.gc(|_| true).unwrap();
        let info = store.info().unwrap();
        assert_eq!((info.refs, info.objects, info.chunks), (0, 0, 0));
    }

    /// Verifies that bundle blocks keep their compressed bundle bytes, that duplicate
    /// blocks are read back from the writer, and that stored chunks are offered as
    /// local block candidates.
    #[test]
    fn bundle_blocks_are_stored_compressed_and_offered_as_candidates() {
        let directory = tempfile::tempdir().unwrap();
        let bundle_dir = directory.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("payloads")).unwrap();
        let text = (0..40_000)
            .map(|line| format!("line {line}\n"))
            .collect::<String>();
        let content = [text.as_bytes(), text.as_bytes()].concat();
        fs::write(bundle_dir.join("payloads/file"), &content).unwrap();
        fs::write(
            bundle_dir.join("rugix-bundle.toml"),
            r#"
            update-type = "full"
            [[payloads]]
            filename = "file"
            delivery = { type = "app-file", app = "example", path = "file", store = true }
            block-encoding = { chunker = "casync-64", deduplicate = true, compression = { type = "xz" } }
            "#,
        )
        .unwrap();
        let bundle = directory.path().join("bundle.rugixb");
        rugix_bundle::builder::pack(&bundle_dir, &bundle).unwrap();

        let source = BundleSource::from_seekable(File::open(&bundle).unwrap()).unwrap();
        let mut reader = BundleReader::start(source)
            .map(BundleReader::inspect)
            .unwrap();
        let payload = reader.next_payload().unwrap().unwrap();
        let encoding = payload.block_encoding().clone();
        let store = Store::new(directory.path().join("store"));
        let mut writer = store
            .writer(encoding.chunker.clone(), encoding.hash_algorithm)
            .unwrap();
        payload.decode_into(&mut writer, None, &mut |_| {}).unwrap();
        writer.commit(&name("example/file")).unwrap();

        assert_eq!(read(&store, "example/file"), content);
        let chunks = store.layout.chunks().unwrap();
        assert!(!chunks.is_empty());
        let provider = store.block_provider(encoding.hash_algorithm).unwrap();
        for chunk in &chunks {
            assert_eq!(chunk.path.extension().unwrap(), "xz");
            let block = provider.query(&chunk.hash).unwrap();
            assert_eq!(block.file, chunk.path);
            assert_eq!(block.compression, Some(CompressionFormat::Xz));
            assert_eq!(block.size.get(), fs::metadata(&chunk.path).unwrap().len());
        }
    }

    /// Verifies that a corrupted chunk is reported by verification and fails reading.
    #[test]
    fn corrupted_chunks_are_detected() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        write(&store, "file", &random_bytes(4, 256 * 1024));
        let chunk = store.layout.chunks().unwrap().remove(0);
        fs::write(&chunk.path, b"corrupted").unwrap();

        assert_eq!(store.verify().unwrap().len(), 1);
        let object = store.resolve(&name("file")).unwrap().unwrap();
        let mut data = Vec::new();
        assert!(store.open(&object).unwrap().read_to_end(&mut data).is_err());
    }

    /// Verifies that writing content again replaces a corrupted chunk it shares.
    #[test]
    fn writers_replace_corrupted_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        let data = random_bytes(4, 256 * 1024);
        write(&store, "file", &data);
        let chunk = store.layout.chunks().unwrap().remove(0);
        fs::write(&chunk.path, b"corrupted").unwrap();

        write(&store, "copy", &data);
        assert_eq!(read(&store, "file"), data);
        assert_eq!(read(&store, "copy"), data);
        assert!(store.verify().unwrap().is_empty());
    }

    /// Verifies that a writer fails instead of replacing a chunk it cannot read.
    #[test]
    fn writers_keep_unreadable_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        let data = random_bytes(8, 256 * 1024);
        write(&store, "file", &data);
        let chunk = store.layout.chunks().unwrap().remove(0);
        fs::remove_file(&chunk.path).unwrap();
        fs::create_dir(&chunk.path).unwrap();

        let mut writer = store
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        let written = writer.write_all(&data).is_ok();
        assert!(!written || writer.commit(&name("copy")).is_err());
        assert!(chunk.path.is_dir());
        assert!(store.resolve(&name("copy")).unwrap().is_none());
    }

    /// Verifies that garbage collection keeps another copy of a chunk while the copy
    /// readers use is corrupt, and deletes it once that copy is intact.
    #[test]
    fn collection_keeps_intact_copies_of_corrupted_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        let data = "compressible\n".repeat(1024).into_bytes();
        write(&store, "file", &data);
        let compressed = store.layout.chunks().unwrap().remove(0);
        assert_eq!(compressed.path.extension().unwrap(), "xz");
        let raw = store
            .layout
            .chunk_path(compressed.algorithm, &compressed.hash, None);
        fs::write(&raw, &data).unwrap();
        let intact = fs::read(&compressed.path).unwrap();
        fs::write(&compressed.path, b"corrupted").unwrap();

        store.gc(|_| true).unwrap();
        assert!(raw.exists());

        fs::write(&compressed.path, intact).unwrap();
        store.gc(|_| true).unwrap();
        assert!(!raw.exists());
        assert_eq!(read(&store, "file"), data);
    }

    /// Verifies that garbage collection deletes nothing when a retained ref names a
    /// missing object.
    #[test]
    fn collection_keeps_chunks_of_refs_with_missing_objects() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        write(&store, "file", &random_bytes(6, 256 * 1024));
        write(&store, "other", &random_bytes(7, 256 * 1024));
        let object = store.resolve(&name("file")).unwrap().unwrap();
        fs::remove_file(store.layout.object_path(&object)).unwrap();
        let chunks = store.layout.chunks().unwrap().len();

        assert!(store.gc(|_| true).is_err());
        assert_eq!(store.layout.chunks().unwrap().len(), chunks);
        assert_eq!(read(&store, "other"), random_bytes(7, 256 * 1024));
    }

    /// Verifies that names address single refs or all refs below them.
    #[test]
    fn refs_are_listed_resolved_and_removed_by_prefix() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        write(&store, "app/1/file", b"one");
        write(&store, "app/2/file", b"two");
        write(&store, "other", b"three");
        let names = |prefix: Option<&str>| {
            store
                .list(prefix.map(name).as_ref())
                .unwrap()
                .into_iter()
                .map(|stored| stored.name.as_str().to_owned())
                .collect::<Vec<_>>()
        };

        assert_eq!(names(None), ["app/1/file", "app/2/file", "other"]);
        assert_eq!(names(Some("app")), ["app/1/file", "app/2/file"]);
        assert_eq!(names(Some("other")), ["other"]);
        assert!(names(Some("missing")).is_empty());
        assert!(store.resolve(&name("app")).unwrap().is_none());
        assert!(store.resolve(&name("other/file")).unwrap().is_none());

        store.remove(&name("app")).unwrap();
        assert_eq!(names(None), ["other"]);
    }

    /// Verifies that verification reports a ref with invalid content.
    #[test]
    fn invalid_refs_are_reported() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        write(&store, "file", b"content");
        fs::write(store.layout.ref_path(&name("file")), "invalid").unwrap();

        let problems = store.verify().unwrap();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("ref file:"), "{problems:?}");
    }

    /// Verifies that a writer whose chunk could not be staged rejects further writes
    /// and cannot publish an object missing that chunk.
    #[test]
    fn failed_writes_prevent_commit() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("store"));
        let mut writer = store
            .writer(DEFAULT_CHUNKER, DEFAULT_HASH_ALGORITHM)
            .unwrap();
        let staging = fs::read_dir(directory.path().join("store/tmp"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::remove_dir(&staging).unwrap();
        assert!(writer.write_all(&random_bytes(5, 1024 * 1024)).is_err());
        fs::create_dir(&staging).unwrap();

        assert!(writer.write_all(b"more").is_err());
        assert!(writer.commit(&name("file")).is_err());
        assert!(store.resolve(&name("file")).unwrap().is_none());
    }
}
