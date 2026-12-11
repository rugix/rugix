//! Compression, decompression, and verification of chunk content.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use byte_calc::NumBytes;
use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::compression;
use rugix_bundle::compression::CompressionFormat;
use si_crypto_hashes::HashAlgorithm;

use crate::StoreError;
use crate::StoreResult;

/// XZ preset for chunks compressed by the store.
// Chunks are at most a few hundred KiB, so the larger dictionaries of higher presets
// barely improve compression while costing devices time and up to 94 MiB of memory.
// Preset 1 needs about 10 MiB and compresses container images within 5% of preset 6.
const COMPRESSION_LEVEL: u8 = 1;

/// Compress chunk content, keeping it uncompressed if compression does not help.
pub(crate) fn compress(data: &[u8]) -> StoreResult<(Vec<u8>, Option<CompressionFormat>)> {
    let compressed =
        compression::compress(COMPRESSION_LEVEL, data).whatever("unable to compress chunk")?;
    if compressed.len() < data.len() {
        Ok((compressed, Some(CompressionFormat::Xz)))
    } else {
        Ok((data.to_vec(), None))
    }
}

/// Read a chunk file and check that its content has the expected size and hash.
///
/// Neither the stored nor the decompressed content may exceed `size`, so a damaged
/// chunk file cannot make the reader allocate more than the object declares, and `size`
/// may not exceed `limit`, the largest chunk of the object's chunker.
pub(crate) fn read(
    path: &Path,
    compression: Option<CompressionFormat>,
    algorithm: HashAlgorithm,
    hash: &[u8],
    size: u32,
    limit: NumBytes,
) -> StoreResult<Vec<u8>> {
    if u64::from(size) > limit.get() {
        bail!("chunk {path:?} of {size} bytes exceeds the {limit} limit");
    }
    let file = File::open(path).whatever_with(|_| format!("unable to open chunk {path:?}"))?;
    check(file, path, compression, algorithm, hash, size)?
}

/// Read an open chunk file of at most `size` bytes and check its content.
///
/// Fails if the file cannot be read. Returns the content, or the reason why it is not
/// the chunk.
pub(crate) fn check(
    mut file: File,
    path: &Path,
    compression: Option<CompressionFormat>,
    algorithm: HashAlgorithm,
    hash: &[u8],
    size: u32,
) -> StoreResult<Result<Vec<u8>, Report<StoreError>>> {
    let mut stored = Vec::new();
    (&mut file)
        .take(u64::from(size) + 1)
        .read_to_end(&mut stored)
        .whatever_with(|_| format!("unable to read chunk {path:?}"))?;
    Ok(decode(stored, path, compression, algorithm, hash, size))
}

/// Decompress the stored bytes of a chunk and check them against its size and hash.
fn decode(
    stored: Vec<u8>,
    path: &Path,
    compression: Option<CompressionFormat>,
    algorithm: HashAlgorithm,
    hash: &[u8],
    size: u32,
) -> StoreResult<Vec<u8>> {
    let size = size as usize;
    if stored.len() > size {
        bail!("chunk {path:?} is larger than its declared size");
    }
    let data = match compression {
        Some(format) => compression::decompress(format, &stored, size)
            .whatever_with(|_| format!("unable to decompress chunk {path:?}"))?,
        None => stored,
    };
    if data.len() != size {
        bail!("chunk {path:?} has an unexpected size");
    }
    if algorithm.hash(&data).as_bytes() != hash {
        bail!("chunk {path:?} does not match its hash");
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use si_crypto_hashes::HashAlgorithm;

    use byte_calc::NumBytes;

    use super::read;

    /// The store rejects an oversized chunk before consuming its contents.
    #[test]
    fn chunks_above_the_limit_are_rejected_before_reading() {
        let error = read(
            std::path::Path::new("/nonexistent"),
            None,
            HashAlgorithm::Sha256,
            &[],
            1025,
            NumBytes::kibibytes(1),
        )
        .unwrap_err();
        assert!(format!("{error:?}").contains("exceeds"), "{error:?}");
    }
}
