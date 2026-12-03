//! Compression, decompression, and verification of chunk content.

use std::fs;
use std::io::Read;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::compression;
use rugix_bundle::compression::CompressionFormat;
use si_crypto_hashes::HashAlgorithm;

use crate::CHUNK_SIZE_LIMIT;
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
/// may not exceed [`CHUNK_SIZE_LIMIT`].
pub(crate) fn read(
    path: &Path,
    compression: Option<CompressionFormat>,
    algorithm: HashAlgorithm,
    hash: &[u8],
    size: u32,
) -> StoreResult<Vec<u8>> {
    if u64::from(size) > CHUNK_SIZE_LIMIT.raw {
        bail!("chunk {path:?} of {size} bytes exceeds the {CHUNK_SIZE_LIMIT} limit");
    }
    let size = size as usize;
    let mut file =
        fs::File::open(path).whatever_with(|_| format!("unable to open chunk {path:?}"))?;
    let mut stored = Vec::new();
    (&mut file)
        .take(size as u64 + 1)
        .read_to_end(&mut stored)
        .whatever_with(|_| format!("unable to read chunk {path:?}"))?;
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
    if algorithm.hash::<Box<[u8]>>(&data).raw() != hash {
        bail!("chunk {path:?} does not match its hash");
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use si_crypto_hashes::HashAlgorithm;

    use super::read;
    use crate::CHUNK_SIZE_LIMIT;

    #[test]
    fn chunks_above_the_limit_are_rejected_before_reading() {
        let size = u32::try_from(CHUNK_SIZE_LIMIT.raw + 1).expect("the limit fits into `u32`");
        let error = read(
            std::path::Path::new("/nonexistent"),
            None,
            HashAlgorithm::Sha256,
            &[],
            size,
        )
        .unwrap_err();
        assert!(format!("{error:?}").contains("exceeds"), "{error:?}");
    }
}
