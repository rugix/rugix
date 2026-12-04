//! Compression, decompression, and verification of chunk content.

use std::fs;
use std::io::Read;
use std::path::Path;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use rugix_bundle::compression;
use rugix_bundle::compression::CompressionFormat;
use si_crypto_hashes::HashAlgorithm;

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
    if u64::from(size) > limit.raw {
        bail!("chunk {path:?} of {size} bytes exceeds the {limit} limit");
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

    use byte_calc::NumBytes;

    use super::read;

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
