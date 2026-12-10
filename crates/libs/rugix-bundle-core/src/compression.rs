//! Decompression of block metadata and payload blocks.
//!
//! Compressed data comes from bundles before its hashes have been checked, so decoding
//! bounds both the size of the output and the memory of the decoder.

use std::io;
use std::io::Read;
use std::str::FromStr;

/// Compression format of a payload block, block metadata, or a stored chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompressionFormat {
    /// XZ.
    Xz,
}

impl CompressionFormat {
    /// Name of the format, also used as file extension.
    pub fn as_str(self) -> &'static str {
        match self {
            CompressionFormat::Xz => "xz",
        }
    }
}

impl FromStr for CompressionFormat {
    type Err = InvalidCompressionFormatError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "xz" => Ok(Self::Xz),
            _ => Err(InvalidCompressionFormatError(())),
        }
    }
}

/// Error parsing a [`CompressionFormat`] from an unknown name.
#[derive(Debug, thiserror::Error)]
#[error("unknown compression format")]
pub struct InvalidCompressionFormatError(());

/// Memory available to the XZ decoder.
///
/// Decoding data compressed with the highest level needs about 65 MiB. Streams that
/// need more cannot have been produced by Rugix and are rejected.
const XZ_DECODER_MEMORY_LIMIT: u64 = 80 * 1024 * 1024;

/// Decompress `data`, producing at most `limit` bytes.
///
/// # Errors
///
/// Fails if `data` is not a single complete stream of the given format, if the decoded
/// content exceeds `limit` bytes, or if decoding needs more memory than Rugix permits.
pub(crate) fn decompress(
    format: CompressionFormat,
    data: &[u8],
    limit: usize,
) -> io::Result<Vec<u8>> {
    match format {
        CompressionFormat::Xz => {
            let stream = xz2::stream::Stream::new_stream_decoder(XZ_DECODER_MEMORY_LIMIT, 0)
                .map_err(io::Error::other)?;
            let mut decoder = xz2::bufread::XzDecoder::new_stream(data, stream);
            let mut output = Vec::new();
            (&mut decoder)
                .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
                .read_to_end(&mut output)?;
            if output.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decompressed data exceeds {limit} bytes"),
                ));
            }
            if !decoder.into_inner().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed data continues after the end of the stream",
                ));
            }
            Ok(output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CompressionFormat;
    use super::decompress;

    /// Verifies that decoding rejects malformed input, truncated streams, and trailing
    /// data.
    #[test]
    fn invalid_input_returns_errors() {
        assert!(decompress(CompressionFormat::Xz, b"not xz", 1024).is_err());
        // XZ stream of `data`, compressed with level 1 by Python's `lzma` module.
        let compressed = [
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x02, 0x00,
            0x21, 0x01, 0x10, 0x00, 0x00, 0x00, 0xa8, 0x70, 0x8e, 0x86, 0x01, 0x00, 0x03, 0x64,
            0x61, 0x74, 0x61, 0x00, 0x7f, 0x6f, 0x46, 0x9d, 0x92, 0x9f, 0x29, 0xc3, 0x00, 0x01,
            0x1c, 0x04, 0x6f, 0x2c, 0x9c, 0xc1, 0x1f, 0xb6, 0xf3, 0x7d, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x04, 0x59, 0x5a,
        ];
        assert_eq!(
            decompress(CompressionFormat::Xz, &compressed, 4).unwrap(),
            b"data"
        );
        assert!(decompress(CompressionFormat::Xz, &compressed, 3).is_err());
        let truncated = &compressed[..compressed.len() - 1];
        assert!(decompress(CompressionFormat::Xz, truncated, 1024).is_err());
        let trailing = [compressed.as_slice(), &[0]].concat();
        assert!(decompress(CompressionFormat::Xz, &trailing, 1024).is_err());
    }
}
