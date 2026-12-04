//! Compression of payload blocks, block metadata, and stored chunks.
//!
//! Bundles and the Rugix store compress data with XZ. [`compress`] encodes a buffer, and
//! [`decompress`] decodes one. Compressed data comes from bundles that may be untrusted
//! until their hashes have been checked, so decoding bounds both the size of the output
//! and the memory of the decoder.

use std::io;
use std::io::Read;
use std::io::Write;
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

/// Highest XZ compression level.
pub const MAX_XZ_LEVEL: u8 = 9;

/// Memory available to the XZ decoder.
///
/// Decoding data compressed with the highest level needs about 65 MiB. Streams that
/// need more cannot have been produced by Rugix and are rejected.
const XZ_DECODER_MEMORY_LIMIT: u64 = 80 * 1024 * 1024;

/// Compress `data` with XZ at the given level.
///
/// # Errors
///
/// Fails if `level` exceeds [`MAX_XZ_LEVEL`].
pub fn compress(level: u8, data: &[u8]) -> io::Result<Vec<u8>> {
    if level > MAX_XZ_LEVEL {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("XZ compression level {level} exceeds {MAX_XZ_LEVEL}"),
        ));
    }
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), u32::from(level));
    encoder.write_all(data)?;
    encoder.finish()
}

/// Decompress `data`, producing at most `limit` bytes.
///
/// # Errors
///
/// Fails if `data` is not a single complete stream of the given format, if the decoded
/// content exceeds `limit` bytes, or if decoding needs more memory than Rugix permits.
pub fn decompress(format: CompressionFormat, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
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
    use super::compress;
    use super::decompress;

    /// Verifies that compressed data round-trips and that decoding enforces its limit.
    #[test]
    fn round_trip_respects_output_limit() {
        let input = b"Rugix compression test".repeat(1024);
        let compressed = compress(6, &input).unwrap();
        assert_eq!(
            decompress(CompressionFormat::Xz, &compressed, input.len()).unwrap(),
            input
        );
        assert!(decompress(CompressionFormat::Xz, &compressed, input.len() - 1).is_err());
    }

    /// Verifies that invalid levels, malformed input, and truncated streams are errors.
    #[test]
    fn invalid_input_returns_errors() {
        assert!(compress(10, b"data").is_err());
        assert!(decompress(CompressionFormat::Xz, b"not xz", 1024).is_err());
        let compressed = compress(1, b"data").unwrap();
        let truncated = &compressed[..compressed.len() - 1];
        assert!(decompress(CompressionFormat::Xz, truncated, 1024).is_err());
        let trailing = [compressed.as_slice(), &[0]].concat();
        assert!(decompress(CompressionFormat::Xz, &trailing, 1024).is_err());
    }
}
