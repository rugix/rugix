//! Compression of payload blocks, block metadata, and stored chunks.
//!
//! Bundles and the Rugix store compress data with XZ. [`compress`] encodes a buffer, and
//! [`decompress`] decodes one. Compressed data comes from bundles that may be untrusted
//! until their hashes have been checked, so decoding bounds both the size of the output
//! and the memory of the decoder.

use std::io;
use std::io::Write;

#[doc(inline)]
pub use rugix_bundle_core::compression::CompressionFormat;
#[doc(inline)]
pub use rugix_bundle_core::compression::InvalidCompressionFormatError;
#[doc(inline)]
pub use rugix_bundle_core::compression::decompress;

/// Highest XZ compression level.
pub const MAX_XZ_LEVEL: u8 = 9;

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

    /// Verifies that invalid levels are errors.
    #[test]
    fn invalid_levels_return_errors() {
        assert!(compress(10, b"data").is_err());
    }
}
