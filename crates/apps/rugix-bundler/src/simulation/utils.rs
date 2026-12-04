//! Utility functions.

use reportify::ResultExt;
use rugix_bundle::BundleResult;

/// Compress the given bytes.
pub fn compress_bytes(bytes: &[u8]) -> BundleResult<Vec<u8>> {
    rugix_bundle::compression::compress(6, bytes).whatever("unable to compress simulation data")
}
