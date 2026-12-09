//! Sequential input operations for STLV framing and metadata decoding.

use std::io;

use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;

use crate::BundleResult;

/// Read STLV bytes and skip values without exposing the input's capabilities.
///
/// Ordinary Rust readers implement this interface automatically. Bundle framing
/// supplies its own implementation to advance ranges without downloading them.
pub trait Read {
    /// Read bytes, returning zero at the end of the input.
    fn read(&mut self, buffer: &mut [u8]) -> BundleResult<usize>;

    /// Read exactly the requested number of bytes.
    fn read_exact(&mut self, mut buffer: &mut [u8]) -> BundleResult<()> {
        while !buffer.is_empty() {
            let read = self.read(buffer)?;
            if read == 0 {
                bail!("unexpected end of STLV input");
            }
            buffer = &mut buffer[read..];
        }
        Ok(())
    }

    /// Discard bytes of a value. Positional readers can advance without reading.
    fn skip(&mut self, length: NumBytes) -> BundleResult<()> {
        let mut remaining = length.get();
        let mut buffer = [0; 8192];
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            let read = self.read(&mut buffer[..chunk])?;
            if read == 0 {
                bail!("unexpected end of STLV input while skipping");
            }
            remaining -= read as u64;
        }
        Ok(())
    }
}

impl<R: io::Read + ?Sized> Read for R {
    fn read(&mut self, buffer: &mut [u8]) -> BundleResult<usize> {
        io::Read::read(self, buffer).whatever("unable to read STLV input")
    }

    fn read_exact(&mut self, buffer: &mut [u8]) -> BundleResult<()> {
        io::Read::read_exact(self, buffer).whatever("unable to read STLV input")
    }
}
