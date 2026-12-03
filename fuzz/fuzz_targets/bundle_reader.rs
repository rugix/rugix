//! Reads arbitrary bytes as a bundle, both streamed and with random access, and decodes
//! every payload.

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use rugix_bundle::BundleResult;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::PayloadTarget;

/// Payload target keeping the decoded payload in memory.
struct Memory(Vec<u8>);

impl PayloadTarget for &mut Memory {
    fn write(&mut self, bytes: &[u8]) -> BundleResult<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn read(source: BundleSource) -> BundleResult<()> {
    let mut reader = BundleReader::start(source, None)?;
    while let Some(payload) = reader.next_payload()? {
        let mut memory = Memory(Vec::new());
        payload.decode_into(&mut memory, None, &mut |_| {})?;
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = read(BundleSource::StreamSource(Box::new(Cursor::new(data.to_vec()))));
    if let Ok(source) = BundleSource::from_seekable(Cursor::new(data.to_vec())) {
        let _ = read(source);
    }
});
