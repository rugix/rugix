//! Reads arbitrary bytes as a bundle, both streamed and with random access, and decodes
//! every payload. Both readers must decode the same payloads when both succeed.
//!
//! Encrypted bundles are decrypted with the content key in `fixtures/content-key.pem`,
//! with which the seed `encrypted.rugixb` is encrypted.

#![no_main]

use std::io::Cursor;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rugix_bundle::BundleResult;
use rugix_bundle::encryption::ContentKey;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle_core::Inspected;
use rugix_bundle_core::VerifiedBlock;

/// Content key of the encrypted seed.
static CONTENT_KEY: LazyLock<ContentKey> = LazyLock::new(|| {
    ContentKey::from_pem(include_bytes!("../fixtures/content-key.pem")).expect("the key is valid")
});

/// Payload target keeping the decoded payload in memory.
struct Memory(Vec<u8>);

impl PayloadTarget<Inspected> for &mut Memory {
    fn write_block(&mut self, block: &VerifiedBlock<'_, Inspected>) -> BundleResult<()> {
        self.0.extend_from_slice(block.data());
        Ok(())
    }
}

/// Decode every payload of a bundle opened for inspection.
fn read(source: BundleSource) -> BundleResult<Vec<Vec<u8>>> {
    let mut reader = BundleReader::start(source)?.inspect();
    if reader.bundle().is_sealed() {
        reader.unseal(&CONTENT_KEY)?;
    }
    let mut payloads = Vec::new();
    while let Some(payload) = reader.next_payload()? {
        let mut memory = Memory(Vec::new());
        payload.decode_into(&mut memory, None, &mut |_| {})?;
        payloads.push(memory.0);
    }
    Ok(payloads)
}

fuzz_target!(|data: &[u8]| {
    let streamed = read(BundleSource::StreamSource(Box::new(Cursor::new(data.to_vec()))));
    let seeked = BundleSource::from_seekable(Cursor::new(data.to_vec())).and_then(read);
    if let (Ok(streamed), Ok(seeked)) = (streamed, seeked) {
        assert_eq!(streamed, seeked, "readers decoded different payloads");
    }
});
