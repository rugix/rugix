//! Reads arbitrary bytes as a disk image stream and extracts every partition.

#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use rugix_disk::stream::ImgStream;

fuzz_target!(|data: &[u8]| {
    let Ok(mut stream) = ImgStream::new(data) else {
        return;
    };
    while let Ok(Some(mut partition)) = stream.next_partition() {
        if partition.read_to_end(&mut Vec::new()).is_err() {
            break;
        }
    }
});
