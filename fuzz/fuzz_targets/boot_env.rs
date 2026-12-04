//! Decodes arbitrary bytes as GRUB and U-Boot environments.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = rugix_boot::grub::grub_envblk_decode(text);
    }
    let _ = rugix_boot::uboot::UBootEnv::from_bytes(data);
});
