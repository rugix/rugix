//! Inspecting the payloads and the raw structure of bundles.

use std::fs::File;

use reportify::ResultExt;
use rugix_bundle::BundleResult;
use rugix_bundle::format::tags::TagNameResolver;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use si_crypto_hashes::HashDigest;

use crate::args::InspectCmd;
use crate::args::PrintCmd;

/// Print the payloads of a bundle.
pub(crate) fn inspect(inspect_cmd: &InspectCmd) -> BundleResult<()> {
    let source = BundleSource::from_seekable(
        File::open(&inspect_cmd.bundle).whatever("unable to open bundle")?,
    )?;
    let reader = BundleReader::start(source, inspect_cmd.bundle_hash)?;
    println!("Payloads:");
    for (idx, entry) in reader.header().payload_index.iter().enumerate() {
        let file = HashDigest::new(reader.header().hash_algorithm, &entry.file_hash.raw)
            .whatever("invalid payload file hash")?;
        if let Some(slot_type) = &entry.type_slot {
            println!("  {idx}: slot={:?} file={}", slot_type.slot, file);
        }
        if let Some(type_execute) = &entry.type_execute {
            let command = type_execute.handler.join(" ");
            println!("  {idx}: execute({command}) file={}", file);
        }
        if let Some(type_app_file) = &entry.type_app_file {
            println!(
                "  {idx}: app-file app={:?} path={:?} store={} file={}",
                type_app_file.app,
                type_app_file.path,
                type_app_file.store == Some(true),
                file
            );
        }
        if let Some(type_app_archive) = &entry.type_app_archive {
            println!(
                "  {idx}: app-archive app={:?} file={}",
                type_app_archive.app, file
            );
        }
    }
    Ok(())
}

/// Print the raw structure of a bundle.
pub(crate) fn print_structure(print_cmd: &PrintCmd) -> BundleResult<()> {
    let mut source = rugix_bundle::format::stlv::SeekReader::new(std::io::BufReader::new(
        File::open(&print_cmd.bundle).whatever("unable to open bundle")?,
    ))?;
    rugix_bundle::format::stlv::pretty_print(
        &mut source,
        Some(&TagNameResolver),
        &mut std::io::stderr(),
        console::Term::stderr().features().colors_supported(),
    )
    .whatever("unable to print bundle structure")?;
    Ok(())
}
