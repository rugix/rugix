//! Inspecting the payloads and the raw structure of bundles.

use std::fmt;
use std::fs::File;
use std::io;

use byte_calc::NumBytes;
use console::style;
use reportify::ResultExt;
use rugix_bundle::BundleError;
use rugix_bundle::BundleResult;
use rugix_bundle::encryption::load_content_key;
use rugix_bundle::format::PayloadDelivery;
use rugix_bundle::format::stlv;
use rugix_bundle::format::tags::TagNameResolver;
use rugix_bundle::reader::BundleReader;
use rugix_bundle::reader::BundleSource;
use rugix_bundle::reader::InspectionReader;
use si_crypto_hashes::HashDigest;

use crate::args::InspectCmd;
use crate::args::PrintCmd;

/// Print the payloads of a bundle.
pub(crate) fn inspect(inspect_cmd: &InspectCmd) -> BundleResult<()> {
    let source = BundleSource::from_seekable(
        File::open(&inspect_cmd.bundle).whatever("unable to open bundle")?,
    )?;
    let mut reader = open_bundle(source, inspect_cmd.bundle_hash)?;
    if let Some(encryption) = reader.bundle().encryption() {
        println!(
            "Encryption: scheme {}, cipher {}",
            encryption.scheme, encryption.cipher
        );
        if let Some(commitment) = reader.bundle().key_commitment() {
            println!("Content key commitment: {commitment}");
        }
        println!(
            "Embedded key envelopes: {}",
            reader.bundle().key_envelopes().len()
        );
        let Some(content_key) = &inspect_cmd.content_key else {
            println!("Payloads: encrypted, use --content-key to show them");
            return Ok(());
        };
        reader.unseal(&load_content_key(content_key)?)?;
    }
    // Reading every payload header rejects payloads without a block encoding.
    while let Some(payload) = reader.next_payload()? {
        payload.skip()?;
    }
    let header = reader.header()?;
    if let Some(version) = &header.version {
        println!("Version: {version}");
    }
    if let Some(floor) = &header.version_floor {
        println!("Version floor: {floor}");
    }
    if !header.products.is_empty() {
        println!("Products: {}", header.products.join(", "));
    }
    println!("Payloads:");
    for (idx, entry) in header.payload_index.iter().enumerate() {
        let file = HashDigest::new(header.hash_algorithm, &entry.file_hash.raw)
            .whatever("invalid payload file hash")?;
        match entry.delivery() {
            Some(PayloadDelivery::Slot(slot)) => {
                println!("  {idx}: slot={:?} file={file}", slot.slot);
            }
            Some(PayloadDelivery::Execute(execute)) => {
                let command = execute.handler.join(" ");
                println!("  {idx}: execute({command}) file={file}");
            }
            Some(PayloadDelivery::AppFile(app_file)) => {
                println!(
                    "  {idx}: app-file app={:?} path={:?} store={} file={file}",
                    app_file.app,
                    app_file.path,
                    app_file.store == Some(true),
                );
            }
            Some(PayloadDelivery::AppArchive(archive)) => {
                println!("  {idx}: app-archive app={:?} file={file}", archive.app);
            }
            None => println!("  {idx}: invalid delivery file={file}"),
        }
    }
    Ok(())
}

/// Open a bundle for inspection, checking that its header has `bundle_hash` if given.
///
/// Inspection does not authenticate the bundle; the hash only guards against opening a
/// different bundle than expected.
pub(crate) fn open_bundle(
    source: BundleSource,
    bundle_hash: Option<HashDigest>,
) -> BundleResult<InspectionReader> {
    let reader = BundleReader::start(source)?.inspect();
    if let Some(expected) = bundle_hash
        && reader.bundle().header_hash(expected.algorithm()) != expected
    {
        return Err(BundleError::Integrity.report("invalid header hash"));
    }
    Ok(reader)
}

/// Print the raw structure of a bundle.
pub(crate) fn print_structure(print_cmd: &PrintCmd) -> BundleResult<()> {
    let mut source = rugix_bundle::StlvSeekReader::new(std::io::BufReader::new(
        File::open(&print_cmd.bundle).whatever("unable to open bundle")?,
    ))?;
    pretty_print(
        &mut source,
        Some(&TagNameResolver),
        &mut std::io::stdout().lock(),
        console::Term::stdout().features().colors_supported(),
    )
    .whatever("unable to print bundle structure")?;
    Ok(())
}

/// Read and pretty print the structure of an STLV stream to `out`, styled if `colors`.
fn pretty_print(
    source: &mut dyn stlv::Read,
    resolver: Option<&dyn stlv::TagNameResolver>,
    out: &mut dyn io::Write,
    colors: bool,
) -> BundleResult<()> {
    let mut indent = 0;
    while let Some(head) = stlv::read_atom_head(source)? {
        match head {
            stlv::AtomHead::Value { tag, length } => {
                const MAX_LENGTH: NumBytes = NumBytes::new(64);
                // Size is at most 64 and should fit into usize.
                let buffer = &mut [0; 64][..length.min(MAX_LENGTH).get() as usize];
                source.read_exact(buffer)?;
                if length > MAX_LENGTH {
                    source.skip(length - MAX_LENGTH)?;
                }
                writeln!(
                    out,
                    "{:indent$}{} [{:.2}] = \"{}\"",
                    "",
                    style(DisplayTag { resolver, tag })
                        .force_styling(colors)
                        .green(),
                    style(length).force_styling(colors).blue(),
                    style(DisplayBytes {
                        bytes: buffer,
                        limit: 64,
                        truncated: length > NumBytes::new(64),
                    })
                    .force_styling(colors)
                    .black()
                )
                .whatever("unable to write STLV structure")?;
            }
            stlv::AtomHead::Start { tag } => {
                writeln!(
                    out,
                    "{:indent$}<{}",
                    "",
                    style(DisplayTag { resolver, tag })
                        .force_styling(colors)
                        .cyan()
                )
                .whatever("unable to write STLV structure")?;
                indent += 2;
            }
            stlv::AtomHead::End { tag } => {
                indent = indent.saturating_sub(2);
                writeln!(
                    out,
                    "{:indent$}{}>",
                    "",
                    style(DisplayTag { resolver, tag })
                        .force_styling(colors)
                        .cyan()
                )
                .whatever("unable to write STLV structure")?;
            }
        }
    }
    Ok(())
}

/// Auxiliary struct for displaying tags.
struct DisplayTag<'r> {
    /// Tag to display.
    tag: stlv::Tag,
    /// Optional resolver for tag names.
    resolver: Option<&'r dyn stlv::TagNameResolver>,
}

impl fmt::Display for DisplayTag<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.resolver {
            Some(resolver) => fmt::Write::write_fmt(
                f,
                format_args!(
                    "{} ({})",
                    resolver.resolve(self.tag).unwrap_or("UNKNOWN"),
                    self.tag
                ),
            ),
            None => fmt::Display::fmt(&self.tag, f),
        }
    }
}

/// Auxiliary struct for displaying bytes.
#[derive(Debug)]
struct DisplayBytes<T> {
    /// Bytes to display.
    bytes: T,
    /// Soft character limit.
    limit: usize,
    /// Whether the bytes have already been truncated.
    truncated: bool,
}

impl<T: AsRef<[u8]>> fmt::Display for DisplayBytes<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut remaining = self.limit;
        let mut truncated = self.truncated;
        for &byte in self.bytes.as_ref() {
            if remaining == 0 {
                truncated = true;
                break;
            }
            for c in std::ascii::escape_default(byte) {
                fmt::Write::write_char(f, c as char)?;
                remaining = remaining.saturating_sub(1);
            }
        }
        if truncated {
            fmt::Write::write_str(f, " ...")?;
        }
        Ok(())
    }
}
