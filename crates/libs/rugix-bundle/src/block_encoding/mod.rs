//! Implementation of the block encoding for Rugix's update bundles.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::io::Read;
use std::io::Seek;
use std::io::Write;
use std::path::Path;

use block_index::index_for_block_encoding;
use block_table::BlockTable;
use byte_calc::ByteLen;
use byte_calc::NumBytes;
use reportify::ResultExt;
use reportify::bail;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;
use tracing::debug;
use tracing::trace;

use crate::BundleError;
use crate::BundleResult;
use crate::PAYLOAD_HEADER_SIZE_LIMIT;
use crate::block_size_limit;
use crate::encryption::BundleSealer;
use crate::format;
use crate::format::Bytes;
use crate::manifest::BlockEncoding;
use crate::manifest::{self};

pub mod block_index;
pub(crate) mod block_table;

/// Encode a payload file into `payload_data`, encrypting its blocks with `sealing`.
///
/// Returns the block encoding and the hash of the payload with `hash_algorithm`. Fails if
/// the payload file changes while it is encoded, so that the hash always matches the
/// encoded blocks.
pub(crate) fn encode_payload_file(
    block_encoding: &BlockEncoding,
    payload_file: &Path,
    payload_data: &Path,
    hash_algorithm: HashAlgorithm,
    sealing: Option<BlockSealing<'_>>,
) -> BundleResult<(format::BlockEncoding, HashDigest)> {
    encode_payload_file_with(
        block_encoding,
        payload_file,
        payload_data,
        hash_algorithm,
        sealing,
        || Ok(()),
    )
}

/// Keys and position of a payload whose blocks are encrypted.
#[derive(Clone, Copy)]
pub(crate) struct BlockSealing<'keys> {
    pub(crate) keys: &'keys BundleSealer,
    pub(crate) payload: usize,
}

fn encode_payload_file_with(
    block_encoding: &BlockEncoding,
    payload_file: &Path,
    payload_data: &Path,
    hash_algorithm: HashAlgorithm,
    sealing: Option<BlockSealing<'_>>,
    before_encoding: impl FnOnce() -> BundleResult<()>,
) -> BundleResult<(format::BlockEncoding, HashDigest)> {
    let (block_index, payload_hash) =
        index_for_block_encoding(block_encoding, payload_file, hash_algorithm)?;
    before_encoding()?;
    let mut block_table = BlockTable::new();
    let mut block_sizes = Vec::new();
    let mut payload_data =
        std::fs::File::create(payload_data).whatever("unable to create payload data file")?;
    let deduplicate = block_encoding.deduplicate.unwrap_or(false);
    let block_size_limit = block_size_limit(&block_encoding.chunker);

    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let readers = (0..cores)
        .map(|_| {
            std::fs::File::open(payload_file)
                .map(|file| BufReader::with_capacity(16 * 1024, file))
                .whatever("unable to open payload file for block encoding")
        })
        .collect::<BundleResult<Vec<_>>>()?;
    debug!("using {} cores for block encoding", cores);
    std::thread::scope(|scope| -> BundleResult<()> {
        let (input_tx, input_rx) = flume::unbounded();
        let (output_tx, output_rx) = flume::bounded(cores);
        for mut payload_file in readers {
            let input_rx = input_rx.clone();
            let output_tx = output_tx.clone();
            let block_index = &block_index;
            scope.spawn(move || {
                while let Ok((idx, block)) = input_rx.recv() {
                    let result = (|| -> BundleResult<Vec<u8>> {
                        let entry = block_index.entry(block);
                        if entry.size > block_size_limit {
                            return Err(BundleError::Limit.report(format!(
                                "block of {} exceeds the {block_size_limit} limit",
                                entry.size
                            )));
                        }
                        payload_file
                            .seek(std::io::SeekFrom::Start(entry.offset.get()))
                            .whatever("unable to seek in payload file")?;

                        let mut block_data = vec![
                            0u8;
                            usize::try_from(entry.size.get()).whatever(
                                "payload block size does not fit into memory"
                            )?
                        ];
                        payload_file
                            .read_exact(&mut block_data)
                            .whatever("unable to read payload block")?;
                        if block_index
                            .config()
                            .hash_algorithm
                            .hash(&block_data)
                            .as_bytes()
                            != entry.hash
                        {
                            bail!("payload file changed while it was encoded");
                        }
                        let encoded = match &block_encoding.compression {
                            Some(manifest::Compression::Xz(compression)) => {
                                crate::compression::compress(
                                    compression.level.unwrap_or(6),
                                    &block_data,
                                )
                                .whatever("unable to compress payload block")?
                            }
                            None => block_data,
                        };
                        let encoded = match sealing {
                            Some(sealing) => {
                                sealing
                                    .keys
                                    .seal_block(sealing.payload, idx as u64, encoded)?
                            }
                            None => encoded,
                        };
                        if encoded.byte_len() > block_size_limit {
                            return Err(BundleError::Limit.report(format!(
                                "encoded block exceeds the {block_size_limit} limit"
                            )));
                        }
                        Ok(encoded)
                    })();

                    if output_tx.send((idx, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(output_tx);

        // Workers run ahead of the writer by at most this many blocks, which bounds the
        // encoded blocks waiting to be written in order.
        let window = 4 * cores;
        let mut input_tx = Some(input_tx);
        let mut blocks = block_index.iter();
        let mut blocks_sent = 0;
        let mut sort_buffer = BTreeMap::new();
        let mut next_index = 0;
        loop {
            while let Some(tx) = &input_tx
                && blocks_sent - next_index < window
            {
                match blocks.next() {
                    Some(block) => {
                        if !deduplicate || block_table.insert(&block_index, block) {
                            tx.send((blocks_sent, block))
                                .map_err(std::io::Error::other)
                                .whatever("block encoding worker stopped unexpectedly")?;
                            blocks_sent += 1;
                        }
                    }
                    None => input_tx = None,
                }
            }
            if input_tx.is_none() && next_index == blocks_sent {
                break;
            }
            let (idx, block_data) = output_rx
                .recv()
                .map_err(std::io::Error::other)
                .whatever("block encoding worker stopped unexpectedly")?;
            let block_data = block_data?;
            trace!("received block {idx}");
            sort_buffer.insert(idx, block_data);
            while let Some((idx, data)) = sort_buffer.first_key_value()
                && *idx == next_index
            {
                let idx = *idx;
                trace!("writing block {idx}");
                payload_data
                    .write_all(data)
                    .whatever("unable to write encoded payload block")?;
                next_index += 1;
                block_sizes.push(NumBytes::new(data.len() as u64));
                sort_buffer.remove(&idx);
            }
        }
        if !sort_buffer.is_empty() || next_index != blocks_sent {
            bail!("block encoding workers returned an incomplete block sequence");
        }

        debug!("done receiving blocks from worker threads");
        Ok(())
    })?;
    debug!("done processing blocks");
    let is_fixed_size_chunker = block_index.config().chunker.is_fixed();
    let is_compressed = block_encoding.compression.is_some();
    let include_sizes = !is_fixed_size_chunker || is_compressed || sealing.is_some();
    let encoding = format::BlockEncoding {
        hash_algorithm: block_index.config().hash_algorithm,
        deduplicated: deduplicate,
        compression: block_encoding
            .compression
            .as_ref()
            .map(|compression| match compression {
                manifest::Compression::Xz(_) => crate::compression::CompressionFormat::Xz,
            }),
        chunker: block_index.config().chunker.clone(),
        block_hashes: Bytes {
            raw: compress_bytes(block_encoding, &block_index.into_hashes_vec())?,
        },
        block_sizes: if include_sizes {
            let mut encoded_sizes = Vec::new();
            for size in block_sizes {
                encoded_sizes.extend_from_slice(
                    &u32::try_from(size.get())
                        .whatever("encoded block is larger than 4 GiB")?
                        .to_be_bytes(),
                );
            }
            Some(Bytes {
                raw: compress_bytes(block_encoding, &encoded_sizes)?,
            })
        } else {
            None
        },
    };
    Ok((encoding, payload_hash))
}

/// Compress block metadata, which readers accept up to [`PAYLOAD_HEADER_SIZE_LIMIT`]
/// both compressed and uncompressed.
fn compress_bytes(block_encoding: &BlockEncoding, bytes: &[u8]) -> BundleResult<Vec<u8>> {
    if bytes.len() as u64 > PAYLOAD_HEADER_SIZE_LIMIT.get() {
        return Err(BundleError::Limit.report(format!(
            "block metadata of {} bytes exceeds the {PAYLOAD_HEADER_SIZE_LIMIT} limit, use \
            larger blocks",
            bytes.len()
        )));
    }
    match &block_encoding.compression {
        Some(manifest::Compression::Xz(compression)) => {
            crate::compression::compress(compression.level.unwrap_or(6), bytes)
                .whatever("unable to compress block metadata")
        }
        None => Ok(bytes.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::compress_bytes;
    use super::encode_payload_file_with;
    use crate::PAYLOAD_HEADER_SIZE_LIMIT;
    use crate::manifest::BlockEncoding;
    use rugix_chunker::ChunkerAlgorithm;
    use si_crypto_hashes::HashAlgorithm;

    const SHA256: HashAlgorithm = HashAlgorithm::Sha256;

    /// Verifies that a payload changed between indexing and encoding is rejected, so
    /// that a bundle never contains blocks that disagree with its payload hash.
    #[test]
    fn payload_changes_during_encoding_are_rejected() {
        let tempdir = tempfile::tempdir().unwrap();
        let payload = tempdir.path().join("payload");
        let encoded = tempdir.path().join("encoded");
        std::fs::write(&payload, vec![0x5a; 8192]).unwrap();
        let encoding = BlockEncoding::new(ChunkerAlgorithm::Fixed { block_size_kib: 4 });

        let result = encode_payload_file_with(&encoding, &payload, &encoded, SHA256, None, || {
            std::fs::write(&payload, vec![0xa5; 8192]).unwrap();
            Ok(())
        });

        assert!(result.is_err());
    }

    /// Parallel block encoding fails when the source becomes shorter than its advertised
    /// length.
    #[test]
    fn payload_truncation_during_parallel_encoding_returns_an_error() {
        let tempdir = tempfile::tempdir().unwrap();
        let payload = tempdir.path().join("payload");
        let encoded = tempdir.path().join("encoded");
        std::fs::write(&payload, vec![0x5a; 8192]).unwrap();
        let encoding = BlockEncoding::new(ChunkerAlgorithm::Fixed { block_size_kib: 4 });

        let result = encode_payload_file_with(&encoding, &payload, &encoded, SHA256, None, || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&payload)
                .unwrap()
                .set_len(0)
                .unwrap();
            Ok(())
        });

        assert!(result.is_err());
    }

    /// Verifies that packing rejects block metadata that readers would reject.
    #[test]
    fn block_metadata_above_the_reader_limit_is_rejected() {
        let encoding = BlockEncoding::new(ChunkerAlgorithm::Fixed { block_size_kib: 4 });
        let limit = PAYLOAD_HEADER_SIZE_LIMIT.get() as usize;
        assert!(compress_bytes(&encoding, &vec![0; limit]).is_ok());
        assert!(compress_bytes(&encoding, &vec![0; limit + 1]).is_err());
    }
}
