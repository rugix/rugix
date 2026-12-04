//! Utilities for reading streamed images.

use std::collections::VecDeque;
use std::fmt::Display;
use std::io::Read;
use std::io::{self};

use thiserror::Error;

use super::PartitionType;
use super::gpt::Guid;

/// Standard sector size is 512 bytes.
const SECTOR_SIZE: usize = 512;
/// Standard sector size of 512 bytes as [`u64`].
const SECTOR_SIZE_U64: u64 = SECTOR_SIZE as u64;

/// Size of the read buffer.
const BUFFER_SIZE: usize = 16 * SECTOR_SIZE;
/// Size of the read buffer as [`u64`].
const BUFFER_SIZE_U64: u64 = BUFFER_SIZE as u64;

/// An image which is being streamed.
///
/// Supports MBR partition tables, including logical partitions, and GPT partition tables
/// with at most 128 entries of 128 bytes, assuming 512-byte sectors. Partitions are read
/// in the order of their start sectors.
pub struct ImgStream<R> {
    /// The inner reader.
    reader: R,
    /// The current position.
    position: u64,
    /// The buffer for reading a sector.
    buffer: Vec<u8>,
    /// The pending partition entries.
    pending: VecDeque<PartitionEntry>,
    /// The extended partition entry of the MBR.
    extended: Option<PartitionEntry>,
}

impl<R: Read> ImgStream<R> {
    /// Read the partition table from the start of an image stream.
    pub fn new(reader: R) -> Result<Self, ImgStreamError> {
        let mut this = Self {
            reader,
            position: 0,
            buffer: vec![0; BUFFER_SIZE],
            pending: VecDeque::new(),
            extended: None,
        };
        this.read_next_sector()?;
        if this.buffer[SECTOR_SIZE - 2..SECTOR_SIZE] != [0x55, 0xAA] {
            return Err(ImgStreamError::Invalid("invalid magic bytes in MBR"));
        }
        for entry in parse_partition_table(&this.buffer[..SECTOR_SIZE]) {
            if entry.is_extended() {
                if this.extended.is_some() {
                    return Err(ImgStreamError::Invalid(
                        "more than one extended partition entry in MBR",
                    ));
                }
                this.extended = Some(entry.clone());
            }
            this.pending.push_back(entry);
        }
        // A GPT disk has a single protective MBR entry.
        if this.pending.len() == 1 && this.pending[0].is_gpt_protective_mbr() {
            this.pending.clear();
            this.read_next_sector()?;
            if !this.buffer.starts_with(b"EFI PART") {
                return Err(ImgStreamError::Invalid("invalid GPT signature"));
            }
            let num_partitions = u32::from_le_bytes(this.buffer[80..80 + 4].try_into().unwrap());
            if num_partitions > 128 {
                return Err(ImgStreamError::Invalid("too many GPT partitions"));
            }
            let entry_size = u32::from_le_bytes(this.buffer[84..84 + 4].try_into().unwrap());
            if entry_size != 128 {
                return Err(ImgStreamError::Invalid("invalid GPT entry size"));
            }
            // The header is at LBA 1, so the reader is at LBA 2 now.
            let entries_lba = u64::from_le_bytes(this.buffer[72..72 + 8].try_into().unwrap());
            if entries_lba < 2 {
                return Err(ImgStreamError::Invalid("invalid GPT partition entry LBA"));
            }
            for _ in 2..entries_lba {
                this.read_next_sector()?;
            }
            let num_sectors = num_partitions.div_ceil(4);
            let mut entries = Vec::new();
            for sector in 0..num_sectors {
                this.read_next_sector()?;
                let in_sector = (num_partitions - sector * 4).min(4) as usize;
                for idx in 0..in_sector {
                    let entry = &this.buffer[idx * 128..(idx + 1) * 128];
                    if let Some(entry) = PartitionEntry::from_bytes_gpt(entry)? {
                        entries.push(entry);
                    }
                }
            }
            entries.sort_by_key(|entry| entry.start);
            this.pending = entries.into();
        }
        Ok(this)
    }

    /// Underlying reader, positioned after the data read so far.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Fill the buffer with the next sector.
    fn read_next_sector(&mut self) -> io::Result<()> {
        assert!(
            self.position.is_multiple_of(SECTOR_SIZE_U64),
            "invalid sector reading at unaligned position"
        );
        self.reader.read_exact(&mut self.buffer[..SECTOR_SIZE])?;
        self.position += SECTOR_SIZE_U64;
        Ok(())
    }

    /// Advance the reader to the provided entry.
    fn advance_reader(&mut self, entry: &PartitionEntry) -> Result<(), ImgStreamError> {
        let start_position = entry.start_bytes();
        if start_position < self.position {
            return Err(ImgStreamError::Invalid(
                "invalid start sector or unsupported partition order",
            ));
        }
        let skip_bytes = start_position - self.position;
        let skip_unaligned = (skip_bytes % BUFFER_SIZE_U64) as usize;
        if skip_unaligned > 0 {
            // Realign the reader with the sector/buffer size.
            self.reader.read_exact(&mut self.buffer[..skip_unaligned])?;
        }
        for _ in 0..(skip_bytes / BUFFER_SIZE_U64) {
            self.reader.read_exact(&mut self.buffer)?;
        }
        self.position = start_position;
        Ok(())
    }

    /// Return next partition to be read.
    pub fn next_partition(&mut self) -> Result<Option<PartitionStream<'_, R>>, ImgStreamError> {
        loop {
            let Some(entry) = self.pending.pop_front() else {
                return Ok(None);
            };
            // Advance reader to the start of the partition entry.
            self.advance_reader(&entry)?;
            if entry.is_extended() {
                // The entry points to an EBR, read the EBR.
                self.read_next_sector()?;
                let mut entries = parse_partition_table(&self.buffer[..SECTOR_SIZE]);
                if let Some(mut first) = entries.next() {
                    if first.is_extended() {
                        return Err(ImgStreamError::Invalid("invalid first entry of EBR"));
                    }
                    // Address of partition is relative to this EBR.
                    first.start += entry.start;
                    self.pending.push_back(first);
                }
                if let Some(mut second) = entries.next() {
                    if !second.is_extended() {
                        return Err(ImgStreamError::Invalid("invalid second entry of EBR"));
                    }
                    // Address of next EBR is relative to first EBR.
                    second.start += self
                        .extended
                        .as_ref()
                        .expect("EBRs are only reached through the MBR's extended entry")
                        .start;
                    self.pending.push_back(second);
                }
            } else {
                break Ok(Some(PartitionStream {
                    stream: self,
                    remaining: entry.size_bytes(),
                    entry,
                }));
            }
        }
    }
}

/// Reader for a partition.
pub struct PartitionStream<'stream, R> {
    /// The underlying image stream.
    stream: &'stream mut ImgStream<R>,
    /// The number of remaining bytes of the partition.
    remaining: u64,
    /// The entry of the partition.
    entry: PartitionEntry,
}

impl<R> PartitionStream<'_, R> {
    /// The entry of the partition.
    pub fn entry(&self) -> &PartitionEntry {
        &self.entry
    }

    /// The number of remaining bytes.
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
}

impl<R: Read> Read for PartitionStream<'_, R> {
    fn read(&mut self, mut buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining < buf.len() as u64 {
            if self.remaining == 0 {
                // Nothing more to read, indicate EOF.
                return Ok(0);
            }
            // Clamp the buffer to the number of bytes remaining in the partition.
            buf = &mut buf[..self.remaining as usize];
        }
        let size = self.stream.reader.read(buf)?;
        if size == 0 && !buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "image ends before the end of the partition",
            ));
        }
        self.remaining -= size as u64;
        self.stream.position += size as u64;
        Ok(size)
    }
}

/// Error reading an image stream.
#[derive(Debug, Error)]
pub enum ImgStreamError {
    /// I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Invalid partition table.
    #[error("{0}")]
    Invalid(&'static str),
}

/// Offset of the partition entries.
const PARTITION_ENTRIES_OFFSET: usize = 446;
/// Size of a partition entry.
const PARTITION_ENTRY_SIZE: usize = 16;

/// Parse the entries of the partition table of a boot record.
///
/// # Panics
///
/// Panics in case the given slice does not consist of exactly 512 bytes.
fn parse_partition_table(record: &[u8]) -> impl '_ + Iterator<Item = PartitionEntry> {
    assert_eq!(
        record.len(),
        SECTOR_SIZE,
        "size of boot record must be 512 bytes",
    );
    (0..4)
        .map(|entry_idx| {
            let entry_start = PARTITION_ENTRIES_OFFSET + entry_idx * PARTITION_ENTRY_SIZE;
            let entry_end = entry_start + PARTITION_ENTRY_SIZE;
            let entry_bytes = &record[entry_start..entry_end];
            PartitionEntry::from_bytes_mbr(entry_bytes)
        })
        .filter(|entry| !entry.is_free())
}

/// An entry in a partition table using LBA addressing.
#[derive(Debug, Clone)]
pub struct PartitionEntry {
    /// The kind of the partition.
    ty: PartitionType,
    /// The start sector.
    start: u64,
    /// The size of the partition in sectors.
    size: u64,
}

impl PartitionEntry {
    /// Parse a partition entry from the given bytes.
    ///
    /// # Panics
    ///
    /// Panics in case the given slice does not consist of exactly 16 bytes.
    fn from_bytes_mbr(entry: &[u8]) -> Self {
        assert_eq!(
            entry.len(),
            PARTITION_ENTRY_SIZE,
            "size of partition entry must be 16 bytes"
        );
        let ty = entry[4];
        let start = u32::from_le_bytes(entry[8..12].try_into().unwrap());
        let size = u32::from_le_bytes(entry[12..16].try_into().unwrap());
        Self {
            ty: PartitionType::Mbr(ty),
            start: start.into(),
            size: size.into(),
        }
    }

    /// Parse a GPT partition entry, returning `None` for unused entries.
    ///
    /// # Panics
    ///
    /// Panics in case the given slice does not consist of exactly 128 bytes.
    fn from_bytes_gpt(entry: &[u8]) -> Result<Option<Self>, ImgStreamError> {
        let entry: &[u8; 128] = entry.try_into().expect("GPT entries have 128 bytes");
        let ty = PartitionType::Gpt(Guid::from_bytes(
            entry[..16].try_into().expect("slice has 16 bytes"),
        ));
        if ty.is_free() {
            return Ok(None);
        }
        let start = u64::from_le_bytes(entry[32..40].try_into().expect("slice has 8 bytes"));
        // The ending LBA is inclusive.
        let last = u64::from_le_bytes(entry[40..48].try_into().expect("slice has 8 bytes"));
        if last < start {
            return Err(ImgStreamError::Invalid(
                "GPT partition ends before it starts",
            ));
        }
        if last
            .checked_add(1)
            .and_then(|end| end.checked_mul(SECTOR_SIZE_U64))
            .is_none()
        {
            return Err(ImgStreamError::Invalid(
                "GPT partition exceeds the addressable size",
            ));
        }
        Ok(Some(Self {
            ty,
            start,
            size: last - start + 1,
        }))
    }

    /// Indicates whether the partition entry is free.
    fn is_free(&self) -> bool {
        // Free entries in the partition table have their type set to 0x00.
        self.ty.is_free()
    }

    /// Indicates whether the partition entry points to an EBR.
    fn is_extended(&self) -> bool {
        // Technically, 0x05 would use CHS addressing, but modern tools provide
        // LBA addressing anyway and converting is non-trivial, hence, we will
        // just rely on LBA addressing everywhere.
        self.ty.is_extended()
    }

    /// Indicates whether the partition entry is a protective MBR entry.
    fn is_gpt_protective_mbr(&self) -> bool {
        // 0xEF is the MBR type of an EFI system partition, which is not protective.
        self.ty == PartitionType::Mbr(0xEE)
    }

    /// The type of the partition.
    pub fn ty(&self) -> &PartitionType {
        &self.ty
    }

    /// The size of the partition in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.size * SECTOR_SIZE_U64
    }

    /// The start of the partition in bytes.
    pub fn start_bytes(&self) -> u64 {
        self.start * SECTOR_SIZE_U64
    }
}

impl Display for PartitionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "type: {}, start: {}, size: {}",
            self.ty, self.start, self.size
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::ImgStream;
    use super::SECTOR_SIZE;

    /// Build a GPT image with one partition spanning the given inclusive sector range.
    fn gpt_image(start: u64, last: u64) -> Vec<u8> {
        gpt_image_with_entries_at(2, start, last)
    }

    /// Build a GPT image whose partition entries start at sector `entries_lba`.
    fn gpt_image_with_entries_at(entries_lba: u64, start: u64, last: u64) -> Vec<u8> {
        let mut image = vec![0; 8 * SECTOR_SIZE];
        // Protective MBR entry.
        image[446 + 4] = 0xEE;
        image[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        image[446 + 12..446 + 16].copy_from_slice(&7u32.to_le_bytes());
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        let header = &mut image[SECTOR_SIZE..2 * SECTOR_SIZE];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        header[80..84].copy_from_slice(&1u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        let entries = entries_lba as usize * SECTOR_SIZE;
        let entry = &mut image[entries..entries + 128];
        entry[..16].fill(0xAB);
        entry[32..40].copy_from_slice(&start.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
        image[4 * SECTOR_SIZE..].fill(0x42);
        image
    }

    /// Verifies that a GPT partition includes its ending sector.
    #[test]
    fn gpt_partitions_include_their_last_sector() {
        let image = gpt_image(4, 5);
        let mut stream = ImgStream::new(&image[..]).unwrap();
        let mut partition = stream.next_partition().unwrap().unwrap();
        let mut content = Vec::new();
        partition.read_to_end(&mut content).unwrap();
        assert_eq!(content, vec![0x42; 2 * SECTOR_SIZE]);
        assert!(stream.next_partition().unwrap().is_none());
    }

    /// Verifies that the entries are read where the GPT header places them.
    #[test]
    fn gpt_entries_are_read_at_their_recorded_sector() {
        let image = gpt_image_with_entries_at(3, 4, 5);
        let mut stream = ImgStream::new(&image[..]).unwrap();
        let partition = stream.next_partition().unwrap().unwrap();
        assert_eq!(partition.remaining(), 2 * SECTOR_SIZE as u64);
    }

    /// Verifies that an image ending inside a partition is an error, not a short read.
    #[test]
    fn truncated_partitions_are_errors() {
        let image = gpt_image(4, 5);
        let truncated = &image[..5 * SECTOR_SIZE];
        let mut stream = ImgStream::new(truncated).unwrap();
        let mut partition = stream.next_partition().unwrap().unwrap();
        let error = partition.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// Verifies that an MBR whose only partition is an EFI system partition is read as
    /// an MBR, not as a protective MBR.
    #[test]
    fn mbr_efi_system_partitions_are_not_protective() {
        let mut image = vec![0x42; 8 * SECTOR_SIZE];
        image[..SECTOR_SIZE].fill(0);
        image[446 + 4] = 0xEF;
        image[446 + 8..446 + 12].copy_from_slice(&4u32.to_le_bytes());
        image[446 + 12..446 + 16].copy_from_slice(&2u32.to_le_bytes());
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut stream = ImgStream::new(&image[..]).unwrap();
        let mut partition = stream.next_partition().unwrap().unwrap();
        let mut content = Vec::new();
        partition.read_to_end(&mut content).unwrap();
        assert_eq!(content, vec![0x42; 2 * SECTOR_SIZE]);
    }

    /// Verifies that malformed GPT entries are rejected instead of panicking.
    #[test]
    fn malformed_gpt_entries_are_rejected() {
        assert!(ImgStream::new(&gpt_image(5, 4)[..]).is_err());
        assert!(ImgStream::new(&gpt_image(4, u64::MAX)[..]).is_err());
    }
}
