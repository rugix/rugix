#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Division of byte streams into blocks.
//!
//! A [`ChunkerAlgorithm`] names a way of dividing content into blocks, such as
//! `fixed-4` or `casync-64`. Its [`chunker`](ChunkerAlgorithm::chunker) scans a stream
//! for block boundaries. Bundles and the store record the algorithm with the blocks, so
//! the boundaries an algorithm produces for given content must never change.

use std::str::FromStr;

use byte_calc::ByteLen;
use byte_calc::NumBytes;
use casync::CasyncChunker;
use casync::CasyncChunkerOptions;
use serde::Deserialize;
use serde::de::Unexpected;

pub mod casync;

/// Error indicating an invalid chunker algorithm or invalid chunker options.
#[derive(Debug, thiserror::Error)]
#[error("invalid chunker algorithm: {reason}")]
pub struct InvalidChunkerAlgorithmError {
    reason: &'static str,
}

impl From<casync::errors::InvalidChunkerOptionsError> for InvalidChunkerAlgorithmError {
    fn from(error: casync::errors::InvalidChunkerOptionsError) -> Self {
        Self { reason: error.0 }
    }
}

/// Algorithm dividing content into blocks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChunkerAlgorithm {
    /// Content-defined blocks with the algorithm of Casync, of the given average size.
    Casync {
        /// Average block size in KiB.
        avg_block_size_kib: u16,
    },
    /// Blocks of the given fixed size.
    Fixed {
        /// Block size in KiB.
        block_size_kib: u16,
    },
}

impl ChunkerAlgorithm {
    /// Whether the algorithm produces blocks of a fixed size.
    pub fn is_fixed(&self) -> bool {
        matches!(self, Self::Fixed { .. })
    }

    /// Create a chunker scanning for the block boundaries of this algorithm.
    pub fn chunker(&self) -> Result<AnyChunker, InvalidChunkerAlgorithmError> {
        match self {
            ChunkerAlgorithm::Casync { avg_block_size_kib } => {
                Ok(AnyChunker::Casync(casync::CasyncChunker::new(
                    CasyncChunkerOptions::avg(NumBytes::kibibytes((*avg_block_size_kib).into())),
                )?))
            }
            ChunkerAlgorithm::Fixed { block_size_kib } => Ok(AnyChunker::Fixed(
                FixedSizeChunker::new(NumBytes::kibibytes((*block_size_kib).into()))?,
            )),
        }
    }

    /// Largest block the algorithm produces.
    pub fn max_block_size(&self) -> NumBytes {
        match self {
            ChunkerAlgorithm::Casync { avg_block_size_kib } => {
                CasyncChunkerOptions::avg(NumBytes::kibibytes((*avg_block_size_kib).into()))
                    .max_chunk_size
            }
            ChunkerAlgorithm::Fixed { block_size_kib } => {
                NumBytes::kibibytes((*block_size_kib).into())
            }
        }
    }
}

impl std::fmt::Display for ChunkerAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChunkerAlgorithm::Casync { avg_block_size_kib } => {
                write!(f, "casync-{avg_block_size_kib}")
            }
            ChunkerAlgorithm::Fixed { block_size_kib } => {
                write!(f, "fixed-{block_size_kib}")
            }
        }
    }
}

impl FromStr for ChunkerAlgorithm {
    type Err = InvalidChunkerAlgorithmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let algorithm = parse_algorithm(s)?;
        algorithm.chunker()?;
        Ok(algorithm)
    }
}

/// Parse an algorithm without validating its options.
fn parse_algorithm(s: &str) -> Result<ChunkerAlgorithm, InvalidChunkerAlgorithmError> {
    if let Some((kind, options)) = s.split_once('-') {
        match kind {
            "fixed" => Ok(ChunkerAlgorithm::Fixed {
                block_size_kib: options.parse().map_err(|_| InvalidChunkerAlgorithmError {
                    reason: "invalid options for fixed chunker",
                })?,
            }),
            "casync" => Ok(ChunkerAlgorithm::Casync {
                avg_block_size_kib: options.parse().map_err(|_| InvalidChunkerAlgorithmError {
                    reason: "invalid options for casync chunker",
                })?,
            }),
            _ => Err(InvalidChunkerAlgorithmError {
                reason: "invalid algorithm kind",
            }),
        }
    } else {
        Err(InvalidChunkerAlgorithmError {
            reason: "missing `-` delimiter",
        })
    }
}

sidex::types::impl_text!(ChunkerAlgorithm);

impl serde::Serialize for ChunkerAlgorithm {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ChunkerAlgorithm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let string = String::deserialize(deserializer)?;
        string.parse().map_err(|_| {
            serde::de::Error::invalid_value(Unexpected::Str(&string), &"chunker algorithm")
        })
    }
}

/// Chunker of any [`ChunkerAlgorithm`].
#[derive(Debug)]
pub enum AnyChunker {
    /// Chunker for fixed size blocks.
    Fixed(FixedSizeChunker),
    /// Chunker using the algorithm of Casync.
    Casync(CasyncChunker),
}

impl Chunker for AnyChunker {
    fn scan(&mut self, bytes: &[u8]) -> Option<usize> {
        match self {
            AnyChunker::Fixed(chunker) => chunker.scan(bytes),
            AnyChunker::Casync(chunker) => chunker.scan(bytes),
        }
    }
}

/// Trait for chunking byte streams into blocks.
pub trait Chunker {
    /// Scan a stream for the next block boundary.
    ///
    /// Feed the stream in pieces of any size. If the current block ends within `bytes`,
    /// returns the offset after its last byte. The chunker has then consumed only
    /// `bytes[..offset]`, and the caller passes the rest again to find the next boundary.
    /// For non-empty `bytes`, the offset is greater than zero.
    /// Otherwise, returns `None` after consuming all of `bytes` as part of the current
    /// block. The boundaries do not depend on how the stream is split.
    fn scan(&mut self, bytes: &[u8]) -> Option<usize>;

    /// Iterator over the chunks of a byte slice.
    fn chunks(mut self, mut bytes: &[u8]) -> impl Iterator<Item = &[u8]>
    where
        // We put this bound here to make the trait dyn-compatible.
        Self: Sized,
    {
        std::iter::from_fn(move || {
            if bytes.is_empty() {
                None
            } else if let Some(offset) = self.scan(bytes) {
                let chunk = &bytes[..offset];
                bytes = &bytes[offset..];
                Some(chunk)
            } else {
                let chunk = bytes;
                bytes = &[];
                Some(chunk)
            }
        })
    }
}

/// [`Chunker`] for fixed size blocks.
#[derive(Debug, Clone)]
pub struct FixedSizeChunker {
    /// Block size.
    block_size: NumBytes,
    /// Remaining bytes of the current block.
    remaining: NumBytes,
}

impl FixedSizeChunker {
    /// Create a new fixed size chunker.
    pub fn new(block_size: NumBytes) -> Result<Self, InvalidChunkerAlgorithmError> {
        if block_size.is_zero() {
            return Err(InvalidChunkerAlgorithmError {
                reason: "block size must not be zero",
            });
        }
        Ok(Self {
            block_size,
            remaining: block_size,
        })
    }
}

impl Chunker for FixedSizeChunker {
    fn scan(&mut self, bytes: &[u8]) -> Option<usize> {
        let take = self.remaining.min(bytes.byte_len());
        self.remaining -= take;
        if self.remaining.is_zero() {
            self.remaining = self.block_size;
            Some(take.get() as usize)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use byte_calc::NumBytes;

    use super::AnyChunker;
    use super::Chunker;
    use super::ChunkerAlgorithm;

    /// Verifies the largest block of each algorithm, which bounds what readers accept.
    #[test]
    fn largest_blocks_follow_the_options() {
        let fixed: ChunkerAlgorithm = "fixed-64".parse().unwrap();
        assert_eq!(fixed.max_block_size(), NumBytes::kibibytes(64));
        let casync: ChunkerAlgorithm = "casync-64".parse().unwrap();
        assert_eq!(casync.max_block_size(), NumBytes::kibibytes(256));
    }

    /// Deterministic bytes that do not repeat.
    fn content() -> Vec<u8> {
        let mut state = 1u64;
        (0..1 << 20)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect()
    }

    fn chunker(algorithm: &str) -> AnyChunker {
        algorithm
            .parse::<ChunkerAlgorithm>()
            .unwrap()
            .chunker()
            .unwrap()
    }

    /// Verifies that block boundaries stay the same, as bundles and stores depend on
    /// them.
    #[test]
    fn block_boundaries_are_stable() {
        let content = content();
        let casync_16 = [
            4601, 16931, 11605, 55972, 17798, 17788, 27875, 6738, 8747, 17801, 20466, 30041, 13863,
            39108, 28053, 10243, 22479, 4204, 28778, 20676, 5002, 14072, 9541, 11596, 10848, 4574,
            12834, 12993, 4252, 7808, 7898, 6663, 7646, 27414, 14371, 15170, 14992, 4502, 12044,
            8722, 39142, 14406, 4783, 31583, 19632, 6113, 11843, 8624, 20249, 10953, 5708, 27901,
            5754, 13737, 13597, 54989, 16421, 21882, 15191, 32528, 24049, 8449, 4207, 15336, 4790,
        ];
        let casync_64 = [
            18247, 136593, 60756, 51236, 40932, 18920, 169913, 49118, 21833, 99158, 25117, 107128,
            24927, 41941, 18448, 19650, 144659,
        ];
        let fixed_4 = [4096; 256];
        for (algorithm, expected) in [
            ("casync-16", &casync_16[..]),
            ("casync-64", &casync_64[..]),
            ("fixed-4", &fixed_4[..]),
        ] {
            let sizes = chunker(algorithm)
                .chunks(&content)
                .map(<[u8]>::len)
                .collect::<Vec<_>>();
            assert_eq!(sizes, expected, "{algorithm}");
        }
    }

    /// Verifies that scanning a stream piecewise finds the same boundaries as scanning it
    /// at once.
    #[test]
    fn piecewise_scanning_finds_the_same_boundaries() {
        let content = content();
        for algorithm in ["casync-16", "fixed-4"] {
            let expected = chunker(algorithm)
                .chunks(&content)
                .map(<[u8]>::len)
                .collect::<Vec<_>>();
            let mut chunker = chunker(algorithm);
            let mut sizes = Vec::new();
            let mut current = 0;
            for mut piece in content.chunks(1000) {
                while let Some(boundary) = chunker.scan(piece) {
                    sizes.push(current + boundary);
                    current = 0;
                    piece = &piece[boundary..];
                }
                current += piece.len();
            }
            if current > 0 {
                sizes.push(current);
            }
            assert_eq!(sizes, expected, "{algorithm}");
        }
    }

    /// Verifies that malformed names and zero block sizes are rejected when parsing.
    #[test]
    fn invalid_algorithms_are_rejected() {
        for algorithm in [
            "fixed-0",
            "casync-0",
            "fixed",
            "fixed-x",
            "other-4",
            "fixed-70000",
        ] {
            assert!(
                algorithm.parse::<ChunkerAlgorithm>().is_err(),
                "{algorithm}"
            );
        }
        assert!(
            ChunkerAlgorithm::Fixed { block_size_kib: 0 }
                .chunker()
                .is_err()
        );
    }
}
