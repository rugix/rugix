//! Rugix's U-Boot environment files.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use tracing::warn;

/// A U-Boot environment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UBootEnv {
    #[serde(flatten)]
    environ: HashMap<String, String>,
}

impl UBootEnv {
    /// Create an empty environment.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load an environment from a file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, UBootEnvLoadError> {
        Self::from_bytes(&std::fs::read(path)?)
    }

    /// Decode an environment from U-Boot's binary representation.
    pub fn from_bytes(data: &[u8]) -> Result<Self, UBootEnvLoadError> {
        if data.len() < 5 {
            return Err(UBootEnvLoadError::InvalidSize(data.len()));
        }
        let checksum = crc32(&data[4..]);
        if data[..4] != checksum {
            return Err(UBootEnvLoadError::InvalidChecksum {
                found: data[..4].try_into().unwrap(),
                expected: checksum,
            });
        }
        let environ = data[4..]
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                std::str::from_utf8(entry)
                    .map_err(|err| {
                        warn!(?entry, "invalid UTF-8 in U-Boot environment entry");
                        UBootEnvLoadError::InvalidUtf8(err)
                    })
                    .and_then(|entry| entry.split_once('=').ok_or(UBootEnvLoadError::InvalidEntry))
                    .map(|(key, value)| (key.to_owned(), value.to_owned()))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        Ok(Self { environ })
    }

    /// Set a value of the environment.
    pub fn set(&mut self, key: &str, value: impl AsRef<str>) {
        self.environ
            .insert(key.to_owned(), value.as_ref().to_owned());
    }

    /// Get a value from the environment.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.environ.get(key).map(String::as_str)
    }

    /// Remove a value from the environment.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.environ.remove(key)
    }

    /// Encode the environment in U-Boot's binary representation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut data = vec![0, 0, 0, 0];
        for (idx, (key, value)) in self.environ.iter().enumerate() {
            if idx > 0 {
                data.push(0);
            }
            data.extend(key.as_bytes());
            data.push(b'=');
            data.extend(value.as_bytes());
        }
        data.push(0);
        let checksum = crc32(&data[4..]);
        data[..4].copy_from_slice(&checksum);
        data
    }

    /// Save the environment to a file.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), io::Error> {
        std::fs::write(path, self.to_bytes())
    }
}

/// Error loading an U-Boot environment.
#[derive(Debug, Error)]
pub enum UBootEnvLoadError {
    /// The environment could not be read.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The environment file has a size of the given number of bytes, too small for its
    /// checksum.
    #[error("invalid size of environment file ({0} bytes)")]
    InvalidSize(usize),
    /// The checksum of the environment does not match its content.
    #[error("invalid CRC32 checksum (found: {found:?}, expected: {expected:?}")]
    InvalidChecksum {
        /// Checksum stored in the environment.
        found: [u8; 4],
        /// Checksum of the environment's content.
        expected: [u8; 4],
    },
    /// An entry is not valid UTF-8.
    #[error("invalid UTF-8 encoding in entry")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    /// An entry has no `=`.
    #[error("invalid entry without `=`")]
    InvalidEntry,
}

/// Compute the CRC32 checksum of the given data.
fn crc32(data: &[u8]) -> [u8; 4] {
    crc32fast::hash(data).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_env() {
        UBootEnv::from_bytes(include_bytes!("../assets/bootpart.a.env")).unwrap();
        UBootEnv::from_bytes(include_bytes!("../assets/bootpart.b.env")).unwrap();
    }
}
