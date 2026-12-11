//! Rugix's U-Boot environment files.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use thiserror::Error;

/// A U-Boot environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UBootEnv {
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
                    .map_err(UBootEnvLoadError::InvalidUtf8)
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

    /// Encode the environment in U-Boot's binary representation, ordered by key.
    ///
    /// Fails for keys containing `=` or NUL and values containing NUL, which the
    /// representation cannot hold.
    pub fn to_bytes(&self) -> Result<Vec<u8>, UnrepresentableEntry> {
        let mut entries = self.environ.iter().collect::<Vec<_>>();
        entries.sort();
        let mut data = vec![0, 0, 0, 0];
        for (idx, (key, value)) in entries.into_iter().enumerate() {
            if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
                return Err(UnrepresentableEntry { key: key.clone() });
            }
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
        Ok(data)
    }

    /// Save the environment to a file.
    ///
    /// Writes `path` in place. To replace an environment that a bootloader reads, save
    /// it to a temporary file, synchronize it, and rename it.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), io::Error> {
        let bytes = self
            .to_bytes()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        std::fs::write(path, bytes)
    }
}

/// Entry of a U-Boot environment that its binary representation cannot hold.
#[derive(Debug, Error)]
#[error(
    "U-Boot environment cannot hold entry {key:?}: keys must be non-empty without `=`, and neither keys nor values may contain NUL"
)]
pub struct UnrepresentableEntry {
    /// Key of the entry.
    pub key: String,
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
    #[error("CRC32 checksum {found:02x?} does not match the content's checksum {expected:02x?}")]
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

    /// The shipped U-Boot environments decode to the partition for their boot group.
    #[test]
    fn shipped_environments_select_their_boot_partitions() {
        for (encoded, slot) in [
            (include_bytes!("../assets/bootpart.a.env").as_slice(), "2"),
            (include_bytes!("../assets/bootpart.b.env").as_slice(), "3"),
        ] {
            let environment = UBootEnv::from_bytes(encoded).unwrap();
            assert_eq!(environment.get("bootpart"), Some(slot));
        }
    }

    /// Verifies that environments round-trip and reject entries they cannot hold.
    #[test]
    fn environments_round_trip_and_reject_unrepresentable_entries() {
        let mut env = UBootEnv::new();
        env.set("bootargs", "root=/dev/mmcblk0p5 panic=60");
        env.set("bootpart", "2");
        let bytes = env.to_bytes().unwrap();
        assert_eq!(UBootEnv::from_bytes(&bytes).unwrap(), env);
        assert_eq!(env.to_bytes().unwrap(), bytes, "encoding is deterministic");

        let mut corrupted = bytes.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(matches!(
            UBootEnv::from_bytes(&corrupted),
            Err(UBootEnvLoadError::InvalidChecksum { .. })
        ));

        for (key, value) in [("a=b", "x"), ("a\0b", "x"), ("a", "x\0y"), ("", "x")] {
            let mut env = UBootEnv::new();
            env.set(key, value);
            assert!(env.to_bytes().is_err(), "{key:?}={value:?}");
        }
    }
}
