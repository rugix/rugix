//! Durable file writes.
//!
//! [`atomic_write`] replaces a file so that a crash leaves either the old or the new
//! content, never a mix. [`sync_tree`] makes the content of a directory tree durable.

use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use reportify::Report;
use reportify::ResultExt;

reportify::new_whatever_type! {
    /// Error writing or synchronizing files.
    pub FsError
}

/// Atomically and durably replace the content of `path` with `data`.
///
/// Writes to a uniquely named temporary file in the same directory, synchronizes it,
/// and renames it to `path`. Then synchronizes the parent directory and the parents of
/// any directories created along the path. A crash during the write cannot expose a
/// partially written file, and concurrent writers to different files never collide. A
/// new file gets the mode that `File::create` would give it.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), Report<FsError>> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut directories_to_sync = vec![parent];
    let mut directory = parent;
    while !directory
        .try_exists()
        .whatever("unable to inspect parent directory")?
    {
        directory = directory
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        directories_to_sync.push(directory);
    }
    fs::create_dir_all(parent).whatever("unable to create parent directory")?;
    // Like `File::create`, request mode 0666 and let the umask restrict it, instead of
    // the owner-only mode that `tempfile` uses by default.
    let mut file = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o666))
        .tempfile_in(parent)
        .whatever("unable to create temporary file")?;
    file.write_all(data)
        .whatever("unable to write temporary file")?;
    file.as_file()
        .sync_all()
        .whatever("unable to sync temporary file")?;
    file.persist(path)
        .whatever("unable to rename temporary file")?;
    // Include the nearest existing ancestor to persist the new directory entries.
    for directory in directories_to_sync {
        File::open(directory)
            .whatever("unable to open parent directory")?
            .sync_all()
            .whatever("unable to sync parent directory")?;
    }
    Ok(())
}

/// Synchronize all regular files and directories in a filesystem tree.
pub fn sync_tree(root: &Path) -> Result<(), Report<FsError>> {
    let metadata = fs::symlink_metadata(root).whatever("unable to read sync-tree metadata")?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_file() {
        return File::open(root)
            .whatever("unable to open file for synchronization")?
            .sync_all()
            .whatever("unable to synchronize file");
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(root).whatever("unable to read directory for synchronization")? {
            let entry = entry.whatever("unable to read sync-tree directory entry")?;
            sync_tree(&entry.path())?;
        }
        return File::open(root)
            .whatever("unable to open directory for synchronization")?
            .sync_all()
            .whatever("unable to synchronize directory");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Creating nested parents and replacing the file both complete successfully.
    #[test]
    fn atomic_write_with_new_parent_directories() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("new/nested/journal");
        atomic_write(&path, b"pending").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"pending");
        atomic_write(&path, b"complete").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"complete");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let reference = work.path().join("reference");
        File::create(&reference).unwrap();
        let expected = fs::metadata(&reference).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, expected);
    }

    /// Files that differ only in their extension do not share a temporary file.
    #[test]
    fn atomic_write_keeps_files_with_shared_stems_apart() {
        let work = tempfile::tempdir().unwrap();
        let tmp = work.path().join("state.tmp");
        fs::write(&tmp, b"unrelated").unwrap();
        atomic_write(&work.path().join("state.json"), b"json").unwrap();
        atomic_write(&work.path().join("state.toml"), b"toml").unwrap();
        assert_eq!(fs::read(&tmp).unwrap(), b"unrelated");
        assert_eq!(fs::read(work.path().join("state.json")).unwrap(), b"json");
    }

    /// A bare filename synchronizes the current directory instead of an empty path.
    #[test]
    fn atomic_write_with_bare_relative_filename() {
        let file = tempfile::NamedTempFile::new_in(".").unwrap();
        let path = Path::new(file.path().file_name().unwrap());
        atomic_write(path, b"updated").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"updated");
    }
}
