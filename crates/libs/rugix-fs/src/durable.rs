//! Durable file writes.
//!
//! [`atomic_file`] and [`atomic_write`] replace a file with [`si_fs`], so that a crash
//! leaves either the old or the new content, never a mix, and the new content is
//! durable once committed. Unlike [`si_fs::write_atomic`], they create missing parent
//! directories. [`sync_tree`] makes the content of a directory tree durable.

use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::path::Path;

use reportify::Report;
use reportify::ResultExt;
use si_fs::AtomicFile;

reportify::new_whatever_type! {
    /// Error writing or synchronizing files.
    pub FsError
}

/// Start replacing `path` atomically and durably, creating its parent directories.
///
/// Committing the file also makes the created directories durable. See
/// [`si_fs::AtomicFile`] for the guarantees.
pub fn atomic_file(path: &Path) -> Result<AtomicFile, Report<FsError>> {
    let mut root = parent_or_current(path);
    while !root
        .try_exists()
        .whatever("unable to inspect parent directory")?
    {
        root = parent_or_current(root);
    }
    AtomicFile::options()
        .create_parents_below(root)
        .create(path)
        .whatever("unable to create temporary file")
}

/// Atomically and durably replace the content of `path` with `data`, creating its
/// parent directories.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), Report<FsError>> {
    let mut file = atomic_file(path)?;
    file.write_all(data)
        .whatever("unable to write temporary file")?;
    file.commit().whatever("unable to replace file")
}

/// Failure of [`atomic_replace`].
#[derive(Debug)]
pub enum ReplaceError {
    /// The file was not replaced and keeps its old content.
    NotReplaced(Report<FsError>),
    /// The file was replaced, but the replacement may not survive a crash.
    Unsynced(Report<FsError>),
}

/// Replace `path` like [`atomic_write`], telling apart failures before and after the
/// file was replaced.
pub fn atomic_replace(path: &Path, data: &[u8]) -> Result<(), ReplaceError> {
    let mut file = atomic_file(path).map_err(ReplaceError::NotReplaced)?;
    file.write_all(data)
        .whatever("unable to write temporary file")
        .map_err(ReplaceError::NotReplaced)?;
    match file.commit() {
        Ok(()) => Ok(()),
        Err(error) if error.is_replaced() => Err(ReplaceError::Unsynced(
            Err::<(), _>(error)
                .whatever("unable to synchronize replaced file")
                .unwrap_err(),
        )),
        Err(error) => Err(ReplaceError::NotReplaced(
            Err::<(), _>(error)
                .whatever("unable to replace file")
                .unwrap_err(),
        )),
    }
}

/// Parent directory of `path`, or the current directory for a bare file name.
fn parent_or_current(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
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
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Dropping an uncommitted file leaves the destination and its directory untouched.
    #[test]
    fn uncommitted_files_leave_the_destination_untouched() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("file");
        fs::write(&path, b"old").unwrap();
        let mut file = atomic_file(&path).unwrap();
        file.write_all(b"new").unwrap();
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 1);
    }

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
