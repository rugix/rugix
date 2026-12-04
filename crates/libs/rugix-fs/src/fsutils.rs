//! Durable file writes.
//!
//! [`AtomicFile`] and [`atomic_write`] replace a file so that a crash leaves either the
//! old or the new content, never a mix, and the new content is durable once they
//! return. [`sync_tree`] makes the content of a directory tree durable.

use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

use reportify::Report;
use reportify::ResultExt;
use tempfile::NamedTempFile;

reportify::new_whatever_type! {
    /// Error writing or synchronizing files.
    pub FsError
}

/// File whose content replaces a destination file atomically and durably on commit.
///
/// Writes go to a uniquely named temporary file in the destination's directory.
/// [`AtomicFile::commit`] synchronizes it, renames it to the destination, and then
/// synchronizes the parent directory and the parents of any directories created along
/// the path. Dropping the file without committing it removes the temporary file and
/// leaves the destination untouched. Concurrent writers to different files never
/// collide. A new file gets the mode that `File::create` would give it.
#[derive(Debug)]
pub struct AtomicFile {
    temporary: NamedTempFile,
    path: PathBuf,
    directories_to_sync: Vec<PathBuf>,
}

impl AtomicFile {
    /// Start replacing `path`, creating its parent directories.
    pub fn create(path: &Path) -> Result<Self, Report<FsError>> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut directories_to_sync = vec![parent.to_owned()];
        let mut directory = parent;
        while !directory
            .try_exists()
            .whatever("unable to inspect parent directory")?
        {
            directory = directory
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            directories_to_sync.push(directory.to_owned());
        }
        fs::create_dir_all(parent).whatever("unable to create parent directory")?;
        // Like `File::create`, request mode 0666 and let the umask restrict it, instead of
        // the owner-only mode that `tempfile` uses by default.
        let temporary = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o666))
            .tempfile_in(parent)
            .whatever("unable to create temporary file")?;
        Ok(Self {
            temporary,
            path: path.to_owned(),
            directories_to_sync,
        })
    }

    /// Replace the destination with the written content and make the change durable.
    ///
    /// # Errors
    ///
    /// Fails before replacing the destination if the content cannot be synchronized or
    /// renamed. Fails after replacing it if a parent directory cannot be synchronized,
    /// in which case the new content is visible but may not survive a crash.
    pub fn commit(mut self) -> Result<(), Report<FsError>> {
        self.temporary
            .flush()
            .whatever("unable to flush temporary file")?;
        self.temporary
            .as_file()
            .sync_all()
            .whatever("unable to sync temporary file")?;
        self.temporary
            .persist(&self.path)
            // Drop the temporary file with the error instead of keeping it in the report.
            .map_err(|error| error.error)
            .whatever("unable to rename temporary file")?;
        // Include the nearest existing ancestor to persist the new directory entries.
        for directory in &self.directories_to_sync {
            File::open(directory)
                .whatever("unable to open parent directory")?
                .sync_all()
                .whatever("unable to sync parent directory")?;
        }
        Ok(())
    }
}

impl Write for AtomicFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.temporary.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.temporary.flush()
    }
}

/// Atomically and durably replace the content of `path` with `data`.
///
/// See [`AtomicFile`] for the guarantees.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), Report<FsError>> {
    let mut file = AtomicFile::create(path)?;
    file.write_all(data)
        .whatever("unable to write temporary file")?;
    file.commit()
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

    /// Dropping an uncommitted file leaves the destination and its directory untouched.
    #[test]
    fn uncommitted_files_leave_the_destination_untouched() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("file");
        fs::write(&path, b"old").unwrap();
        let mut file = AtomicFile::create(&path).unwrap();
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
