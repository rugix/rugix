//! Flag files: files whose existence, and possibly content, records a decision across
//! processes and reboots.

use std::fs;
use std::path::Path;

use reportify::ResultExt;

use crate::error::CtrlResult;

/// Set the flag at `path`.
pub fn set_flag(path: impl AsRef<Path>) -> CtrlResult<()> {
    set_flag_data(path, &[])
}

/// Set the flag at `path` with the given data, atomically and durably.
pub fn set_flag_data(path: impl AsRef<Path>, data: &[u8]) -> CtrlResult<()> {
    rugix_fs::durable::atomic_write(path.as_ref(), data).whatever("unable to set flag")
}

/// Clear the flag at `path` durably, if it is set.
pub fn clear_flag(path: impl AsRef<Path>) -> CtrlResult<()> {
    let path = path.as_ref();
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                fs::File::open(parent)
                    .whatever("unable to open flag directory")?
                    .sync_all()
                    .whatever("unable to synchronize flag directory")?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).whatever("unable to clear flag"),
    }
    Ok(())
}

/// Check whether the flag at `path` is set.
pub fn is_flag_set(path: impl AsRef<Path>) -> bool {
    path.as_ref().exists()
}
