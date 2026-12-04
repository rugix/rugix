//! Creating filesystems on partitions.

use std::ffi::OsStr;
use std::path::Path;

use reportify::ResultExt;
use xscript::ParentEnv;
use xscript::Run;
use xscript::cmd_os;

use crate::error::CtrlResult;

/// Create an EXT4 filesystem on a partition, passing additional options to `mkfs.ext4`.
pub fn mkfs_ext4(
    dev: impl AsRef<Path>,
    label: impl AsRef<str>,
    additional_options: &[impl AsRef<OsStr>],
) -> CtrlResult<()> {
    let mut cmd = cmd_os!("mkfs.ext4", "-F", "-L", label.as_ref(), dev.as_ref());
    cmd.extend_args(additional_options);
    ParentEnv
        .run(cmd)
        .whatever("unable to create EXT4 filesystem")?;
    Ok(())
}
