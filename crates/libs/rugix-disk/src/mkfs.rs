//! Creation of filesystems on partitions and images.

use std::ffi::OsStr;
use std::path::Path;

use reportify::Report;
use reportify::ResultExt;
use xscript::ParentEnv;
use xscript::Run;
use xscript::cmd_os;
use xscript::run;

use crate::DiskError;

/// Formats a boot partition with FAT32.
pub fn mkfs_vfat(dev: impl AsRef<Path>, label: impl AsRef<str>) -> Result<(), Report<DiskError>> {
    run!(["mkfs.vfat", "-n", label.as_ref(), dev.as_ref()])
        .whatever("unable to create FAT32 filesystem")?;
    Ok(())
}

/// Formats a system partition with EXT4.
pub fn mkfs_ext4(
    dev: impl AsRef<Path>,
    label: impl AsRef<str>,
    additional_options: &[impl AsRef<OsStr>],
) -> Result<(), Report<DiskError>> {
    let mut cmd = cmd_os!("mkfs.ext4", "-F", "-L", label.as_ref(), dev.as_ref());
    cmd.extend_args(additional_options);
    ParentEnv
        .run(cmd)
        .whatever("unable to create ETX4 filesystem")?;
    Ok(())
}
