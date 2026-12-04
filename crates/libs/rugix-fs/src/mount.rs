//! Mounting filesystems with guards that unmount them when dropped.

use std::ffi::OsStr;
use std::os::linux::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;
use tracing::warn;

use reportify::Report;
use reportify::ResultExt;
use rustix::fs::AtFlags;
use rustix::fs::CWD;
use rustix::fs::StatxAttributes;
use rustix::fs::StatxFlags;
use rustix::fs::statx;
use tracing::debug;
use xscript::Run;
use xscript::run;

reportify::new_whatever_type! {
    /// Error mounting a filesystem.
    pub MountError
}

/// Whether `path` is a mount point, i.e., the root of a mounted filesystem.
///
/// Linux 5.8 and later report this directly, including for bind mounts within the same
/// filesystem. Older kernels only reveal mount points on another device than their
/// parent. Returns `false` if the path or its parent cannot be inspected.
pub fn is_mount_point<P: AsRef<Path>>(path: P) -> bool {
    fn is_mount_point(path: &Path) -> bool {
        let Ok(path) = path.canonicalize() else {
            return false;
        };
        let Some(parent) = path.parent() else {
            // The root is a mount point, even in a chroot whose root is not one.
            return true;
        };
        if let Ok(stat) = statx(CWD, &path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::empty())
            && stat
                .stx_attributes_mask
                .contains(StatxAttributes::MOUNT_ROOT)
        {
            return stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT);
        }
        let Ok(path_metadata) = path.symlink_metadata() else {
            return false;
        };
        let Ok(parent_metadata) = parent.symlink_metadata() else {
            return false;
        };
        // The path is a mount point, if it resides on a different device than its parent.
        path_metadata.st_dev() != parent_metadata.st_dev()
    }
    is_mount_point(path.as_ref())
}

/// Mounted filesystem that is unmounted when dropped.
///
/// If the filesystem is busy, it is unmounted lazily, so that it disappears once no
/// longer in use.
#[derive(Debug)]
pub struct Mounted {
    path: PathBuf,
}

impl Mounted {
    /// Guard for a filesystem mounted at `dst`.
    ///
    /// Keeps `dst` as an absolute path, so that unmounting does not depend on the
    /// working directory at that time.
    fn at(dst: &Path) -> Self {
        Self {
            path: std::path::absolute(dst).unwrap_or_else(|_| dst.to_owned()),
        }
    }

    /// Mount the filesystem on `dev` at `dst` with the default options.
    pub fn mount(dev: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<Self, Report<MountError>> {
        Self::mount_with_options(dev, dst, "defaults")
    }

    /// Mount a filesystem with explicit mount options.
    pub fn mount_with_options(
        dev: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        options: impl AsRef<OsStr>,
    ) -> Result<Self, Report<MountError>> {
        let dst = dst.as_ref();
        let dev = dev.as_ref();
        debug!("mounting {dev:?} to {dst:?}");
        // Unlike `nix::mount::mount`, the `mount` command detects the filesystem type.
        run!(["mount", "-o", options.as_ref(), dev, dst])
            .whatever("unable to mount filesystem")
            .field_debug("dev", dev)
            .field_debug("dst", dst)?;
        Ok(Mounted::at(dst))
    }

    /// Mount point of the filesystem.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Mount `src` at `dst` as a filesystem of the given type, such as `proc` or `tmpfs`.
    pub fn mount_fs(
        fstype: impl AsRef<str>,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
    ) -> Result<Self, Report<MountError>> {
        let dst = dst.as_ref();
        let src = src.as_ref();
        let fstype = fstype.as_ref();
        debug!("mounting {src:?} with {fstype:?} to {dst:?}");
        nix::mount::mount(
            Some(src),
            dst,
            Some(fstype),
            nix::mount::MsFlags::empty(),
            None as Option<&OsStr>,
        )
        .whatever("unable to mount filesystem")
        .field_debug("src", src)
        .field_debug("dst", dst)
        .field("fstype", fstype)?;
        Ok(Mounted::at(dst))
    }

    /// Bind-mount the directory `src` at `dst`.
    pub fn bind(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<Self, Report<MountError>> {
        let dst = dst.as_ref();
        let src = src.as_ref();
        debug!("mounting {src:?} to {dst:?}");
        nix::mount::mount(
            Some(src),
            dst,
            None as Option<&OsStr>,
            nix::mount::MsFlags::MS_BIND,
            None as Option<&OsStr>,
        )
        .whatever("unable to bind mount")
        .field_debug("src", src)
        .field_debug("dst", dst)?;
        Ok(Mounted::at(dst))
    }

    /// Bind-mount the directory `src` at `dst`, including the mounts below it.
    pub fn bind_recursive(
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
    ) -> Result<Self, Report<MountError>> {
        let dst = dst.as_ref();
        let src = src.as_ref();
        debug!("mounting {src:?} to {dst:?}");
        nix::mount::mount(
            Some(src),
            dst,
            None as Option<&OsStr>,
            nix::mount::MsFlags::MS_BIND | nix::mount::MsFlags::MS_REC,
            None as Option<&OsStr>,
        )
        .whatever("unable to bind mount")
        .field_debug("src", src)
        .field_debug("dst", dst)?;
        Ok(Mounted::at(dst))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        // Try normal unmount first
        if let Err(error) = nix::mount::umount(&self.path) {
            // If EBUSY, try lazy unmount (MNT_DETACH) to avoid mount accumulation
            if error == nix::errno::Errno::EBUSY {
                if let Err(error) =
                    nix::mount::umount2(&self.path, nix::mount::MntFlags::MNT_DETACH)
                {
                    warn!(path = ?self.path, ?error, "unable to lazily unmount filesystem")
                }
            } else {
                warn!(path = ?self.path, ?error, "unable to unmount filesystem")
            }
        }
    }
}

/// Stack of mounted filesystems, unmounted in reverse order.
#[derive(Debug, Default)]
pub struct MountStack(Vec<Mounted>);

impl MountStack {
    /// Create an empty stack.
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Whether the stack has no mounts.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Push a mount onto the stack.
    pub fn push(&mut self, mounted: Mounted) {
        self.0.push(mounted);
    }

    /// Unmount all filesystems, the most recently pushed first.
    pub fn unmount_all(&mut self) {
        while let Some(top) = self.0.pop() {
            drop(top);
        }
    }
}

impl Drop for MountStack {
    fn drop(&mut self) {
        self.unmount_all()
    }
}

#[cfg(test)]
mod tests {
    use super::is_mount_point;

    /// Verifies that the root filesystem is a mount point and a directory on it is not.
    #[test]
    fn mount_points_are_detected() {
        assert!(is_mount_point("/"));
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        assert!(!is_mount_point(directory.path()));
        assert!(!is_mount_point(directory.path().join("missing")));
    }
}
