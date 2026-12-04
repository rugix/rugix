//! Paths of Rugix Ctrl's on-device layout: the mount points and the files on the data
//! partition, in the state profile, and under `/var/lib/rugix`.
//!
//! Configuration files and runtime files under `/run/rugix` with a single user, such as
//! the update lock, are defined where they are used.

/// Path on the data partition.
macro_rules! data_path {
    ($path:literal) => {
        concat!("/run/rugix/mounts/data/", $path)
    };
}

/// Path where the system partition is mounted.
pub const MOUNT_POINT_SYSTEM: &str = "/run/rugix/mounts/system";

/// Path where the data partition is mounted.
pub const MOUNT_POINT_DATA: &str = "/run/rugix/mounts/data";

/// Path where the config partition is mounted.
pub const MOUNT_POINT_CONFIG: &str = "/run/rugix/mounts/config";

/// Directory with the state profiles on the data partition.
pub const STATE_PROFILES_DIR: &str = data_path!("state");

/// State profile that Rugix Ctrl's init uses.
pub const DEFAULT_STATE_PROFILE_DIR: &str = data_path!("state/default");

/// Directory with the persistent overlay's root and work directories.
pub const DATA_OVERLAY_DIR: &str = data_path!("overlay");

/// Root directory of the persistent overlay.
pub const DATA_OVERLAY_ROOT_DIR: &str = data_path!("overlay/root");

/// Work directory of the persistent overlay.
pub const DATA_OVERLAY_WORK_DIR: &str = data_path!("overlay/work");

/// Payload database of the slots on the data partition.
pub const DATA_SLOTS_DIR: &str = data_path!("rugix/slots");

/// Flag telling init to boot into the spare boot group on the next reboot.
pub const DEFERRED_SPARE_REBOOT_FLAG: &str = data_path!(".rugix/deferred-reboot-spare");

/// Mount point of the active state profile, which Rugix Ctrl's init bind-mounts from
/// the data partition when state management is active.
pub const STATE_MOUNT_POINT: &str = "/run/rugix/state";

/// Directory of Rugix's own files within the active state profile.
pub const STATE_RUNTIME_DIR: &str = "/run/rugix/state/.rugix";

/// Log of a failed overlay setup, relative to a state profile.
pub const OVERLAY_FALLBACK_ERROR_LOG: &str = ".rugix/overlay-fallback-error.log";

/// Directory for persistent data without state management.
pub const VAR_DIR: &str = "/var/lib/rugix";

/// Payload database of the slots without a data partition.
pub const VAR_SLOTS_DIR: &str = "/var/lib/rugix/slots";

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// Verifies that data partition paths lie on the data partition.
    #[test]
    fn data_paths_are_below_the_data_mount_point() {
        for path in [
            super::STATE_PROFILES_DIR,
            super::DEFAULT_STATE_PROFILE_DIR,
            super::DATA_OVERLAY_DIR,
            super::DATA_OVERLAY_ROOT_DIR,
            super::DATA_OVERLAY_WORK_DIR,
            super::DATA_SLOTS_DIR,
            super::DEFERRED_SPARE_REBOOT_FLAG,
        ] {
            assert!(
                Path::new(path).starts_with(super::MOUNT_POINT_DATA),
                "{path}"
            );
        }
        assert!(Path::new(super::STATE_RUNTIME_DIR).starts_with(super::STATE_MOUNT_POINT));
        assert!(Path::new(super::VAR_SLOTS_DIR).starts_with(super::VAR_DIR));
    }
}
