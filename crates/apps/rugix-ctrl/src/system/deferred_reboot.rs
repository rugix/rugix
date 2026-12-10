//! Target of a deferred reboot into the spare boot group.

use std::fs;
use std::path::Path;

use reportify::ResultExt;
use rugix_authorization::InstallReboot;
use rugix_authorization::PostInstall;
use rugix_bundle_core::VerifiedBundle;
use serde::Deserialize;
use serde::Serialize;

use crate::error::CtrlResult;
use crate::flags::set_flag_data;
use crate::paths::DEFERRED_SPARE_REBOOT_FLAG;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeferredRebootTarget {
    version: u32,
    boot_group: String,
}

/// Schedule a trial boot, at the next boot, of the boot group that an installation with
/// a deferred reboot as its authorized `post_install` action installed to.
pub fn set_deferred_reboot_target(
    boot_group: &str,
    post_install: &PostInstall<'_, VerifiedBundle>,
) -> CtrlResult<()> {
    if matches!(
        post_install.bundle().scope(),
        rugix_admission::Scope::App(_)
    ) {
        reportify::bail!("app bundles do not select boot groups");
    }
    if !post_install.selects_boot_group() || post_install.action() != InstallReboot::Deferred {
        reportify::bail!("the installation does not defer a reboot");
    }
    set_deferred_reboot_target_at(Path::new(DEFERRED_SPARE_REBOOT_FLAG), boot_group)
}

fn set_deferred_reboot_target_at(path: &Path, boot_group: &str) -> CtrlResult<()> {
    let data = serde_json::to_vec(&DeferredRebootTarget {
        version: 1,
        boot_group: boot_group.to_owned(),
    })
    .whatever("unable to encode deferred reboot target")?;
    set_flag_data(path, &data)
}

/// Read the recorded target. `None` denotes a legacy empty marker.
pub fn read_deferred_reboot_target() -> CtrlResult<Option<String>> {
    read_deferred_reboot_target_at(Path::new(DEFERRED_SPARE_REBOOT_FLAG))
}

fn read_deferred_reboot_target_at(path: &Path) -> CtrlResult<Option<String>> {
    let data = fs::read(path).whatever("unable to read deferred reboot target")?;
    if data.is_empty() {
        return Ok(None);
    }
    let target = serde_json::from_slice::<DeferredRebootTarget>(&data)
        .whatever("unable to decode deferred reboot target")?;
    if target.version != 1 {
        reportify::bail!(
            "unsupported deferred reboot target version {}",
            target.version
        );
    }
    Ok(Some(target.boot_group))
}

#[cfg(test)]
mod tests {
    use super::read_deferred_reboot_target_at;
    use super::set_deferred_reboot_target_at;

    #[test]
    fn deferred_reboot_targets_are_versioned_and_legacy_markers_remain_readable() {
        let tempdir = tempfile::tempdir().unwrap();
        let marker = tempdir.path().join("flags/deferred");
        set_deferred_reboot_target_at(&marker, "group-b").unwrap();
        assert_eq!(
            read_deferred_reboot_target_at(&marker).unwrap(),
            Some("group-b".to_owned())
        );

        std::fs::write(&marker, b"").unwrap();
        assert_eq!(read_deferred_reboot_target_at(&marker).unwrap(), None);
    }

    #[test]
    fn unknown_deferred_reboot_marker_versions_are_rejected() {
        let tempdir = tempfile::tempdir().unwrap();
        let marker = tempdir.path().join("deferred");
        std::fs::write(&marker, br#"{"version":2,"bootGroup":"group-b"}"#).unwrap();
        assert!(read_deferred_reboot_target_at(&marker).is_err());
    }
}
