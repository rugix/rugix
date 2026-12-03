//! Commands installing updates.

use crate::operations::install::BundleInstallOptions;
use crate::operations::install::InstallBundle;
use crate::operations::install::InstallTarget;
use crate::system::SystemResult;

use super::*;

/// Run a `update` subcommand.
pub(super) fn run(update_cmd: &UpdateCommand) -> SystemResult<()> {
    match update_cmd {
        UpdateCommand::Install {
            bundle,
            insecure_skip_bundle_verification,
            insecure_allow_missing_block_index,
            skip_compatibility_check,
            root_cert,
            bundle_hash,
            reboot: reboot_type,
            keep_overlay,
            boot_group,
            http,
        } => {
            let (source, input) = resolve_cli_bundle_source(bundle, http, "error opening image")?;
            let operation = InstallBundle {
                source,
                target: InstallTarget::System {
                    reboot: reboot_type.as_ref().map(system_reboot_mode),
                    keep_overlay: *keep_overlay,
                    boot_group: boot_group.clone(),
                },
                options: BundleInstallOptions {
                    bundle_hash: bundle_hash.clone(),
                    root_cert: read_explicit_root_certificate(root_cert.as_deref())?,
                    insecure_skip_bundle_verification: *insecure_skip_bundle_verification,
                    insecure_allow_missing_block_index: *insecure_allow_missing_block_index,
                    skip_compatibility_check: *skip_compatibility_check,
                    ..BundleInstallOptions::default()
                },
            };
            execute_operation(operation, input)?;
        }
    };
    Ok(())
}
