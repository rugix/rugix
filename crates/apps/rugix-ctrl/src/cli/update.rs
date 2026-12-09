//! Commands installing updates.

use crate::cli::args::UpdateCommand;
use crate::cli::args::UpdateRebootType;
use crate::cli::exec::execute_operation;
use crate::cli::source::read_explicit_root_certificate;
use crate::cli::source::read_key_envelopes;
use crate::cli::source::resolve_cli_bundle_source;
use crate::error::CtrlResult;
use crate::operations::install::BundleInstallOptions;
use crate::operations::install::InstallBundle;
use crate::operations::install::InstallTarget;
use crate::operations::install::SystemRebootMode;

/// Run a `update` subcommand.
pub(crate) fn run(update_cmd: &UpdateCommand) -> CtrlResult<()> {
    match update_cmd {
        UpdateCommand::Install {
            bundle,
            insecure_skip_bundle_verification,
            insecure_allow_missing_block_index,
            skip_compatibility_check,
            root_cert,
            bundle_hash,
            key_envelopes,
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
                    bundle_hash: *bundle_hash,
                    root_cert: read_explicit_root_certificate(root_cert.as_deref())?,
                    insecure_skip_bundle_verification: *insecure_skip_bundle_verification,
                    insecure_allow_missing_block_index: *insecure_allow_missing_block_index,
                    skip_compatibility_check: *skip_compatibility_check,
                    key_envelopes: read_key_envelopes(key_envelopes)?,
                    ..BundleInstallOptions::default()
                },
            };
            execute_operation(operation, input)?;
        }
    };
    Ok(())
}

fn system_reboot_mode(reboot: &UpdateRebootType) -> SystemRebootMode {
    match reboot {
        UpdateRebootType::Yes => SystemRebootMode::Yes,
        UpdateRebootType::No => SystemRebootMode::No,
        UpdateRebootType::Set => SystemRebootMode::Set,
        UpdateRebootType::Deferred => SystemRebootMode::Deferred,
    }
}
