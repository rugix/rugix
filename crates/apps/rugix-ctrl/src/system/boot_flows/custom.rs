//! Boot flow delegating to a user-provided controller script, and the JSON output
//! the script must produce.

use super::BootSelection;
use super::RebootReason;
use rugix_authorization::SystemCommit;
use std::path::PathBuf;

use reportify::ResultExt;
use reportify::bail;
use serde::Deserialize;
use serde::Serialize;
use tracing::debug;
use tracing::error;
use xscript::Run;
use xscript::read_str;

use super::BootFlow;
use super::BootFlowCapabilities;
use super::BootFlowResult;
use rugix_bundle_core::VerifiedBundle;

use crate::system::boot_groups::BootGroup;

/// Custom boot flow implementation.
#[derive(Debug)]
pub struct CustomBootFlow {
    /// Path to the boot flow executable.
    pub(crate) controller: PathBuf,
    /// Boot groups of the system, by which the controller's output is resolved.
    pub(crate) boot_groups: Vec<BootGroup>,
}

impl CustomBootFlow {
    /// Run an operation on a boot group that produces no output.
    fn run_on_group(&self, operation: &str, group: &BootGroup) -> BootFlowResult<()> {
        let output = read_str!([&self.controller, operation, group.name()])
            .whatever(format!("error running `{operation}` on custom boot flow"))?;
        serde_json::from_str::<OutputNone>(&output)
            .whatever("invalid output produced by custom boot flow")?;
        Ok(())
    }

    /// Boot group with the given name.
    fn boot_group(&self, name: &str) -> Option<&BootGroup> {
        self.boot_groups.iter().find(|group| group.name() == name)
    }
}

impl BootFlow for CustomBootFlow {
    fn name(&self) -> &str {
        "custom"
    }

    fn capabilities(&self) -> BootFlowCapabilities {
        let Ok(output) = read_str!([&self.controller, "capabilities"]) else {
            debug!("custom boot flow controller failed for `capabilities`");
            return BootFlowCapabilities::default();
        };
        if output.trim().is_empty() {
            debug!("custom boot flow does not implement `capabilities`");
            return BootFlowCapabilities::default();
        }
        serde_json::from_str::<BootFlowCapabilities>(&output).unwrap_or_else(|error| {
            debug!(error = ?error, "custom boot flow returned invalid output for `capabilities`");
            BootFlowCapabilities::default()
        })
    }

    fn active_boot_group(&self) -> BootFlowResult<Option<BootGroup>> {
        // The controller may not implement get_active. Per the custom boot flow
        // contract, unknown operations produce empty stdout (and may print to
        // stderr). Treat empty output or parse failure as "unknown".
        let Ok(output) = read_str!([&self.controller, "get_active"]) else {
            error!("custom boot flow controller failed for `get_active`");
            return Ok(None);
        };
        if output.trim().is_empty() {
            debug!("custom boot flow does not implement `get_active`");
            return Ok(None);
        }
        let Ok(output) = serde_json::from_str::<OutputGroup>(&output) else {
            debug!("custom boot flow returned invalid output for `get_active`");
            return Ok(None);
        };
        Ok(self.boot_group(&output.group).cloned())
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let output = read_str!([&self.controller, "get_default"])
            .whatever("error running `get_default` on custom boot flow")?;
        let output = serde_json::from_str::<OutputGroup>(&output)
            .whatever("invalid output produced by custom boot flow")?;
        match self.boot_group(&output.group) {
            Some(group) => Ok(group.clone()),
            None => bail!(
                "custom boot flow returned unknown boot group {:?}",
                &output.group
            ),
        }
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        self.run_on_group("set_try_next", group)
    }

    fn cancel_try_next(&self) -> BootFlowResult<()> {
        self.set_try_next(
            &self.default_boot_group()?,
            BootSelection::restore_default(),
        )
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        self.run_on_group("commit", active)
    }

    fn pre_install(&self, group: &BootGroup) -> BootFlowResult<()> {
        self.run_on_group("pre_install", group)
    }

    fn post_install(&self, group: &BootGroup, _bundle: &VerifiedBundle) -> BootFlowResult<()> {
        self.run_on_group("post_install", group)
    }

    fn mark_good(&self, group: &BootGroup) -> BootFlowResult<()> {
        self.run_on_group("mark_good", group)
    }

    fn mark_bad(&self, group: &BootGroup, _active: Option<&BootGroup>) -> BootFlowResult<()> {
        self.run_on_group("mark_bad", group)
    }

    fn reboot(&self, reason: RebootReason<'_>) -> BootFlowResult<()> {
        // Fall back to the default reboot if the controller doesn't implement
        // `reboot`, mirroring the contract used by `get_active`.
        let output = read_str!([&self.controller, "reboot"])
            .whatever("error running `reboot` on custom boot flow")?;
        if output.trim().is_empty() {
            debug!("custom boot flow does not implement `reboot`; using default");
            return crate::system::process::reboot(reason).whatever("unable to reboot system");
        }
        serde_json::from_str::<OutputNone>(&output)
            .whatever("invalid output produced by custom boot flow")?;
        Ok(())
    }
}

/// Output type for operations that output a boot group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputGroup {
    group: String,
}

/// Output type for operations that do not provide any output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputNone {}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use crate::system::System;
    use crate::system::test_system;

    fn system(active: &str, controller: &Path) -> System {
        test_system(
            &format!(
                r#"
                    [slots.system-a]
                    type = "file"
                    path = "/tmp/system-a"

                    [slots.system-b]
                    type = "file"
                    path = "/tmp/system-b"

                    [boot-groups.a]
                    slots = {{ system = "system-a" }}

                    [boot-groups.b]
                    slots = {{ system = "system-b" }}

                    [boot-flow]
                    type = "custom"
                    controller = {controller:?}
                "#
            ),
            Some(active),
        )
    }

    #[test]
    fn controller_protocol_covers_stable_trial_commit_rollback_and_invalid_states() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("state");
        let log = tempdir.path().join("operations");
        let controller = tempdir.path().join("controller");
        std::fs::write(&state, "a").unwrap();
        std::fs::write(
            &controller,
            format!(
                r#"#!/bin/sh
set -eu
operation="$1"
shift
printf '%s %s\n' "$operation" "$*" >> '{}'
case "$operation" in
  capabilities) printf '{{"userspaceFailureRecovery":true}}' ;;
  get_default|get_active) printf '{{"group":"%s"}}' "$(cat '{}')" ;;
  set_try_next|commit) printf '%s' "$1" > '{}'; printf '{{}}' ;;
  pre_install|post_install|mark_good|mark_bad|reboot) printf '{{}}' ;;
  *) exit 2 ;;
esac
"#,
                log.display(),
                state.display(),
                state.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&controller, std::fs::Permissions::from_mode(0o755)).unwrap();

        let system_a = system("a", &controller);
        let a = system_a.boot_group("a").unwrap();
        let b = system_a.boot_group("b").unwrap();
        assert_eq!(system_a.default_boot_group().unwrap(), *a);
        assert_eq!(
            system_a
                .boot_flow()
                .capabilities()
                .userspace_failure_recovery,
            Some(true)
        );

        system_a
            .boot_flow()
            .set_try_next(b, super::BootSelection::restore_default())
            .unwrap();
        assert_eq!(system_a.default_boot_group().unwrap(), *b);
        let root = crate::trust::root_operator_for_tests();
        let commit = root.grant_system_commit().unwrap();
        let reboot = root.grant_system_reboot().unwrap();
        system_a.commit(&commit).unwrap();
        assert_eq!(system_a.default_boot_group().unwrap(), *a);

        let system_b = system("b", &controller);
        let b = system_b.boot_group("b").unwrap();
        system_b
            .boot_flow()
            .set_try_next(b, super::BootSelection::restore_default())
            .unwrap();
        system_b.commit(&commit).unwrap();
        assert_eq!(system_b.default_boot_group().unwrap(), *b);
        system_b.boot_flow().pre_install(b).unwrap();
        system_b
            .boot_flow()
            .post_install(b, &crate::trust::verified_bundle_for_tests())
            .unwrap();
        system_b.boot_flow().mark_good(b).unwrap();
        let a = system_b.boot_group("a").unwrap();
        system_b
            .boot_flow()
            .mark_bad(a, system_b.active_boot_group())
            .unwrap();
        system_b
            .boot_flow()
            .reboot(crate::system::boot_flows::RebootReason::operator(&reboot))
            .unwrap();

        std::fs::write(&state, "missing").unwrap();
        assert!(system_b.default_boot_group().is_err());
        let operations = std::fs::read_to_string(log).unwrap();
        for operation in [
            "set_try_next b",
            "commit a",
            "commit b",
            "pre_install b",
            "post_install b",
            "mark_good b",
            "mark_bad a",
            "reboot ",
        ] {
            assert!(operations.contains(operation), "missing {operation:?}");
        }
    }
}
