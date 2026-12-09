//! RAUC-compatible boot flows.

use super::BootSelection;
use hashbrown::HashMap;
use reportify::bail;
use rugix_authorization::SystemCommit;
use sidex::types::Str;

use super::fwenv::load_vars;
use super::fwenv::set_vars;
use crate::schema::system::RaucBootFlowConfig;
use crate::system::boot_flows::BootFlow;
use crate::system::boot_flows::BootFlowCapabilities;
use crate::system::boot_flows::BootFlowResult;
use crate::system::boot_groups::BootGroup;

/// The boot groups of a RAUC boot flow, each with the name RAUC knows it by.
#[derive(Debug)]
struct RaucBootFlow {
    groups: Vec<(BootGroup, String)>,
}

impl RaucBootFlow {
    /// RAUC name of the given boot group.
    fn rauc_name(&self, group: &BootGroup) -> BootFlowResult<&str> {
        match self.groups.iter().find(|(candidate, _)| candidate == group) {
            Some((_, name)) => Ok(name),
            None => bail!("invalid boot group"),
        }
    }

    /// Boot group with the given RAUC name.
    fn boot_group(&self, rauc_name: &str) -> Option<&BootGroup> {
        self.groups
            .iter()
            .find(|(_, name)| name == rauc_name)
            .map(|(group, _)| group)
    }

    fn rauc_names(&self) -> Vec<&str> {
        self.groups.iter().map(|(_, name)| name.as_str()).collect()
    }
}

fn rauc_boot_flow(
    boot_groups: &[BootGroup],
    config: &RaucBootFlowConfig,
) -> BootFlowResult<RaucBootFlow> {
    if boot_groups.len() < 2 {
        bail!("at least two boot groups are required");
    }
    let group_names = match &config.group_names {
        Some(group_names) => group_names.clone(),
        None => boot_groups
            .iter()
            .map(|group| Str::from(group.name().to_uppercase()))
            .collect(),
    };
    validate_group_names(&group_names, boot_groups.len())?;
    let groups = boot_groups
        .iter()
        .cloned()
        .zip(group_names.into_iter().map(String::from))
        .collect();
    Ok(RaucBootFlow { groups })
}

fn validate_group_names(group_names: &[Str], boot_group_count: usize) -> BootFlowResult<()> {
    if group_names.len() != boot_group_count {
        bail!("the number of RAUC group names must match the number of boot groups");
    }
    let mut unique_names = hashbrown::HashSet::new();
    for name in group_names {
        if name.trim().is_empty() {
            bail!("RAUC group names must not be empty");
        }
        if !unique_names.insert(name) {
            bail!("duplicate RAUC group name {name:?}");
        }
    }
    Ok(())
}

fn grub_default_group<'a>(
    boot_order: impl IntoIterator<Item = &'a str>,
    boot_env: &HashMap<String, String>,
    configured_names: &[&str],
) -> Option<&'a str> {
    boot_order.into_iter().find(|group| {
        if !configured_names.contains(group) {
            return false;
        }
        let group_ok = boot_env
            .get(&format!("{group}_OK"))
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let group_try = boot_env
            .get(&format!("{group}_TRY"))
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(1);
        group_ok > 0 && group_try < 1
    })
}

fn uboot_default_group<'a>(
    boot_order: impl IntoIterator<Item = &'a str>,
    boot_env: &HashMap<String, String>,
    configured_names: &[&str],
) -> Option<&'a str> {
    boot_order.into_iter().find(|group| {
        configured_names.contains(group)
            && boot_env
                .get(&format!("BOOT_{group}_LEFT"))
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0)
                > 0
    })
}

fn prioritize_boot_group(boot_order: &str, group: &str) -> String {
    std::iter::once(group)
        .chain(
            boot_order
                .split_whitespace()
                .filter(|candidate| *candidate != group),
        )
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug)]
pub struct RaucUboot {
    inner: RaucBootFlow,
}

impl RaucUboot {
    pub fn new(boot_groups: &[BootGroup], config: &RaucBootFlowConfig) -> BootFlowResult<Self> {
        let inner = rauc_boot_flow(boot_groups, config)?;
        Ok(Self { inner })
    }
}

impl BootFlow for RaucUboot {
    fn name(&self) -> &str {
        "rauc-uboot"
    }

    fn capabilities(&self) -> BootFlowCapabilities {
        BootFlowCapabilities {
            userspace_failure_recovery: Some(true),
        }
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let boot_env = load_vars()?;
        let boot_order = boot_order(&boot_env)?;
        uboot_default_group(boot_order, &boot_env, &self.inner.rauc_names())
            .and_then(|name| self.inner.boot_group(name))
            .cloned()
            .ok_or_else(|| reportify::whatever!("unable to determine the default boot group"))
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        if *group != self.default_boot_group()? {
            let rauc_name = self.inner.rauc_name(group)?;
            let boot_env = load_vars()?;
            let boot_order = boot_env_order(&boot_env)?;
            let mut env = HashMap::new();
            // Allow booting into the selected slot once.
            env.insert(format!("BOOT_{rauc_name}_LEFT"), "1".to_owned());
            env.insert(
                "BOOT_ORDER".to_owned(),
                prioritize_boot_group(boot_order, rauc_name),
            );
            set_vars(&env)?;
        }
        Ok(())
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        let rauc_name = self.inner.rauc_name(active)?;
        let boot_env = load_vars()?;
        let boot_order = boot_env_order(&boot_env)?;
        let mut env = HashMap::new();
        env.insert(format!("BOOT_{rauc_name}_LEFT"), "3".to_owned());
        env.insert(
            "BOOT_ORDER".to_owned(),
            prioritize_boot_group(boot_order, rauc_name),
        );
        set_vars(&env)
    }

    fn mark_good(&self, group: &BootGroup) -> BootFlowResult<()> {
        let rauc_name = self.inner.rauc_name(group)?;
        let mut env = HashMap::new();
        env.insert(format!("BOOT_{rauc_name}_LEFT"), "3".to_owned());
        set_vars(&env)
    }

    fn mark_bad(&self, group: &BootGroup, active: Option<&BootGroup>) -> BootFlowResult<()> {
        require_inactive(group, active)?;
        let rauc_name = self.inner.rauc_name(group)?;
        let mut env = HashMap::new();
        env.insert(format!("BOOT_{rauc_name}_LEFT"), "0".to_owned());
        set_vars(&env)
    }
}

#[derive(Debug)]
pub struct RaucGrub {
    inner: RaucBootFlow,
}

impl RaucGrub {
    pub fn new(boot_groups: &[BootGroup], config: &RaucBootFlowConfig) -> BootFlowResult<Self> {
        let inner = rauc_boot_flow(boot_groups, config)?;
        Ok(Self { inner })
    }
}

impl BootFlow for RaucGrub {
    fn name(&self) -> &str {
        "rauc-grub"
    }

    fn capabilities(&self) -> BootFlowCapabilities {
        BootFlowCapabilities {
            userspace_failure_recovery: Some(true),
        }
    }

    fn default_boot_group(&self) -> BootFlowResult<BootGroup> {
        let boot_env = load_vars()?;
        let boot_order = boot_order(&boot_env)?;
        grub_default_group(boot_order, &boot_env, &self.inner.rauc_names())
            .and_then(|name| self.inner.boot_group(name))
            .cloned()
            .ok_or_else(|| reportify::whatever!("unable to determine the default boot group"))
    }

    fn set_try_next(&self, group: &BootGroup, _selection: BootSelection<'_>) -> BootFlowResult<()> {
        if *group != self.default_boot_group()? {
            let rauc_name = self.inner.rauc_name(group)?;
            let boot_env = load_vars()?;
            let boot_order = boot_env_order(&boot_env)?;
            let mut env = HashMap::new();
            env.insert(format!("{rauc_name}_OK"), "1".to_owned());
            env.insert(format!("{rauc_name}_TRY"), "0".to_owned());
            env.insert(
                "BOOT_ORDER".to_owned(),
                prioritize_boot_group(boot_order, rauc_name),
            );
            set_vars(&env)?;
        }
        Ok(())
    }

    fn commit(&self, active: &BootGroup, _permit: &SystemCommit) -> BootFlowResult<()> {
        let rauc_name = self.inner.rauc_name(active)?;
        let boot_env = load_vars()?;
        let boot_order = boot_env_order(&boot_env)?;
        let mut env = HashMap::new();
        env.insert(format!("{rauc_name}_OK"), "1".to_owned());
        env.insert(format!("{rauc_name}_TRY"), "0".to_owned());
        env.insert(
            "BOOT_ORDER".to_owned(),
            prioritize_boot_group(boot_order, rauc_name),
        );
        set_vars(&env)
    }

    fn mark_good(&self, group: &BootGroup) -> BootFlowResult<()> {
        let rauc_name = self.inner.rauc_name(group)?;
        let mut env = HashMap::new();
        env.insert(format!("{rauc_name}_OK"), "1".to_owned());
        env.insert(format!("{rauc_name}_TRY"), "0".to_owned());
        set_vars(&env)
    }

    fn mark_bad(&self, group: &BootGroup, active: Option<&BootGroup>) -> BootFlowResult<()> {
        require_inactive(group, active)?;
        let rauc_name = self.inner.rauc_name(group)?;
        let mut env = HashMap::new();
        env.insert(format!("{rauc_name}_OK"), "0".to_owned());
        env.insert(format!("{rauc_name}_TRY"), "0".to_owned());
        set_vars(&env)
    }
}

/// RAUC's `BOOT_ORDER`, as written.
fn boot_env_order(boot_env: &HashMap<String, String>) -> BootFlowResult<&str> {
    match boot_env.get("BOOT_ORDER") {
        Some(boot_order) => Ok(boot_order.trim()),
        None => bail!("unable to determine the boot order"),
    }
}

/// The boot groups in RAUC's `BOOT_ORDER`.
fn boot_order(boot_env: &HashMap<String, String>) -> BootFlowResult<Vec<&str>> {
    Ok(boot_env_order(boot_env)?.split_whitespace().collect())
}

/// Fail if `group` is the active boot group or the active group is unknown, which must
/// not be marked as bad.
fn require_inactive(group: &BootGroup, active: Option<&BootGroup>) -> BootFlowResult<()> {
    match active {
        None => bail!("unable to determine the active boot group"),
        Some(active) if active == group => bail!("cannot mark the active boot group as bad"),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use hashbrown::HashMap;

    use super::grub_default_group;
    use super::prioritize_boot_group;
    use super::uboot_default_group;
    use super::validate_group_names;

    fn grub_env(values: &[(&str, &str)]) -> HashMap<String, String> {
        values
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn grub_default_follows_boot_order_and_group_state() {
        let cases = [
            ("A B", vec![("A_OK", "1"), ("A_TRY", "0")], Some("A")),
            ("B A", vec![("A_OK", "1"), ("A_TRY", "0")], Some("A")),
            ("A B", vec![("B_OK", "1"), ("B_TRY", "0")], Some("B")),
            (
                "B A",
                vec![("A_OK", "1"), ("A_TRY", "0"), ("B_OK", "1"), ("B_TRY", "0")],
                Some("B"),
            ),
            ("A B", vec![("A_OK", "1"), ("A_TRY", "1")], None),
        ];

        for (boot_order, values, expected) in cases {
            let env = grub_env(&values);
            assert_eq!(
                grub_default_group(boot_order.split_whitespace(), &env, &["A", "B"]),
                expected
            );
        }
    }

    #[test]
    fn uboot_default_covers_stable_trial_commit_rollback_and_invalid_states() {
        let cases = [
            (
                "A B",
                vec![("BOOT_A_LEFT", "3"), ("BOOT_B_LEFT", "0")],
                Some("A"),
            ),
            (
                "B A",
                vec![("BOOT_A_LEFT", "3"), ("BOOT_B_LEFT", "1")],
                Some("B"),
            ),
            (
                "B A",
                vec![("BOOT_A_LEFT", "3"), ("BOOT_B_LEFT", "3")],
                Some("B"),
            ),
            (
                "B A",
                vec![("BOOT_A_LEFT", "3"), ("BOOT_B_LEFT", "0")],
                Some("A"),
            ),
            ("UNKNOWN", vec![("BOOT_UNKNOWN_LEFT", "3")], None),
        ];

        for (order, values, expected) in cases {
            let env = grub_env(&values);
            assert_eq!(
                uboot_default_group(order.split_whitespace(), &env, &["A", "B"]),
                expected
            );
        }
    }

    #[test]
    fn selecting_and_committing_prioritizes_the_requested_group_once() {
        assert_eq!(prioritize_boot_group("A B", "B"), "B A");
        assert_eq!(prioritize_boot_group("B A", "B"), "B A");
        assert_eq!(prioritize_boot_group("A B C", "B"), "B A C");
    }

    #[test]
    fn grub_default_ignores_unconfigured_groups() {
        let env = grub_env(&[("UNKNOWN_OK", "1"), ("UNKNOWN_TRY", "0")]);
        assert_eq!(
            grub_default_group("UNKNOWN A".split_whitespace(), &env, &["A", "B"]),
            None
        );
    }

    #[test]
    fn grub_default_does_not_depend_on_configured_group_order() {
        let env = grub_env(&[("B_OK", "1"), ("B_TRY", "0")]);
        for configured_names in [["A", "B"], ["B", "A"]] {
            assert_eq!(
                grub_default_group("A B".split_whitespace(), &env, &configured_names),
                Some("B")
            );
        }
    }

    #[test]
    fn group_names_must_be_nonempty_and_unique() {
        assert!(validate_group_names(&["A".into(), "B".into()], 2).is_ok());
        assert!(validate_group_names(&["A".into()], 2).is_err());
        assert!(validate_group_names(&["A".into(), "B".into(), "C".into()], 2).is_err());
        assert!(validate_group_names(&["A".into(), "A".into()], 2).is_err());
        assert!(validate_group_names(&["A".into(), "  ".into()], 2).is_err());
    }
}
