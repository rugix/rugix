//! The call-site policy in `trusted-calls.toml` and the reports of the lint's runs.
//!
//! This module has no compiler dependencies, so that the lint library and the
//! `trusted-calls-report` binary share it.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;
use std::path::PathBuf;

use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;

/// Name of the policy file at the root of the workspace.
pub const POLICY_FILE: &str = "trusted-calls.toml";

/// Environment variable naming the policy file, which overrides the search.
pub const POLICY_ENV: &str = "TRUSTED_CALLS_POLICY";

/// Environment variable naming the directory for the reports of the lint's runs.
pub const REPORT_DIR_ENV: &str = "TRUSTED_CALLS_REPORT_DIR";

/// Environment variable identifying one check of the workspace, which the reports
/// carry. A new value checks every crate again, so that no report of an earlier check
/// counts.
pub const RUN_ENV: &str = "TRUSTED_CALLS_RUN";

/// The call-site policy.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Policy {
    /// Crates of the trusted core, which must forbid `unsafe` code.
    #[serde(default)]
    pub core: Option<Core>,
    /// Functions that only approved callers may use.
    #[serde(default)]
    pub restricted: Vec<Restricted>,
    /// Items that crates may use only in some of their modules.
    #[serde(default)]
    pub confined: Vec<Confined>,
    /// `cfg` predicates that crates which can reach restricted functions may use.
    #[serde(default)]
    pub cfg: Vec<AllowedCfg>,
}

/// The crates of the trusted core.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Core {
    /// Names of the crates.
    pub crates: Vec<String>,
    /// Why these crates are trusted.
    pub reason: String,
}

/// A restricted function and its approved callers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Restricted {
    /// Definition path of the function.
    pub function: String,
    /// Why the function is restricted.
    pub reason: String,
    /// Functions that may use it.
    #[serde(default)]
    pub callers: Vec<Caller>,
}

/// An approved caller of a restricted function.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Caller {
    /// Definition path of the caller.
    pub function: String,
    /// Hash of the caller, see the lint's documentation.
    pub hash: String,
    /// Why the caller may use the function.
    pub reason: String,
}

/// Items that the listed crates may use only in the listed modules.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Confined {
    /// Definition paths of the items.
    pub items: Vec<String>,
    /// Crates to which the confinement applies.
    pub crates: Vec<String>,
    /// Modules, with their submodules, that may use the items. Empty forbids them. Each
    /// module belongs to one of the crates.
    #[serde(default)]
    pub modules: Vec<String>,
    /// Why the items are confined.
    pub reason: String,
}

/// A `cfg` predicate that may appear in crates which can reach restricted functions.
///
/// Allow only predicates that hold in every configuration that ships, or that select
/// code that never ships, so that the lint checks all code that ships.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AllowedCfg {
    /// The predicate, compared without whitespace.
    pub predicate: String,
    /// Why the predicate does not hide shipped code from the lint.
    pub reason: String,
}

/// A policy loaded from its file.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    /// Path of the policy file.
    pub path: PathBuf,
    /// Hash of the policy file.
    pub hash: String,
    /// The policy.
    pub policy: Policy,
}

impl LoadedPolicy {
    /// Directory of the policy file, the root of the workspace.
    pub fn root(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }
}

/// Find the policy file: the one that [`POLICY_ENV`] names, or the nearest
/// [`POLICY_FILE`] in `start` or one of its ancestors.
pub fn find_policy(start: &Path) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(POLICY_ENV) {
        return Some(PathBuf::from(path));
    }
    start
        .ancestors()
        .map(|dir| dir.join(POLICY_FILE))
        .find(|path| path.is_file())
}

/// Load and validate the policy at `path`.
pub fn load_policy(path: &Path) -> Result<LoadedPolicy, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|error| format!("unable to read {}: {error}", path.display()))?;
    let policy: Policy =
        toml::from_str(&content).map_err(|error| format!("invalid {}: {error}", path.display()))?;
    validate(&policy)?;
    Ok(LoadedPolicy {
        path: path.to_owned(),
        hash: sha256_hex(content.as_bytes()),
        policy,
    })
}

/// Check that the policy names every function and caller at most once and gives
/// every entry a reason.
fn validate(policy: &Policy) -> Result<(), String> {
    let mut functions = BTreeSet::new();
    for restricted in &policy.restricted {
        if !functions.insert(&restricted.function) {
            return Err(format!("`{}` is restricted twice", restricted.function));
        }
        if restricted.reason.trim().is_empty() {
            return Err(format!("`{}` has no reason", restricted.function));
        }
        let mut callers = BTreeSet::new();
        for caller in &restricted.callers {
            if !callers.insert(&caller.function) {
                return Err(format!(
                    "`{}` approves `{}` twice",
                    restricted.function, caller.function
                ));
            }
            if caller.reason.trim().is_empty() {
                return Err(format!(
                    "the approval of `{}` for `{}` has no reason",
                    caller.function, restricted.function
                ));
            }
        }
    }
    for confined in &policy.confined {
        if confined.items.is_empty() || confined.crates.is_empty() {
            return Err("a confinement needs items and crates".to_owned());
        }
        if confined.reason.trim().is_empty() {
            return Err(format!(
                "the confinement of {:?} has no reason",
                confined.items
            ));
        }
        for module in &confined.modules {
            if !confined
                .crates
                .iter()
                .any(|krate| krate == crate_of(module))
            {
                return Err(format!(
                    "module `{module}` of the confinement of {:?} is in none of its crates",
                    confined.items
                ));
            }
        }
    }
    for cfg in &policy.cfg {
        if cfg.reason.trim().is_empty() {
            return Err(format!(
                "the `cfg` predicate `{}` has no reason",
                cfg.predicate
            ));
        }
    }
    Ok(())
}

/// Hexadecimal SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Remove whitespace, so that predicates compare independently of formatting.
pub fn normalize_predicate(predicate: &str) -> String {
    predicate.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Crate name of a definition path.
pub fn crate_of(path: &str) -> &str {
    path.split("::").next().unwrap_or(path)
}

/// Whether `path` is `module` or inside it.
pub fn is_within(path: &str, module: &str) -> bool {
    path == module
        || path
            .strip_prefix(module)
            .is_some_and(|rest| rest.starts_with("::"))
}

/// Key of a policy entry in the reports.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum EntryKey {
    /// A restricted function that its defining crate marks.
    Restricted { function: String },
    /// An approved caller that exists, matches its hash, and uses the function.
    Caller { function: String, caller: String },
    /// A confined item that resolves.
    Confined { item: String },
    /// A module of a confinement that resolves.
    ConfinedModule { module: String },
    /// An allowed `cfg` predicate that a crate uses.
    Cfg { predicate: String },
}

impl std::fmt::Display for EntryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EntryKey::Restricted { function } => write!(f, "restricted function `{function}`"),
            EntryKey::Caller { function, caller } => {
                write!(f, "approval of `{caller}` for `{function}`")
            }
            EntryKey::Confined { item } => write!(f, "confined item `{item}`"),
            EntryKey::ConfinedModule { module } => write!(f, "confinement module `{module}`"),
            EntryKey::Cfg { predicate } => write!(f, "allowed `cfg` predicate `{predicate}`"),
        }
    }
}

/// Every entry of `policy`, as the reports name them.
pub fn entry_keys(policy: &Policy) -> BTreeSet<EntryKey> {
    let mut keys = BTreeSet::new();
    for restricted in &policy.restricted {
        keys.insert(EntryKey::Restricted {
            function: restricted.function.clone(),
        });
        for caller in &restricted.callers {
            keys.insert(EntryKey::Caller {
                function: restricted.function.clone(),
                caller: caller.function.clone(),
            });
        }
    }
    for confined in &policy.confined {
        for item in &confined.items {
            keys.insert(EntryKey::Confined { item: item.clone() });
        }
        for module in &confined.modules {
            keys.insert(EntryKey::ConfinedModule {
                module: module.clone(),
            });
        }
    }
    for cfg in &policy.cfg {
        keys.insert(EntryKey::Cfg {
            predicate: normalize_predicate(&cfg.predicate),
        });
    }
    keys
}

/// What one run of the lint on one crate target resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Name of the crate.
    pub krate: String,
    /// Hash of the policy file that the run checked.
    pub policy_hash: String,
    /// The check of the workspace that the run belongs to, see [`RUN_ENV`].
    pub run: String,
    /// The policy entries that the run resolved.
    pub resolved: BTreeSet<EntryKey>,
}

/// File name of the report of `krate`.
pub fn report_file_name(krate: &str) -> String {
    format!("{krate}.json")
}

/// Check the reports in `reports` against the policy, for the crate targets, as
/// `CRATE.KIND`, that the check `run` of the workspace was supposed to check.
///
/// Fails, with every problem, if a target has no report of this check and policy, or
/// if a policy entry is resolved in no report or names an unknown crate.
pub fn check_reports(
    policy: &LoadedPolicy,
    run: &str,
    targets: &BTreeSet<String>,
    reports: &BTreeMap<String, Report>,
    dependencies: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let mut resolved = BTreeSet::new();
    let crates = targets
        .iter()
        .map(|target| target.split('.').next().unwrap_or(target).to_owned())
        .collect::<BTreeSet<_>>();
    for target in targets {
        match reports.get(target) {
            None => problems.push(format!("the lint did not check crate `{target}`")),
            Some(report) if report.run != run => problems.push(format!(
                "the report of crate `{target}` belongs to an earlier check, so this check \
                 did not lint it; run the check again with a new `{RUN_ENV}`"
            )),
            Some(report) if report.policy_hash != policy.hash => problems.push(format!(
                "the report of crate `{target}` belongs to another version of the policy"
            )),
            Some(report) => resolved.extend(report.resolved.iter().cloned()),
        }
    }
    let known = |krate: &str| crates.contains(krate) || dependencies.contains(krate);
    for restricted in &policy.policy.restricted {
        if !crates.contains(crate_of(&restricted.function)) {
            problems.push(format!(
                "restricted function `{}` names a crate that the workspace does not have",
                restricted.function
            ));
        }
        for caller in &restricted.callers {
            if !crates.contains(crate_of(&caller.function)) {
                problems.push(format!(
                    "caller `{}` names a crate that the workspace does not have",
                    caller.function
                ));
            }
        }
    }
    for confined in &policy.policy.confined {
        for item in &confined.items {
            if !known(crate_of(item)) {
                problems.push(format!("confined item `{item}` names an unknown crate"));
            }
        }
        for krate in &confined.crates {
            if !crates.contains(krate) {
                problems.push(format!(
                    "a confinement applies to crate `{krate}`, which the workspace does not have"
                ));
            }
        }
    }
    if let Some(core) = &policy.policy.core {
        for krate in &core.crates {
            if !crates.contains(krate) {
                problems.push(format!(
                    "core crate `{krate}` is not a crate of the workspace"
                ));
            }
        }
    }
    for key in entry_keys(&policy.policy) {
        if !resolved.contains(&key) {
            problems.push(format!("no checked crate resolved the {key}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(text: &str) -> LoadedPolicy {
        let policy: Policy = toml::from_str(text).unwrap();
        validate(&policy).unwrap();
        LoadedPolicy {
            path: PathBuf::from("trusted-calls.toml"),
            hash: sha256_hex(text.as_bytes()),
            policy,
        }
    }

    const POLICY: &str = r#"
[[restricted]]
function = "core::Thing::new"
reason = "Things are trusted."
callers = [{ function = "app::make", hash = "00", reason = "Makes things." }]
"#;

    fn report(policy: &LoadedPolicy, krate: &str, resolved: &[EntryKey]) -> Report {
        Report {
            krate: krate.to_owned(),
            policy_hash: policy.hash.clone(),
            run: RUN.to_owned(),
            resolved: resolved.iter().cloned().collect(),
        }
    }

    fn all_resolved(policy: &LoadedPolicy) -> BTreeMap<String, Report> {
        BTreeMap::from([
            (
                "core.lib".to_owned(),
                report(
                    policy,
                    "core",
                    &[EntryKey::Restricted {
                        function: "core::Thing::new".to_owned(),
                    }],
                ),
            ),
            (
                "app.lib".to_owned(),
                report(
                    policy,
                    "app",
                    &[EntryKey::Caller {
                        function: "core::Thing::new".to_owned(),
                        caller: "app::make".to_owned(),
                    }],
                ),
            ),
        ])
    }

    const RUN: &str = "run-2";

    fn targets(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| format!("{name}.lib")).collect()
    }

    /// Verifies that the reports of every target that resolve every entry pass.
    #[test]
    fn complete_reports_pass() {
        let policy = policy(POLICY);
        let reports = all_resolved(&policy);
        assert!(
            check_reports(
                &policy,
                RUN,
                &targets(&["app", "core"]),
                &reports,
                &BTreeSet::new()
            )
            .is_ok()
        );
    }

    /// Verifies that a target that the run skipped fails, even if other reports resolve
    /// every entry.
    #[test]
    fn skipped_targets_fail() {
        let policy = policy(POLICY);
        let reports = all_resolved(&policy);
        let problems = check_reports(
            &policy,
            RUN,
            &targets(&["app", "core", "tool"]),
            &reports,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert_eq!(problems, ["the lint did not check crate `tool.lib`"]);
    }

    /// Verifies that an entry that no report resolves fails, as does a report of
    /// another policy.
    #[test]
    fn unresolved_entries_and_stale_reports_fail() {
        let policy = policy(POLICY);
        let mut reports = all_resolved(&policy);
        reports.get_mut("app.lib").unwrap().resolved.clear();
        let problems = check_reports(
            &policy,
            RUN,
            &targets(&["app", "core"]),
            &reports,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert_eq!(
            problems,
            ["no checked crate resolved the approval of `app::make` for `core::Thing::new`"]
        );
        reports.get_mut("app.lib").unwrap().policy_hash = "other".to_owned();
        let problems = check_reports(
            &policy,
            RUN,
            &targets(&["app", "core"]),
            &reports,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(problems.contains(
            &"the report of crate `app.lib` belongs to another version of the policy".to_owned()
        ));
    }

    /// Verifies that a report of an earlier check fails, even for the same policy, so
    /// that a target that this check skipped cannot pass on an old report.
    #[test]
    fn reports_of_earlier_checks_fail() {
        let policy = policy(POLICY);
        let mut reports = all_resolved(&policy);
        reports.get_mut("core.lib").unwrap().run = "run-1".to_owned();
        let problems = check_reports(
            &policy,
            RUN,
            &targets(&["app", "core"]),
            &reports,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(
            problems[0].starts_with("the report of crate `core.lib` belongs to an earlier check")
        );
    }

    /// Verifies that confinement modules must resolve and belong to the confined crates.
    #[test]
    fn confinement_modules_are_entries() {
        let text = "[[confined]]\nitems = [\"core::inspect\"]\ncrates = [\"app\"]\nmodules = [\"app::inspect\"]\nreason = \"Unverified.\"\n";
        let policy = policy(text);
        assert!(
            entry_keys(&policy.policy).contains(&EntryKey::ConfinedModule {
                module: "app::inspect".to_owned()
            })
        );
        let elsewhere: Policy =
            toml::from_str(&text.replace("app::inspect", "other::inspect")).unwrap();
        assert!(validate(&elsewhere).is_err());
    }

    /// Verifies that entries naming crates outside the workspace fail.
    #[test]
    fn unknown_crates_fail() {
        let policy = policy(POLICY);
        let reports = all_resolved(&policy);
        let problems = check_reports(&policy, RUN, &targets(&["app"]), &reports, &BTreeSet::new())
            .unwrap_err();
        assert!(problems.contains(
            &"restricted function `core::Thing::new` names a crate that the workspace does not have"
                .to_owned()
        ));
    }

    /// Verifies that unknown keys, duplicates, and missing reasons are refused.
    #[test]
    fn malformed_policies_are_refused() {
        assert!(
            toml::from_str::<Policy>(
                "[[restricted]]\nfunction = \"a\"\nreason = \"r\"\nextra = 1\n"
            )
            .is_err()
        );
        let duplicate: Policy = toml::from_str(
            "[[restricted]]\nfunction = \"a\"\nreason = \"r\"\n[[restricted]]\nfunction = \"a\"\nreason = \"r\"\n",
        )
        .unwrap();
        assert!(validate(&duplicate).is_err());
        let unreasoned: Policy =
            toml::from_str("[[restricted]]\nfunction = \"a\"\nreason = \" \"\n").unwrap();
        assert!(validate(&unreasoned).is_err());
    }

    /// Verifies the helpers for paths and predicates.
    #[test]
    fn paths_and_predicates() {
        assert!(is_within("a::b::c", "a::b"));
        assert!(is_within("a::b", "a::b"));
        assert!(!is_within("a::bc", "a::b"));
        assert_eq!(crate_of("a::b"), "a");
        assert_eq!(
            normalize_predicate("target_pointer_width = \"64\""),
            "target_pointer_width=\"64\""
        );
    }
}
