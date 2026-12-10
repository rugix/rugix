//! Checks that the runs of the `trusted_calls` lint together resolved every entry of
//! `trusted-calls.toml`, for every library and binary target of the workspace.
//!
//! Usage: `trusted-calls-report WORKSPACE_DIR REPORT_DIR`, with `TRUSTED_CALLS_RUN` set
//! to the value with which the lint ran.

#[path = "../policy.rs"]
#[allow(dead_code, reason = "the binary uses only part of the shared module")]
mod policy;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = std::env::args().collect::<Vec<_>>();
    let [_, workspace, reports] = args.as_slice() else {
        eprintln!("usage: trusted-calls-report WORKSPACE_DIR REPORT_DIR");
        return ExitCode::FAILURE;
    };
    match run(Path::new(workspace), Path::new(reports)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(problems) => {
            for problem in problems {
                eprintln!("error: {problem}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(workspace: &Path, reports: &Path) -> Result<(), Vec<String>> {
    let run = std::env::var(policy::RUN_ENV)
        .map_err(|_| vec![format!("`{}` is not set", policy::RUN_ENV)])?;
    let policy = policy::load_policy(&workspace.join(policy::POLICY_FILE)).map_err(|e| vec![e])?;
    let (targets, dependencies) = workspace_targets(workspace).map_err(|e| vec![e])?;
    let mut loaded = BTreeMap::new();
    for target in &targets {
        let path = reports.join(policy::report_file_name(target));
        if let Ok(content) = std::fs::read_to_string(&path) {
            let report: policy::Report = serde_json::from_str(&content)
                .map_err(|error| vec![format!("invalid report {}: {error}", path.display())])?;
            loaded.insert(target.clone(), report);
        }
    }
    policy::check_reports(&policy, &run, &targets, &loaded, &dependencies)
}

/// The library and binary targets of the workspace's members, as `CRATE.KIND`, and the
/// crates of the whole dependency graph.
fn workspace_targets(workspace: &Path) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--all-features"])
        .current_dir(workspace)
        .output()
        .map_err(|error| format!("unable to run `cargo metadata`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("invalid `cargo metadata` output: {error}"))?;
    let members = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str())
        .collect::<BTreeSet<_>>();
    let mut targets = BTreeSet::new();
    let mut dependencies =
        BTreeSet::from(["std".to_owned(), "core".to_owned(), "alloc".to_owned()]);
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let member = package["id"]
            .as_str()
            .is_some_and(|id| members.contains(id));
        for target in package["targets"].as_array().into_iter().flatten() {
            let kinds = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| k.as_str());
            let name = target["name"]
                .as_str()
                .unwrap_or_default()
                .replace('-', "_");
            for kind in kinds {
                let kind = match kind {
                    "bin" => "bin",
                    "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" => "lib",
                    _ => continue,
                };
                if member {
                    targets.insert(format!("{name}.{kind}"));
                } else if kind == "lib" {
                    dependencies.insert(name.clone());
                }
            }
        }
    }
    Ok((targets, dependencies))
}
