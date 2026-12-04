//! User hooks that run around Rugix Ctrl operations.
//!
//! Hooks live in `/etc/rugix/hooks/<operation>/<stage>/<rank>-<name>`. [`HooksLoader`]
//! loads the hooks of an operation, and [`Hooks::run_hooks`] runs the hooks of one stage
//! in ascending rank order, breaking ties by name. Each hook receives the operation and
//! the stage as arguments. A hook that cannot be started or exits unsuccessfully fails
//! the stage.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

use reportify::Report;
use reportify::ResultExt;
use reportify::bail;
use tracing::info;
use tracing::warn;
use xscript::Vars;

reportify::new_whatever_type! {
    /// Error loading or running hooks.
    pub HooksError
}

/// Default directory containing the hooks.
const DEFAULT_HOOKS_DIR: &str = "/etc/rugix/hooks";

/// Loader for the hooks of operations.
#[derive(Debug, Clone)]
pub struct HooksLoader {
    /// Directory to load hooks from.
    directory: PathBuf,
}

impl HooksLoader {
    /// Load and return the hooks of the given operation.
    pub fn load_hooks(&self, operation: &'static str) -> Result<Hooks, Report<HooksError>> {
        let mut stages = HashMap::new();
        let read_dir = match std::fs::read_dir(self.directory.join(operation)) {
            Ok(read_dir) => read_dir,
            // If the directory does not exist, then there are simply no hooks.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Hooks { operation, stages });
            }
            Err(error) => {
                return Err(error).whatever_with(|_| {
                    format!("unable to read hooks for operation {operation:?}")
                });
            }
        };
        for entry in read_dir {
            let entry = entry.whatever("unable to read stage")?;
            // Stages and hooks may be symbolic links, for example, to share a hook.
            if !entry.path().is_dir() {
                continue;
            }
            let stage_name = entry.file_name().to_string_lossy().into_owned();
            let read_dir = std::fs::read_dir(entry.path()).whatever_with(|_| {
                format!("unable to read stage hooks for \"{operation}/{stage_name}\"")
            })?;
            let mut stage_hooks = Vec::new();
            for entry in read_dir {
                let entry = entry.whatever("unable to read hook")?;
                if !entry.path().is_file() {
                    continue;
                }
                let filename = entry.file_name();
                let filename = filename.to_string_lossy();
                let Some((rank, name)) = filename.split_once('-') else {
                    warn!("invalid hook filename {filename:?}, missing `-`");
                    continue;
                };
                let Ok(rank) = rank.parse() else {
                    warn!("invalid hook filename {filename:?}, invalid rank");
                    continue;
                };
                stage_hooks.push(Hook {
                    name: name.to_owned(),
                    rank,
                    path: entry.path(),
                });
            }
            stage_hooks.sort_by(|a, b| (a.rank, &a.name).cmp(&(b.rank, &b.name)));
            stages.insert(stage_name, stage_hooks);
        }
        Ok(Hooks { operation, stages })
    }
}

impl Default for HooksLoader {
    fn default() -> Self {
        Self {
            directory: PathBuf::from(DEFAULT_HOOKS_DIR),
        }
    }
}

/// Hooks of an operation, grouped by stage.
pub struct Hooks {
    /// Name of the operation.
    operation: &'static str,
    /// Hooks by stage, in the order in which they run.
    stages: HashMap<String, Vec<Hook>>,
}

impl Hooks {
    /// Run the hooks of the given stage with the given environment variables.
    pub fn run_hooks(
        &self,
        stage: &str,
        vars: Vars,
        opts: &RunOptions,
    ) -> Result<(), Report<HooksError>> {
        let operation = self.operation;
        if !opts.silent {
            info!("running hooks for \"{operation}/{stage}\"");
        }
        for hook in self.stages.get(stage).map(Vec::as_slice).unwrap_or(&[]) {
            let name = &hook.name;
            if !opts.silent {
                info!("running hook {name}");
            }
            let mut cmd = Command::new(&hook.path);
            cmd.arg(operation).arg(stage);
            for (var, value) in vars.values() {
                if let Some(value) = value {
                    cmd.env(var, value);
                }
            }
            if opts.silent {
                cmd.stderr(Stdio::null());
                cmd.stdout(Stdio::null());
            } else {
                // Standard output carries Rugix Ctrl's own output, such as JSON events.
                cmd.stdout(std::io::stderr());
            }
            let status = cmd.status().whatever_with(|_| {
                format!("unable to start hook \"{operation}/{stage}/{name}\"")
            })?;
            if !status.success() {
                bail!("hook \"{operation}/{stage}/{name}\" failed with {status}");
            }
        }
        Ok(())
    }
}

/// Options for running hooks.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Suppress logging and the output of hooks.
    pub silent: bool,
}

/// Hook.
#[derive(Debug, Clone)]
struct Hook {
    /// Name of the hook.
    name: String,
    /// Rank of the hook.
    rank: u64,
    /// Path of the hook.
    path: PathBuf,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::HooksLoader;
    use super::RunOptions;

    fn write_hook(path: &Path, script: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Verifies that hooks run by rank, then by name, and receive the operation and
    /// stage.
    #[test]
    fn hooks_run_in_rank_and_name_order() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("log");
        let stage = directory.path().join("hooks/update/pre");
        for name in ["20-b", "10-z", "20-a", "invalid"] {
            let script = format!("#!/bin/sh\necho \"{name} $1 $2\" >> {}\n", log.display());
            write_hook(&stage.join(name), &script);
        }
        let loader = HooksLoader {
            directory: directory.path().join("hooks"),
        };
        let hooks = loader.load_hooks("update").unwrap();
        hooks
            .run_hooks("pre", Default::default(), &RunOptions::default())
            .unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "10-z update pre\n20-a update pre\n20-b update pre\n"
        );
    }

    /// Verifies that a hook shared through a symbolic link runs in every stage.
    #[test]
    fn symlinked_hooks_run() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("log");
        let shared = directory.path().join("shared");
        write_hook(
            &shared,
            &format!("#!/bin/sh\necho \"$2\" >> {}\n", log.display()),
        );
        let hooks_dir = directory.path().join("hooks");
        fs::create_dir_all(hooks_dir.join("update/pre")).unwrap();
        std::os::unix::fs::symlink(&shared, hooks_dir.join("update/pre/10-shared")).unwrap();
        std::os::unix::fs::symlink(hooks_dir.join("update/pre"), hooks_dir.join("update/post"))
            .unwrap();
        let hooks = HooksLoader {
            directory: hooks_dir,
        }
        .load_hooks("update")
        .unwrap();
        for stage in ["pre", "post"] {
            hooks
                .run_hooks(stage, Default::default(), &RunOptions::default())
                .unwrap();
        }
        assert_eq!(fs::read_to_string(&log).unwrap(), "pre\npost\n");
    }

    /// Verifies that hooks that cannot start or exit unsuccessfully fail the stage.
    #[test]
    fn failing_and_unstartable_hooks_fail_the_stage() {
        let directory = tempfile::tempdir().unwrap();
        let hooks_dir = directory.path().join("hooks");
        write_hook(
            &hooks_dir.join("update/failing/10-fail"),
            "#!/bin/sh\nexit 1\n",
        );
        let unstartable = hooks_dir.join("update/unstartable/10-plain");
        write_hook(&unstartable, "#!/bin/sh\n");
        fs::set_permissions(&unstartable, fs::Permissions::from_mode(0o644)).unwrap();
        let loader = HooksLoader {
            directory: hooks_dir,
        };
        let hooks = loader.load_hooks("update").unwrap();
        let opts = RunOptions { silent: true };
        assert!(
            hooks
                .run_hooks("failing", Default::default(), &opts)
                .is_err()
        );
        assert!(
            hooks
                .run_hooks("unstartable", Default::default(), &opts)
                .is_err()
        );
        assert!(
            hooks
                .run_hooks("missing", Default::default(), &opts)
                .is_ok()
        );
    }
}
