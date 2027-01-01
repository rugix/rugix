//! Orchestrator implementations.

use std::path::Path;

use rugix_bundle::manifest::AppManifest;

use super::AppsResult;
use super::files::GenerationFiles;
use super::logs::LogQuery;
use super::logs::LogSource;
use crate::schema::apps::AppConfiguration;
pub use crate::schema::apps::AppStatus;
pub use crate::schema::apps::AppStatusMessage;
use crate::schema::apps::ContainerRuntime;

mod binary;
mod docker_compose;
mod generic;

/// Context passed to orchestrator methods.
pub struct AppContext<'cx> {
    /// App name.
    pub app_name: &'cx str,
    /// Path to the app directory.
    pub app_dir: &'cx Path,
    /// Generation number.
    pub generation: u64,
    /// Path to the generation directory.
    pub generation_dir: &'cx Path,
    /// Payload files of the generation, including those kept in the store.
    pub files: &'cx GenerationFiles,
    /// Path to persistent app data (survives across generations).
    pub data_dir: &'cx Path,
    /// Path to the effective JSON application configuration, if one exists.
    pub configuration_path: Option<&'cx Path>,
    /// Parsed effective JSON application configuration, if one exists.
    pub configuration: Option<&'cx AppConfiguration>,
    /// Whether this invocation is recovering from an interrupted transition.
    pub recovery: bool,
    /// The system's configured service manager (e.g., `"systemd"`, `"none"`).
    pub service_manager: &'cx str,
    /// Device-wide runtime for Compose apps.
    pub container_runtime: &'cx ContainerRuntime,
    /// The parsed app manifest (`app.toml`).
    pub manifest: &'cx AppManifest,
}

/// Trait for app lifecycle orchestrators.
pub trait Orchestrator: Send + Sync {
    /// Check that a generation has the files that the orchestrator requires.
    ///
    /// Runs before the generation is marked complete, so that packaging mistakes fail
    /// the installation rather than a later activation.
    fn validate(&self, generation_dir: &Path) -> AppsResult<()>;

    /// Activate a generation: set up resources, start the workload, and register
    /// auto-start behavior.
    fn activate(&self, ctx: &AppContext) -> AppsResult<()>;

    /// Query live status.
    fn status(&self, ctx: &AppContext) -> AppsResult<AppStatus>;

    /// Deactivate a generation: stop the workload, disable auto-start, and tear down
    /// resources.
    fn deactivate(&self, ctx: &AppContext) -> AppsResult<()>;

    /// Start the workload of an already-active generation.
    fn start(&self, ctx: &AppContext) -> AppsResult<()>;

    /// Stop the workload of an already-active generation without tearing down resources.
    fn stop(&self, ctx: &AppContext) -> AppsResult<()>;

    /// Describe where the logs selected by the query are.
    ///
    /// The logs may stem from the workloads of several generations.
    fn log_sources(&self, ctx: &AppContext, query: &LogQuery) -> AppsResult<Vec<LogSource>>;
}

/// Fail unless `generation_dir` contains a regular file at `path`, which must be
/// executable if `executable` is set.
fn require_file(generation_dir: &Path, path: &str, executable: bool) -> AppsResult<()> {
    use reportify::ResultExt;
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(generation_dir.join(path))
        .whatever_with(|_| format!("generation has no `{path}`"))?;
    if !metadata.is_file() {
        reportify::bail!("`{path}` of the generation is not a file");
    }
    if executable && metadata.permissions().mode() & 0o111 == 0 {
        reportify::bail!("`{path}` of the generation is not executable");
    }
    Ok(())
}

/// Look up an orchestrator by name.
pub fn get(name: &str) -> AppsResult<&'static dyn Orchestrator> {
    match name {
        "docker-compose" => Ok(&docker_compose::DockerCompose),
        "binary" => Ok(&binary::Binary),
        "generic" => Ok(&generic::Generic),
        other => {
            reportify::bail!("unsupported orchestrator: {other}");
        }
    }
}
