//! Command line arguments.

use std::path::PathBuf;

use clap::Args as ClapArgs;
use clap::Parser;
use clap::Subcommand;
use clap::ValueEnum;
use si_crypto_hashes::HashDigest;

use crate::simulation::SimulationCmd;

#[derive(Debug, Parser)]
#[clap(version = rugix_version::RUGIX_GIT_VERSION)]
pub(crate) struct Args {
    #[clap(subcommand)]
    pub(crate) cmd: Cmd,
    #[clap(flatten)]
    pub(crate) logging: si_observability::clap4::LoggingArgs,
}

#[derive(Debug, Parser)]
pub(crate) enum Cmd {
    /// Create a bundle from a bundle directory.
    Bundle(BundleCmd),
    /// Unpack a bundle into a bundle directory.
    Unpack(UnpackCmd),
    /// Hash the header of a bundle.
    Hash(HashCmd),
    /// Extract a payload from a bundle.
    Extract(ExtractCmd),
    /// Compute a static delta update.
    Delta(DeltaCmd),
    /// Inspect an update bundle.
    Inspect(InspectCmd),
    /// App bundle commands.
    #[clap(subcommand)]
    Apps(AppsCmd),
    /// Manipulate and inspect signatures.
    #[clap(subcommand)]
    Signatures(SignaturesCmd),
    /// Simulate an update.
    #[clap(subcommand)]
    Simulator(SimulationCmd),
    /// Print the low-level structure of a bundle.
    #[clap(hide(true))]
    PrintStructure(PrintCmd),
}

#[derive(Debug, Subcommand)]
pub(crate) enum AppsCmd {
    /// Pack an app into a bundle.
    #[clap(subcommand)]
    Pack(AppsPackCmd),
}

#[derive(Debug, Subcommand)]
pub(crate) enum AppsPackCmd {
    /// Pack a Docker Compose app into an app bundle.
    DockerCompose(PackDockerComposeCmd),
    /// Pack a binary app into an app bundle.
    Binary(PackBinaryCmd),
    /// Pack a generic app into an app bundle.
    Generic(PackGenericCmd),
}

#[derive(Debug, Parser)]
pub(crate) struct PackDockerComposeCmd {
    /// App name.
    #[clap(long)]
    pub(crate) app: String,
    /// Target platform for Docker images (e.g., `linux/arm64`, `linux/amd64`).
    /// If not specified, images are saved for the host platform.
    #[clap(long)]
    pub(crate) platform: Option<String>,
    /// Pull newer base images while building local Compose images.
    #[clap(long)]
    pub(crate) pull: bool,
    /// Container builder to use for Compose `build:` services.
    #[clap(long, value_enum, default_value_t = ImageBuilder::Podman)]
    pub(crate) builder: ImageBuilder,
    /// Keep Compose image references as-is instead of rewriting bundled images
    /// to Rugix-owned content tags. Images are still included in the bundle.
    #[clap(long)]
    pub(crate) disable_pinning: bool,
    /// Skip saving Docker images (by default, images referenced in the compose
    /// file are saved and included in the bundle).
    #[clap(long)]
    pub(crate) disable_image_bundling: bool,
    /// Where the device keeps the bundled images.
    ///
    /// Rugix Ctrl versions without the store cannot read images kept in the store.
    /// Use `file` while devices may roll back to such a version.
    #[clap(long, value_enum, default_value_t = ImageLocation::Store)]
    pub(crate) image_location: ImageLocation,
    /// Extra files or directories to include in the archive.
    /// Each entry is added at the same relative path inside the generation directory.
    #[clap(long = "include")]
    pub(crate) includes: Vec<PathBuf>,
    /// Component TOML/JSON files or directories to include in the bundle metadata
    /// (experimental).
    #[clap(long = "components")]
    pub(crate) components: Vec<PathBuf>,
    /// Health check timeout in seconds.  During activation, `docker compose up`
    /// waits up to this many seconds for containers with health checks to become
    /// healthy.  Set to 0 to disable.  Default: 120.
    #[clap(long)]
    pub(crate) health_check_timeout: Option<u64>,
    /// Application configuration files included in the app bundle.
    #[clap(flatten)]
    pub(crate) configuration: PackConfigurationArgs,
    /// Log configuration of the app.
    #[clap(flatten)]
    pub(crate) logs: PackLogsArgs,
    /// Services of the app offered for access from outside the device.
    #[clap(flatten)]
    pub(crate) exports: PackExportsArgs,
    /// Project an application configuration value into the Compose environment.
    ///
    /// Values use `NAME=JSON_POINTER` syntax and may be repeated.
    #[clap(long = "config-env", value_name = "NAME=JSON_POINTER")]
    pub(crate) configuration_environment: Vec<String>,
    /// Path to a JSON file with arbitrary metadata to include in the bundle.
    #[clap(long)]
    pub(crate) metadata_file: Option<PathBuf>,
    /// Path to the Docker Compose file.
    pub(crate) compose_file: PathBuf,
    /// Output bundle file.
    pub(crate) output: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ImageLocation {
    /// Keep images in the device's content-addressed store.
    Store,
    /// Write images as files into the generation directory.
    File,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ImageBuilder {
    /// Build Compose images with Podman and package them from containers-storage.
    Podman,
    /// Build Compose images with Docker and package them from the Docker daemon.
    Docker,
}

#[derive(Debug, Parser)]
pub(crate) struct PackBinaryCmd {
    /// App name.
    #[clap(long)]
    pub(crate) app: String,
    /// Path to the executable binary.
    pub(crate) binary: PathBuf,
    /// Path to the systemd service unit template.
    #[clap(long)]
    pub(crate) service: PathBuf,
    /// Extra files or directories to include in the archive.
    #[clap(long = "include")]
    pub(crate) includes: Vec<PathBuf>,
    /// Component TOML/JSON files or directories to include in the bundle metadata
    /// (experimental).
    #[clap(long = "components")]
    pub(crate) components: Vec<PathBuf>,
    /// Application configuration files included in the app bundle.
    #[clap(flatten)]
    pub(crate) configuration: PackConfigurationArgs,
    /// Log configuration of the app.
    #[clap(flatten)]
    pub(crate) logs: PackLogsArgs,
    /// Services of the app offered for access from outside the device.
    #[clap(flatten)]
    pub(crate) exports: PackExportsArgs,
    /// Path to a JSON file with arbitrary metadata to include in the bundle.
    #[clap(long)]
    pub(crate) metadata_file: Option<PathBuf>,
    /// Output bundle file.
    pub(crate) output: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct PackGenericCmd {
    /// App name.
    #[clap(long)]
    pub(crate) app: String,
    /// Path to the orchestrator script.
    pub(crate) orchestrator: PathBuf,
    /// Extra files or directories to include in the archive.
    #[clap(long = "include")]
    pub(crate) includes: Vec<PathBuf>,
    /// Component TOML/JSON files or directories to include in the bundle metadata
    /// (experimental).
    #[clap(long = "components")]
    pub(crate) components: Vec<PathBuf>,
    /// Application configuration files included in the app bundle.
    #[clap(flatten)]
    pub(crate) configuration: PackConfigurationArgs,
    /// Log configuration of the app.
    #[clap(flatten)]
    pub(crate) logs: PackLogsArgs,
    /// Services of the app offered for access from outside the device.
    #[clap(flatten)]
    pub(crate) exports: PackExportsArgs,
    /// Path to a JSON file with arbitrary metadata to include in the bundle.
    #[clap(long)]
    pub(crate) metadata_file: Option<PathBuf>,
    /// Output bundle file.
    pub(crate) output: PathBuf,
}

/// Exports shared by all app orchestrators.
#[derive(Debug, ClapArgs)]
pub(crate) struct PackExportsArgs {
    /// Declare a service of the app offered for access from outside the device.
    ///
    /// Lists the fields of the export as comma-separated `NAME=VALUE` pairs, for
    /// example `id=web,protocol=http,port=8080,path=/admin/,title=Admin`. May be
    /// repeated. The first export is the app's primary interface.
    #[clap(long = "export", value_name = "FIELDS")]
    pub(crate) exports: Vec<String>,
}

/// Application configuration files shared by all app orchestrators.
#[derive(Debug, ClapArgs)]
pub(crate) struct PackConfigurationArgs {
    /// JSON Schema used to validate application configuration.
    #[clap(long = "config-schema")]
    pub(crate) schema: Option<PathBuf>,
    /// Default JSON configuration used until device-specific configuration is set.
    #[clap(long = "config-default")]
    pub(crate) default: Option<PathBuf>,
}

/// Log configuration shared by all app orchestrators.
#[derive(Debug, ClapArgs)]
pub(crate) struct PackLogsArgs {
    /// Format of the lines that the workload writes. Default: text.
    ///
    /// With `json`, Rugix Ctrl turns lines that are JSON objects into structured log
    /// records.
    #[clap(long = "log-format", value_enum)]
    pub(crate) format: Option<LogFormat>,
}

/// Format of the lines that an app's workload writes.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum LogFormat {
    /// Plain text.
    Text,
    /// JSON objects, one per line.
    Json,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SignaturesCmd {
    /// Add a signature to a bundle.
    Add {
        /// Bundle to add the signature to.
        bundle: PathBuf,
        /// Signature in CMS format.
        signature: PathBuf,
        /// Output bundle.
        out: PathBuf,
    },
    /// Extract bundle metadata for signing.
    Prepare {
        /// Bundle to extract metadata from.
        bundle: PathBuf,
        /// Output path.
        out: PathBuf,
    },
    /// List the signatures in a bundle.
    List {
        /// Bundle to inspect.
        bundle: PathBuf,
    },
    /// Sign a bundle.
    Sign {
        /// Additional intermediate certificates to include.
        #[clap(long = "intermediate-cert")]
        certs: Vec<PathBuf>,
        /// Bundle to sign.
        bundle: PathBuf,
        /// Signer certificate.
        cert: PathBuf,
        /// Signer private key.
        key: PathBuf,
        /// Output path.
        out: PathBuf,
    },
    /// Verify the signatures of a bundle.
    ///
    /// With root certificates, a signature must chain to one of them. With `--config`,
    /// the signatures must satisfy the signature settings of a Rugix Ctrl configuration
    /// file. Either way, the command applies the same check as Rugix Ctrl.
    Verify {
        /// Accept only signatures with these key algorithms, such as `ml-dsa-65`.
        ///
        /// Applies to the signer and every certificate in the chain. By default, all
        /// supported algorithms are accepted.
        #[clap(long = "algorithm", conflicts_with = "config")]
        algorithms: Vec<rugix_pki::KeyAlgorithm>,
        /// Apply the signature settings of a Rugix Ctrl configuration file.
        #[clap(long)]
        config: Option<PathBuf>,
        /// Bundle to verify.
        bundle: PathBuf,
        /// Root certificates.
        #[clap(required_unless_present = "config", conflicts_with = "config")]
        certs: Vec<PathBuf>,
    },
}

#[derive(Debug, Parser)]
pub(crate) struct PrintCmd {
    /// Path to the update bundle.
    pub(crate) bundle: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct BundleCmd {
    /// Source bundle directory.
    pub(crate) src: PathBuf,
    /// Output bundle file.
    pub(crate) dst: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct ExtractCmd {
    /// Expected bundle hash to verify while reading.
    #[clap(long)]
    pub(crate) bundle_hash: Option<HashDigest>,
    /// Path to the update bundle.
    pub(crate) bundle: PathBuf,
    /// Index of the payload to extract.
    pub(crate) payload: usize,
    /// Output file path.
    pub(crate) dst: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct DeltaCmd {
    /// Slots to compute patches for.
    #[clap(long = "slot")]
    pub(crate) slots: Vec<String>,
    /// Path to the old bundle.
    pub(crate) old: PathBuf,
    /// Path to the new bundle.
    pub(crate) new: PathBuf,
    /// Path to the output patch bundle.
    pub(crate) out: PathBuf,
    /// Disable compression of individual patch blocks.
    #[clap(long)]
    pub(crate) disable_compression: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct UnpackCmd {
    /// Path to the bundle.
    pub(crate) src: PathBuf,
    /// Output directory.
    pub(crate) out: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct InspectCmd {
    /// Expected bundle hash to verify while reading.
    #[clap(long)]
    pub(crate) bundle_hash: Option<HashDigest>,
    /// Path to the update bundle.
    pub(crate) bundle: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct HashCmd {
    /// Path to the update bundle.
    pub(crate) bundle: PathBuf,
}
