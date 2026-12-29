//! Command line arguments.

use std::num::NonZeroU64;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::Parser;
use clap::ValueEnum;
use rugix_bundle::manifest::ChunkerAlgorithm;
use si_crypto_hashes::HashAlgorithm;
use si_crypto_hashes::HashDigest;

use crate::http_source::DEFAULT_RETRY_TIMEOUT;
use crate::http_source::parse_max_range_size;

#[derive(Debug, Clone, ValueEnum)]
pub enum Boolean {
    True,
    False,
}

#[derive(Debug, Parser)]
#[clap(author, version = rugix_version::RUGIX_GIT_VERSION, about)]
pub struct Args {
    /// The command.
    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Parser)]
pub enum Command {
    /// Print a shell completion script to standard output.
    ///
    /// Bash, Fish and Zsh are supported. Other generators are best effort.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Run or inspect the privileged operation daemon.
    Daemon {
        /// Optional daemon inspection command.
        #[clap(subcommand)]
        command: Option<DaemonCommand>,
    },
    /// Manage the persistent state of the system.
    #[clap(subcommand)]
    State(StateCommand),
    /// Install and inspect over-the-air updates.
    #[clap(subcommand)]
    Update(UpdateCommand),
    /// Inspect update bundles.
    #[clap(subcommand)]
    Bundle(BundleCommand),
    /// Manage the system.
    #[clap(subcommand)]
    System(SystemCommand),
    /// Inspect compatibility components and constraints (experimental).
    #[clap(subcommand)]
    Components(ComponentsCommand),
    /// Manage the update slots of the system.
    #[clap(subcommand)]
    Slots(SlotsCommand),
    /// Control the boot flow of the system.
    #[clap(subcommand)]
    Boot(BootCommand),
    /// Utility commands useful for scripting.
    #[clap(subcommand)]
    Utils(UtilsCommand),
    /// Manage applications.
    #[clap(subcommand)]
    Apps(AppsCommand),
    /// Inspect and maintain the content-addressed store.
    #[clap(subcommand)]
    Store(StoreCommand),
    /// Manage the data partition.
    #[clap(subcommand)]
    Data(DataCommand),
    /// Unstable experimental commands.
    #[clap(subcommand)]
    Unstable(UnstableCommand),
}

#[derive(Debug, Parser)]
pub enum StoreCommand {
    /// Summarize the contents of the store.
    Info,
    /// List refs and the objects they name.
    List {
        /// Only list refs at or below this prefix (e.g., `apps/my-app`).
        prefix: Option<String>,
    },
    /// Check that all referenced objects and their chunks are intact.
    ///
    /// Exits with status 1 if a problem is found.
    Verify,
    /// Delete objects and chunks that no ref reaches.
    Gc,
}

#[derive(Debug, Parser)]
pub enum DaemonCommand {
    /// Query the running daemon's effective policy.
    Info {
        /// Format the output as JSON.
        #[clap(long)]
        json: bool,
    },
}

#[derive(Debug, Parser)]
pub enum DataCommand {
    /// Cryptographically wipe the data partition.
    ///
    /// Renders existing contents unrecoverable (LUKS drivers destroy the
    /// master key; the plaintext driver discards and reformats) and reboots.
    /// **Destructive:** all state profiles, app data, and metadata are lost.
    Wipe {
        /// Skip the interactive confirmation. Required when not on a TTY.
        #[clap(long)]
        yes: bool,
        /// Do not reboot after writing the wipe marker.
        #[clap(long)]
        no_reboot: bool,
    },
}

#[derive(Debug, Parser)]
pub enum StateCommand {
    /// Perform a factory reset of the system.
    Reset {
        /// Backup the old state by creating a new state profile.
        #[clap(long)]
        backup: bool,
        /// Name of the backup state profile.
        #[clap(long)]
        backup_name: Option<String>,
    },
    /// Configure the root filesystem overlay.
    #[clap(subcommand)]
    Overlay(OverlayCommand),
}

#[derive(Debug, Parser)]
pub enum SlotsCommand {
    /// Verify the integrity of a slot.
    Verify { slot: String },
    /// Query the state of a slot.
    Inspect { slot: String },
    /// Add an index to a slot.
    CreateIndex {
        slot: String,
        chunker: ChunkerAlgorithm,
        hash_algorithm: HashAlgorithm,
    },
}

#[derive(Debug, Parser)]
pub enum OverlayCommand {
    /// Set the persistency of the overlay.
    ForcePersist { persist: Boolean },
}

#[derive(Debug, Parser)]
pub enum UpdateCommand {
    /// Install an update.
    Install {
        /// Path to the update bundle to install.
        bundle: String,
        /// Skip bundle verification (insecure, do not use in production).
        ///
        /// By default, either signatures satisfying the configured signature settings
        /// are required or a bundle hash has to be specified with `--bundle-hash`. This
        /// flag allows the installation of update bundles without either of those.
        #[clap(long)]
        insecure_skip_bundle_verification: bool,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
        /// Install a version below the minimum (insecure, do not use in production).
        ///
        /// Skips only the comparison with the configured minimum version. The product
        /// check still applies.
        #[clap(long)]
        insecure_allow_downgrade: bool,
        /// Root certificate to use for signature verification.
        ///
        /// This replaces the configured root certificates and keeps the configured
        /// CRLs. It cannot be used when signature policies are configured.
        #[clap(long)]
        root_cert: Option<PathBuf>,
        /// Expected bundle hash.
        #[clap(long)]
        bundle_hash: Option<HashDigest>,
        /// Key envelope that may wrap the content key of an encrypted bundle.
        ///
        /// May be repeated. Envelopes embedded in the bundle are used as well.
        #[clap(long = "key-envelope", value_name = "FILE")]
        key_envelopes: Vec<PathBuf>,
        /// Control how to reboot the system.
        #[clap(long)]
        reboot: Option<UpdateRebootType>,
        /// Do not delete the overlay of the target slot (if any).
        ///
        /// Only effective when using Rugix's state management mechanism.
        #[clap(long)]
        keep_overlay: bool,
        /// Boot group to install the update to.
        #[clap(long)]
        boot_group: Option<String>,
        #[clap(flatten)]
        http: HttpOptions,
    },
}

#[derive(Debug, Clone, ValueEnum)]
pub enum UpdateRebootType {
    /// Durably select the new system and reboot after synchronizing all payload data.
    Yes,
    /// Leave boot selection unchanged after synchronizing all payload data.
    No,
    /// Durably select the new system without rebooting.
    ///
    /// This will tell the bootloader integration to boot into the new system next without
    /// actually triggering a reboot.
    Set,
    /// Durably record the selected new system without changing boot selection yet.
    ///
    /// Rugix will itself remember that an update has been installed. On the next boot,
    /// it will select the recorded group, remove the marker, and reboot into the new
    /// system. The marker remains in place if boot selection fails, so initialization
    /// can retry. This allows the system
    /// to be shutoff after installing the update. On the next boot, Rugix will then try
    /// to boot into the new version.
    Deferred,
}

#[derive(Debug, Parser)]
pub enum BundleCommand {
    /// Inspect bundle metadata without installing or verifying signatures.
    ///
    /// Encrypted bundles are decrypted with the configured decryption keys, but only if
    /// their signatures satisfy the configured signature settings. Bundle hashes do not
    /// authenticate bundles for inspection.
    Inspect {
        /// Bundle path, HTTP(S) URL, or - to read from standard input.
        bundle: String,
        /// Output compact JSON instead of pretty-printed JSON.
        #[clap(long)]
        json: bool,
        /// Key envelope that may wrap the content key of an encrypted bundle.
        ///
        /// May be repeated. Envelopes embedded in the bundle are used as well.
        #[clap(long = "key-envelope", value_name = "FILE")]
        key_envelopes: Vec<PathBuf>,
        #[clap(flatten)]
        http: HttpOptions,
    },
}

/// HTTP source controls shared by bundle inspection and installation.
#[derive(Debug, clap::Args)]
pub struct HttpOptions {
    /// Disable HTTP range queries and read the bundle as a stream.
    #[clap(long)]
    pub disable_range_queries: bool,
    /// Maximum idle wait for incoming HTTP data, in seconds.
    ///
    /// Connection and request deadlines remain 60 seconds.
    #[clap(long, default_value = "60")]
    pub http_stall_timeout: NonZeroU64,
    /// Maximum bytes per HTTP range request, for example 256KiB or 1MiB.
    #[clap(long, default_value = "1MiB", value_parser = parse_max_range_size)]
    pub http_max_range_size: NonZeroUsize,
    /// Maximum concurrent HTTP range requests.
    #[clap(long, default_value = "4")]
    pub http_concurrency: NonZeroUsize,
    /// Seconds for which transient HTTP errors are retried, counted from the first
    /// failure since the download last made progress.
    #[clap(long, default_value_t = DEFAULT_RETRY_TIMEOUT.as_secs())]
    pub http_retry_timeout: u64,
    /// Maximum consecutive retry attempts for transient HTTP errors, without a limit
    /// by default.
    #[clap(long)]
    pub http_max_retries: Option<u32>,
    /// Initial HTTP retry backoff, in seconds. Retries wait at least 0.1 seconds.
    #[clap(long, default_value_t = 1)]
    pub http_retry_initial_backoff: u64,
    /// Maximum HTTP retry backoff, in seconds.
    #[clap(long, default_value_t = 30)]
    pub http_retry_max_backoff: u64,
}

#[derive(Debug, Parser)]
pub enum SystemCommand {
    /// Print information about the system.
    Info {
        /// Output compact JSON instead of pretty-printed JSON.
        #[clap(long)]
        json: bool,
    },
    /// Make the active system the default.
    Commit,
    /// Reboot the system.
    Reboot {
        /// Reboot into the spare system.
        #[clap(long)]
        spare: bool,
    },
}

#[derive(Debug, Parser)]
pub enum ComponentsCommand {
    /// List installed compatibility components.
    List,
    /// Show installed compatibility components with a specific component ID.
    Info {
        /// Component ID.
        component: String,
    },
    /// Check installed compatibility components for internal consistency.
    Check,
}

#[derive(Debug, Parser)]
pub enum UnstableCommand {
    /// Set deferred spare reboot flag.
    SetDeferredSpareReboot {
        value: Boolean,
    },
    PrintSystemInfo,
}

#[derive(Debug, Parser)]
pub enum BootCommand {
    /// Mark a boot group as good.
    MarkGood { group: Option<String> },
    /// Mark a boot group as bad.
    MarkBad { group: String },
}

#[derive(Debug, Parser)]
pub enum UtilsCommand {
    /// Determine the block device behind a path.
    FindBlockDevice { path: PathBuf },
    /// Check whether a path is a mount point.
    IsMountPoint { path: PathBuf },
    /// Resolve a partition relative to the main disk or some other block device.
    ResolvePartition {
        #[clap(long)]
        disk: Option<PathBuf>,
        partition: u32,
    },
}

#[derive(Debug, Parser)]
pub enum AppsCommand {
    /// Install an app from a bundle.
    Install {
        /// Path of the app bundle, `-` to read from stdin, or an HTTP(S) URL.
        bundle: String,
        /// JSON configuration file to apply to the installed app.
        ///
        /// The document is validated against the schema declared by the new app
        /// generation, which makes it possible to install a generation whose schema no
        /// longer accepts the configuration currently stored on the device.
        #[clap(long = "config")]
        config: Option<PathBuf>,
        /// JSON document describing where the bundle came from.
        ///
        /// Rugix Ctrl records it with the new generation and reports it with `apps
        /// info` and `apps generations`, so that the tool that installed a
        /// generation can recognize it later.
        #[clap(long, value_parser = parse_app_origin)]
        origin: Option<crate::schema::apps::AppOrigin>,
        /// Install the new generation without activating it.
        ///
        /// Activate the generation later with `apps activate`, which also accepts
        /// `--config`. Garbage collection keeps the generation until it or a newer
        /// generation is activated.
        #[clap(long, conflicts_with = "config")]
        no_activate: bool,
        /// Skip bundle verification (insecure, do not use in production).
        ///
        /// By default, either signatures satisfying the configured signature settings
        /// are required or a bundle hash has to be specified with `--bundle-hash`. This
        /// flag allows the installation of app bundles without either of those.
        #[clap(long)]
        insecure_skip_bundle_verification: bool,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
        /// Install a version below the minimum (insecure, do not use in production).
        ///
        /// Skips only the comparison with the configured minimum version. The product
        /// check still applies.
        #[clap(long)]
        insecure_allow_downgrade: bool,
        /// Root certificate to use for signature verification.
        ///
        /// This replaces the configured root certificates and keeps the configured
        /// CRLs. It cannot be used when signature policies are configured.
        #[clap(long)]
        root_cert: Option<PathBuf>,
        /// Expected bundle hash.
        #[clap(long)]
        bundle_hash: Option<HashDigest>,
        /// Key envelope that may wrap the content key of an encrypted bundle.
        ///
        /// May be repeated. Envelopes embedded in the bundle are used as well.
        #[clap(long = "key-envelope", value_name = "FILE")]
        key_envelopes: Vec<PathBuf>,
        #[clap(flatten)]
        http: HttpOptions,
    },
    /// List all installed apps.
    List,
    /// Show app info and status.
    Info {
        /// App name.
        app: String,
    },
    /// Inspect or update application configuration.
    #[clap(subcommand)]
    Config(AppsConfigurationCommand),
    /// Activate a generation. If no generation is specified, activates the
    /// most recently activated generation (useful for re-activating after deactivation).
    Activate {
        /// App name.
        app: String,
        /// Generation number (defaults to the most recently activated generation).
        generation: Option<u64>,
        /// JSON configuration file to activate the generation with.
        ///
        /// The document is validated against the schema declared by that generation.
        /// Without this option, the app's current configuration is carried forward.
        #[clap(long = "config")]
        config: Option<PathBuf>,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
        /// Activate a generation below the app's minimum version (insecure, do not use in
        /// production).
        ///
        /// Skips only the comparison with the configured minimum version. The product
        /// check still applies.
        #[clap(long)]
        insecure_allow_downgrade: bool,
    },
    /// Deactivate the current generation of an app.
    Deactivate {
        /// App name.
        app: String,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
    },
    /// Start the workload of an active app.
    Start {
        /// App name.
        app: String,
    },
    /// Stop the workload of an active app without deactivating it.
    Stop {
        /// App name.
        app: String,
    },
    /// Rollback an app to the previous generation.
    Rollback {
        /// App name.
        app: String,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
        /// Activate a generation below the app's minimum version (insecure, do not use in
        /// production).
        ///
        /// Skips only the comparison with the configured minimum version. The product
        /// check still applies.
        #[clap(long)]
        insecure_allow_downgrade: bool,
    },
    /// Remove an app entirely.
    Remove {
        /// App name.
        app: String,
        /// Skip component compatibility checks.
        #[clap(long)]
        skip_compatibility_check: bool,
    },
    /// List generations for an app.
    Generations {
        /// App name.
        app: String,
    },
    /// Print the most recent log records of an app's workload.
    Logs {
        /// App name.
        app: String,
        /// Maximum number of records to print.
        #[clap(long, default_value = "200")]
        lines: NonZeroUsize,
        /// Only print records logged at or after this time (RFC 3339), and records
        /// without time.
        #[clap(long)]
        since: Option<sidex::types::Timestamp>,
        /// Only print records logged at or before this time (RFC 3339), and records
        /// without time.
        #[clap(long)]
        until: Option<sidex::types::Timestamp>,
        /// Print the records as JSON objects, one per line.
        #[clap(long)]
        json: bool,
    },
    /// List the payload files of a generation and where they are kept.
    Files {
        /// App name.
        app: String,
        /// Generation number (defaults to the currently active generation).
        #[clap(long)]
        generation: Option<u64>,
    },
    /// Write a file of a generation to stdout, whether it is kept in the
    /// generation directory or in the store.
    Cat {
        /// App name.
        app: String,
        /// Path of the file relative to the generation directory.
        path: String,
        /// Generation number (defaults to the currently active generation).
        #[clap(long)]
        generation: Option<u64>,
    },
    /// Garbage collect old generations. If no app is specified, runs for all apps.
    Gc {
        /// App name (if omitted, runs for all apps).
        app: Option<String>,
        /// Number of previously activated generations to keep (in addition to the
        /// currently active generation, which is always kept).
        ///
        /// Generations installed with `--no-activate` that wait for their activation
        /// are kept as well.
        #[clap(long, default_value_t = 1)]
        keep: usize,
    },
    /// Recover any interrupted app transitions.
    Recover,
    /// Create block indices for app-file payloads in a generation.
    ///
    /// If no path is specified, creates indices for all payload files
    /// recorded in the generation's payloads.json.
    CreateIndex {
        /// App name.
        app: String,
        /// Chunker algorithm.
        chunker: ChunkerAlgorithm,
        /// Hash algorithm.
        hash_algorithm: HashAlgorithm,
        /// Relative payload path within the generation directory.
        /// If omitted, creates indices for all known payload files.
        #[clap(long)]
        path: Option<String>,
        /// Generation number (defaults to the currently active generation).
        #[clap(long)]
        generation: Option<u64>,
    },
    /// Service manager integration.
    #[clap(subcommand)]
    ServiceManager(AppsServiceManagerCommand),
}

#[derive(Debug, Parser)]
pub enum AppsConfigurationCommand {
    /// Print the effective JSON configuration.
    Get {
        /// App name.
        app: String,
    },
    /// Print the JSON Schema declared by the active or latest app generation.
    Schema {
        /// App name.
        app: String,
    },
    /// Validate, store, and apply a JSON configuration document.
    Set {
        /// App name.
        app: String,
        /// JSON file path, or `-` to read from stdin.
        #[clap(default_value = "-")]
        source: String,
    },
}

#[derive(Debug, Parser)]
pub enum AppsServiceManagerCommand {
    /// Systemd integration.
    #[clap(subcommand)]
    Systemd(AppsSystemdCommand),
}

#[derive(Debug, Parser)]
pub enum AppsSystemdCommand {
    /// Restore app units into the systemd runtime directory.
    RestoreUnits,
}

/// Parse the JSON document of `apps install --origin`.
fn parse_app_origin(value: &str) -> Result<crate::schema::apps::AppOrigin, serde_json::Error> {
    serde_json::from_str(value)
}
