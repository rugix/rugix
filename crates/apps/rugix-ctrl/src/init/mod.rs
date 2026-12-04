//! Early-boot filesystem, state, and boot-flow initialization for Rugix Ctrl.
//!
//! [`main`] prepares the system when `rugix-ctrl` runs as PID 1 and hands
//! control to the system's underlying init process.

use std::ffi::CString;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use nix::mount::MntFlags;
use reportify::ErrorExt;
use reportify::ResultExt;
use reportify::bail;
use reportify::ensure;
use rugix_disk::blkdev::BlockDevice;
use rugix_fs::mount::is_mount_point;
use rugix_fs::path::ValidatedRelativePath;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;
use xscript::Run;
use xscript::Vars;
use xscript::run;
use xscript::vars;

use crate::config::state::OverlayConfig;
use crate::config::state::OverlayFallbackConfig;
use crate::config::state::PersistConfig;
use crate::config::state::PersistDirectoryConfig;
use crate::config::state::PersistFileConfig;
use crate::config::state::StateConfig;
use crate::config::system::SystemConfig;
use crate::error::SystemError;
use crate::error::SystemResult;
use crate::hooks::HooksLoader;
use crate::hooks::RunOptions;
use crate::state::load_state_config;
use crate::system::System;
use crate::system::boot_flows::BootFlowCapabilities;
use crate::system::config::load_system_config;
use crate::system::data_partition::DriverContext;
use crate::system::data_partition::resolve_driver;
use crate::system::flags::DEFERRED_SPARE_REBOOT_FLAG;
use crate::system::flags::clear_flag;
use crate::system::flags::is_flag_set;
use crate::system::flags::read_deferred_reboot_target;
use crate::system::partitions::resolve_data_partition;
use crate::system::paths::MOUNT_POINT_CONFIG;
use crate::system::paths::MOUNT_POINT_DATA;
use crate::system::paths::MOUNT_POINT_SYSTEM;
use crate::system::process::is_init_process;
use crate::system::root::SystemRoot;
use crate::system::root::find_system_device;

mod bootstrap;
mod error_shell;
mod kernel_cmdline;

pub fn main() -> SystemResult<()> {
    ensure!(is_init_process(), "process must be the init process");
    let result = init();
    match &result {
        Ok(_) => {
            error!("initialization procedure terminated unexpectedly");
            error_shell::prompt_on_init_error();
        }
        Err(error) => {
            error!(error = ?error, "error during initialization");
            error_shell::prompt_on_init_error();
        }
    }
    info!("waiting for 30 seconds...");
    thread::sleep(Duration::from_secs(30));
    Ok(())
}

const STATE_PROFILES_DIR: &str = "/run/rugix/mounts/data/state/";

const DEFAULT_STATE_DIR: &str = "/run/rugix/mounts/data/state/default";

fn init() -> SystemResult<()> {
    let path = default_search_path(std::env::var("PATH").ok().as_deref());
    // SAFETY: No other thread exists yet. The logging setup below starts the first one.
    unsafe { std::env::set_var("PATH", &path) };
    let quiet_result = kernel_cmdline::init_quiet();
    let quiet_enabled = quiet_result.as_ref().copied().unwrap_or(false);
    let mut logging =
        si_observability::Initializer::new("RUGIX").stderr_writer(rugix_cli::StderrWriter::new);
    if quiet_enabled {
        logging = logging.stderr_level(tracing::level_filters::LevelFilter::ERROR);
    }
    let _logging = logging.init();
    rugix_cli::CliBuilder::new().init();
    if let Err(error) = quiet_result {
        warn!(error = ?error, "failed to read Rugix init options from kernel cmdline");
    }
    if !quiet_enabled {
        println!(include_str!("../../assets/BANNER.txt"));
    }

    let hook_options = RunOptions {
        silent: quiet_enabled,
    };

    info!("PATH='{}'", path);

    // Mount essential filesystems.
    mount_essential_filesystems()?;

    let boot_hooks = HooksLoader::default()
        .load_hooks("boot")
        .whatever("unable to load `boot` hooks")?;

    if let Err(error) = boot_hooks.run_hooks("pre-init", Default::default(), &hook_options) {
        error!(error = ?error, "error running `boot/pre-init` hooks");
    }

    let system_config = load_system_config()?;
    let Some(system_device) = find_system_device() else {
        bail!("unable to determine system device")
    };
    let Some(root) = SystemRoot::from_system_device(&system_device) else {
        bail!("unable to determine system root");
    };

    let Some(config_partition) = (match system_config.config_partition.as_ref() {
        Some(partition) => {
            if let Some(partition) = partition.partition {
                root.resolve_partition(partition)
            } else if let Some(device) = partition.device.as_deref() {
                Some(BlockDevice::new(device).whatever("unable to find config partition device")?)
            } else {
                None
            }
        }
        None => root.resolve_partition(1),
    }) else {
        bail!("bootstrapping requires a config partition");
    };

    log_ignored_error(
        fs::create_dir_all(MOUNT_POINT_CONFIG),
        "unable to create config mount point",
    );
    run!([
        "/usr/bin/env",
        "mount",
        "-o",
        "ro",
        config_partition.path(),
        MOUNT_POINT_CONFIG
    ])
    .whatever("unable to mount config partition")?;

    let dotted_marker = Path::new(MOUNT_POINT_CONFIG).join(".rugix/bootstrap");
    let plain_marker = Path::new(MOUNT_POINT_CONFIG).join("rugix/bootstrap");
    let bootstrap_marker = if dotted_marker.exists() {
        Some(dotted_marker)
    } else if plain_marker.exists() {
        Some(plain_marker)
    } else {
        None
    };
    let wipe_data_marker = Path::new(MOUNT_POINT_CONFIG).join(".rugix/wipe-data");
    let wipe_pending = wipe_data_marker.exists();

    let bootstrap_pending = bootstrap_marker.is_some() || bootstrap::journal_path().exists();
    if bootstrap_pending || wipe_pending {
        run!([
            "/usr/bin/env",
            "mount",
            "-o",
            "remount,rw",
            MOUNT_POINT_CONFIG
        ])
        .whatever("unable to mount config partition as read-write")?;

        if bootstrap_pending {
            bootstrap::run_bootstrap(&root, &system_config, &hook_options)?;
            if let Some(marker) = bootstrap_marker {
                clear_flag(&marker).whatever("unable to remove bootstrap marker")?;
            }
            info!("Done bootstrapping");
        }

        if wipe_pending {
            info!("processing deferred data wipe");
            run_deferred_data_wipe(&root, &system_config)?;
            std::fs::remove_file(&wipe_data_marker)
                .whatever("unable to clear `wipe-data` marker")?;
        }

        run!([
            "/usr/bin/env",
            "mount",
            "-o",
            "remount,ro",
            MOUNT_POINT_CONFIG
        ])
        .whatever("unable to mount config partition as readonly")?;
    }

    let system = System::initialize()?;

    let default_boot_entry = log_ignored_error(
        system.boot_flow().get_default(&system),
        "unable to determine default boot entry",
    );
    let requires_commit = default_boot_entry != system.active_boot_entry();
    let current_system_is_committed =
        default_boot_entry.is_some() && default_boot_entry == system.active_boot_entry();

    if let Err(error) = setup_state_and_exec_init(
        &root,
        &system_device,
        &system_config,
        &system,
        requires_commit,
        &hook_options,
    ) {
        maybe_exec_underlying_init(&system, current_system_is_committed, &error);
        return Err(error);
    }

    Ok(())
}

fn setup_state_and_exec_init(
    root: &SystemRoot,
    system_device: &BlockDevice,
    system_config: &SystemConfig,
    system: &System,
    requires_commit: bool,
    hook_options: &RunOptions,
) -> SystemResult<()> {
    log_ignored_error(
        fs::create_dir_all(MOUNT_POINT_DATA),
        "unable to create data mount point",
    );
    let data_partition_config = system_config.data_partition.clone().unwrap_or_default();
    let data_partition = resolve_data_partition(Some(root), &data_partition_config);
    let Some(data_partition) = data_partition else {
        bail!("Rugix pre-init requires a data partition");
    };
    let data_driver = resolve_driver(&data_partition_config);
    let driver_ctx = DriverContext::new(
        data_partition.path().to_path_buf(),
        Path::new(MOUNT_POINT_DATA).to_path_buf(),
    );
    let fail_on_mount_error = data_partition_config.fail_on_mount_error.unwrap_or(false);
    let mount_error =
        match data_mount_error_policy(data_driver.mount(&driver_ctx), fail_on_mount_error) {
            Ok(error) => error,
            Err(error) => {
                write_data_mount_diagnostic(system, &format!("{error:?}"));
                return Err(error).whatever(
                    "mounting the data partition failed and fail-on-mount-error is configured",
                );
            }
        };
    if let Some(error) = mount_error {
        warn!(
            error = ?error,
            policy = "ephemeral-fallback",
            "DATA PARTITION MOUNT FAILED; PERSISTENT STATE IS UNAVAILABLE"
        );
        write_data_mount_diagnostic(system, &format!("{error:?}"));
        log_ignored_error(
            fs::create_dir_all(Path::new(MOUNT_POINT_DATA).join(".rugix")),
            "unable to create data error log directory",
        );
        log_ignored_error(
            fs::write(
                Path::new(MOUNT_POINT_DATA).join(".rugix/data-mount-error.log"),
                format!("{error:?}"),
            ),
            "unable to write data mount error log",
        );
    } else {
        clear_data_mount_diagnostic(system);
    }

    let state_config = load_state_config()?;

    if !matches!(state_config.overlay, Some(OverlayConfig::Disabled)) {
        // 4️⃣ Setup remaining mount points in `/run/rugix/mounts`.
        log_ignored_error(
            fs::create_dir_all(MOUNT_POINT_SYSTEM),
            "unable to create system mount point",
        );
        run!([
            "/usr/bin/env",
            "mount",
            "-o",
            "ro",
            system_device.path(),
            MOUNT_POINT_SYSTEM
        ])
        .whatever("unable to mount system partition")?;
    }

    if let Err(error) = check_deferred_spare_reboot(system) {
        warn!(error = ?error, "error executing deferred reboot");
    }

    // 6️⃣ Setup state in `/run/rugix/state`.
    let state_profile = Path::new(DEFAULT_STATE_DIR);
    let reset_flag = state_profile.join(".rugix/reset-state");
    if reset_flag.exists() {
        let backup_name = log_ignored_error(
            std::fs::read(&reset_flag),
            "unable to read reset-state flag",
        )
        .and_then(|d| log_ignored_error(String::from_utf8(d), "reset-state flag is not UTF-8"))
        .unwrap_or_default();
        let reset_hooks = HooksLoader::default()
            .load_hooks("state-reset")
            .whatever("unable to load `state-reset` hooks")?;

        reset_hooks
            .run_hooks("pre-reset", Vars::new(), hook_options)
            .whatever("unable to run `pre-reset` hooks")?;
        // The existence of the file indicates that the state shall be reset.
        if backup_name.trim().is_empty() {
            log_ignored_error(
                fs::remove_dir_all(state_profile),
                "unable to remove state profile",
            );
        } else {
            let backup_name = validated_profile_name(&backup_name)?;
            let backup_profile = Path::new(STATE_PROFILES_DIR).join(backup_name);
            log_ignored_error(
                fs::rename(state_profile, &backup_profile),
                "unable to move state profile backup",
            );
            log_ignored_error(
                fs::remove_file(backup_profile.join(".rugix/reset-state")),
                "unable to remove reset-state flag from backup profile",
            );
        }
        reset_hooks
            .run_hooks("post-reset", Vars::new(), hook_options)
            .whatever("unable to run `post-reset` hooks")?;
    }
    log_ignored_error(
        fs::create_dir_all(state_profile),
        "unable to create state profile",
    );
    log_ignored_error(fs::create_dir_all(STATE_DIR), "unable to create state dir");
    run!(["/usr/bin/env", "mount", "--bind", &state_profile, STATE_DIR])
        .whatever("unable to bind mount state profile")?;

    // 7️⃣ Setup the root filesystem overlay.
    let root_dir = setup_root_overlay(system, &state_config, state_profile)?;

    // 8️⃣ Setup the bind mounts for the persistent state.
    setup_persistent_state(&root_dir, state_profile, &state_config)?;

    // 9️⃣ Restore the machine id and hand off to Systemd.
    exec_chroot_init(&root_dir, requires_commit, hook_options)?;

    Ok(())
}

fn data_mount_error_policy<E>(
    mount: Result<(), E>,
    fail_on_mount_error: bool,
) -> Result<Option<E>, E> {
    match mount {
        Ok(()) => Ok(None),
        Err(error) if fail_on_mount_error => Err(error),
        Err(error) => Ok(Some(error)),
    }
}

fn write_data_mount_diagnostic(system: &System, diagnostic: &str) {
    let Some(config_partition) = system.config_partition() else {
        return;
    };
    let path = config_partition.path().join(".rugix/data-mount-error.log");
    log_ignored_error(
        config_partition
            .ensure_writable(|| rugix_fs::fsutils::atomic_write(&path, diagnostic.as_bytes())),
        "unable to make config partition writable for data mount diagnostic",
    )
    .and_then(|result| log_ignored_error(result, "unable to persist data mount diagnostic"));
}

fn clear_data_mount_diagnostic(system: &System) {
    let Some(config_partition) = system.config_partition() else {
        return;
    };
    let path = config_partition.path().join(".rugix/data-mount-error.log");
    if !path.exists() {
        return;
    }
    log_ignored_error(
        config_partition.ensure_writable(|| clear_flag(&path)),
        "unable to make config partition writable to clear data mount diagnostic",
    )
    .and_then(|result| log_ignored_error(result, "unable to clear data mount diagnostic"));
}

fn maybe_exec_underlying_init(
    system: &System,
    current_system_is_committed: bool,
    error: &impl std::fmt::Debug,
) {
    let capabilities = system.boot_flow().capabilities();
    if !should_exec_underlying_init_after_error(current_system_is_committed, capabilities) {
        return;
    }
    warn!(
        error = ?error,
        boot_flow = system.boot_flow().name(),
        "Rugix init failed on committed system without userspace failure recovery; starting underlying init"
    );
    if let Err(error) = exec_system_init() {
        error!(error = ?error, "unable to start underlying init after Rugix init failure");
    }
}

fn should_exec_underlying_init_after_error(
    current_system_is_committed: bool,
    capabilities: BootFlowCapabilities,
) -> bool {
    current_system_is_committed && !capabilities.userspace_failure_recovery.unwrap_or(false)
}

const STATE_DIR: &str = "/run/rugix/state";
const OVERLAY_FALLBACK_ERROR_LOG: &str = ".rugix/overlay-fallback-error.log";

pub fn state_dir() -> &'static Path {
    Path::new(STATE_DIR)
}

/// Run a deferred `rugix-ctrl data wipe`. The driver's `wipe` is
/// responsible for leaving the partition in a fresh, mountable state.
///
/// Any error here propagates so the caller leaves the `wipe-data` marker
/// in place — the next boot retries until the wipe actually succeeds.
fn run_deferred_data_wipe(root: &SystemRoot, system_config: &SystemConfig) -> SystemResult<()> {
    let data_partition_config = system_config.data_partition.clone().unwrap_or_default();
    let Some(data_partition) = resolve_data_partition(Some(root), &data_partition_config) else {
        bail!("deferred data wipe: data partition not resolvable");
    };
    let driver = resolve_driver(&data_partition_config);
    let ctx = DriverContext::new(
        data_partition.path().to_path_buf(),
        Path::new(MOUNT_POINT_DATA).to_path_buf(),
    );
    driver.wipe(&ctx).whatever("data partition wipe failed")
}

/// Mounts the essential filesystems `/proc`, `/sys`, and `/run`.
fn mount_essential_filesystems() -> SystemResult<()> {
    if !is_mount_point("/proc") {
        if let Err(error) = run!(["/usr/bin/env", "mount", "-t", "proc", "proc", "/proc"]) {
            let error = error.whatever::<SystemError>("error mounting /proc");
            warn!(error = ?error, "error mounting /proc");
        }
    } else {
        debug!("skip mounting of `/proc`: already mounted")
    }
    if !is_mount_point("/sys") {
        if let Err(error) = run!(["/usr/bin/env", "mount", "-t", "sysfs", "sys", "/sys"]) {
            warn!(error = ?error, "error mounting /sys");
        }
    } else {
        debug!("skip mounting of `/sys`: already mounted")
    }
    if !is_mount_point("/run") {
        if let Err(error) = run!(["/usr/bin/env", "mount", "-t", "tmpfs", "tmp", "/run"]) {
            let error = error.whatever::<SystemError>("error mounting /run");
            warn!(error = ?error, "error mounting /run");
        }
    } else {
        debug!("skip mounting of `/run`: already mounted")
    }
    Ok(())
}

/// Sets up the overlay.
fn setup_root_overlay(
    system: &System,
    config: &StateConfig,
    state_profile: &Path,
) -> SystemResult<PathBuf> {
    let overlay_config = config.overlay.clone().unwrap_or(OverlayConfig::Discard);
    let result = setup_root_overlay_once(system, state_profile, overlay_config.clone());
    match result {
        Ok(root_dir) => {
            clear_overlay_fallback_error(state_profile);
            Ok(root_dir)
        }
        Err(error) => match &config.overlay_fallback {
            Some(OverlayFallbackConfig::InMemory)
                if !matches!(
                    overlay_config,
                    OverlayConfig::Disabled | OverlayConfig::InMemory
                ) =>
            {
                warn!(
                    error = ?error,
                    "error setting up configured overlay; falling back to in-memory overlay"
                );
                write_overlay_fallback_error(state_profile, &error);
                setup_root_overlay_once(system, state_profile, OverlayConfig::InMemory).map_err(
                    |fallback_error| {
                        reportify::whatever!(
                            "unable to setup system overlay mounts with in-memory fallback"
                        )
                        .field_debug("configured overlay error", &error)
                        .field_debug("fallback overlay error", &fallback_error)
                    },
                )
            }
            _ => Err(error),
        },
    }
}

fn setup_root_overlay_once(
    system: &System,
    state_profile: &Path,
    overlay_config: OverlayConfig,
) -> SystemResult<PathBuf> {
    let overlay_state = state_profile.join("overlay");
    let force_persist = state_profile.join(".rugix/force-persist-overlay").exists();

    if matches!(overlay_config, OverlayConfig::Discard) && !force_persist {
        remove_dir_all_if_exists(&overlay_state).whatever("unable to remove overlay state")?;
    }

    let (overlay_dir, overlay_root_dir, overlay_work_dir, upper) = match overlay_config {
        OverlayConfig::Persist | OverlayConfig::Discard => {
            let hot_overlay_state = match system.active_boot_entry() {
                Some(idx) => overlay_state.join(system.boot_entries()[idx].name()),
                None => {
                    warn!("active boot group unknown; using shared overlay state under '_unknown'");
                    overlay_state.join("_unknown")
                }
            };
            const OVERLAY_DIR: &str = "/run/rugix/mounts/data/overlay";
            const OVERLAY_ROOT_DIR: &str = "/run/rugix/mounts/data/overlay/root";
            const OVERLAY_WORK_DIR: &str = "/run/rugix/mounts/data/overlay/work";
            (
                OVERLAY_DIR,
                OVERLAY_ROOT_DIR,
                OVERLAY_WORK_DIR,
                hot_overlay_state,
            )
        }
        OverlayConfig::InMemory => {
            const TEMP_OVERLAY_DIR: &str = "/run/rugix/overlay";
            const TEMP_OVERLAY_ROOT_DIR: &str = "/run/rugix/overlay/root";
            const TEMP_OVERLAY_WORK_DIR: &str = "/run/rugix/overlay/work";
            (
                TEMP_OVERLAY_DIR,
                TEMP_OVERLAY_ROOT_DIR,
                TEMP_OVERLAY_WORK_DIR,
                PathBuf::from("/run/rugix/overlay/upper"),
            )
        }
        OverlayConfig::Disabled => return Ok(PathBuf::from("/")),
    };

    // Reinitialize `work` and `root` directories.
    remove_dir_all_if_exists(overlay_dir).whatever("unable to remove overlay directory")?;
    fs::create_dir_all(overlay_work_dir).whatever("unable to create overlay work directory")?;
    fs::create_dir_all(overlay_root_dir).whatever("unable to create overlay root directory")?;
    fs::create_dir_all(&upper).whatever("unable to create overlay upper directory")?;

    let upper = upper.to_string_lossy();
    run!([
        "/usr/bin/env",
        "mount",
        "-t",
        "overlay",
        "overlay",
        "-o",
        "noatime,lowerdir={MOUNT_POINT_SYSTEM},upperdir={upper},workdir={overlay_work_dir}",
        overlay_root_dir
    ])
    .whatever("unable to setup system overlay mounts")?;
    let overlay_root_dir = Path::new(overlay_root_dir);
    run!([
        "/usr/bin/env",
        "mount",
        "--rbind",
        "/run",
        overlay_root_dir.join("run")
    ])
    .whatever("unable to rbind /run")?;
    Ok(overlay_root_dir.to_path_buf())
}

fn write_overlay_fallback_error<E>(state_profile: &Path, error: &E)
where
    E: std::fmt::Debug,
{
    let path = state_profile.join(OVERLAY_FALLBACK_ERROR_LOG);
    log_ignored_error(
        create_parent_dir(&path),
        "unable to create overlay fallback error log directory",
    );
    log_ignored_error(
        fs::write(path, format!("{error:?}")),
        "unable to write overlay fallback error log",
    );
}

fn clear_overlay_fallback_error(state_profile: &Path) {
    log_ignored_error(
        remove_file_if_exists(state_profile.join(OVERLAY_FALLBACK_ERROR_LOG)),
        "unable to clear overlay fallback error log",
    );
}

/// Sets up the bind mounts required for the persistent state.
fn setup_persistent_state(
    root_dir: &Path,
    state_profile: &Path,
    state_config: &StateConfig,
) -> SystemResult<()> {
    let persist_dir = state_profile.join("persist");
    log_ignored_error(
        fs::create_dir_all(state_profile),
        "unable to create state profile",
    );

    let Some(persist) = &state_config.persist else {
        return Ok(());
    };

    for persist in persist {
        match persist {
            PersistConfig::Directory(PersistDirectoryConfig { directory }) => {
                let directory = validated_state_path(directory.as_ref())?;
                info!("Setting up bind mounts for directory `{}`...", directory);
                let system_path = root_dir.join(&directory);
                let state_path = persist_dir.join(&directory);
                if system_path.exists() && !system_path.is_dir() {
                    bail!("Error persisting `{}`, not a directory!", directory);
                }
                if !state_path.is_dir() {
                    log_ignored_error(
                        fs::remove_dir_all(&state_path),
                        "unable to remove persistent directory state path",
                    );
                    log_ignored_error(
                        create_parent_dir(&state_path),
                        "unable to create parent directory of persistent directory",
                    );
                    if system_path.is_dir() {
                        run!(["/usr/bin/env", "cp", "-a", &system_path, &state_path])
                            .whatever("unable to copy system files from root partition to state")?;
                    } else {
                        log_ignored_error(
                            fs::create_dir_all(&state_path),
                            "unable to create persistent directory state path",
                        );
                    }
                }
                if !system_path.is_dir() {
                    fs::create_dir_all(&system_path)
                        .whatever("unable to create system directory")?;
                }
                run!(["/usr/bin/env", "mount", "--bind", &state_path, &system_path])
                    .whatever("unable to bind-mount persistent directory")?;
            }
            PersistConfig::File(PersistFileConfig { file, default }) => {
                let file = validated_state_path(file.as_ref())?;
                info!("Setting up bind mounts for file `{}`...", file);
                let system_path = root_dir.join(&file);
                let state_path = persist_dir.join(&file);
                if system_path.exists() && !system_path.is_file() {
                    bail!("Error persisting `{file}`, not a file!");
                }
                if !state_path.is_file() {
                    log_ignored_error(
                        fs::remove_dir_all(&state_path),
                        "unable to remove persistent file state path",
                    );
                    create_parent_dir(&state_path)
                        .whatever("unable to create parent directory of persistent file")?;
                    if system_path.is_file() {
                        run!(["/usr/bin/env", "cp", "-a", &system_path, &state_path])
                            .whatever("unable to copy persistent file from system")?;
                    } else {
                        fs::write(&state_path, default.as_deref().unwrap_or_default())
                            .whatever("unable to write default")?;
                    }
                }
                if !system_path.is_file() {
                    create_parent_dir(&system_path)
                        .whatever("unable to create system parent directory")?;
                    fs::write(&system_path, "").whatever("unable to initialize file")?;
                }
                run!(["/usr/bin/env", "mount", "--bind", &state_path, &system_path])
                    .whatever("unable to bind mount file")?;
            }
        }
    }

    Ok(())
}

/// Validate a persisted state path after accepting one leading root separator.
fn validated_state_path(path: &Path) -> SystemResult<ValidatedRelativePath> {
    let path = path_strip_root(path);
    let path = path
        .to_str()
        .ok_or_else(|| reportify::whatever!("persistent state path is not UTF-8"))?;
    ValidatedRelativePath::new(path).whatever("invalid persistent state path")
}

fn validated_profile_name(name: &str) -> SystemResult<ValidatedRelativePath> {
    let name = ValidatedRelativePath::new(name).whatever("invalid state backup name")?;
    if !name.is_single_component() {
        bail!("state backup name must contain exactly one path component");
    }
    Ok(name)
}

/// Strips one leading root `/` from a path.
fn path_strip_root(path: &Path) -> &Path {
    if let Ok(stripped) = path.strip_prefix("/") {
        stripped
    } else {
        path
    }
}

/// Creates the parent directories of a path.
fn create_parent_dir(path: impl AsRef<Path>) -> io::Result<()> {
    fn _create_parent_dir(path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
        } else {
            Err(io::Error::other(format!("path `{path:?}` has no parent")))
        }
    }
    _create_parent_dir(path.as_ref())
}

fn remove_dir_all_if_exists(path: impl AsRef<Path>) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn remove_file_if_exists(path: impl AsRef<Path>) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Makes sure `/etc/machine-id` has been restored/initialized.
fn restore_machine_id(root_dir: &Path) -> SystemResult<()> {
    let state_machine_id = state_dir().join("machine-id");
    let system_machine_id = root_dir.join("etc/machine-id");
    if !state_machine_id.exists() {
        let machine_id = format!("{}", uuid::Uuid::new_v4().simple());
        fs::write(&system_machine_id, machine_id.as_bytes())
            .whatever("unable to write machine-id")?;
        fs::copy(system_machine_id, state_machine_id)
            .whatever("unable to copy machine id into state")?;
    } else {
        fs::copy(state_machine_id, system_machine_id)
            .whatever("unable to copy machine id into /etc/machine-id")?;
    }
    Ok(())
}

/// Changes the root directory and hands off to the system init process.
///
/// We follow the example from the manpage of the `pivot_root` system call here.
///
/// We are not using `chroot` as this lead to problems with Docker.
fn exec_chroot_init(
    root_dir: &Path,
    requires_commit: bool,
    hook_options: &RunOptions,
) -> SystemResult<()> {
    if root_dir != Path::new("/") {
        restore_machine_id(root_dir)?;
        info!("Changing current working directory to overlay root directory.");
        nix::unistd::chdir(root_dir).whatever("unable to switch to overlay directory")?;
        info!("Pivoting root mount point to current working directory.");
        nix::unistd::pivot_root(".", ".").whatever("unable to pivot root directory")?;
        info!("Unmounting the previous root filesystem.");
        nix::mount::umount2(".", MntFlags::MNT_DETACH)
            .whatever("unable to unmount old root directory")?;
        info!("Changing current working directory to `/`.");
        nix::unistd::chdir("/").whatever("unable to switch to current working directory")?;
    }
    let boot_hooks = HooksLoader::default()
        .load_hooks("boot")
        .whatever("unable to load `boot` hooks")?;
    if let Err(error) = boot_hooks.run_hooks(
        "post-init",
        vars! {
            RUGIX_REQUIRES_COMMIT = if requires_commit { "true" } else { "false" }
        },
        hook_options,
    ) {
        error!(error = ?error, "error running `boot/post-init` hooks");
    }
    exec_system_init()?;
    Ok(())
}

fn exec_system_init() -> SystemResult<()> {
    info!("Starting system init process.");
    let systemd_init = &CString::new("/sbin/init").unwrap();
    let Err(error) = nix::unistd::execv(systemd_init, &[systemd_init]);
    Err(error).whatever("unable to run system init")
}

/// Reboot the system to the spare partitions if the deferred spare reboot flag is set.
fn check_deferred_spare_reboot(system: &System) -> SystemResult<()> {
    if is_flag_set(DEFERRED_SPARE_REBOOT_FLAG) {
        info!("Executing deferred reboot to spare partitions.");
        let recorded_target = read_deferred_reboot_target()?;
        let group_names = system
            .boot_entries()
            .iter()
            .map(|(_, entry)| entry.name())
            .collect::<Vec<_>>();
        let legacy_spare = if recorded_target.is_none() {
            system.spare_entry()?.map(|(_, entry)| entry.name())
        } else {
            None
        };
        let target_name =
            select_deferred_target(recorded_target.as_deref(), &group_names, legacy_spare)?;
        let target = system
            .boot_entries()
            .find_by_name(target_name)
            .map(|(idx, _)| idx)
            .ok_or_else(|| reportify::whatever!("deferred reboot target disappeared"))?;
        system
            .boot_flow()
            .set_try_next(system, target)
            .whatever("unable to set deferred reboot target")?;
        clear_flag(DEFERRED_SPARE_REBOOT_FLAG)?;
        system.reboot()?;
    }
    Ok(())
}

fn select_deferred_target<'a>(
    recorded_target: Option<&'a str>,
    group_names: &[&'a str],
    legacy_spare: Option<&'a str>,
) -> SystemResult<&'a str> {
    if let Some(target) = recorded_target {
        if group_names.contains(&target) {
            return Ok(target);
        }
        bail!("recorded deferred reboot target {target:?} does not exist");
    }
    if group_names.len() != 2 {
        bail!(
            "legacy deferred reboot marker is ambiguous with {} boot groups; remove the marker or select a target explicitly",
            group_names.len()
        );
    }
    legacy_spare.ok_or_else(|| reportify::whatever!("unable to determine legacy spare target"))
}

#[cfg(test)]
mod deferred_reboot_tests {
    use super::select_deferred_target;

    #[test]
    fn recorded_and_legacy_deferred_targets_are_resolved_safely() {
        let groups = ["a", "b"];
        assert_eq!(
            select_deferred_target(Some("b"), &groups, None).unwrap(),
            "b"
        );
        assert_eq!(
            select_deferred_target(None, &groups, Some("b")).unwrap(),
            "b"
        );
        assert!(select_deferred_target(Some("missing"), &groups, None).is_err());
        assert!(select_deferred_target(None, &["a", "b", "c"], Some("b")).is_err());
        assert!(select_deferred_target(None, &["a"], None).is_err());
    }
}

fn log_ignored_error<T, E>(result: Result<T, E>, context: &'static str) -> Option<T>
where
    E: std::fmt::Debug,
{
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            warn!(error = ?error, "{}", context);
            None
        }
    }
}

/// Prepend the standard system directories missing from the given `PATH`.
fn default_search_path(path: Option<&str>) -> String {
    const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let Some(path) = path else {
        return DEFAULT_PATH.to_owned();
    };
    let mut paths = path.split(':').collect::<Vec<_>>();
    for default_path in DEFAULT_PATH.split(':').rev() {
        if !paths.contains(&default_path) {
            paths.insert(0, default_path);
        }
    }
    paths.join(":")
}

#[cfg(test)]
mod tests {
    use super::data_mount_error_policy;
    use super::validated_profile_name;
    use super::validated_state_path;

    #[test]
    fn persistent_state_paths_are_validated_after_stripping_one_root() {
        assert_eq!(
            validated_state_path(std::path::Path::new("/etc/machine-id"))
                .unwrap()
                .as_str(),
            "etc/machine-id"
        );
        for path in ["/", "/../outside", "../outside", "/etc/../outside"] {
            assert!(validated_state_path(std::path::Path::new(path)).is_err());
        }
    }

    #[test]
    fn state_backup_names_are_single_components() {
        assert!(validated_profile_name("default.20260713").is_ok());
        for name in ["", "../outside", "nested/name", "/absolute"] {
            assert!(validated_profile_name(name).is_err());
        }
    }

    #[test]
    fn data_mount_policy_covers_normal_failure_and_ephemeral_modes() {
        assert_eq!(data_mount_error_policy::<&str>(Ok(()), false), Ok(None));
        assert_eq!(
            data_mount_error_policy(Err("mount failed"), false),
            Ok(Some("mount failed"))
        );
        assert_eq!(
            data_mount_error_policy(Err("mount failed"), true),
            Err("mount failed")
        );
    }
}
