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

use crate::error::CtrlError;
use crate::error::CtrlResult;
use crate::flags::clear_flag;
use crate::flags::is_flag_set;
use crate::hooks::HooksLoader;
use crate::hooks::RunOptions;
use crate::paths::DATA_OVERLAY_DIR;
use crate::paths::DATA_OVERLAY_ROOT_DIR;
use crate::paths::DATA_OVERLAY_WORK_DIR;
use crate::paths::DEFAULT_STATE_PROFILE_DIR;
use crate::paths::DEFERRED_SPARE_REBOOT_FLAG;
use crate::paths::MOUNT_POINT_CONFIG;
use crate::paths::MOUNT_POINT_DATA;
use crate::paths::MOUNT_POINT_SYSTEM;
use crate::paths::OVERLAY_FALLBACK_ERROR_LOG;
use crate::paths::STATE_MOUNT_POINT;
use crate::paths::STATE_PROFILES_DIR;
use crate::schema::state::OverlayConfig;
use crate::schema::state::OverlayFallbackConfig;
use crate::schema::state::PersistConfig;
use crate::schema::state::PersistDirectoryConfig;
use crate::schema::state::PersistFileConfig;
use crate::schema::state::StateConfig;
use crate::schema::system::SystemConfig;
use crate::state::load_state_config;
use crate::system::System;
use crate::system::boot_flows::BootFlowCapabilities;
use crate::system::boot_flows::BootSelection;
use crate::system::boot_flows::RebootReason;
use crate::system::config::load_system_config;
use crate::system::data_partition::DriverContext;
use crate::system::data_partition::resolve_driver;
use crate::system::deferred_reboot::read_deferred_reboot_target;
use crate::system::partitions::resolve_data_partition;
use crate::system::process::is_init_process;
use crate::system::root::SystemRoot;
use crate::system::root::find_system_device;

mod bootstrap;
mod error_shell;
mod kernel_cmdline;

pub fn main() -> CtrlResult<()> {
    ensure!(is_init_process(), "process must be the init process");
    let mut committed = false;
    let result = init(&mut committed);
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
    if reboots_after_failure(committed) {
        reboot_after_failure()?;
    }
    Ok(())
}

/// Reboot after initialization failed, so that the bootloader rolls a failed trial back.
///
/// Returning from init makes the kernel panic, which reboots only with `panic=` on the
/// kernel command line.
fn reboot_after_failure() -> CtrlResult<()> {
    info!("rebooting, so that the bootloader can roll back");
    let permit = boot_operator()
        .grant_system_reboot()
        .whatever("reboot after failure not permitted")?;
    crate::system::process::reboot(RebootReason::operator(&permit))?;
    Ok(())
}

/// Whether init reboots after it failed, given whether the running boot group is known
/// to be committed, i.e., the default one.
///
/// Unless the group is known to be committed, it may be on trial, which only a reboot
/// rolls back. A committed system that keeps failing early reboots in a loop.
fn reboots_after_failure(committed: bool) -> bool {
    !committed
}

/// Initialize the system, setting `committed` once it is known that the running boot
/// group is the default one.
fn init(committed: &mut bool) -> CtrlResult<()> {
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
    rugix_cli::init();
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

    let default_boot_group = log_ignored_error(
        system.default_boot_group(),
        "unable to determine default boot group",
    );
    let requires_commit = default_boot_group.as_ref() != system.active_boot_group();
    let current_system_is_committed =
        default_boot_group.is_some() && default_boot_group.as_ref() == system.active_boot_group();
    *committed = current_system_is_committed;

    let mut required_mount_failed = false;
    if let Err(error) = setup_state_and_exec_init(
        &root,
        &system_device,
        &system_config,
        &system,
        requires_commit,
        &hook_options,
        &mut required_mount_failed,
    ) {
        // With `fail-on-mount-error`, the system must not start without persistent state.
        if !required_mount_failed {
            maybe_exec_underlying_init(&system, current_system_is_committed, &error);
        }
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
    required_mount_failed: &mut bool,
) -> CtrlResult<()> {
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
                *required_mount_failed = true;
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
    let state_profile = Path::new(DEFAULT_STATE_PROFILE_DIR);
    let reset_flag = state_profile.join(".rugix/reset-state");
    if reset_flag.exists() {
        // An unreadable flag keeps the state, so that a requested backup is never
        // mistaken for a deletion. The flag stays for the next boot to retry.
        match read_reset_request(&reset_flag) {
            Ok(backup_name) => reset_state(state_profile, backup_name.as_deref(), hook_options)?,
            Err(error) => warn!(error = ?error, "unable to read reset-state flag, keeping state"),
        }
    }
    log_ignored_error(
        fs::create_dir_all(state_profile),
        "unable to create state profile",
    );
    log_ignored_error(
        fs::create_dir_all(STATE_MOUNT_POINT),
        "unable to create state dir",
    );
    run!([
        "/usr/bin/env",
        "mount",
        "--bind",
        &state_profile,
        STATE_MOUNT_POINT
    ])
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
            .ensure_writable(|| rugix_fs::durable::atomic_write(&path, diagnostic.as_bytes())),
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

/// Read the reset-state flag: the name of the profile to back the state up as, or
/// `None` to delete the state, as an empty flag requests.
fn read_reset_request(reset_flag: &Path) -> CtrlResult<Option<String>> {
    let content = fs::read(reset_flag).whatever("unable to read reset-state flag")?;
    let content = String::from_utf8(content).whatever("reset-state flag is not UTF-8")?;
    let backup_name = content.trim();
    Ok((!backup_name.is_empty()).then(|| backup_name.to_owned()))
}

/// Delete the state profile or back it up as `backup_name`, with the reset hooks.
///
/// The `post-reset` hooks run only if the state was actually reset. Otherwise, the
/// reset-state flag remains for the next boot to retry.
fn reset_state(
    state_profile: &Path,
    backup_name: Option<&str>,
    hook_options: &RunOptions,
) -> CtrlResult<()> {
    let reset_hooks = HooksLoader::default()
        .load_hooks("state-reset")
        .whatever("unable to load `state-reset` hooks")?;
    reset_hooks
        .run_hooks("pre-reset", Vars::new(), hook_options)
        .whatever("unable to run `pre-reset` hooks")?;
    let result: CtrlResult<()> = match backup_name {
        None => fs::remove_dir_all(state_profile).whatever("unable to remove state profile"),
        Some(backup_name) => {
            let backup_profile =
                Path::new(STATE_PROFILES_DIR).join(validated_profile_name(backup_name)?);
            let result: CtrlResult<()> = fs::rename(state_profile, &backup_profile)
                .whatever("unable to move state profile to its backup");
            if result.is_ok() {
                log_ignored_error(
                    fs::remove_file(backup_profile.join(".rugix/reset-state")),
                    "unable to remove reset-state flag from backup profile",
                );
            }
            result
        }
    };
    match result {
        Ok(()) => reset_hooks
            .run_hooks("post-reset", Vars::new(), hook_options)
            .whatever("unable to run `post-reset` hooks"),
        Err(error) => {
            warn!(error = ?error, "unable to reset state");
            Ok(())
        }
    }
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

/// Run a deferred `rugix-ctrl data wipe`. The driver's `wipe` is
/// responsible for leaving the partition in a fresh, mountable state.
///
/// Any error here propagates so the caller leaves the `wipe-data` marker
/// in place — the next boot retries until the wipe actually succeeds.
fn run_deferred_data_wipe(root: &SystemRoot, system_config: &SystemConfig) -> CtrlResult<()> {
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
fn mount_essential_filesystems() -> CtrlResult<()> {
    if !is_mount_point("/proc") {
        if let Err(error) = run!(["/usr/bin/env", "mount", "-t", "proc", "proc", "/proc"]) {
            let error = error.whatever::<CtrlError>("error mounting /proc");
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
            let error = error.whatever::<CtrlError>("error mounting /run");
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
) -> CtrlResult<PathBuf> {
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
) -> CtrlResult<PathBuf> {
    let overlay_state = state_profile.join("overlay");
    let force_persist = state_profile.join(".rugix/force-persist-overlay").exists();

    if matches!(overlay_config, OverlayConfig::Discard) && !force_persist {
        remove_dir_all_if_exists(&overlay_state).whatever("unable to remove overlay state")?;
    }

    let (overlay_dir, overlay_root_dir, overlay_work_dir, upper) = match overlay_config {
        OverlayConfig::Persist | OverlayConfig::Discard => {
            let hot_overlay_state = match system.active_boot_group() {
                Some(group) => overlay_state.join(group.name()),
                None => {
                    warn!("active boot group unknown; using shared overlay state under '_unknown'");
                    overlay_state.join("_unknown")
                }
            };
            (
                DATA_OVERLAY_DIR,
                DATA_OVERLAY_ROOT_DIR,
                DATA_OVERLAY_WORK_DIR,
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
) -> CtrlResult<()> {
    let persist_dir = state_profile.join("persist");
    log_ignored_error(
        fs::create_dir_all(state_profile),
        "unable to create state profile",
    );

    let Some(persist) = &state_config.persist else {
        return Ok(());
    };
    // Staging lives outside of the persisted data, on the same filesystem.
    let staging_root = state_profile.join(".rugix/state-staging");
    clear_state_staging(&staging_root)?;

    for persist in persist {
        match persist {
            PersistConfig::Directory(PersistDirectoryConfig { directory }) => {
                let directory = validated_state_path(directory.as_ref())?;
                info!("Setting up bind mounts for directory `{}`...", directory);
                let system_path = root_dir.join(&directory);
                let state_path = persist_dir.join(&directory);
                if system_path.exists() && !system_path.is_dir() {
                    bail!(
                        "unable to persist `{}`, as it is not a directory",
                        directory
                    );
                }
                if !state_path.is_dir() {
                    publish_state(&state_path, &staging_root, |staging| {
                        if system_path.is_dir() {
                            run!(["/usr/bin/env", "cp", "-a", &system_path, staging])
                                .map(drop)
                                .whatever(
                                    "unable to copy system files from root partition to state",
                                )
                        } else {
                            fs::create_dir(staging)
                                .whatever("unable to create persistent directory state path")
                        }
                    })?;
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
                    bail!("unable to persist `{file}`, as it is not a file");
                }
                if !state_path.is_file() {
                    publish_state(&state_path, &staging_root, |staging| {
                        if system_path.is_file() {
                            run!(["/usr/bin/env", "cp", "-a", &system_path, staging])
                                .map(drop)
                                .whatever("unable to copy persistent file from system")
                        } else {
                            fs::write(staging, default.as_deref().unwrap_or_default())
                                .whatever("unable to write default")
                        }
                    })?;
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
fn validated_state_path(path: &Path) -> CtrlResult<ValidatedRelativePath> {
    let path = path_strip_root(path);
    let path = path
        .to_str()
        .ok_or_else(|| reportify::whatever!("persistent state path is not UTF-8"))?;
    ValidatedRelativePath::new(path).whatever("invalid persistent state path")
}

fn validated_profile_name(name: &str) -> CtrlResult<ValidatedRelativePath> {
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

/// Initialize the persistent state at `state_path` with `init`, which creates it at the
/// given staging path below `staging_root`, on the same filesystem.
///
/// The state appears at `state_path` only once it is complete and durable, so that an
/// interrupted initialization is repeated on the next boot instead of leaving partial
/// state behind. Whatever is at `state_path` is replaced.
fn publish_state(
    state_path: &Path,
    staging_root: &Path,
    init: impl FnOnce(&Path) -> CtrlResult<()>,
) -> CtrlResult<()> {
    let Some(name) = state_path.file_name() else {
        bail!("persistent state path {state_path:?} has no name");
    };
    create_parent_dir(state_path).whatever("unable to create parent of persistent state")?;
    let parent = state_path.parent().expect("persistent state has a parent");
    fs::create_dir_all(staging_root).whatever("unable to create persistent state staging root")?;
    let staging_dir = tempfile::tempdir_in(staging_root)
        .whatever("unable to create persistent state staging directory")?;
    let staging = staging_dir.path().join(name);
    init(&staging)?;
    rugix_fs::durable::sync_tree(&staging).whatever("unable to synchronize persistent state")?;
    remove_path_if_exists(state_path).whatever("unable to remove invalid persistent state")?;
    fs::rename(&staging, state_path).whatever("unable to publish persistent state")?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .whatever("unable to synchronize persistent state directory")
}

/// Remove leftovers of interrupted [`publish_state`] calls from their staging root.
fn clear_state_staging(staging_root: &Path) -> CtrlResult<()> {
    remove_path_if_exists(staging_root).whatever("unable to remove interrupted persistent state")
}

/// Remove a file, symbolic link, or directory tree unless it does not exist.
fn remove_path_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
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
fn restore_machine_id(root_dir: &Path) -> CtrlResult<()> {
    let state_machine_id = Path::new(STATE_MOUNT_POINT).join("machine-id");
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
) -> CtrlResult<()> {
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

fn exec_system_init() -> CtrlResult<()> {
    info!("Starting system init process.");
    let systemd_init = &CString::new("/sbin/init").unwrap();
    let Err(error) = nix::unistd::execv(systemd_init, &[systemd_init]);
    Err(error).whatever("unable to run system init")
}

/// Reboot the system to the spare partitions if the deferred spare reboot flag is set.
fn check_deferred_spare_reboot(system: &System) -> CtrlResult<()> {
    if is_flag_set(DEFERRED_SPARE_REBOOT_FLAG) {
        info!("Executing deferred reboot to spare partitions.");
        let recorded_target = read_deferred_reboot_target()?;
        let group_names = system
            .boot_groups()
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>();
        let legacy_spare = if recorded_target.is_none() {
            system.spare_boot_group()?.map(|group| group.name())
        } else {
            None
        };
        let target_name =
            select_deferred_target(recorded_target.as_deref(), &group_names, legacy_spare)?;
        let target = system
            .boot_group(target_name)
            .ok_or_else(|| reportify::whatever!("deferred reboot target disappeared"))?;
        let permit = boot_operator()
            .grant_system_reboot()
            .whatever("deferred reboot not permitted")?;
        system
            .boot_flow()
            .set_try_next(target, BootSelection::operator(&permit))
            .whatever("unable to set deferred reboot target")?;
        clear_flag(DEFERRED_SPARE_REBOOT_FLAG)?;
        system.reboot(RebootReason::operator(&permit))?;
    }
    Ok(())
}

fn select_deferred_target<'a>(
    recorded_target: Option<&'a str>,
    group_names: &[&'a str],
    legacy_spare: Option<&'a str>,
) -> CtrlResult<&'a str> {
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

/// Authority of the init process, which root runs at boot to apply a deferred reboot that
/// a verified installation scheduled.
///
/// Pinned in `trusted-calls.toml`: its body is exactly the restricted call.
#[cfg_attr(dylint_lib = "trusted_calls", trusted_calls::restricted)]
fn boot_operator() -> rugix_authorization::Authority {
    rugix_authorization::Authority::root_operator()
}

#[cfg(test)]
mod tests {
    use super::data_mount_error_policy;
    use super::publish_state;
    use super::read_reset_request;
    use super::reboots_after_failure;

    /// Verifies that init reboots after a failure unless the running group is known to
    /// be committed, so that a trial that fails early is rolled back.
    #[test]
    fn failures_reboot_unless_known_committed() {
        assert!(reboots_after_failure(false));
        assert!(!reboots_after_failure(true));
    }
    use super::select_deferred_target;
    use super::validated_profile_name;
    use super::validated_state_path;

    /// Verifies that persistent state appears only once its initialization completes,
    /// and that an interrupted initialization is repeated from scratch.
    #[test]
    fn persistent_state_is_published_only_when_complete() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("persist/etc");
        let staging_root = directory.path().join(".rugix/state-staging");
        let failed = publish_state(&state, &staging_root, |staging| {
            std::fs::create_dir(staging).unwrap();
            std::fs::write(staging.join("partial"), b"partial").unwrap();
            reportify::bail!("interrupted")
        });
        assert!(failed.is_err());
        assert!(!state.exists());

        publish_state(&state, &staging_root, |staging| {
            assert!(!staging.exists());
            std::fs::create_dir(staging).unwrap();
            std::fs::write(staging.join("complete"), b"complete").unwrap();
            Ok(())
        })
        .unwrap();
        assert!(state.join("complete").is_file());
        assert!(!state.join("partial").exists());
        assert_eq!(
            std::fs::read_dir(state.parent().unwrap()).unwrap().count(),
            1
        );
    }

    /// Verifies that an empty reset flag requests deletion, a name requests a backup,
    /// and an unreadable flag is an error instead of a deletion.
    #[test]
    fn reset_requests_are_read_exactly() {
        let directory = tempfile::tempdir().unwrap();
        let flag = directory.path().join("reset-state");
        std::fs::write(&flag, b"  \n").unwrap();
        assert_eq!(read_reset_request(&flag).unwrap(), None);
        std::fs::write(&flag, b"backup\n").unwrap();
        assert_eq!(
            read_reset_request(&flag).unwrap().as_deref(),
            Some("backup")
        );
        std::fs::write(&flag, [0xff, 0xfe]).unwrap();
        assert!(read_reset_request(&flag).is_err());
        assert!(read_reset_request(&directory.path().join("missing")).is_err());
    }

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
