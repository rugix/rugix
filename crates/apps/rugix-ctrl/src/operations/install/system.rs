//! System bundle installation.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::io::Write;
use std::path::Path;
use std::process::Child;

use reportify::ErrorExt;
use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_bundle::block_encoding::block_index::BlockIndex;
use rugix_bundle::format;
use rugix_bundle::reader::AuthenticReader;
use rugix_bundle::reader::BundleProgress;
use rugix_bundle::reader::PayloadReader;
use rugix_bundle::reader::PayloadTarget;
use rugix_bundle::reader::StoredBlockProvider;
use rugix_bundle::xdelta::xdelta_decompress;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::AuthenticBundle;
use rugix_bundle_core::Scope;
use rugix_bundle_core::VerifiedBlock;
use rugix_bundle_core::VerifiedPayload;
use tracing::info;
use tracing::trace;
use tracing::warn;
use xscript::vars;

use super::BufferedPipeTarget;
use super::BundleInstallEvent;
use super::BundleInstallOptions;
use super::BundleKind;
use super::ObservedWriter;
use super::ProgressCursors;
use super::SystemRebootMode;
use super::admit_bundle;
use super::require_streamable;
use crate::admission::AdmissionPolicy;
use crate::components::ComponentSource;
use crate::components::InstalledComponents;
use crate::error::CtrlResult;
use crate::flags::clear_flag;
use crate::hooks::HooksLoader;
use crate::hooks::RunOptions;
use crate::operations::EventSink;
use crate::paths::DEFERRED_SPARE_REBOOT_FLAG;
use crate::payload_db;
use crate::payload_db::BlockProvider;
use crate::payload_db::PayloadState;
use crate::state::overlay_dir;
use crate::system::System;
use crate::system::boot_groups::BootGroup;
use crate::system::slots::Slot;
use crate::system::slots::SlotKind;

#[expect(clippy::too_many_arguments)]
pub(crate) fn install_payloads(
    system: &System,
    config: &crate::schema::config::Config,
    admission_policy: &AdmissionPolicy,
    mut bundle_reader: AuthenticReader,
    boot_group: Option<&BootGroup>,
    options: &BundleInstallOptions,
    keep_overlay: bool,
    events: &mut dyn EventSink<BundleInstallEvent>,
) -> CtrlResult<SystemRebootMode> {
    let scope = bundle_reader
        .bundle()
        .scope()
        .whatever("invalid bundle deliveries")?;
    if matches!(scope, Scope::App(_)) {
        bail!("app bundles cannot be installed as a system update");
    }
    admit_bundle(
        bundle_reader.bundle(),
        admission_policy,
        || {
            let apps = crate::apps::open_manager().whatever("unable to open app manager")?;
            InstalledComponents::load(&apps, ComponentSource::from_config(config))
        },
        options,
        BundleKind::System,
        events,
    )?;
    let is_incremental = matches!(scope, Scope::Incremental);
    let compute_missing_block_indices = auto_index_enabled(config, is_incremental);

    let update_hooks = HooksLoader::default()
        .load_hooks("update-install")
        .whatever("unable to load `update-install` hooks")?;
    let hook_vars = vars! {
        RUGIX_BOOT_GROUP = boot_group.map(|group| group.name()).unwrap_or(""),
    };
    let payload_destinations = prepare_system_update(
        || {
            preflight_system_payloads(
                bundle_reader
                    .header()
                    .whatever("unable to read bundle header")?,
                system,
                boot_group,
            )
        },
        || {
            update_hooks
                .run_hooks("pre-update", hook_vars.clone(), &Default::default())
                .whatever("error running `pre-update` hooks")
        },
        || {
            if !keep_overlay && let Some(boot_group) = boot_group {
                clear_target_overlay(&overlay_dir(boot_group.name()))?;
            }
            Ok(())
        },
        |destinations: &Vec<SystemPayloadDestination>| {
            // A trial scheduled before must not boot a slot while it is rewritten.
            let writes_slots = destinations
                .iter()
                .any(|destination| matches!(destination, SystemPayloadDestination::Slot(_)));
            if writes_slots {
                system
                    .boot_flow()
                    .cancel_try_next()
                    .whatever("unable to cancel the scheduled trial boot")?;
                // A deferred reboot would schedule the trial again at the next boot.
                clear_flag(DEFERRED_SPARE_REBOOT_FLAG)
                    .whatever("unable to cancel the deferred reboot")?;
            }
            if !is_incremental {
                let boot_group = boot_group
                    .ok_or_else(|| whatever!("full update requires a target boot group"))?;
                system
                    .boot_flow()
                    .pre_install(boot_group)
                    .whatever("error executing pre-install step")?;
            }
            Ok(())
        },
    )?;

    let mut progress_cursors = ProgressCursors::default();
    let hooks = HooksLoader::default()
        .load_hooks("update-install")
        .whatever("unable to load `update-install` hooks")?;
    let mut emit_progress = |current_progress: f64, bytes_read: u64, bytes_total: u64| {
        if progress_cursors.should_emit_hook(current_progress) {
            let hook_vars = vars! {
                RUGIX_UPDATE_PROGRESS = format!("{current_progress:.2}")
            };
            match hooks.run_hooks("progress", hook_vars, &RunOptions { silent: true }) {
                Ok(()) => progress_cursors.mark_hook_emitted(current_progress),
                Err(error) => {
                    warn!("error running 'update-install/progress' hooks: {error:?}");
                }
            }
        }
        events.emit(BundleInstallEvent::UpdateProgress {
            progress: current_progress,
            bytes_read,
            bytes_total,
        });
    };
    let mut latest_bytes_read = 0;
    let mut latest_bytes_total = 0;
    let mut progress = {
        |source: &BundleProgress| {
            let Some(bytes_total) = source.bytes_total else {
                return;
            };
            if bytes_total.is_zero() {
                return;
            }
            let bytes_read = source.bytes_read;
            let current_progress =
                ((bytes_read.get() as f64) / (bytes_total.get() as f64) * 100.0).min(100.0);
            latest_bytes_read = bytes_read.get();
            latest_bytes_total = bytes_total.get();
            emit_progress(current_progress, latest_bytes_read, latest_bytes_total);
        }
    };

    let mut verified_payloads = Vec::new();
    while let Some(payload) = bundle_reader
        .next_payload()
        .whatever("unable to read payload")?
    {
        let payload_entry = payload.entry();
        let destination = payload_destinations.get(payload.idx()).ok_or_else(|| {
            whatever!("payload {} is missing from the bundle index", payload.idx())
        })?;
        let verified = match destination {
            SystemPayloadDestination::Slot(slot) => install_slot_payload(
                system,
                slot,
                payload,
                compute_missing_block_indices,
                &mut progress,
            )?,
            SystemPayloadDestination::Execute => {
                let Some(format::PayloadDelivery::Execute(type_execute)) = payload_entry.delivery()
                else {
                    bail!("execute delivery disappeared after preflight");
                };
                info!("executing update payload {}", payload.idx());
                require_streamable(&payload)?;
                let target = CustomTarget::new(
                    type_execute
                        .handler
                        .iter()
                        .map(|argument| argument.as_str()),
                )?;
                payload
                    .decode_into(target, None, &mut progress)
                    .map(|decoded| decoded.payload)
                    .whatever("unable to decode payload")?
            }
        };
        verified_payloads.push(verified);
    }
    #[allow(
        clippy::drop_non_drop,
        reason = "release the mutable borrow of emit_progress"
    )]
    drop(progress);
    emit_progress(100.0, latest_bytes_read, latest_bytes_total);

    bundle_reader
        .bundle()
        .finish(&verified_payloads)
        .whatever("bundle was not installed completely")?;
    let reboot_mode = prepare_boot(system, is_incremental, boot_group)?;
    update_hooks
        .run_hooks("post-update", hook_vars, &Default::default())
        .whatever("error running `post-update` hooks")?;
    Ok(reboot_mode)
}

/// Prepare the boot flow to boot the updated boot group and decide whether to reboot.
///
/// Incremental updates change the running system in place and need no reboot.
fn prepare_boot(
    system: &System,
    is_incremental: bool,
    boot_group: Option<&BootGroup>,
) -> CtrlResult<SystemRebootMode> {
    if is_incremental {
        return Ok(SystemRebootMode::No);
    }
    let target = boot_group.ok_or_else(|| whatever!("full update requires a target boot group"))?;
    system
        .boot_flow()
        .post_install(target)
        .whatever("error executing post-install step")?;
    Ok(SystemRebootMode::Yes)
}

/// Write a payload to a slot and record the slot's new state.
fn install_slot_payload<F: FnMut(&BundleProgress)>(
    system: &System,
    slot: &Slot,
    payload: PayloadReader<'_, AuthenticBundle>,
    compute_missing_block_indices: bool,
    progress: &mut F,
) -> CtrlResult<VerifiedPayload<Authentic>> {
    info!(
        "installing bundle payload {} to slot {}",
        payload.idx(),
        slot.name()
    );
    let block_provider = prepare_block_provider(
        system,
        slot,
        payload.block_encoding(),
        compute_missing_block_indices,
    )?;
    let provider = Some(&block_provider as &dyn StoredBlockProvider);
    payload_db::erase(slot.name())?;
    let _write_guard = if let SlotKind::File { path } = slot.kind() {
        system
            .config_partition()
            .filter(|partition| path.starts_with(partition.path()))
            .map(|partition| partition.acquire_write_guard())
            .transpose()
            .whatever("unable to make config partition writable")?
    } else {
        None
    };
    let delta_encoding = payload.entry().delta_encoding.clone();
    finalize_payload_and_record(
        || match &delta_encoding {
            Some(delta_encoding) => {
                let (patch, state) = decode_delta_payload(
                    system,
                    slot,
                    delta_encoding,
                    payload,
                    provider,
                    progress,
                )?;
                Ok((patch, state, None))
            }
            None => {
                let (verified, index) = decode_full_payload(slot, payload, provider, progress)?;
                let state = PayloadState::recorded(verified.hash(), verified.size());
                Ok((verified, state, Some(index)))
            }
        },
        |(verified, state, index)| {
            record_slot_state(slot, state, index.as_ref())?;
            Ok(verified)
        },
    )
}

/// Decode a payload containing the full content of a slot into the slot.
fn decode_full_payload<F: FnMut(&BundleProgress)>(
    slot: &Slot,
    payload: PayloadReader<'_, AuthenticBundle>,
    provider: Option<&dyn StoredBlockProvider>,
    progress: &mut F,
) -> CtrlResult<(VerifiedPayload<Authentic>, BlockIndex)> {
    let decoded = match slot.kind() {
        SlotKind::Block(_) | SlotKind::File { .. } => {
            payload.decode_into(open_slot_target(slot)?, provider, progress)
        }
        SlotKind::Custom { handler } => {
            require_streamable(&payload)?;
            let target = CustomTarget::new(handler.iter().map(|argument| argument.as_str()))?;
            payload.decode_into(target, provider, progress)
        }
    };
    let decoded = decoded.whatever("unable to decode payload")?;
    Ok((decoded.payload, decoded.block_index))
}

/// Decode a delta payload against the slot whose content it was computed from.
fn decode_delta_payload<F: FnMut(&BundleProgress)>(
    system: &System,
    slot: &Slot,
    delta_encoding: &format::DeltaEncoding,
    payload: PayloadReader<'_, AuthenticBundle>,
    provider: Option<&dyn StoredBlockProvider>,
    progress: &mut F,
) -> CtrlResult<(VerifiedPayload<Authentic>, PayloadState)> {
    if delta_encoding.inputs.len() != 1 {
        bail!("unsupported number of delta encoding inputs");
    }
    require_streamable(&payload)?;
    let source = find_delta_source(system, &delta_encoding.inputs[0])?;
    match delta_encoding.format {
        format::DeltaEncodingFormat::Xdelta => {}
    }
    let source = match source.kind() {
        SlotKind::Block(_) => source.require_available_block()?.path().to_owned(),
        SlotKind::File { path } => path.to_owned(),
        SlotKind::Custom { .. } => {
            bail!("source slot must not be a custom slot");
        }
    };
    if let SlotKind::Custom { .. } = slot.kind() {
        bail!("custom slots do not support delta updates yet")
    }
    let mut output = payload
        .delta_output()
        .whatever("unable to verify delta payload")?;
    let mut target_writer =
        ObservedWriter::new(open_slot_target(slot)?, |bytes: &[u8]| output.update(bytes));
    let (mut patch_reader, patch_writer) =
        std::io::pipe().whatever("unable to create pipe for delta payload")?;
    let (decode_result, xdelta_result) = std::thread::scope(|scope| {
        let target_writer = &mut target_writer;
        let handle = scope.spawn(move || {
            trace!("starting xdelta");
            let result = xdelta_decompress(&source, &mut patch_reader, target_writer);
            trace!(?result, "xdelta terminated");
            result
        });
        let decode_result =
            payload.decode_into(BufferedPipeTarget::new(patch_writer), provider, progress);
        trace!("finished decoding payload into pipe");
        (decode_result, handle.join())
    });
    let patch = decode_result
        .map(|decoded| decoded.payload)
        .whatever("unable to decode payload")?;
    let xdelta_result =
        xdelta_result.map_err(|_| whatever!("delta payload worker terminated unexpectedly"))?;
    xdelta_result.whatever("unable to decode delta update")?;
    let mut target = target_writer.into_inner();
    target
        .flush()
        .and_then(|()| target.sync_all())
        .whatever("unable to synchronize delta payload target")?;
    let (hash, size) = output
        .finish()
        .whatever("decoded slot data does not match hash")?;
    Ok((patch, PayloadState::recorded(hash, size)))
}

/// Find a slot whose recorded content matches one of the hashes of a delta input.
fn find_delta_source<'system>(
    system: &'system System,
    input: &format::DeltaEncodingInput,
) -> CtrlResult<&'system Slot> {
    for slot in system.slots() {
        let slot_state = match payload_db::get_stored_state(slot.name()) {
            Ok(Some(slot_state)) => slot_state,
            Ok(None) => continue,
            Err(error) => {
                warn!(slot_name = slot.name(), ?error, "unable to read slot state");
                continue;
            }
        };
        for input_hash in &input.hashes {
            let Some(slot_hash) = slot_state.hashes.get(&input_hash.algorithm()) else {
                trace!(slot_name = slot.name(), algorithm = ?input_hash.algorithm(), "no hash found");
                continue;
            };
            if slot_hash == input_hash {
                trace!(slot_name = slot.name(), "delta source found");
                return Ok(slot);
            }
            trace!(slot_name = slot.name(), %slot_hash, %input_hash, "hash does not match");
        }
    }
    bail!("no slot suitable delta source found")
}

/// Open the block device or file backing a slot for writing its new content.
fn open_slot_target(slot: &Slot) -> CtrlResult<fs::File> {
    match slot.kind() {
        SlotKind::Block(_) => fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(slot.require_available_block()?)
            .whatever("unable to open payload target"),
        SlotKind::File { path } => fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .whatever("unable to open payload target"),
        SlotKind::Custom { .. } => bail!("custom slots have no file to write to"),
    }
}

/// Record the hash and size of a slot's new content.
///
/// Only immutable slots keep their recorded content, so only their hash and size are
/// recorded for later delta updates.
fn record_slot_state(
    slot: &Slot,
    state: PayloadState,
    block_index: Option<&BlockIndex>,
) -> CtrlResult<()> {
    // A file slot created by the install exists durably only once its directory is synced.
    if let SlotKind::File { path } = slot.kind() {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .whatever("unable to synchronize directory of file slot")?;
    }
    if let Some(block_index) = block_index
        && !matches!(slot.kind(), SlotKind::Custom { .. })
    {
        payload_db::store_index(slot.name(), block_index)?;
    }
    payload_db::save_slot_state(slot.name(), state, slot.is_immutable())
        .whatever("unable to save slot state")
}

/// Prepare locally indexed and stored blocks for decoding a payload.
fn prepare_block_provider(
    system: &System,
    target_slot: &Slot,
    block_encoding: &format::BlockEncoding,
    compute_missing_block_indices: bool,
) -> CtrlResult<BlockProvider> {
    let mut provider = BlockProvider::new(
        block_encoding.chunker.clone(),
        block_encoding.hash_algorithm,
    );
    for source_slot in system.slots() {
        if source_slot == target_slot {
            continue;
        }
        let source_path = match source_slot.kind() {
            SlotKind::Block(block_slot) => {
                let Some(device) = block_slot.device() else {
                    continue;
                };
                device.path()
            }
            SlotKind::File { path } => path,
            SlotKind::Custom { .. } => continue,
        };
        if compute_missing_block_indices && source_path.exists() {
            payload_db::ensure_index(
                source_slot.name(),
                source_path,
                &block_encoding.chunker,
                &block_encoding.hash_algorithm,
            )?;
        }
        provider.add_slot(source_slot.name(), source_path.to_path_buf())?;
    }
    provider.add_store(&crate::state::open_store());
    Ok(provider)
}

fn auto_index_enabled(config: &crate::schema::config::Config, is_incremental: bool) -> bool {
    !is_incremental
        && config
            .install
            .as_ref()
            .and_then(|install| install.auto_index)
            .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemPayloadDestination {
    Slot(Slot),
    Execute,
}

/// Delivery of a payload as far as system updates are concerned.
#[derive(Debug, Clone, Copy)]
enum SystemDelivery<'a> {
    Slot(&'a str),
    Execute,
    App,
}

fn preflight_system_payloads(
    header: &format::BundleHeader,
    system: &System,
    boot_group: Option<&BootGroup>,
) -> CtrlResult<Vec<SystemPayloadDestination>> {
    for (payload_idx, entry) in header.payload_index.iter().enumerate() {
        if entry.delta_encoding.is_some()
            && matches!(entry.delivery(), Some(format::PayloadDelivery::Execute(_)))
        {
            bail!("execute payload {payload_idx} must not be a delta payload");
        }
    }
    let deliveries = header
        .payload_index
        .iter()
        .map(|entry| {
            entry.delivery().map(|delivery| match delivery {
                format::PayloadDelivery::Slot(slot) => SystemDelivery::Slot(slot.slot.as_str()),
                format::PayloadDelivery::Execute(_) => SystemDelivery::Execute,
                format::PayloadDelivery::AppFile(_) | format::PayloadDelivery::AppArchive(_) => {
                    SystemDelivery::App
                }
            })
        })
        .collect::<Vec<_>>();
    preflight_system_deliveries(header.is_incremental, &deliveries, system, boot_group)
}

fn preflight_system_deliveries(
    is_incremental: bool,
    deliveries: &[Option<SystemDelivery<'_>>],
    system: &System,
    boot_group: Option<&BootGroup>,
) -> CtrlResult<Vec<SystemPayloadDestination>> {
    if !is_incremental && boot_group.is_none() {
        bail!("full system updates require the specification of a boot group");
    }

    let mut destinations = Vec::with_capacity(deliveries.len());
    let mut targeted_slots = HashSet::new();
    // Slots with other names can share the storage of an active or targeted slot.
    let active_storage = system
        .slots()
        .iter()
        .filter(|slot| system.is_active(slot))
        .filter_map(|slot| slot.storage())
        .collect::<Vec<_>>();
    let mut targeted_storage = Vec::new();
    let mut system_payloads = 0usize;

    for (payload_idx, delivery) in deliveries.iter().enumerate() {
        let slot_name = match delivery {
            None => bail!("bundle payload {payload_idx} must declare exactly one delivery type"),
            Some(SystemDelivery::App) => bail!(
                "bundle payload {payload_idx} is an app payload and cannot be installed as a system update"
            ),
            Some(SystemDelivery::Execute) => {
                destinations.push(SystemPayloadDestination::Execute);
                continue;
            }
            Some(SystemDelivery::Slot(slot_name)) => *slot_name,
        };
        let slot = boot_group
            .and_then(|group| group.slot(slot_name))
            .or_else(|| system.slot(slot_name))
            .ok_or_else(|| {
                whatever!(
                    "unknown destination slot {:?} for bundle payload {payload_idx}",
                    slot_name
                )
            })?;
        if !slot.is_available() {
            bail!(
                "destination slot {:?} for bundle payload {payload_idx} is unavailable",
                slot.name()
            );
        }
        let storage = slot.storage();
        if system.is_active(slot)
            || storage
                .as_ref()
                .is_some_and(|storage| active_storage.contains(storage))
        {
            bail!(
                "refusing to install bundle payload {payload_idx} to active slot {:?}",
                slot.name()
            );
        }
        if !targeted_slots.insert(slot.clone())
            || storage
                .as_ref()
                .is_some_and(|storage| targeted_storage.contains(storage))
        {
            bail!(
                "multiple bundle payloads resolve to destination slot {:?}",
                slot.name()
            );
        }
        targeted_storage.extend(storage);
        system_payloads += 1;
        destinations.push(SystemPayloadDestination::Slot(slot.clone()));
    }

    if destinations.is_empty() {
        bail!("bundle does not contain any payloads applicable to a system update");
    }
    if !is_incremental && system_payloads == 0 {
        bail!("full system update does not contain a system-slot payload");
    }
    Ok(destinations)
}

fn clear_target_overlay(path: &Path) -> CtrlResult<()> {
    clear_target_overlay_with(path, |path| fs::remove_dir_all(path))
}

fn clear_target_overlay_with<F>(path: &Path, remove: F) -> CtrlResult<()>
where
    F: FnOnce(&Path) -> io::Result<()>,
{
    match remove(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error
            .whatever("unable to clear target boot-group overlay")
            .field("path", path.display().to_string())),
    }
}

fn prepare_system_update<T>(
    preflight: impl FnOnce() -> CtrlResult<T>,
    pre_update_hook: impl FnOnce() -> CtrlResult<()>,
    overlay_cleanup: impl FnOnce() -> CtrlResult<()>,
    pre_install: impl FnOnce(&T) -> CtrlResult<()>,
) -> CtrlResult<T> {
    let preflight = preflight()?;
    pre_update_hook()?;
    overlay_cleanup()?;
    pre_install(&preflight)?;
    Ok(preflight)
}

fn finalize_payload_and_record<T, U>(
    finalize: impl FnOnce() -> CtrlResult<T>,
    record: impl FnOnce(T) -> CtrlResult<U>,
) -> CtrlResult<U> {
    record(finalize()?)
}

#[derive(Debug)]
/// Update handler that receives a payload on its standard input.
///
/// The handler sees the end of its input only once the whole payload is verified. If
/// the payload fails, the handler and the processes it started are killed instead.
struct CustomTarget {
    child: Child,
}

impl CustomTarget {
    fn new<'arg>(mut command: impl Iterator<Item = &'arg str>) -> CtrlResult<Self> {
        use std::os::unix::process::CommandExt;
        let Some(program) = command.next() else {
            bail!("custom update handler cannot be an empty sequence");
        };
        let child = std::process::Command::new(program)
            .args(command)
            .stdin(std::process::Stdio::piped())
            // Standard output carries Rugix Ctrl's own output, such as JSON events.
            .stdout(std::io::stderr())
            // A process group of its own lets a failed payload kill the whole handler.
            .process_group(0)
            .spawn()
            .whatever("unable to spawn custom update handler")?;
        Ok(Self { child })
    }
}

impl Drop for CustomTarget {
    fn drop(&mut self) {
        // Unless `finalize` closed the input, the payload failed. Kill the handler before
        // its input closes, so that it never takes a truncated payload for a complete one.
        if self.child.stdin.is_some() {
            let group = nix::unistd::Pid::from_raw(self.child.id() as i32);
            if let Err(error) = nix::sys::signal::killpg(group, nix::sys::signal::SIGKILL) {
                warn!(?error, "unable to kill custom update handler");
            }
            if let Err(error) = self.child.wait() {
                warn!(?error, "unable to wait for killed custom update handler");
            }
        }
    }
}

impl PayloadTarget<Authentic> for CustomTarget {
    fn write_block(
        &mut self,
        block: &VerifiedBlock<'_, Authentic>,
    ) -> rugix_bundle::BundleResult<()> {
        self.child
            .stdin
            .as_mut()
            .ok_or_else(|| whatever!("custom update handler stdin is already closed"))?
            .write_all(block.data())
            .whatever("unable to write payload to custom handler")
    }

    fn finalize(mut self, _payload: &VerifiedPayload<Authentic>) -> rugix_bundle::BundleResult<()> {
        info!("waiting on custom update handler to finalize");
        let stdin = self
            .child
            .stdin
            .take()
            .ok_or_else(|| whatever!("custom update handler stdin is already closed"))?;
        drop(stdin);
        let status = self
            .child
            .wait()
            .whatever("error waiting for update handler")?;
        if !status.success() {
            bail!(
                "error running custom update handler, code {:?}",
                status.code()
            )
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// Verifies that an update handler whose payload fails never sees the end of its
    /// input, and that the processes it started are killed with it.
    #[test]
    fn failed_payloads_kill_their_update_handler() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("complete");
        let script = format!("cat > /dev/null && touch {}", marker.display());
        let mut target =
            super::CustomTarget::new(["/bin/sh", "-c", script.as_str()].into_iter()).unwrap();
        let input = |target: &mut super::CustomTarget, bytes: &[u8]| {
            use std::io::Write;
            target
                .child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(bytes)
                .unwrap();
        };
        input(&mut target, b"partial payload");
        drop(target);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!marker.exists());

        let mut target =
            super::CustomTarget::new(["/bin/sh", "-c", script.as_str()].into_iter()).unwrap();
        input(&mut target, b"complete payload");
        drop(target.child.stdin.take());
        assert!(target.child.wait().unwrap().success());
        assert!(marker.exists());
    }

    use std::cell::Cell;
    use std::fs;
    use std::io;
    use std::path::Path;

    use rugix_bundle::reader::BundleReader;
    use rugix_bundle::reader::BundleSource;
    use si_crypto_hashes::HashDigest;
    use tempfile::TempDir;

    use super::SystemDelivery;
    use super::SystemPayloadDestination;
    use super::auto_index_enabled;
    use super::clear_target_overlay_with;
    use super::finalize_payload_and_record;
    use super::install_payloads;
    use super::preflight_system_deliveries;
    use super::prepare_system_update;
    use crate::error::CtrlResult;
    use crate::operations::EventSink;
    use crate::operations::install::BundleInstallEvent;
    use crate::operations::install::BundleInstallOptions;
    use crate::operations::install::SystemRebootMode;
    use crate::schema::config::Config;
    use crate::system::test_system;

    struct IgnoreEvents;

    impl EventSink<BundleInstallEvent> for IgnoreEvents {
        fn emit(&mut self, _: BundleInstallEvent) {}
    }

    /// Build an execute bundle whose handler records startup and script output.
    fn execute_bundle() -> (TempDir, Vec<u8>, HashDigest) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join("payloads")).unwrap();
        fs::write(
            root.join("payloads/script.sh"),
            b"printf genuine > \"$1\"\n",
        )
        .unwrap();
        fs::write(
            root.join("handler.sh"),
            b"printf started > \"$1\"\nexec /bin/sh -s -- \"$2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("rugix-bundle.toml"),
            format!(
                "update-type = \"incremental\"\n\n[[payloads]]\nfilename = \"script.sh\"\n\
                 [payloads.delivery]\ntype = \"execute\"\n\
                 handler = [\"/bin/sh\", {:?}, {:?}, {:?}]\n\
                 [payloads.block-encoding]\nchunker = \"fixed-64\"\n",
                root.join("handler.sh"),
                root.join("started"),
                root.join("output"),
            ),
        )
        .unwrap();
        let path = root.join("bundle.rugixb");
        let hash = rugix_bundle::builder::pack(root, &path).unwrap();
        let bytes = fs::read(path).unwrap();
        (directory, bytes, hash)
    }

    /// Install an authenticated incremental bundle without device or bootloader state.
    fn install_execute_bundle(bytes: &[u8], hash: HashDigest) -> CtrlResult<SystemRebootMode> {
        let system = test_system("slots = {}\nboot-groups = {}", None);
        let options = BundleInstallOptions {
            bundle_hash: Some(hash),
            ..BundleInstallOptions::default()
        };
        let reader = BundleReader::start(BundleSource::StreamSource(Box::new(io::Cursor::new(
            bytes.to_vec(),
        ))))
        .and_then(|reader| crate::trust::open_pinned_for_tests(reader, hash))
        .unwrap();
        install_payloads(
            &system,
            &Config::default(),
            &crate::trust::DeviceConfiguration::for_tests(Config::default())
                .admission_policy()
                .unwrap(),
            reader,
            None,
            &options,
            true,
            &mut IgnoreEvents,
        )
    }

    /// Verifies that a system update without component metadata is admitted without
    /// loading the installed components, unless the policy requires metadata.
    #[test]
    fn undeclared_system_updates_do_not_load_installed_components() {
        let (_directory, bytes, hash) = execute_bundle();
        let options = BundleInstallOptions::default();
        for (required, admitted) in [(false, true), (true, false)] {
            let reader = BundleReader::start(BundleSource::StreamSource(Box::new(
                io::Cursor::new(bytes.clone()),
            )))
            .and_then(|reader| crate::trust::open_pinned_for_tests(reader, hash))
            .unwrap();
            let config = crate::config::parse_ctrl_config(&format!(
                "[compatibility]\nrequire-bundle-components = {required}\n"
            ))
            .unwrap();
            let policy = crate::trust::DeviceConfiguration::for_tests(config)
                .admission_policy()
                .unwrap();
            let result = super::super::admit_bundle(
                reader.bundle(),
                &policy,
                || panic!("installed components were loaded"),
                &options,
                super::BundleKind::System,
                &mut IgnoreEvents,
            );
            assert_eq!(result.is_ok(), admitted);
        }
    }

    /// Verifies that an execute payload runs its handler with the verified payload.
    #[test]
    fn execute_payload_runs_its_handler() {
        let (directory, bytes, hash) = execute_bundle();
        let result = install_execute_bundle(&bytes, hash).unwrap();
        assert!(matches!(result, SystemRebootMode::No));
        assert_eq!(
            fs::read(directory.path().join("started")).unwrap(),
            b"started"
        );
        assert_eq!(
            fs::read(directory.path().join("output")).unwrap(),
            b"genuine"
        );
    }

    fn slot_delivery(slot: &'static str) -> Option<SystemDelivery<'static>> {
        Some(SystemDelivery::Slot(slot))
    }

    fn execute_delivery() -> Option<SystemDelivery<'static>> {
        Some(SystemDelivery::Execute)
    }

    /// Configuration of file slots with the given names and paths, relative to the
    /// working directory, and of the given boot groups.
    fn config(slots: &[(&str, &str)], groups: &[(&str, &[(&str, &str)])]) -> String {
        let mut config = String::new();
        if slots.is_empty() {
            config.push_str("slots = {}\n");
        }
        if groups.is_empty() {
            config.push_str("boot-groups = {}\n");
        }
        for (name, path) in slots {
            config.push_str(&format!(
                "[slots.{name:?}]\ntype = \"file\"\npath = {path:?}\nimmutable = true\n"
            ));
        }
        for (name, aliases) in groups {
            config.push_str(&format!("[boot-groups.{name:?}.slots]\n"));
            for (alias, slot) in *aliases {
                config.push_str(&format!("{alias:?} = {slot:?}\n"));
            }
        }
        config
    }

    /// Verifies that computing missing indices is opt-in and limited to full updates.
    #[test]
    fn compute_missing_block_indices_apply_only_to_full_updates_when_enabled() {
        let disabled = Config::default();
        assert!(!auto_index_enabled(&disabled, false));

        let enabled: Config = toml::from_str("[install]\nauto-index = true").unwrap();
        assert!(auto_index_enabled(&enabled, false));
        assert!(!auto_index_enabled(&enabled, true));
    }

    /// Update preflight resolves slot aliases against the selected boot group.
    #[test]
    fn preflight_resolves_group_aliases_before_installation() {
        let system = test_system(
            &config(
                &[("system-a", "/tmp/system-a"), ("system-b", "/tmp/system-b")],
                &[("b", &[("system", "system-b")])],
            ),
            None,
        );
        let group = system.boot_group("b").unwrap();
        assert_eq!(
            preflight_system_deliveries(false, &[slot_delivery("system")], &system, Some(group))
                .unwrap(),
            vec![SystemPayloadDestination::Slot(
                system.slot("system-b").unwrap().clone()
            )]
        );
    }

    /// Update preflight refuses unknown slots, active slots, and repeated destinations.
    #[test]
    fn preflight_rejects_unknown_active_and_duplicate_destinations() {
        let system = test_system(&config(&[("target", "/tmp/target")], &[]), None);
        assert!(
            preflight_system_deliveries(true, &[slot_delivery("missing")], &system, None).is_err()
        );
        assert!(
            preflight_system_deliveries(
                true,
                &[slot_delivery("target"), slot_delivery("target")],
                &system,
                None
            )
            .is_err()
        );

        let active = test_system(
            &config(
                &[("target", "/tmp/target")],
                &[("a", &[("system", "target")])],
            ),
            Some("a"),
        );
        assert!(
            preflight_system_deliveries(true, &[slot_delivery("target")], &active, None).is_err()
        );

        // Slots with other names for the same file count as the same slot.
        let system = test_system(
            &config(
                &[("active", "shared"), ("alias", "shared")],
                &[("a", &[("system", "active")])],
            ),
            Some("a"),
        );
        assert!(
            preflight_system_deliveries(true, &[slot_delivery("alias")], &system, None).is_err()
        );
        let system = test_system(
            &config(&[("first", "shared"), ("second", "./shared")], &[]),
            None,
        );
        assert!(
            preflight_system_deliveries(
                true,
                &[slot_delivery("first"), slot_delivery("second")],
                &system,
                None
            )
            .is_err()
        );
    }

    /// Each system payload requires exactly one supported delivery.
    #[test]
    fn preflight_requires_one_supported_delivery_type() {
        let system = test_system(&config(&[("target", "/tmp/target")], &[]), None);
        assert!(preflight_system_deliveries(true, &[None], &system, None).is_err());
    }

    /// An unavailable optional block slot cannot receive a payload.
    #[test]
    fn preflight_rejects_unavailable_optional_block_slots() {
        let system = test_system(
            r#"
                boot-groups = {}

                [slots.optional]
                type = "block"
                device = "/dev/rugix-test-device-does-not-exist"
                immutable = true
                optional = true
            "#,
            None,
        );
        assert!(
            preflight_system_deliveries(true, &[slot_delivery("optional")], &system, None).is_err()
        );
    }

    /// A full update requires applicable system payloads.
    #[test]
    fn preflight_rejects_app_only_empty_and_inapplicable_full_bundles() {
        let system = test_system(
            &config(&[("target", "/tmp/target")], &[("target", &[])]),
            None,
        );
        assert!(
            preflight_system_deliveries(true, &[Some(SystemDelivery::App)], &system, None).is_err()
        );
        assert!(preflight_system_deliveries(true, &[], &system, None).is_err());
        let group = system.boot_group("target").unwrap();
        assert!(
            preflight_system_deliveries(false, &[execute_delivery()], &system, Some(group))
                .is_err()
        );
    }

    /// Verifies that a delta-encoded execute payload is rejected before installation
    /// starts.
    #[test]
    fn preflight_rejects_delta_execute_payloads() {
        use rugix_bundle::format;

        let system = test_system("slots = {}\nboot-groups = {}", None);
        let hash = si_crypto_hashes::HashAlgorithm::Sha256.hash(b"");
        let entry = |delta_encoding| format::PayloadEntry {
            type_slot: None,
            type_execute: Some(format::ExecutePayloadType {
                handler: vec!["true".to_owned()],
            }),
            type_app_file: None,
            type_app_archive: None,
            header_hash: format::Bytes { raw: Vec::new() },
            file_hash: format::Bytes { raw: Vec::new() },
            delta_encoding,
        };
        let header = |delta_encoding| format::BundleHeader {
            manifest: None,
            is_incremental: true,
            hash_algorithm: si_crypto_hashes::HashAlgorithm::Sha256,
            components: None,
            payload_index: vec![entry(delta_encoding)],
            version: None,
            products: Vec::new(),
        };
        assert!(super::preflight_system_payloads(&header(None), &system, None).is_ok());
        let delta = format::DeltaEncoding {
            format: format::DeltaEncodingFormat::Xdelta,
            inputs: Vec::new(),
            original_hash: hash,
        };
        assert!(super::preflight_system_payloads(&header(Some(delta)), &system, None).is_err());
    }

    /// Overlay cleanup tolerates absent directories and propagates other failures.
    #[test]
    fn overlay_cleanup_ignores_only_missing_directories() {
        let path = Path::new("/test/overlay");
        assert!(
            clear_target_overlay_with(path, |_| { Err(io::Error::from(io::ErrorKind::NotFound)) })
                .is_ok()
        );
        assert!(
            clear_target_overlay_with(path, |_| {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            })
            .is_err()
        );
    }

    /// Preflight failure leaves all mutating update stages unstarted.
    #[test]
    fn failed_preflight_runs_no_mutating_update_stage() {
        let hook = Cell::new(false);
        let overlay = Cell::new(false);
        let bootloader = Cell::new(false);
        let target = Cell::new(false);
        let payload_database = Cell::new(false);
        let result = prepare_system_update(
            || -> CtrlResult<()> { reportify::bail!("invalid destination") },
            || {
                hook.set(true);
                Ok(())
            },
            || {
                overlay.set(true);
                Ok(())
            },
            |_| {
                bootloader.set(true);
                Ok(())
            },
        );
        if result.is_ok() {
            target.set(true);
            payload_database.set(true);
        }
        assert!(result.is_err());
        assert!(!hook.get());
        assert!(!overlay.get());
        assert!(!bootloader.get());
        assert!(!target.get());
        assert!(!payload_database.get());
    }

    /// Failed overlay cleanup prevents changes to the bootloader and payload targets.
    #[test]
    fn failed_overlay_cleanup_stops_before_bootloader_or_payload_stages() {
        let pre_install = Cell::new(false);
        let payload_written = Cell::new(false);
        let prepared = prepare_system_update(
            || Ok(()),
            || Ok(()),
            || -> CtrlResult<()> { reportify::bail!("injected overlay failure") },
            |_| {
                pre_install.set(true);
                Ok(())
            },
        );
        if prepared.is_ok() {
            payload_written.set(true);
        }
        assert!(prepared.is_err());
        assert!(!pre_install.get());
        assert!(!payload_written.get());
    }

    /// A payload sync failure prevents recording the new slot state or selecting it for
    /// boot.
    #[test]
    fn failed_payload_synchronization_preserves_state_and_boot_selection() {
        let payload_state_written = Cell::new(false);
        let boot_selection_changed = Cell::new(false);
        let result = finalize_payload_and_record(
            || -> CtrlResult<()> { reportify::bail!("injected payload synchronization failure") },
            |_| {
                payload_state_written.set(true);
                Ok(())
            },
        );
        if result.is_ok() {
            boot_selection_changed.set(true);
        }

        assert!(result.is_err());
        assert!(!payload_state_written.get());
        assert!(!boot_selection_changed.get());
    }
}
