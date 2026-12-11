//! Update slots and the devices or files that back them.

use std::hash::Hash;
use std::hash::Hasher;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use reportify::bail;
use reportify::whatever;
use rugix_disk::blkdev::BlockDevice;
use tracing::warn;

use super::root::SystemRoot;
use crate::error::CtrlResult;
use crate::schema::system::BlockSlotConfig;
use crate::schema::system::SlotConfig;

/// Resolve the slots of a system from its configuration, or the default slots of its
/// root device if the configuration declares none.
pub fn slots_from_config(
    root: Option<&SystemRoot>,
    config: Option<&sidex::types::Map<sidex::types::Str, SlotConfig>>,
) -> CtrlResult<Vec<Slot>> {
    match config {
        Some(config) => slots_from_iter(
            root,
            config.iter().map(|(name, config)| (name.as_str(), config)),
        ),
        None => {
            let Some(root) = root else {
                bail!("no system root")
            };
            let Some(table) = &root.table else {
                bail!("unable to determine slots: no table");
            };
            let default_slots = if table.is_mbr() {
                DEFAULT_MBR_SLOTS
            } else {
                DEFAULT_GPT_SLOTS
            };
            slots_from_iter(
                Some(root),
                default_slots.iter().map(|(name, config)| (*name, config)),
            )
        }
    }
}

fn slots_from_iter<'i>(
    root: Option<&SystemRoot>,
    iter: impl Iterator<Item = (&'i str, &'i SlotConfig)>,
) -> CtrlResult<Vec<Slot>> {
    let entries = iter.collect::<Vec<_>>();
    validate_names("slot", entries.iter().map(|(name, _)| *name))?;
    let mut slots = Vec::new();
    for (name, config) in entries {
        let kind = match config {
            SlotConfig::Block(block_slot_config) => {
                let optional = block_slot_config.optional.unwrap_or(false);
                // Human-readable identifier for diagnostics when the slot is absent.
                let intended = if let Some(device) = &block_slot_config.device {
                    device.to_string()
                } else if let Some(partition) = &block_slot_config.partition {
                    format!("partition {partition} of the root device")
                } else {
                    bail!("invalid configuration: no device and partition for {name}");
                };
                let resolution = resolve_block_slot(root, block_slot_config);
                let device = match resolution {
                    Ok(device) => Some(device),
                    Err(reason) if optional => {
                        warn!(
                            "slot {name:?} is marked optional and could not be \
                                 resolved ({intended}): {reason}"
                        );
                        None
                    }
                    Err(reason) => {
                        bail!("unable to resolve slot {name:?} ({intended}): {reason}")
                    }
                };
                SlotKind::Block(BlockSlot {
                    device,
                    intended_path: intended,
                })
            }
            SlotConfig::File(file_slot_config) => SlotKind::File {
                path: file_slot_config.path.clone().into(),
            },
            SlotConfig::Custom(custom_slot_config) => SlotKind::Custom {
                handler: custom_slot_config
                    .handler
                    .clone()
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<_>>(),
            },
        };
        let immutable = match config {
            SlotConfig::Block(config) => config.immutable.unwrap_or(false),
            SlotConfig::File(config) => config.immutable.unwrap_or(false),
            SlotConfig::Custom(_) => false,
        };
        slots.push(Slot(Arc::new(SlotData {
            name: name.to_owned(),
            kind,
            immutable,
        })));
    }
    Ok(slots)
}

/// Slot of a system.
///
/// A slot is a handle that clones share, so that boot groups and boot flows can hold
/// the slots they refer to. Slots are equal if their names are, which are unique within
/// a system.
#[derive(Debug, Clone)]
pub struct Slot(Arc<SlotData>);

#[derive(Debug)]
struct SlotData {
    name: String,
    kind: SlotKind,
    immutable: bool,
}

impl PartialEq for Slot {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name()
    }
}

impl Eq for Slot {}

impl Hash for Slot {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name().hash(state);
    }
}

impl Slot {
    /// Name of the slot.
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Kind of the slot.
    pub fn kind(&self) -> &SlotKind {
        &self.0.kind
    }

    /// Indicates whether the slot is immutable.
    pub fn is_immutable(&self) -> bool {
        self.0.immutable
    }

    /// Indicates whether the slot is available (i.e., its underlying
    /// resource is currently resolvable).
    ///
    /// Non-block slots are always considered available. Block slots that
    /// are marked optional and whose device is missing at init time are
    /// reported as unavailable.
    pub fn is_available(&self) -> bool {
        match self.kind() {
            SlotKind::Block(block) => block.device.is_some(),
            SlotKind::File { .. } | SlotKind::Custom { .. } => true,
        }
    }

    /// Require that the slot is an available block slot, returning its
    /// device. Used at write sites (update / install), where an absent
    /// target must be a hard error.
    pub fn require_available_block(&self) -> CtrlResult<&BlockDevice> {
        match self.kind() {
            SlotKind::Block(block) => block.device.as_ref().ok_or_else(|| {
                whatever!(
                    "slot {:?} is not available: {} is not present",
                    self.name(),
                    block.intended_path
                )
            }),
            _ => bail!("slot {:?} is not a block slot", self.name()),
        }
    }

    /// Storage behind the slot, which several slots can share, or `None` for a custom
    /// slot.
    pub fn storage(&self) -> Option<SlotStorage> {
        match self.kind() {
            SlotKind::Block(block) => block.device.as_ref().map(|device| {
                std::fs::metadata(device.path())
                    .map(|metadata| storage_of(&metadata))
                    .unwrap_or_else(|_| SlotStorage::Path(device.path().to_owned()))
            }),
            SlotKind::File { path } => Some(match std::fs::metadata(path) {
                Ok(metadata) => storage_of(&metadata),
                Err(_) => SlotStorage::Path(std::path::absolute(path).unwrap_or(path.clone())),
            }),
            SlotKind::Custom { .. } => None,
        }
    }
}

/// Storage behind a slot, by which slots with different names that share it compare
/// equal.
#[derive(Debug, Clone, PartialEq)]
pub enum SlotStorage {
    /// Block device, by device number, wherever its device node is.
    Device(u64),
    /// Existing file, by device and inode.
    File(u64, u64),
    /// File that does not exist yet, by absolute path.
    Path(PathBuf),
}

/// Storage of an existing file or device node with the given metadata.
fn storage_of(metadata: &std::fs::Metadata) -> SlotStorage {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::fs::MetadataExt;
    if metadata.file_type().is_block_device() {
        SlotStorage::Device(metadata.rdev())
    } else {
        SlotStorage::File(metadata.dev(), metadata.ino())
    }
}

#[derive(Debug)]
pub enum SlotKind {
    Block(BlockSlot),
    File { path: PathBuf },
    Custom { handler: Vec<String> },
}

/// Block device slot.
///
/// A block slot always records the device path declared in the system
/// configuration (`intended_path`); the actual [`BlockDevice`] handle
/// is `None` if the slot is marked optional and the device could not
/// be resolved at construction time.
#[derive(Debug)]
pub struct BlockSlot {
    device: Option<BlockDevice>,
    intended_path: String,
}

impl BlockSlot {
    /// Returns the resolved block device, or `None` if the slot is
    /// currently absent.
    pub fn device(&self) -> Option<&BlockDevice> {
        self.device.as_ref()
    }
}

/// Resolve the block device for a block slot configuration.
///
/// Returns a human-readable reason string on failure — these end up in
/// log lines when the slot is optional, and in the returned error when
/// it isn't.
fn resolve_block_slot(
    root: Option<&SystemRoot>,
    config: &BlockSlotConfig,
) -> Result<BlockDevice, String> {
    if let Some(device) = &config.device {
        BlockDevice::new(device).map_err(|err| format!("{err}"))
    } else if let Some(partition) = &config.partition {
        let root = root.ok_or_else(|| "no system root".to_owned())?;
        root.resolve_partition(*partition)
            .ok_or_else(|| format!("partition {partition} not found on root device"))
    } else {
        Err("no device and no partition specified".to_owned())
    }
}

/// Default slots of an MBR-partitioned root device.
const DEFAULT_MBR_SLOTS: &[(&str, SlotConfig)] = &[
    ("boot-a", default_slot_config(2, false)),
    ("boot-b", default_slot_config(3, false)),
    ("system-a", default_slot_config(5, true)),
    ("system-b", default_slot_config(6, true)),
];

/// Default slots of a GPT-partitioned root device.
const DEFAULT_GPT_SLOTS: &[(&str, SlotConfig)] = &[
    ("boot-a", default_slot_config(2, false)),
    ("boot-b", default_slot_config(3, false)),
    ("system-a", default_slot_config(4, true)),
    ("system-b", default_slot_config(5, true)),
];

/// Configuration of default slots for the given partition.
const fn default_slot_config(partition: u32, immutable: bool) -> SlotConfig {
    SlotConfig::Block(BlockSlotConfig {
        device: None,
        partition: Some(partition),
        immutable: Some(immutable),
        optional: None,
    })
}

/// Fail unless every slot or boot-group name names a directory of its own among those
/// that Rugix Ctrl keeps per slot or boot group.
///
/// Names must be relative paths without `.` and `..` components, so that no name leads
/// out of these directories. No name may lie within another, as `a/b` lies within `a`,
/// so that removing the directory of one name never removes that of another.
pub(crate) fn validate_names<'n>(
    kind: &str,
    names: impl IntoIterator<Item = &'n str>,
) -> CtrlResult<()> {
    let names = names.into_iter().collect::<Vec<_>>();
    for name in &names {
        if rugix_fs::path::ValidatedRelativePath::new(*name).is_err() {
            bail!(
                "invalid {kind} name {name:?}, names must be relative paths without `.` and `..`"
            );
        }
    }
    for outer in &names {
        for inner in &names {
            if outer != inner && Path::new(inner).starts_with(outer) {
                bail!("invalid {kind} name {inner:?}, it lies within {kind} {outer:?}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_names;

    /// Slot names must be safe relative paths with no overlapping destinations.
    #[test]
    fn names_must_be_disjoint_relative_paths() {
        assert!(validate_names("slot", ["system-a", "system/a", "system/b"]).is_ok());
        for name in ["", ".", "..", "../outside", "/absolute", "a/../b", "a/./b"] {
            assert!(validate_names("slot", [name]).is_err(), "{name:?}");
        }
        assert!(validate_names("slot", ["spare", "spare/active"]).is_err());
    }
}
