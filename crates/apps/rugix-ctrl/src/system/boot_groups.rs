//! Boot groups, the sets of slots that boot together.

use std::hash::Hash;
use std::hash::Hasher;
use std::sync::Arc;

use indexmap::IndexMap;
use reportify::bail;

use super::slots::Slot;
use super::slots::validate_names;
use crate::error::CtrlResult;
use crate::schema::system::BootGroupConfig;

/// Resolve the boot groups of a system from its configuration, or Rugix's default
/// groups `a` and `b` if the configuration declares none.
pub fn boot_groups_from_config(
    slots: &[Slot],
    config: Option<&sidex::types::Map<sidex::types::Str, BootGroupConfig>>,
) -> CtrlResult<Vec<BootGroup>> {
    match config {
        Some(config) => {
            validate_names("boot group", config.iter().map(|(name, _)| &**name))?;
            config
                .iter()
                .map(|(name, group_config)| {
                    new_boot_group(
                        slots,
                        name,
                        group_config
                            .slots
                            .iter()
                            .map(|(alias, slot)| (alias.as_str(), slot.as_str())),
                    )
                })
                .collect()
        }
        None => [
            ("a", [("boot", "boot-a"), ("system", "system-a")]),
            ("b", [("boot", "boot-b"), ("system", "system-b")]),
        ]
        .into_iter()
        .map(|(name, aliases)| new_boot_group(slots, name, aliases))
        .collect(),
    }
}

/// Boot group with the given name and slots, each given by its alias and name.
fn new_boot_group<'a>(
    slots: &[Slot],
    name: &str,
    aliases: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> CtrlResult<BootGroup> {
    let mut group_slots = IndexMap::new();
    for (alias, slot_name) in aliases {
        let Some(slot) = slots.iter().find(|slot| slot.name() == slot_name) else {
            bail!("slot {slot_name} does not exist");
        };
        group_slots.insert(alias.to_owned(), slot.clone());
    }
    Ok(BootGroup(Arc::new(BootGroupData {
        name: name.to_owned(),
        slots: group_slots,
    })))
}

/// Set of slots that boot together, each under an alias such as `boot` or `system`.
///
/// A boot group is a handle that clones share. Boot groups are equal if their names
/// are, which are unique within a system.
#[derive(Debug, Clone)]
pub struct BootGroup(Arc<BootGroupData>);

#[derive(Debug)]
struct BootGroupData {
    name: String,
    slots: IndexMap<String, Slot>,
}

impl PartialEq for BootGroup {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name()
    }
}

impl Eq for BootGroup {}

impl Hash for BootGroup {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name().hash(state);
    }
}

impl BootGroup {
    /// Name of the boot group.
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Slot with the given alias.
    pub fn slot(&self, alias: &str) -> Option<&Slot> {
        self.0.slots.get(alias)
    }

    /// Slots of the boot group with their aliases.
    pub fn slots(&self) -> impl Iterator<Item = (&str, &Slot)> {
        self.0
            .slots
            .iter()
            .map(|(alias, slot)| (alias.as_str(), slot))
    }

    /// Whether the boot group contains the slot.
    pub fn contains(&self, slot: &Slot) -> bool {
        self.0.slots.values().any(|candidate| candidate == slot)
    }
}
