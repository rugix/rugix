//! Creation, completion, and inspection of app generations.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use tracing::error;

use crate::apps::AppsResult;
use crate::apps::files::GenerationFiles;
use crate::apps::manifest;
use crate::config::apps::AppGeneration;
use crate::system::payload_db::PayloadState;

use super::AppLock;
use super::AppManager;
use super::ResolvedGeneration;
use super::contribution_generation;
use super::finalize_generation_with;
use super::validate_app_name;

impl AppManager {
    /// Allocate the next generation number and create its directory.
    ///
    /// Keep the lock for the duration of the installation that follows.
    pub fn create_generation(&self, lock: &AppLock) -> AppsResult<(u64, PathBuf)> {
        let app_name = lock.app();
        let generations_dir = self.generations_dir(app_name);
        fs::create_dir_all(&generations_dir).whatever("unable to create generations directory")?;
        fs::create_dir_all(self.data_dir(app_name))
            .whatever("unable to create app data directory")?;
        self.ensure_directory_format(app_name)?;

        let next = self.next_generation_number(app_name)?;
        // Generation numbers are reused after the highest generation is removed. Refs
        // left behind by an earlier generation with this number must not leak into it.
        self.store
            .remove(&GenerationFiles::generation_ref(app_name, next))
            .whatever("unable to remove refs of stored files")?;
        let gen_dir = generations_dir.join(next.to_string());
        fs::create_dir_all(&gen_dir).whatever("unable to create generation directory")?;
        Ok((next, gen_dir))
    }

    /// Determine the number of the next generation.
    fn next_generation_number(&self, app_name: &str) -> AppsResult<u64> {
        let generations_dir = self.generations_dir(app_name);
        let mut max = 0u64;
        if generations_dir.exists() {
            let entries =
                fs::read_dir(&generations_dir).whatever("unable to read generations directory")?;
            for entry in entries {
                let entry = entry.whatever("unable to read directory entry")?;
                if let Some(name) = entry.file_name().to_str()
                    && let Ok(n) = name.parse::<u64>()
                {
                    max = max.max(n);
                }
            }
        }
        Ok(max + 1)
    }

    /// Write generation metadata.
    pub fn write_generation_metadata(
        &self,
        gen_dir: &Path,
        generation: &AppGeneration,
    ) -> AppsResult<()> {
        let metadata = serde_json::to_string_pretty(generation)
            .whatever("unable to serialize generation metadata")?;
        rugix_fs::fsutils::atomic_write(
            &gen_dir.join(".rugix/generation.json"),
            metadata.as_bytes(),
        )
        .whatever("unable to write generation metadata")?;
        Ok(())
    }

    /// Mark a generation as complete (all payloads have been fully written).
    ///
    /// The marker file is fsynced, and the parent directory is fsynced afterwards,
    /// so that the marker survives a crash.
    pub fn mark_complete(gen_dir: &Path) -> AppsResult<()> {
        let rugix_dir = gen_dir.join(".rugix");
        fs::create_dir_all(&rugix_dir).whatever("unable to create .rugix directory")?;
        let marker_path = rugix_dir.join("complete");
        let file = fs::File::create(&marker_path).whatever("unable to create complete marker")?;
        file.sync_all().whatever("unable to sync complete marker")?;
        drop(file);
        // Fsync the directory so the new entry is durable.
        fs::File::open(&rugix_dir)
            .whatever("unable to open generation metadata directory")?
            .sync_all()
            .whatever("unable to sync generation metadata directory")?;
        Ok(())
    }

    /// Synchronize a generation tree and only then create its durable completion marker.
    pub fn finalize_generation(gen_dir: &Path) -> AppsResult<()> {
        finalize_generation_with(
            || {
                rugix_fs::fsutils::sync_tree(gen_dir)
                    .whatever("unable to synchronize app generation")
            },
            || Self::mark_complete(gen_dir),
        )
    }

    /// Check whether a generation is complete (fully installed).
    pub fn is_complete(gen_dir: &Path) -> bool {
        gen_dir.join(".rugix/complete").exists()
    }

    /// Read user-supplied metadata for a generation, if present.
    pub fn read_metadata(gen_dir: &Path) -> Option<serde_json::Value> {
        let path = gen_dir.join("app-meta.json");
        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(err) => {
                error!(path = ?path, error = %err, "unable to read metadata file");
                return None;
            }
        };
        match serde_json::from_str(&content) {
            Ok(value) => Some(value),
            Err(err) => {
                error!(path = ?path, error = %err, "unable to parse metadata file");
                None
            }
        }
    }

    /// Save per-payload state (hashes, sizes) for a generation.
    pub fn save_payload_states(
        gen_dir: &Path,
        states: &HashMap<String, PayloadState>,
    ) -> AppsResult<()> {
        let path = gen_dir.join(".rugix/payloads.json");
        fs::create_dir_all(path.parent().unwrap()).whatever("unable to create .rugix directory")?;
        let json =
            serde_json::to_string_pretty(states).whatever("unable to serialize payload states")?;
        rugix_fs::fsutils::atomic_write(&path, json.as_bytes())
            .whatever("unable to write payload states")?;
        Ok(())
    }

    /// Load per-payload state for a generation. Returns empty map if absent.
    pub fn load_payload_states(gen_dir: &Path) -> HashMap<String, PayloadState> {
        let path = gen_dir.join(".rugix/payloads.json");
        let Ok(content) = fs::read_to_string(&path) else {
            return HashMap::new();
        };
        serde_json::from_str(&content).unwrap_or_default()
    }

    /// Update the generation metadata to record the current time as `last_activated`.
    pub(crate) fn mark_activated(
        gen_dir: &Path,
        configuration_revision: Option<u64>,
    ) -> AppsResult<()> {
        let meta_path = gen_dir.join(".rugix/generation.json");
        let content =
            fs::read_to_string(&meta_path).whatever("unable to read generation metadata")?;
        let mut generation: AppGeneration =
            serde_json::from_str(&content).whatever("unable to parse generation metadata")?;
        generation.last_activated = Some(jiff::Timestamp::now().to_string().into());
        generation.configuration_revision = configuration_revision;
        let updated = serde_json::to_string_pretty(&generation)
            .whatever("unable to serialize generation metadata")?;
        rugix_fs::fsutils::atomic_write(&meta_path, updated.as_bytes())
            .whatever("unable to write generation metadata")?;
        Ok(())
    }

    /// List generations for a given app.
    pub fn list_generations(&self, app_name: &str) -> AppsResult<Vec<ResolvedGeneration>> {
        validate_app_name(app_name)?;
        self.read_directory_format_version(app_name)?;
        let generations_dir = self.generations_dir(app_name);
        let mut generations = Vec::new();
        if !generations_dir.exists() {
            return Ok(generations);
        }
        let entries =
            fs::read_dir(&generations_dir).whatever("unable to read generations directory")?;
        for entry in entries {
            let entry = entry.whatever("unable to read directory entry")?;
            if let Some(name) = entry.file_name().to_str()
                && let Ok(number) = name.parse::<u64>()
            {
                let gen_dir = entry.path();
                let complete = Self::is_complete(&gen_dir);
                let meta_path = gen_dir.join(".rugix").join("generation.json");
                let meta = if let Ok(content) = fs::read_to_string(&meta_path) {
                    serde_json::from_str::<AppGeneration>(&content).ok()
                } else {
                    None
                };
                let meta = meta.unwrap_or_else(|| AppGeneration::new(number, String::new()));
                generations.push(ResolvedGeneration { meta, complete });
            }
        }
        generations.sort_by_key(|g| g.meta.number);
        Ok(generations)
    }

    /// Get the generation whose component and health declarations are published.
    ///
    /// During switching, the previous generation remains published until activation
    /// succeeds. This matches the `current` symlink, including recovery of older apps.
    pub fn contribution_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        Ok(contribution_generation(&self.read_state(app_name)?))
    }

    /// Get the currently active generation number, if any.
    pub fn current_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        Ok(self
            .current_deployment(app_name)?
            .map(|deployment| deployment.generation))
    }

    /// Find the most recently activated generation (by `lastActivated` timestamp).
    ///
    /// Timestamps are parsed rather than compared as strings, because they carry
    /// fractional seconds only when those are non-zero: `…:05Z` sorts after
    /// `…:05.5Z` lexicographically. Generations activated within the same instant
    /// are ordered by generation number.
    pub fn last_activated_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        let generations = self.list_generations(app_name)?;
        let best = generations
            .iter()
            .filter_map(|generation| {
                let activated = generation
                    .meta
                    .last_activated
                    .as_deref()?
                    .parse::<jiff::Timestamp>()
                    .ok()?;
                Some((activated, generation.meta.number))
            })
            .max();
        Ok(best.map(|(_, number)| number))
    }

    /// Return the orchestrator declared by a generation.
    pub fn read_orchestrator(&self, app_name: &str, generation: u64) -> AppsResult<String> {
        validate_app_name(app_name)?;
        let manifest = manifest::load(&self.generation_dir_unchecked(app_name, generation))?;
        Ok(manifest.orchestrator.into())
    }

    /// Remove a generation directory.
    ///
    /// Removes the complete marker first so that an interrupted removal leaves
    /// the generation in an incomplete state rather than appearing valid. Stored
    /// files remain in the store until its next garbage collection.
    pub(crate) fn remove_generation(&self, app_name: &str, gen_number: u64) -> std::io::Result<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, gen_number);
        let complete_marker = gen_dir.join(".rugix/complete");
        if complete_marker.exists() {
            fs::remove_file(&complete_marker)?;
        }
        fs::remove_dir_all(&gen_dir)
    }
}
