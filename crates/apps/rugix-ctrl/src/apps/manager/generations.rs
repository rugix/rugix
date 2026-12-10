//! Creation, completion, and inspection of app generations.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

use reportify::ResultExt;
use rugix_admission::BundleVersions;
use rugix_authorization::AuthorizedInstall;
use rugix_bundle::manifest::app_exports::ManifestExport;
use rugix_bundle_core::Authentic;
use rugix_bundle_core::VerifiedBundle;
use rugix_bundle_core::VerifiedPayload;
use tracing::error;
use tracing::warn;

use super::Activation;
use super::ActivationOrder;
use super::AppLock;
use super::AppManager;
use super::ResolvedGeneration;
use super::contribution_generation;
use super::finalize_generation_with;
use super::validate_app_name;
use crate::apps::AppsResult;
use crate::apps::files::GenerationFiles;
use crate::apps::manifest;
use crate::payload_db::PayloadState;
use crate::schema::apps::AppGeneration;

/// Generation that [`AppManager::create_generation`] created for an installation and that
/// is not complete yet.
#[derive(Debug)]
pub struct PendingGeneration {
    app: String,
    number: u64,
    dir: PathBuf,
}

impl PendingGeneration {
    /// Number of the generation.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Directory of the generation.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Generation that a verified app bundle was installed into and that is complete.
///
/// Created only by [`AppManager::finalize_generation`].
#[derive(Debug)]
pub struct FinalizedGeneration<'a> {
    app: String,
    dir: PathBuf,
    bundle: &'a VerifiedBundle,
}

impl FinalizedGeneration<'_> {
    /// Permission to activate this generation, if the installation that `authorized`
    /// permits installed it.
    pub fn activation(&self, authorized: &AuthorizedInstall) -> Option<Activation<'static>> {
        authorized
            .app_activation(self.bundle)
            .filter(|permit| permit.permits(&self.app))
            .map(|_| Activation::generation(self.dir.clone()))
    }
}

impl AppManager {
    /// Allocate the next generation number and create its directory.
    ///
    /// Keep the lock for the duration of the installation that follows.
    pub fn create_generation(&self, lock: &AppLock) -> AppsResult<PendingGeneration> {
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
        // Finalization syncs the generation's own tree, which leaves the entries naming it.
        for directory in [&generations_dir, &self.app_dir(app_name), &self.apps_dir] {
            sync_directory(directory)?;
        }
        Ok(PendingGeneration {
            app: app_name.to_owned(),
            number: next,
            dir: gen_dir,
        })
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

    /// Metadata of `generation` of `app`, or `None` if it has none, as a generation whose
    /// installation was interrupted.
    pub(crate) fn generation_metadata(
        &self,
        app_name: &str,
        generation: u64,
    ) -> AppsResult<Option<AppGeneration>> {
        let path = self
            .generation_dir(app_name, generation)?
            .join(".rugix/generation.json");
        match fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content)
                .map(Some)
                .whatever("unable to parse generation metadata"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).whatever("unable to read generation metadata"),
        }
    }

    /// Versions recorded for `generation` of `app` when it was installed.
    ///
    /// Generations installed by Rugix Ctrl releases without versions have none. Fails
    /// if the recorded values are invalid.
    pub(crate) fn generation_versions(
        &self,
        app_name: &str,
        generation: u64,
    ) -> AppsResult<BundleVersions> {
        let meta = self.generation_metadata(app_name, generation)?;
        let meta = meta.as_ref();
        let products = meta
            .and_then(|meta| meta.products.as_ref())
            .map(|products| {
                products
                    .iter()
                    .map(|product| product.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        BundleVersions::parse(
            meta.and_then(|meta| meta.version.as_deref()),
            meta.and_then(|meta| meta.version_floor.as_deref()),
            &products,
            true,
        )
        .whatever("invalid versions recorded for the generation")
    }

    /// Floor that `generation` of `app` declares, if any.
    pub(crate) fn generation_floor(
        &self,
        app_name: &str,
        generation: u64,
    ) -> AppsResult<Option<String>> {
        Ok(self
            .generation_versions(app_name, generation)?
            .floor()
            .map(ToString::to_string))
    }

    /// Write generation metadata.
    pub fn write_generation_metadata(
        &self,
        gen_dir: &Path,
        generation: &AppGeneration,
    ) -> AppsResult<()> {
        let metadata = serde_json::to_string_pretty(generation)
            .whatever("unable to serialize generation metadata")?;
        rugix_fs::durable::atomic_write(
            &gen_dir.join(".rugix/generation.json"),
            metadata.as_bytes(),
        )
        .whatever("unable to write generation metadata")?;
        Ok(())
    }

    /// Mark a generation of a test as complete without installing a bundle.
    #[cfg(test)]
    pub fn mark_complete(gen_dir: &Path) -> AppsResult<()> {
        Self::write_complete_marker(gen_dir)
    }

    /// Mark a generation as complete (all payloads have been fully written).
    ///
    /// The marker file is fsynced, and the parent directory is fsynced afterwards,
    /// so that the marker survives a crash.
    fn write_complete_marker(gen_dir: &Path) -> AppsResult<()> {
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
    ///
    /// Requiring the [`VerifiedBundle`] of the app keeps a generation from being marked
    /// complete unless every payload of the bundle installed into it was verified.
    ///
    /// Finalizing consumes the `pending` generation, so that only its first completion
    /// yields a [`FinalizedGeneration`] and with it the permission to activate it.
    pub fn finalize_generation<'a>(
        &self,
        lock: &AppLock,
        pending: PendingGeneration,
        bundle: &'a VerifiedBundle,
    ) -> AppsResult<FinalizedGeneration<'a>> {
        let app = lock.app();
        if bundle.scope() != &rugix_admission::Scope::App(app.to_owned()) {
            reportify::bail!("bundle did not install app {app:?}");
        }
        let gen_dir = self.generation_dir_unchecked(app, pending.number);
        if pending.app != app || pending.dir != gen_dir {
            reportify::bail!("generation does not belong to app {app:?} of this app manager");
        }
        if Self::completion(&gen_dir).whatever("unable to check generation completion")? {
            reportify::bail!("generation {} is already complete", pending.number);
        }
        // Record the versions that the authenticated header declares, which later
        // activations of the generation are checked against.
        let versions = bundle.versions();
        if !gen_dir.join(".rugix/generation.json").exists() {
            self.write_generation_metadata(
                &gen_dir,
                &AppGeneration::new(pending.number, jiff::Timestamp::now().to_string()),
            )?;
        }
        update_generation_metadata(&gen_dir, |generation| {
            generation.version = versions.version().map(|version| version.to_string().into());
            generation.version_floor = versions.floor().map(|floor| floor.to_string().into());
            generation.products = (!versions.products().is_empty()).then(|| {
                versions
                    .products()
                    .iter()
                    .map(|product| product.as_str().into())
                    .collect()
            });
        })?;
        finalize_generation_with(
            || {
                rugix_fs::durable::sync_tree(&gen_dir)
                    .whatever("unable to synchronize app generation")
            },
            || Self::write_complete_marker(&gen_dir),
        )?;
        Ok(FinalizedGeneration {
            app: app.to_owned(),
            dir: gen_dir,
            bundle,
        })
    }

    /// Check whether a generation is complete (fully installed).
    ///
    /// Fails if the completion marker cannot be checked.
    pub fn completion(gen_dir: &Path) -> std::io::Result<bool> {
        match fs::symlink_metadata(gen_dir.join(".rugix/complete")) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Check whether a generation is known to be complete (fully installed).
    pub fn is_complete(gen_dir: &Path) -> bool {
        Self::completion(gen_dir).unwrap_or(false)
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

    /// Save the state of the verified payloads installed into a generation, by path.
    ///
    /// Later delta payloads apply to the recorded files, so only verified payloads are
    /// recorded.
    pub fn save_payload_states(
        gen_dir: &Path,
        payloads: &HashMap<String, &VerifiedPayload<Authentic>>,
    ) -> AppsResult<()> {
        let states = payloads
            .iter()
            .map(|(path, payload)| (path.clone(), PayloadState::recorded(payload)))
            .collect();
        Self::write_payload_states(gen_dir, &states)
    }

    /// Save payload states of a test without installing a bundle.
    #[cfg(test)]
    pub fn save_payload_states_for_tests(
        gen_dir: &Path,
        states: &HashMap<String, PayloadState>,
    ) -> AppsResult<()> {
        Self::write_payload_states(gen_dir, states)
    }

    fn write_payload_states(
        gen_dir: &Path,
        states: &HashMap<String, PayloadState>,
    ) -> AppsResult<()> {
        let path = gen_dir.join(".rugix/payloads.json");
        fs::create_dir_all(path.parent().unwrap()).whatever("unable to create .rugix directory")?;
        let json =
            serde_json::to_string_pretty(states).whatever("unable to serialize payload states")?;
        rugix_fs::durable::atomic_write(&path, json.as_bytes())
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

    /// Record an activation of a generation with the current time and the next activation
    /// sequence of the app.
    ///
    /// Earlier Rugix Ctrl versions record activations without a sequence, for example
    /// after a downgrade. Those activated after the newest activation with a sequence,
    /// judged by their time, first get the following sequences in the order of their
    /// time, so that they keep their place before this activation.
    pub(crate) fn mark_activated(
        &self,
        app_name: &str,
        gen_dir: &Path,
        configuration_revision: Option<u64>,
    ) -> AppsResult<()> {
        let mut generations = self.list_generations(app_name)?;
        let mut sequence = generations
            .iter()
            .filter_map(|generation| generation.meta.activation_sequence)
            .max()
            .unwrap_or(0);
        generations.retain(|generation| {
            generation
                .activation_order
                .is_some_and(|order| order.needs_sequence())
        });
        generations.sort_by_key(|generation| generation.activation_order);
        for generation in generations {
            sequence = next_sequence(sequence)?;
            update_generation_metadata(
                &self.generation_dir_unchecked(app_name, generation.meta.number),
                |generation| generation.activation_sequence = Some(sequence),
            )?;
        }
        let sequence = next_sequence(sequence)?;
        update_generation_metadata(gen_dir, |generation| {
            generation.last_activated = Some(jiff::Timestamp::now().to_string().into());
            generation.activation_sequence = Some(sequence);
            generation.configuration_revision = configuration_revision;
        })
    }

    /// List generations for a given app.
    pub fn list_generations(&self, app_name: &str) -> AppsResult<Vec<ResolvedGeneration>> {
        validate_app_name(app_name)?;
        self.read_directory_format_version(app_name)?;
        let generations_dir = self.generations_dir(app_name);
        let mut generations = Vec::new();
        let entries = match fs::read_dir(&generations_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(generations),
            Err(error) => return Err(error).whatever("unable to read generations directory"),
        };
        for entry in entries {
            let entry = entry.whatever("unable to read directory entry")?;
            if let Some(name) = entry.file_name().to_str()
                && let Ok(number) = name.parse::<u64>()
            {
                let gen_dir = entry.path();
                let complete = Self::completion(&gen_dir);
                if let Err(error) = &complete {
                    warn!(path = ?gen_dir, %error, "unable to check whether generation is complete");
                }
                let meta_path = gen_dir.join(".rugix").join("generation.json");
                let meta = match fs::read_to_string(&meta_path) {
                    Ok(content) => serde_json::from_str::<AppGeneration>(&content)
                        .map(Some)
                        .map_err(|error| error.to_string()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(error.to_string()),
                };
                if let Err(error) = &meta {
                    warn!(path = ?meta_path, %error, "unable to read generation metadata");
                }
                let known = meta.is_ok() && complete.is_ok();
                let meta = meta
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| AppGeneration::new(number, String::new()));
                generations.push(ResolvedGeneration {
                    meta,
                    complete: complete.unwrap_or(false),
                    known,
                    activation_order: None,
                });
            }
        }
        generations.sort_by_key(|g| g.meta.number);
        ActivationOrder::assign(&mut generations);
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

    /// Find the most recently activated generation.
    pub fn last_activated_generation(&self, app_name: &str) -> AppsResult<Option<u64>> {
        validate_app_name(app_name)?;
        let generations = self.list_generations(app_name)?;
        let best = generations
            .iter()
            .filter_map(|generation| generation.activation_order)
            .max()
            .map(|order| order.generation());
        Ok(best)
    }

    /// Return the orchestrator declared by a generation.
    pub fn read_orchestrator(&self, app_name: &str, generation: u64) -> AppsResult<String> {
        validate_app_name(app_name)?;
        let manifest = manifest::load(&self.generation_dir_unchecked(app_name, generation))?;
        Ok(manifest.orchestrator.into())
    }

    /// Return the exports declared by a generation that Rugix Ctrl can fully interpret.
    pub fn read_exports(&self, app_name: &str, generation: u64) -> AppsResult<Vec<ManifestExport>> {
        validate_app_name(app_name)?;
        manifest::load_exports(&self.generation_dir_unchecked(app_name, generation))
    }

    /// Remove a generation directory.
    ///
    /// Removes the complete marker durably first so that an interrupted removal leaves
    /// the generation in an incomplete state rather than appearing valid. Stored
    /// files remain in the store until its next garbage collection.
    pub(crate) fn remove_generation(&self, app_name: &str, gen_number: u64) -> std::io::Result<()> {
        let gen_dir = self.generation_dir_unchecked(app_name, gen_number);
        let rugix_dir = gen_dir.join(".rugix");
        match fs::remove_file(rugix_dir.join("complete")) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // Synchronizing even without a marker completes an earlier removal whose
        // synchronization failed.
        match fs::File::open(&rugix_dir) {
            Ok(directory) => directory.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::remove_dir_all(&gen_dir)
    }
}

/// Synchronize a directory, so that entries created in it survive a crash.
pub(super) fn sync_directory(directory: &Path) -> AppsResult<()> {
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .whatever_with(|_| format!("unable to synchronize directory {directory:?}"))
}

/// Sequence following `sequence`.
fn next_sequence(sequence: u64) -> AppsResult<u64> {
    sequence
        .checked_add(1)
        .ok_or_else(|| reportify::whatever!("activation sequence is exhausted"))
}

/// Durably update the metadata of a generation.
fn update_generation_metadata(
    gen_dir: &Path,
    update: impl FnOnce(&mut AppGeneration),
) -> AppsResult<()> {
    let meta_path = gen_dir.join(".rugix/generation.json");
    let content = fs::read_to_string(&meta_path).whatever("unable to read generation metadata")?;
    let mut generation: AppGeneration =
        serde_json::from_str(&content).whatever("unable to parse generation metadata")?;
    update(&mut generation);
    let updated = serde_json::to_string_pretty(&generation)
        .whatever("unable to serialize generation metadata")?;
    rugix_fs::durable::atomic_write(&meta_path, updated.as_bytes())
        .whatever("unable to write generation metadata")
}
