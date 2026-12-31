//! Commands managing apps.

use std::fs::{self};
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;
use reportify::whatever;
use rugix_fs::path::ValidatedRelativePath;
use tracing::info;

use crate::apps::logs::LogQuery;
use crate::cli::args::AppsCommand;
use crate::cli::args::AppsConfigurationCommand;
use crate::cli::args::AppsServiceManagerCommand;
use crate::cli::args::AppsSystemdCommand;
use crate::cli::exec::execute_operation;
use crate::cli::exec::execute_operation_with;
use crate::cli::source::read_explicit_root_certificate;
use crate::cli::source::read_key_envelopes;
use crate::cli::source::resolve_cli_bundle_source;
use crate::components::ComponentSource;
use crate::error::CtrlResult;
use crate::operations::apps::ActivateApp;
use crate::operations::apps::DeactivateApp;
use crate::operations::apps::GarbageCollectApps;
use crate::operations::apps::ListApps;
use crate::operations::apps::QueryApp;
use crate::operations::apps::QueryAppConfiguration;
use crate::operations::apps::QueryAppConfigurationSchema;
use crate::operations::apps::QueryAppLogs;
use crate::operations::apps::RemoveApp;
use crate::operations::apps::RollbackApp;
use crate::operations::apps::SetAppConfiguration;
use crate::operations::apps::StartApp;
use crate::operations::apps::StopApp;
use crate::operations::install::BundleInstallOptions;
use crate::operations::install::InstallBundle;
use crate::operations::install::InstallTarget;
use crate::payload_db::{self};
use crate::schema::output::AppFileOutput;
use crate::schema::output::AppLogRecord;

/// Run a `apps` subcommand.
pub(crate) fn run(cmd: &AppsCommand) -> CtrlResult<()> {
    match cmd {
        AppsCommand::Install {
            bundle,
            config,
            origin,
            no_activate,
            insecure_skip_bundle_verification,
            skip_compatibility_check,
            insecure_allow_downgrade,
            root_cert,
            bundle_hash,
            key_envelopes,
            http,
        } => {
            let (source, input) =
                resolve_cli_bundle_source(bundle, http, "unable to open app bundle")?;
            let operation = InstallBundle {
                source,
                target: InstallTarget::Apps,
                options: BundleInstallOptions {
                    bundle_hash: *bundle_hash,
                    root_cert: read_explicit_root_certificate(root_cert.as_deref())?,
                    insecure_skip_bundle_verification: *insecure_skip_bundle_verification,
                    skip_compatibility_check: *skip_compatibility_check,
                    allow_downgrade: *insecure_allow_downgrade,
                    key_envelopes: read_key_envelopes(key_envelopes)?,
                    app_configuration: config.as_deref().map(read_app_configuration).transpose()?,
                    app_origin: origin.clone(),
                    skip_app_activation: *no_activate,
                },
            };
            execute_operation(operation, input)?;
        }
        AppsCommand::List => {
            let entries = execute_operation(ListApps, ())?;
            rugix_cli::json::print_json(&entries, false)
                .whatever("unable to write apps list to stdout")?;
        }
        AppsCommand::Info { app } => {
            let output = execute_operation(QueryApp { name: app.clone() }, ())?;
            rugix_cli::json::print_json(&output, false)
                .whatever("unable to write app info to stdout")?;
        }
        AppsCommand::Config(config_cmd) => match config_cmd {
            AppsConfigurationCommand::Get { app } => {
                let output = execute_operation(QueryAppConfiguration { name: app.clone() }, ())?;
                rugix_cli::json::print_json(&output, false)
                    .whatever("unable to write app configuration to stdout")?;
            }
            AppsConfigurationCommand::Schema { app } => {
                let output =
                    execute_operation(QueryAppConfigurationSchema { name: app.clone() }, ())?;
                rugix_cli::json::print_json(&output, false)
                    .whatever("unable to write app configuration schema to stdout")?;
            }
            AppsConfigurationCommand::Set { app, source } => {
                let content = if source == "-" {
                    let mut content = String::new();
                    io::stdin()
                        .read_to_string(&mut content)
                        .whatever("unable to read app configuration from stdin")?;
                    content
                } else {
                    fs::read_to_string(source).whatever("unable to read app configuration file")?
                };
                let configuration = crate::apps::configuration::parse(&content)
                    .whatever("unable to parse app configuration")?;
                let output = execute_operation(
                    SetAppConfiguration {
                        name: app.clone(),
                        configuration,
                    },
                    (),
                )?;
                rugix_cli::json::print_json(&output, false)
                    .whatever("unable to write app configuration result to stdout")?;
            }
        },
        AppsCommand::Activate {
            app,
            generation,
            config,
            skip_compatibility_check,
            insecure_allow_downgrade,
        } => {
            execute_operation(
                ActivateApp {
                    name: app.clone(),
                    generation: *generation,
                    configuration: config.as_deref().map(read_app_configuration).transpose()?,
                    skip_compatibility_check: *skip_compatibility_check,
                    allow_downgrade: *insecure_allow_downgrade,
                },
                (),
            )?;
        }
        AppsCommand::Deactivate {
            app,
            skip_compatibility_check,
        } => {
            execute_operation(
                DeactivateApp {
                    name: app.clone(),
                    skip_compatibility_check: *skip_compatibility_check,
                },
                (),
            )?;
        }
        AppsCommand::Start { app } => {
            execute_operation(StartApp { name: app.clone() }, ())?;
        }
        AppsCommand::Stop { app } => {
            execute_operation(StopApp { name: app.clone() }, ())?;
        }
        AppsCommand::Rollback {
            app,
            skip_compatibility_check,
            insecure_allow_downgrade,
        } => {
            execute_operation(
                RollbackApp {
                    name: app.clone(),
                    skip_compatibility_check: *skip_compatibility_check,
                    allow_downgrade: *insecure_allow_downgrade,
                },
                (),
            )?;
        }
        AppsCommand::Remove {
            app,
            skip_compatibility_check,
        } => {
            execute_operation(
                RemoveApp {
                    name: app.clone(),
                    skip_compatibility_check: *skip_compatibility_check,
                },
                (),
            )?;
        }
        AppsCommand::Generations { app } => {
            let output = execute_operation(QueryApp { name: app.clone() }, ())?;
            rugix_cli::json::print_json(&output.generations, false)
                .whatever("unable to write generations to stdout")?;
        }
        AppsCommand::Logs {
            app,
            lines,
            since,
            until,
            json,
        } => {
            let query = LogQuery {
                lines: *lines,
                since: *since,
                until: *until,
            };
            let mut records = Vec::new();
            execute_operation_with(
                QueryAppLogs {
                    name: app.clone(),
                    query,
                },
                (),
                &mut |record| records.push(record),
            )?;
            match print_log_records(&records, *json) {
                // The reader, for example, `head`, does not want more records.
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                result => result.whatever("unable to write logs to stdout")?,
            }
        }
        AppsCommand::Files { app, generation } => {
            let manager = load_cli_app_manager()?;
            let generation = resolve_cli_generation(&manager, app, *generation)?;
            let files = manager
                .generation_files(app, generation)
                .whatever("unable to access generation files")?
                .list()
                .whatever("unable to list generation files")?;
            let output = files
                .into_iter()
                .map(|file| {
                    let mut hashes = file
                        .state
                        .hashes
                        .values()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>();
                    hashes.sort();
                    AppFileOutput::new(
                        file.path,
                        hashes
                            .into_iter()
                            .map(Into::into)
                            .collect::<Vec<_>>()
                            .into(),
                    )
                    .with_size(file.state.size.map(|size| size.get()))
                    .with_object(file.object.map(|object| object.to_string().into()))
                })
                .collect::<Vec<_>>();
            rugix_cli::json::print_json(&output, false)
                .whatever("unable to write generation files to stdout")?;
        }
        AppsCommand::Cat {
            app,
            path,
            generation,
        } => {
            let manager = load_cli_app_manager()?;
            let generation = resolve_cli_generation(&manager, app, *generation)?;
            let path = ValidatedRelativePath::new(path.clone()).whatever("invalid file path")?;
            let mut file = manager
                .generation_files(app, generation)
                .whatever("unable to access generation files")?
                .open(&path)
                .whatever("unable to open generation file")?;
            io::copy(&mut file, &mut io::stdout().lock())
                .whatever("unable to write file to stdout")?;
        }
        AppsCommand::Gc { app, keep } => {
            let results = execute_operation(
                GarbageCollectApps {
                    name: app.clone(),
                    keep: *keep,
                },
                (),
            )?;
            rugix_cli::json::print_json(&results, false)
                .whatever("unable to write gc output to stdout")?;
        }
        AppsCommand::Recover => {
            let manager = load_cli_app_manager()?;
            let device = crate::trust::DeviceConfiguration::load()?;
            let policy = device.admission_policy()?;
            manager
                .recover_all(
                    policy.bundles(),
                    ComponentSource::from_config(device.config()),
                )
                .whatever("recovery failed")?;
        }
        AppsCommand::CreateIndex {
            app,
            chunker,
            hash_algorithm,
            path,
            generation,
        } => {
            let manager = load_cli_app_manager()?;
            let gen_number = resolve_cli_generation(&manager, app, *generation)?;
            let gen_dir = manager
                .generation_dir(app, gen_number)
                .whatever("invalid app name")?;
            // Stored files need no index because the store offers their chunks.
            let files = manager
                .generation_files(app, gen_number)
                .whatever("unable to access generation files")?
                .list()
                .whatever("unable to list generation files")?;
            let paths: Vec<String> = match path {
                Some(p) => {
                    if files
                        .iter()
                        .any(|file| &file.path == p && file.object.is_some())
                    {
                        bail!("file {p} is kept in the store and needs no block index");
                    }
                    vec![p.clone()]
                }
                None => files
                    .into_iter()
                    .filter(|file| file.object.is_none())
                    .map(|file| file.path)
                    .collect(),
            };
            for payload_path in &paths {
                let payload_path = ValidatedRelativePath::new(payload_path.clone())
                    .whatever("invalid app-file path")?;
                let data_file = gen_dir.join(&payload_path);
                if !data_file.exists() {
                    bail!("file {payload_path} not found in generation {gen_number} of app {app}");
                }
                info!(app = %app, path = %payload_path, "creating block index");
                payload_db::add_app_file_index(
                    &gen_dir,
                    payload_path.as_str(),
                    &data_file,
                    chunker,
                    hash_algorithm,
                )?;
            }
        }
        AppsCommand::ServiceManager(sm_cmd) => {
            let manager = load_cli_app_manager()?;
            match sm_cmd {
                AppsServiceManagerCommand::Systemd(systemd_cmd) => match systemd_cmd {
                    AppsSystemdCommand::RestoreUnits => {
                        crate::apps::systemd::restore::restore_units(&manager)
                            .whatever("failed to restore app units")?;
                    }
                },
            }
        }
    };
    Ok(())
}

/// Read and parse an application configuration document.
fn read_app_configuration(path: &Path) -> CtrlResult<crate::schema::apps::AppConfiguration> {
    let content = fs::read_to_string(path).whatever("unable to read app configuration file")?;
    crate::apps::configuration::parse(&content).whatever("unable to parse app configuration")
}

/// Print log records as text or as JSON objects, one per line.
///
/// A record spans several lines of text if its message does.
fn print_log_records(records: &[AppLogRecord], json: bool) -> io::Result<()> {
    if json {
        return records
            .iter()
            .try_for_each(|record| rugix_cli::json::print_json(record, true));
    }
    let mut stdout = io::stdout().lock();
    for record in records {
        crate::apps::logs::write_text(&mut stdout, record)?;
    }
    stdout.flush()
}

/// Resolve an optional generation argument, defaulting to the active generation.
fn resolve_cli_generation(
    manager: &crate::apps::manager::AppManager,
    app: &str,
    generation: Option<u64>,
) -> CtrlResult<u64> {
    match generation {
        Some(generation) => Ok(generation),
        None => manager
            .current_generation(app)
            .whatever("unable to read app state")?
            .ok_or_else(|| whatever!("no active generation for app {app}")),
    }
}

pub(crate) fn load_cli_app_manager() -> CtrlResult<crate::apps::manager::AppManager> {
    crate::apps::open_manager().whatever("unable to open app manager")
}
