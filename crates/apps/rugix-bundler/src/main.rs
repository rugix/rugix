//! Command-line interface for constructing and signing Rugix bundles.

use clap::Parser;
use rugix_bundle::BundleResult;

use crate::args::AppsCmd;
use crate::args::AppsPackCmd;
use crate::args::Args;
use crate::args::Cmd;

mod apps;
mod args;
mod delta;
mod encryption;
mod inspect;
mod signatures;
mod simulation;
mod unpack;
mod versioning;

fn main() -> BundleResult<()> {
    let args = Args::parse();
    let _guard = si_observability::Initializer::new("RUGIX")
        .logging_args(&args.logging)
        .init();
    match args.cmd {
        Cmd::Bundle(create_cmd) => {
            let mut manifest = rugix_bundle::builder::read_manifest(&create_cmd.src)?;
            create_cmd.versioning.apply(&mut manifest);
            let hash = rugix_bundle::builder::pack_manifest(
                &create_cmd.src,
                manifest,
                &create_cmd.dst,
                encryption::encryption(&create_cmd.encryption)?.as_ref(),
            )?;
            println!("{hash}");
        }
        Cmd::Unpack(cmd) => unpack::unpack(&cmd.src, &cmd.out, cmd.content_key.as_deref())?,
        Cmd::Extract(cmd) => unpack::extract(&cmd)?,
        Cmd::PrintStructure(cmd) => inspect::print_structure(&cmd)?,
        Cmd::Hash(hash_cmd) => {
            let hash = rugix_bundle::bundle_hash(&hash_cmd.bundle)?;
            println!("{hash}");
        }
        Cmd::Inspect(cmd) => inspect::inspect(&cmd)?,
        Cmd::Apps(AppsCmd::Pack(pack_cmd)) => match *pack_cmd {
            AppsPackCmd::DockerCompose(cmd) => apps::pack_docker_compose(&cmd)?,
            AppsPackCmd::Binary(cmd) => apps::pack_binary(&cmd)?,
            AppsPackCmd::Generic(cmd) => apps::pack_generic(&cmd)?,
        },
        Cmd::Delta(cmd) => delta::delta(&cmd)?,
        Cmd::Simulator(cmd) => simulation::run(&cmd)?,
        Cmd::Signatures(cmd) => signatures::run(cmd)?,
        Cmd::Encryption(cmd) => encryption::run(&cmd)?,
    }
    Ok(())
}
