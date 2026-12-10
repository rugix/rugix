//! Rugix Ctrl device lifecycle management application.
//!
//! The binary runs early-boot initialization when invoked as the init process
//! and otherwise dispatches the Rugix Ctrl command-line interface.
//!
//! The functions that create the values the trusted core restricts are pinned in
//! `trusted-calls.toml` at the root of the repository, together with their callers. The
//! `trusted_calls` lint in `lints/trusted-calls` checks the policy.

#![cfg_attr(
    dylint_lib = "trusted_calls",
    feature(register_tool),
    register_tool(trusted_calls)
)]

mod apps;
mod bundle;
mod cli;
mod components;
mod config;
mod daemon;
mod error;
mod flags;
mod hooks;
mod http_source;
mod init;
mod operations;
mod paths;
mod payload_db;
mod schema;
mod state;
mod system;
mod trust;

fn main() {
    http_source::setup_tls();
    let result = if system::process::is_init_process() {
        init::main()
    } else {
        cli::main()
    };
    if let Err(report) = result {
        eprintln!("{report:?}");
        std::process::exit(1);
    }
}
