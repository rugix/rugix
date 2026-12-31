//! Rugix Ctrl device lifecycle management application.
//!
//! The binary runs early-boot initialization when invoked as the init process
//! and otherwise dispatches the Rugix Ctrl command-line interface.

mod admission;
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
mod versions;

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
