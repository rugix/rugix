//! Rugix Ctrl device lifecycle management application.
//!
//! The binary runs early-boot initialization when invoked as the init process
//! and otherwise dispatches the Rugix Ctrl command-line interface.

mod apps;
mod boot;
mod bundle;
mod cli;
mod component_format;
mod components;
mod config;
mod daemon;
mod hooks;
mod http;
mod http_source;
mod init;
mod operations;
mod overlay;
mod payload_db;
mod slot_state;
mod state;
mod store;
mod system;
mod system_state;
mod utils;

fn main() {
    http::setup();
    let result = if utils::is_init_process() {
        init::main()
    } else {
        cli::main()
    };
    if let Err(report) = result {
        eprintln!("{report:?}");
        std::process::exit(1);
    }
}
