//! The lines that `tracing` records in its callsite metadata do not change the hash of a
//! caller, while other location literals do.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

#[trusted_calls::restricted]
pub fn grant(line: u32) -> u32 {
    line
}

// The policy approved the callers while they were one line lower in this file.

pub fn logged() -> u32 {
    tracing::info!("granting");
    grant(1)
}

/// A location that the caller passes to a logging macro is a value of the caller.
pub fn argued() -> u32 {
    tracing::info!(line = line!(), "granting");
    grant(1)
}

/// A location outside a logging macro may affect what the caller does.
pub fn located() -> u32 {
    grant(fixture_core::located!())
}

fn main() {
    let _ = (logged(), argued(), located());
}
