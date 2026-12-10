//! Approved callers of a restricted function from another crate must be trivial,
//! restricted wrappers.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

use fixture_core::Grant;

#[trusted_calls::restricted]
fn wrapper(level: u32) -> Grant {
    fixture_core::grant(level)
}

#[trusted_calls::restricted]
fn computing(level: u32) -> Grant {
    fixture_core::grant(level + 1)
}

fn unrestricted(level: u32) -> Grant {
    fixture_core::grant(level)
}

fn direct() -> Grant {
    fixture_core::grant(1)
}

fn caller() -> Grant {
    wrapper(1)
}

fn main() {
    let _ = (computing(1), unrestricted(1), direct(), caller());
}
