//! Policy entries of a crate must match its functions and markers.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

#[trusted_calls::restricted]
pub fn grant() -> u32 {
    1
}

/// Approved with the hash of an earlier version.
pub fn changed() -> u32 {
    grant() + 1
}

/// Approved, but it does not use `grant`.
pub fn idle() -> u32 {
    0
}

/// Marked, but without an entry.
#[trusted_calls::restricted]
pub fn unlisted() {}

/// Restricted in the policy, but not marked.
pub fn unmarked() {}

fn main() {}
