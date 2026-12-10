//! A crate that can reach a restricted function may use only the allowed `cfg`
//! predicates.

#![feature(register_tool)]
#![register_tool(trusted_calls)]
#![cfg_attr(dylint_lib = "trusted_calls", allow(dead_code))]

#[trusted_calls::restricted]
pub fn grant() -> u32 {
    1
}

pub fn approved() -> u32 {
    grant()
}

#[cfg(test)]
mod tests {}

#[cfg(target_arch = "x86_64")]
pub fn architecture() {}

#[cfg(not(dylint_lib = "trusted_calls"))]
pub fn hidden() {}

pub fn debug() -> bool {
    cfg!(debug_assertions)
}

fn main() {}
