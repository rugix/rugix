//! Rebinding an import changes the hash of a caller that does not change itself, and so
//! does changing a file that it includes.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

mod a {
    pub fn helper() -> u32 {
        1
    }
}

mod b {
    pub fn helper() -> u32 {
        2
    }
}

// The policy approved `pinned` while it imported `a::helper`.
use b::helper;

#[trusted_calls::restricted]
pub fn grant(value: u32) -> u32 {
    value
}

pub fn pinned() -> u32 {
    grant(helper())
}

// The policy approved `included` while `included.txt` held other text.
pub fn included() -> u32 {
    grant(include_str!("included.txt").len() as u32)
}

fn main() {
    let _ = a::helper();
}
