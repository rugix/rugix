//! A crate with a restricted function, for the cross-crate fixtures.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

/// A value that only approved callers may create.
pub struct Grant(pub u32);

#[trusted_calls::restricted]
pub fn grant(level: u32) -> Grant {
    Grant(level)
}

/// Expands to the line of its call, as the callsite metadata of logging macros do.
#[macro_export]
macro_rules! located {
    () => {
        line!()
    };
}
