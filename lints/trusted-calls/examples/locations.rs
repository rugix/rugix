//! The line that a macro of a dependency embeds does not change the hash of a caller.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

#[trusted_calls::restricted]
pub fn grant(line: u32) -> u32 {
    line
}

/// Approved with the same hash as `second::located`, although its line differs.
mod first {
    pub fn located() -> u32 {
        crate::grant(fixture_core::located!())
    }
}

mod second {
    // This comment moves the call to another line than in `first`.
    pub fn located() -> u32 {
        crate::grant(fixture_core::located!())
    }
}

fn main() {
    let _ = (first::located(), second::located());
}
