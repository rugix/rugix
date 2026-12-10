//! Every form of use of a restricted function outside its approved callers is reported.

#![feature(register_tool)]
#![register_tool(trusted_calls)]

#[trusted_calls::restricted]
pub fn grant() -> u32 {
    1
}

pub struct Thing;

impl Thing {
    #[trusted_calls::restricted]
    pub fn new() -> Self {
        Thing
    }

    #[trusted_calls::restricted]
    pub fn renew(&self) -> Self {
        Thing
    }

    pub fn make() -> Self {
        Self::new()
    }
}

/// Approved, also for the use in its closure.
pub fn approved() -> u32 {
    let closure = || grant();
    closure() + grant()
}

/// Approved for `Thing::new` and `Thing::renew`.
pub fn approved_thing() -> Thing {
    Thing::new().renew()
}

pub fn call() -> u32 {
    grant()
}

pub fn pointer() -> Option<u32> {
    true.then(grant)
}

mod renamed {
    use super::grant as other;

    pub fn call() -> u32 {
        other()
    }
}

macro_rules! granted {
    () => {
        grant()
    };
}

pub fn expanded() -> u32 {
    granted!()
}

pub fn method(thing: &Thing) -> Thing {
    thing.renew()
}

pub fn qualified() -> Thing {
    <Thing>::new()
}

static POINTER: fn() -> u32 = grant;

fn main() {
    let _ = (POINTER, renamed::call());
}
