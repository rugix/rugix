//! Confined items may be used only in the allowed modules, as values, types, or imports.

pub mod source {
    pub struct Opened;

    pub fn open() -> Opened {
        Opened
    }
}

pub mod allowed {
    pub fn open() -> crate::source::Opened {
        crate::source::open()
    }
}

pub mod other {
    use crate::source::Opened;

    pub fn open() -> Opened {
        crate::source::open()
    }
}

/// Imports the confined items through a glob, which is reported for each of them.
pub mod globbed {
    #[allow(unused_imports)]
    use crate::source::*;
}

fn main() {}
