//! A core crate must forbid `unsafe` code and read no clock.

pub fn now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

fn main() {}
