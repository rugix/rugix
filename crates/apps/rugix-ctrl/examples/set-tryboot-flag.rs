//! Set the tryboot flag through the Raspberry Pi firmware, printing it before and after.

use std::io;

fn main() -> io::Result<()> {
    println!("tryboot: {}", rugix_boot::rpi::get_tryboot_flag()?);
    rugix_boot::rpi::set_tryboot_flag(true)?;
    println!("tryboot: {}", rugix_boot::rpi::get_tryboot_flag()?);
    Ok(())
}
