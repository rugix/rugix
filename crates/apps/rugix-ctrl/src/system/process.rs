//! Process-level control: init detection, rebooting, and the update lock.

use std::fs;

use reportify::ResultExt;
use xscript::Run;
use xscript::run;

use crate::error::CtrlResult;
use crate::system::boot_flows::RebootReason;

/// Indicates whether the process is the init process.
pub fn is_init_process() -> bool {
    std::process::id() == 1
}

/// Reboot the system for `reason`.
pub fn reboot(_reason: RebootReason<'_>) -> CtrlResult<()> {
    if is_init_process() {
        // Make sure that no data is lost.
        nix::unistd::sync();
        // SAFETY: The arguments are valid for `LINUX_REBOOT_CMD_RESTART2`, which takes a
        // `\0`-terminated string.
        let result = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_reboot,
                nix::libc::LINUX_REBOOT_MAGIC1,
                nix::libc::LINUX_REBOOT_MAGIC2,
                nix::libc::LINUX_REBOOT_CMD_RESTART2,
                c"",
            )
        };
        if result == -1 {
            return Err(std::io::Error::last_os_error()).whatever("unable to reboot");
        }
    } else {
        run!(["reboot"]).whatever("unable to run `reboot`")?;
    };
    Ok(())
}

/// Acquire the exclusive lock for operations that mutate system update state.
pub(crate) fn lock_update() -> CtrlResult<nix::fcntl::Flock<fs::File>> {
    fs::create_dir_all("/run/rugix").whatever("unable to create `/run/rugix`")?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open("/run/rugix/update-lock")
        .whatever("unable to open update lock file")?;
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .map_err(|(_file, errno)| errno)
        .whatever("another update is already in progress")
}
