//! Raspberry Pi-specific functionality: the firmware's one-time boot flag,
//! `autoboot.txt`, and the kernel command line.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nix::libc::c_char;
use nix::libc::c_int;
use reportify::Report;
use reportify::ResultExt;
use rugix_fs::durable::atomic_write;

use crate::BootPatchError;
use crate::RUGIX_CTRL_INIT;
use crate::uboot::UBootEnv;
use crate::uboot::UBootEnvLoadError;

/// Point `cmdline.txt` and `boot.env` in a boot partition at the given root device, such
/// as `PARTUUID=...`.
///
/// Replaces the `root` and `panic` arguments of the existing command line, setting
/// `panic=60`, and removes `quiet`. With `overwrite_init`, Rugix Ctrl becomes the init
/// process. Otherwise, the `init` argument is kept.
pub fn patch_boot(
    path: impl AsRef<Path>,
    root: impl AsRef<str>,
    overwrite_init: bool,
) -> Result<(), Report<BootPatchError>> {
    fn _patch_cmdline(
        path: &Path,
        root: &str,
        overwrite_init: bool,
    ) -> Result<(), Report<BootPatchError>> {
        let cmdline_path = path.join("cmdline.txt");
        let cmdline = fs::read_to_string(&cmdline_path)
            .whatever("unable to read `cmdline.txt` from boot partition")?;
        let boot_env_path = path.join("boot.env");
        // Load the environment first, so an invalid one leaves `cmdline.txt` unchanged.
        let mut env = match UBootEnv::load(&boot_env_path) {
            Ok(env) => env,
            Err(UBootEnvLoadError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                UBootEnv::new()
            }
            Err(error) => return Err(error).whatever("unable to load U-Boot environment"),
        };
        let mut parts = cmdline
            .split_ascii_whitespace()
            .filter(|part| {
                let key = part.split_once('=').map_or(*part, |(key, _)| key);
                key != "root"
                    && (!overwrite_init || key != "init")
                    && key != "panic"
                    && key != "quiet"
            })
            .map(str::to_owned)
            .collect::<Vec<_>>();
        parts.push("panic=60".to_owned());
        parts.push(format!("root={root}"));
        if overwrite_init {
            parts.push(format!("init={RUGIX_CTRL_INIT}"));
        }
        let cmdline_value = parts.join(" ");
        env.set("bootargs", &cmdline_value);
        let env_bytes = env
            .to_bytes()
            .whatever("unable to encode U-Boot environment")?;
        atomic_write(&cmdline_path, cmdline_value.as_bytes())
            .whatever("unable to write `cmdline.txt` to boot partition")?;
        atomic_write(&boot_env_path, &env_bytes).whatever("unable to save U-Boot environment")?;
        Ok(())
    }
    _patch_cmdline(path.as_ref(), root.as_ref(), overwrite_init)
}

/// Check whether the device is a Raspberry Pi.
pub fn is_raspberry_pi() -> bool {
    // We simply check whether the VCIO device for communicating with Raspberry Pi's
    // firmware exists. If the VCIO device does not exist, the device may still be a
    // Raspberry Pi, however, we would be unable to interact with its firmware.
    Vcio::exists()
}

/// Retrieve the tryboot flag from Raspberry Pi's firmware.
pub fn get_tryboot_flag() -> io::Result<bool> {
    let vcio = Vcio::open()?;
    Ok(get_reboot_flags(&vcio)? & 1 != 0)
}

/// Set the tryboot flag via Raspberry Pi's firmware.
///
/// This function is based on the implementation of Raspberry Pi's Linux driver:
/// <https://github.com/raspberrypi/linux/blob/085e8b4e0e1268ab82245e3433fb33399720b7ff/drivers/firmware/raspberrypi.c#L191>
pub fn set_tryboot_flag(tryboot: bool) -> io::Result<()> {
    let vcio = Vcio::open()?;
    set_reboot_flags(&vcio, u32::from(tryboot))?;
    Ok(())
}

/// Request tag for retrieving reboot flags.
const RPI_FIRMWARE_GET_REBOOT_FLAGS: u32 = 0x00030064_u32;
/// Request tag for setting reboot flags.
const RPI_FIRMWARE_SET_REBOOT_FLAGS: u32 = 0x00038064_u32;

/// Status code indicating a request.
const RPI_FIRMWARE_STATUS_REQUEST: u32 = 0x00000000_u32;
/// Status code indicating success.
const RPI_FIRMWARE_STATUS_SUCCESS: u32 = 0x80000000_u32;

/// Offset of the status code in the buffer.
const BUFFER_STATUS_OFFSET: usize = 1;

/// Offset of the reboot flags in the buffer.
const BUFFER_REBOOT_FLAGS_OFFSET: usize = 5;

/// Retrieve the current reboot flags from Raspberry Pi's firmware.
fn get_reboot_flags(vcio: &Vcio) -> io::Result<u32> {
    let mut buffer = encode_reboot_flags_request(RPI_FIRMWARE_GET_REBOOT_FLAGS, 0);
    // SAFETY: The buffer is a valid request of the property interface.
    unsafe {
        vcio.ioctl_property(&mut buffer)?;
    }
    if buffer[BUFFER_STATUS_OFFSET] != RPI_FIRMWARE_STATUS_SUCCESS {
        return Err(io::Error::other(format!(
            "unable to retrieve reboot flags from Raspberry Pi's firmware (0x{:08X})",
            buffer[BUFFER_STATUS_OFFSET]
        )));
    }
    Ok(buffer[BUFFER_REBOOT_FLAGS_OFFSET])
}

/// Set the current reboot flags via Raspberry Pi's firmware.
fn set_reboot_flags(vcio: &Vcio, flags: u32) -> io::Result<u32> {
    let mut buffer = encode_reboot_flags_request(RPI_FIRMWARE_SET_REBOOT_FLAGS, flags);
    // SAFETY: The buffer is a valid request of the property interface.
    unsafe {
        vcio.ioctl_property(&mut buffer)?;
    }
    if buffer[BUFFER_STATUS_OFFSET] != RPI_FIRMWARE_STATUS_SUCCESS {
        return Err(io::Error::other(format!(
            "unable to set reboot flags via Raspberry Pi's firmware (0x{:08X})",
            buffer[BUFFER_STATUS_OFFSET]
        )));
    }
    Ok(buffer[BUFFER_REBOOT_FLAGS_OFFSET])
}

/// Encode a request for retrieving or setting reboot flags.
fn encode_reboot_flags_request(tag: u32, flags: u32) -> [u32; 7] {
    [
        7 * 4,                       // Size of the buffer in bytes.
        RPI_FIRMWARE_STATUS_REQUEST, // Status code.
        tag,                         // Tag of the request.
        4,                           // Size of the value buffer in bytes.
        0,                           // Tag request code.
        flags,                       // Reboot flags.
        0,                           // End tag.
    ]
}

/// Path to the VCIO device for communicating with Raspberry Pi's firmware.
const VCIO_PATH: &str = "/dev/vcio";

/// Handle to the VCIO device.
#[derive(Debug)]
struct Vcio {
    /// Underlying file descriptor.
    fd: OwnedFd,
}

impl Vcio {
    /// Check whether the VCIO device exists.
    pub fn exists() -> bool {
        Path::new(VCIO_PATH).exists()
    }

    /// Open a handle to the VCIO device.
    pub fn open() -> io::Result<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(VCIO_PATH)?;
        Ok(Self { fd: file.into() })
    }

    /// Perform an `ioctl` call to the VCIO property interface using the provided buffer.
    ///
    /// # Safety
    ///
    /// The provided `buffer` must be valid as required by the property interface.
    pub unsafe fn ioctl_property(&self, buffer: &mut [u32]) -> io::Result<c_int> {
        // Violating this safety precondition will most likely cause UB.
        assert!(
            buffer[0] <= (buffer.len() * 4) as u32,
            "Invalid buffer size. Buffer is smaller than indicated."
        );

        /// The `ioctl` identifier of the property interface.
        const IOCTL_IDENTIFIER: u8 = 100;
        /// The `ioctl` sequence number of the property interface.
        const IOCTL_SEQ_PROPERTY: u8 = 0;

        // We have to cast to `c_int` to make this work on 32-bit and 64-bit.
        const IOCTL_REQUEST_CODE: c_int = nix::request_code_readwrite!(
            IOCTL_IDENTIFIER,
            IOCTL_SEQ_PROPERTY,
            std::mem::size_of::<*mut c_char>()
        ) as c_int;

        // We have to use `ioctl_readwrite_bad` here because the code is computed with
        // `*mut c_char` but the actual type needs to be `c_char`.
        nix::ioctl_readwrite_bad! {
            /// Raw `ioctl` call.
            ioctl_property,
            IOCTL_REQUEST_CODE,
            c_char
        };

        // SAFETY: The caller guarantees that `buffer` is valid for the property interface.
        Ok(unsafe { ioctl_property(self.fd.as_raw_fd(), buffer.as_mut_ptr() as *mut c_char) }?)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::patch_boot;
    use crate::uboot::UBootEnv;

    /// Verifies that Rugix Ctrl becomes `init` with `overwrite_init`.
    #[test]
    fn rpi_boot_patch_overwrites_init() {
        let directory = tempdir().unwrap();
        std::fs::write(
            directory.path().join("cmdline.txt"),
            "console=tty1 root=/dev/old init=/sbin/init quiet panic=10",
        )
        .unwrap();

        patch_boot(directory.path(), "PARTUUID=new", true).unwrap();

        let expected = "console=tty1 panic=60 root=PARTUUID=new init=/usr/bin/rugix-ctrl";
        assert_eq!(
            std::fs::read_to_string(directory.path().join("cmdline.txt")).unwrap(),
            expected
        );
        assert_eq!(
            UBootEnv::load(directory.path().join("boot.env"))
                .unwrap()
                .get("bootargs"),
            Some(expected)
        );
    }

    /// Verifies that the incoming `init` stays without `overwrite_init`.
    #[test]
    fn rpi_boot_patch_preserves_init_when_no_replacement_is_requested() {
        let directory = tempdir().unwrap();
        std::fs::write(
            directory.path().join("cmdline.txt"),
            "console=tty1 root=/dev/old init=/sbin/init quiet panic=10",
        )
        .unwrap();

        patch_boot(directory.path(), "PARTUUID=new", false).unwrap();

        let expected = "console=tty1 init=/sbin/init panic=60 root=PARTUUID=new";
        assert_eq!(
            std::fs::read_to_string(directory.path().join("cmdline.txt")).unwrap(),
            expected
        );
        assert_eq!(
            UBootEnv::load(directory.path().join("boot.env"))
                .unwrap()
                .get("bootargs"),
            Some(expected)
        );
    }

    /// Verifies that only the replaced arguments are removed, such as `panic` but not
    /// `panic_on_warn`.
    #[test]
    fn rpi_boot_patch_keeps_unrelated_arguments() {
        let directory = tempdir().unwrap();
        std::fs::write(
            directory.path().join("cmdline.txt"),
            "console=tty1 panic_on_warn=1 rootwait root=/dev/old",
        )
        .unwrap();

        patch_boot(directory.path(), "PARTUUID=new", false).unwrap();

        assert_eq!(
            std::fs::read_to_string(directory.path().join("cmdline.txt")).unwrap(),
            "console=tty1 panic_on_warn=1 rootwait panic=60 root=PARTUUID=new"
        );
    }

    /// Verifies that an invalid `boot.env` leaves `cmdline.txt` unchanged.
    #[test]
    fn rpi_boot_patch_checks_the_environment_first() {
        let directory = tempdir().unwrap();
        let cmdline = "console=tty1 root=/dev/old";
        std::fs::write(directory.path().join("cmdline.txt"), cmdline).unwrap();
        std::fs::write(directory.path().join("boot.env"), b"invalid").unwrap();

        assert!(patch_boot(directory.path(), "PARTUUID=new", false).is_err());
        assert_eq!(
            std::fs::read_to_string(directory.path().join("cmdline.txt")).unwrap(),
            cmdline
        );
    }
}
