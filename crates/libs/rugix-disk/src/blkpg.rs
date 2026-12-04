//! Linux's `blkpg` to directly manipulate partition tables in the kernel.
//!
//! We may repartition the disk while it is in use. This prevents the normal re-reading
//! of partition tables via `BLKRRPART` to fail. The solution is to instead directly
//! inform the Kernel about any changes made to the partitions.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::RawFd;
use std::path::Path;
use tracing::debug;

use nix::errno::Errno;
use nix::libc::c_char;
use nix::libc::c_int;
use nix::libc::c_longlong;
use reportify::Report;
use reportify::ResultExt;

use super::PartitionTable;
use super::blkdev::BlockDevice;
use byte_calc::NumBlocks;
use byte_calc::NumBytes;

reportify::new_whatever_type! {
    /// Error informing the kernel about changed partitions.
    pub BlkpgError
}

/// Inform the kernel about the partitions that changed from `old_table` to `new_table`
/// on the device `dev`, without rereading the whole partition table.
pub fn update_kernel_partitions(
    dev: &Path,
    old_table: &PartitionTable,
    new_table: &PartitionTable,
) -> Result<(), Report<BlkpgError>> {
    let file = File::open(dev).whatever("unable to open block device")?;

    for (idx, partition) in new_table.partitions.iter().enumerate() {
        let start = new_table.blocks_to_bytes(partition.start);
        let mut size = new_table.blocks_to_bytes(partition.size);
        if let Some(old) = old_table.partitions.get(idx) {
            if partition.ty.is_extended() {
                // The kernel only knows the first block of an extended partition, which
                // never changes.
                continue;
            }
            if partition.ty != old.ty
                || partition.start != old.start
                || partition.number != old.number
                || partition.size < old.size
            {
                reportify::bail!(
                    "partition {} may only grow, without changing its type or start",
                    partition.number
                );
            }
            if partition.size > old.size {
                debug!(partition = partition.number, %start, %size, "resizing partition");
                blkpg_command(
                    file.as_raw_fd(),
                    BLKPG_RESIZE_PARTITION,
                    &BlkpgPartition::new(start, size, partition.number),
                )
                .whatever_with(|_| format!("unable to resize partition {}", partition.number))?;
            }
        } else {
            if partition.ty.is_extended() {
                size = new_table.blocks_to_bytes(NumBlocks::new(1));
            }
            debug!(partition = partition.number, %start, %size, "adding partition");
            match blkpg_command(
                file.as_raw_fd(),
                BLKPG_ADD_PARTITION,
                &BlkpgPartition::new(start, size, partition.number),
            ) {
                Ok(()) => {}
                // `sfdisk` informs the kernel about added partitions on its own.
                Err(Errno::EBUSY)
                    if kernel_partition_start(dev, partition.number)
                        .whatever("unable to query partition in the kernel")?
                        == Some(start) =>
                {
                    debug!(
                        partition = partition.number,
                        "kernel already knows partition"
                    );
                }
                Err(error) => {
                    return Err(error).whatever_with(|_| {
                        format!("unable to add partition {}", partition.number)
                    });
                }
            }
        }
    }
    Ok(())
}

/// Start of a partition of `dev` as known to the kernel, if the kernel knows it.
fn kernel_partition_start(dev: &Path, number: u8) -> io::Result<Option<NumBytes>> {
    let Some(partition) = BlockDevice::new(dev)?.get_partition(number.into())? else {
        return Ok(None);
    };
    partition.partition_start()
}

fn blkpg_command(fd: RawFd, cmd: c_int, partition: &BlkpgPartition) -> nix::Result<()> {
    let ioctl_arg = BlkpgIoctlArg {
        op: cmd,
        flags: 0,
        datalen: std::mem::size_of::<BlkpgPartition>() as c_int,
        data: partition as *const _ as *const c_void,
    };
    // SAFETY: `ioctl_arg` and the partition it points to outlive the call.
    unsafe { ioctl_blkpg(fd, &ioctl_arg) }?;
    Ok(())
}

nix::ioctl_write_ptr_bad!(
    /// Issue a `BLKPG` ioctl, which adds, resizes, or deletes a partition in the kernel.
    ioctl_blkpg,
    nix::request_code_none!(0x12, 105),
    BlkpgIoctlArg
);

const BLKPG_DEVNAMELTH: usize = 64;
const BLKPG_VOLNAMELTH: usize = 64;

#[repr(C)]
struct BlkpgPartition {
    start: c_longlong,
    length: c_longlong,
    pno: c_int,
    devname: [c_char; BLKPG_DEVNAMELTH],
    volname: [c_char; BLKPG_VOLNAMELTH],
}

impl BlkpgPartition {
    pub fn new(start: NumBytes, size: NumBytes, number: u8) -> Self {
        Self {
            start: start.get() as c_longlong,
            length: size.get() as c_longlong,
            pno: number as c_int,
            devname: [0; BLKPG_DEVNAMELTH],
            volname: [0; BLKPG_VOLNAMELTH],
        }
    }
}

#[repr(C)]
struct BlkpgIoctlArg {
    op: c_int,
    flags: c_int,
    datalen: c_int,
    data: *const c_void,
}

const BLKPG_ADD_PARTITION: c_int = 1;
const BLKPG_RESIZE_PARTITION: c_int = 3;
