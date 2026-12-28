// SPDX-License-Identifier: MIT OR Apache-2.0

//! Block choke point. All virtio-blk requests pass [`submit`].
//!
//! USB BOT is deferred. No AHCI, NVMe, SATA, or IDE path.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::virtio_blk;
use crate::write_guard::{self, BootTarget};

const SECTOR: u64 = 512;

/// One block request at the choke point.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkOp {
    Read = 0,
    Write = 1,
    Flush = 2,
}

/// Submit one request. Writes go through the write guard first.
pub fn submit(op: BlkOp, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    match op {
        BlkOp::Read => virtio_blk::read(lba, buf),
        BlkOp::Write => write_checked(lba, buf),
        BlkOp::Flush => virtio_blk::flush(),
    }
}

/// Deny a raw opcode that is not IN, OUT, FLUSH, or GET_ID.
pub fn deny_opcode(opcode: u32, command_id: u64) -> Result<(), &'static str> {
    if virtio_blk::opcode_allowed(opcode) {
        return Err("blk opcode is allowed");
    }
    write_guard::deny_write(command_id)?;
    Err("blk opcode denied")
}

fn write_checked(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.len() as u64 % SECTOR != 0 || buf.is_empty() {
        let _ = write_guard::deny_write(write_guard::command_id());
        return Err("blk write length");
    }
    let sectors = buf.len() as u64 / SECTOR;
    let target: BootTarget = write_guard::armed_target();
    if !write_guard::allow_write(target, lba, sectors) {
        let _ = write_guard::deny_write(write_guard::command_id());
        return Err("blk write denied");
    }
    virtio_blk::write(lba, buf)
}
