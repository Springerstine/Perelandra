// SPDX-License-Identifier: MIT OR Apache-2.0

//! Block choke point. All virtio-blk requests pass [`submit`].
//!
//! USB BOT is deferred. No AHCI, NVMe, SATA, or IDE path.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

/// One block request at the choke point.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkOp {
    Read = 0,
    Write = 1,
    Flush = 2,
}

/// Submit one request. Writes go through the write guard first.
pub fn submit(_op: BlkOp, _lba: u64, _buf: &mut [u8]) -> Result<(), &'static str> {
    Err("blk submit not implemented")
}
