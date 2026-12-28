// SPDX-License-Identifier: MIT OR Apache-2.0

//! QEMU virtio-blk driver. Allow-listed IDs only: `1af4:1001`, `1af4:1042`.
//!
//! Opcodes: IN, OUT, FLUSH, GET_ID. DISCARD, WRITE_ZEROES, and
//! SECURE_ERASE are denied. `VIRTIO_BLK_T_FLUSH` only if FLUSH was
//! negotiated. No AHCI, NVMe, SATA, or IDE probe.
//!
//! `kernel_main` does not call this module. `kernel/src/pci.rs` stays
//! integrator-owned and is not widened.

#![allow(dead_code)]

/// PCI vendor for virtio.
pub const VENDOR: u16 = 0x1af4;
/// Transitional virtio-blk.
pub const DEVICE_TRANSITIONAL: u16 = 0x1001;
/// Modern virtio-blk.
pub const DEVICE_MODERN: u16 = 0x1042;

pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

/// True only for the frozen allow-list pair.
pub const fn id_allowed(vendor: u16, device: u16) -> bool {
    vendor == VENDOR && (device == DEVICE_TRANSITIONAL || device == DEVICE_MODERN)
}

/// Bind one allow-listed function. Fail closed until W3-B lands.
pub fn bind(_vendor: u16, _device: u16) -> Result<(), &'static str> {
    Err("virtio-blk not implemented")
}

/// Read sectors. Fail closed until W3-B lands.
pub fn read(_lba: u64, _buf: &mut [u8]) -> Result<(), &'static str> {
    Err("virtio-blk read not implemented")
}

/// Flush. `committed` is allowed only after this succeeds.
pub fn flush() -> Result<(), &'static str> {
    Err("virtio-blk flush not implemented")
}
