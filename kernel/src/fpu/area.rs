// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standard-format XSAVE and XRSTOR for a 64-byte-aligned image.
//!
//! The mask is XCR0 bits 0–2 (x87 | SSE | AVX). Compacted XSAVEC/XSAVES
//! are not used: QEMU TCG in this tree turns `xsavec` off.

use crate::xsave::{XsaveArea, XSAVE_AREA_BYTES, XSAVE_HEADER_BYTES, XSAVE_LEGACY_BYTES};

/// x87 | SSE | AVX.
const XSAVE_MASK: u64 = 0b111;

/// Byte offset of MXCSR in the legacy FXSAVE region.
pub const LEGACY_MXCSR_OFF: usize = 24;
/// Byte offset of FCW in the legacy FXSAVE region.
pub const LEGACY_FCW_OFF: usize = 0;
/// XSTATE_BV sits at the start of the XSAVE header.
pub const HEADER_XSTATE_BV_OFF: usize = XSAVE_LEGACY_BYTES;
/// Reserved header bytes after XCOMP_BV. Standard format requires zeros.
const HEADER_RESERVED_OFF: usize = XSAVE_LEGACY_BYTES + 16;
const HEADER_RESERVED_BYTES: usize = XSAVE_HEADER_BYTES - 16;

pub fn aligned(ptr: *const u8) -> bool {
    (ptr as u64) & 63 == 0
}

/// Pointer to the XSAVE image inside `area`. `bytes` is the first field and
/// the struct is 64-byte aligned, so the image is a legal XSAVE operand.
pub fn image_ptr(area: *mut XsaveArea) -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!((*area).bytes).cast::<u8>() }
}

pub fn image_const_ptr(area: *const XsaveArea) -> *const u8 {
    unsafe { core::ptr::addr_of!((*area).bytes).cast::<u8>() }
}

pub unsafe fn xsave64(image: *mut u8) {
    unsafe {
        core::arch::asm!(
            "xsave64 [{image}]",
            image = in(reg) image,
            in("eax") XSAVE_MASK as u32,
            in("edx") 0u32,
            options(nostack, preserves_flags),
        );
    }
}

pub unsafe fn xrstor64(image: *const u8) {
    unsafe {
        core::arch::asm!(
            "xrstor64 [{image}]",
            image = in(reg) image,
            in("eax") XSAVE_MASK as u32,
            in("edx") 0u32,
            options(nostack, preserves_flags, readonly),
        );
    }
}

pub fn read_u16(image: *const u8, off: usize) -> u16 {
    unsafe { core::ptr::read_unaligned(image.add(off).cast::<u16>()) }
}

pub fn read_u32(image: *const u8, off: usize) -> u32 {
    unsafe { core::ptr::read_unaligned(image.add(off).cast::<u32>()) }
}

pub fn read_u64(image: *const u8, off: usize) -> u64 {
    unsafe { core::ptr::read_unaligned(image.add(off).cast::<u64>()) }
}

/// Compare the live XSAVE payload. Bytes past `used` are ignored.
pub fn images_equal(a: *const u8, b: *const u8, used: usize) -> bool {
    let n = used.min(XSAVE_AREA_BYTES);
    let mut i = 0;
    while i < n {
        let ba = unsafe { core::ptr::read(a.add(i)) };
        let bb = unsafe { core::ptr::read(b.add(i)) };
        if ba != bb {
            return false;
        }
        i += 1;
    }
    true
}

pub fn header_looks_standard(image: *const u8) -> bool {
    header_ok_for_restore(image) && {
        let xstate_bv = read_u64(image, HEADER_XSTATE_BV_OFF);
        xstate_bv & XSAVE_MASK == XSAVE_MASK
    }
}

/// Reject a compacted or out-of-mask header, and any non-zero reserved byte.
pub fn header_ok_for_restore(image: *const u8) -> bool {
    let xstate_bv = read_u64(image, HEADER_XSTATE_BV_OFF);
    let xcomp_bv = read_u64(image, HEADER_XSTATE_BV_OFF + 8);
    if xcomp_bv != 0 || xstate_bv & !XSAVE_MASK != 0 {
        return false;
    }
    let mut i = 0;
    while i < HEADER_RESERVED_BYTES {
        let byte = unsafe { core::ptr::read(image.add(HEADER_RESERVED_OFF + i)) };
        if byte != 0 {
            return false;
        }
        i += 1;
    }
    true
}

pub fn min_image_bytes() -> usize {
    XSAVE_LEGACY_BYTES + XSAVE_HEADER_BYTES
}
