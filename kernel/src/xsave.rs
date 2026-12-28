// SPDX-License-Identifier: MIT OR Apache-2.0

//! P8-4 FPU/XSAVE context contract.
//!
//! Tracked for the pre-ring-3 / scheduler slice: OSFXSR, OSXMMEXCPT,
//! CR0.MP/EM/TS, FCW/MXCSR, the XSAVE area, and #NM/#XM. The BSP already
//! sets CR4.OSXSAVE and XCR0 bits 0–2 in `avx`. This file freezes the
//! save/restore types and signatures. It does not execute `xsave`,
//! `xrstor`, `fninit`, or `ldmxcsr`, and it does not install #NM or #XM.
//!
//! Architect §4: eager XSAVE/XRSTOR per user thread on each switch; the
//! area is sized by CPUID leaf 0xD; the kernel stays SIMD-free.

#![allow(dead_code)]

/// CR0 bits named by P8-4.
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;

/// CR4 bits named by P8-4. OSXSAVE is already set on the BSP by `avx`.
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_OSXSAVE: u64 = 1 << 18;

/// x87 control word after `fninit`.
pub const FCW_INIT: u16 = 0x037f;

/// MXCSR reset value. All exceptions masked.
pub const MXCSR_INIT: u32 = 0x1f80;

/// Legacy FXSAVE region.
pub const XSAVE_LEGACY_BYTES: usize = 512;

/// XSAVE header immediately after the legacy region.
pub const XSAVE_HEADER_BYTES: usize = 64;

/// One page holds the AVX2 XSAVE image for XCR0 bits 0–2. The live size
/// still comes from CPUID leaf 0xD when P8-4 lands.
pub const XSAVE_AREA_BYTES: usize = 4096;

/// #NM device-not-available. Not installed in this commit.
pub const VECTOR_NM: u8 = 7;

/// #XM SIMD floating-point. Not installed in this commit.
pub const VECTOR_XM: u8 = 19;

/// 64-byte-aligned XSAVE image. `bytes` is large enough for the frozen
/// XCR0 mask. P8-4 writes the live CPUID size into `used`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct XsaveArea {
    pub used: u32,
    pub bytes: [u8; XSAVE_AREA_BYTES],
}

impl XsaveArea {
    pub const fn empty() -> Self {
        Self {
            used: 0,
            bytes: [0; XSAVE_AREA_BYTES],
        }
    }
}

/// Enable the P8-4 CR0/CR4 bits and the init FCW/MXCSR. Does not touch
/// those registers in this commit.
pub fn init() -> Result<(), &'static str> {
    Err("p8-4 xsave is not installed")
}

/// Bytes the live CPU requires for the enabled XCR0 mask.
pub fn area_bytes() -> Result<usize, &'static str> {
    Err("p8-4 xsave size is not installed")
}

/// Save the current FPU/SIMD state into `area`.
///
/// # Safety
///
/// P8-4 requires `area` to be 64-byte aligned, writable, and at least
/// [`area_bytes`] long. Wave 0 does not execute `xsave`.
pub unsafe fn save(_area: *mut XsaveArea) -> Result<(), &'static str> {
    Err("p8-4 xsave save is not installed")
}

/// Restore FPU/SIMD state from `area`.
///
/// # Safety
///
/// P8-4 requires `area` to be 64-byte aligned, readable, and a prior
/// [`save`] image for this CPU's XCR0. Wave 0 does not execute `xrstor`.
pub unsafe fn restore(_area: *const XsaveArea) -> Result<(), &'static str> {
    Err("p8-4 xsave restore is not installed")
}

/// #NM handler signature. Eager save/restore should make this a fault
/// rather than a lazy-switch path. Not wired to the IDT here.
pub fn handle_nm() {}

/// #XM handler signature. Not wired to the IDT here.
pub fn handle_xm() {}
