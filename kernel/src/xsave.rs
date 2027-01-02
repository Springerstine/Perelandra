// SPDX-License-Identifier: MIT OR Apache-2.0

//! P8-4 FPU/XSAVE context.
//!
//! OSFXSR, OSXMMEXCPT, CR0.MP/EM/TS, FCW/MXCSR, the XSAVE area sized from
//! CPUID leaf 0xD, save/restore, and #NM/#XM. The BSP already sets
//! CR4.OSXSAVE and XCR0 bits 0–2 in `avx`. This module programs the rest
//! of the FPU state, executes `xsave64`/`xrstor64`, and checks a
//! save/restore round trip.
//!
//! The scheduler does eager XSAVE/XRSTOR per user thread on each switch; the
//! area is sized by CPUID leaf 0xD; the kernel stays SIMD-free.
//!
//! `kernel_main` calls [`init`] after `avx::init`. IDT vectors 7 and 19
//! call [`handle_nm`] and [`handle_xm`].

#![allow(dead_code)]

#[path = "fpu/mod.rs"]
mod fpu;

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
/// comes from CPUID leaf 0xD.
pub const XSAVE_AREA_BYTES: usize = 4096;

/// #NM device-not-available.
pub const VECTOR_NM: u8 = 7;

/// #XM SIMD floating-point.
pub const VECTOR_XM: u8 = 19;

/// 64-byte-aligned XSAVE image. `bytes` is first so the image itself is
/// 64-byte aligned, which `xsave64`/`xrstor64` require. `used` is the live
/// CPUID leaf 0xD size written by [`save`].
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct XsaveArea {
    pub bytes: [u8; XSAVE_AREA_BYTES],
    pub used: u32,
}

const _: () = assert!(core::mem::align_of::<XsaveArea>() >= 64);
const _: () = assert!(core::mem::offset_of!(XsaveArea, bytes) == 0);

impl XsaveArea {
    pub const fn empty() -> Self {
        Self {
            bytes: [0; XSAVE_AREA_BYTES],
            used: 0,
        }
    }
}

/// Enable the P8-4 CR0/CR4 bits, load init FCW/MXCSR, size the XSAVE area
/// from CPUID leaf 0xD, and run the save/restore check.
///
/// Call after `avx::init` so CR4.OSXSAVE and XCR0 bits 0–2 are already on.
pub fn init() -> Result<(), &'static str> {
    fpu::init()
}

/// Shared per-CPU FPU/XSAVE init. APs call this after XCR0 is on.
pub fn init_cpu() -> Result<(), &'static str> {
    fpu::init_cpu()
}

/// Zero the SIMD domain before a ring-3 switch.
pub fn scrub_user_state() {
    fpu::scrub_domain();
}

/// Bytes the live CPU requires for the enabled XCR0 mask.
pub fn area_bytes() -> Result<usize, &'static str> {
    fpu::area_bytes()
}

/// Save the current FPU/SIMD state into `area`.
///
/// # Safety
///
/// `area` must be 64-byte aligned, writable, and at least [`area_bytes`]
/// long. [`init`] must have succeeded on this CPU.
pub unsafe fn save(area: *mut XsaveArea) -> Result<(), &'static str> {
    unsafe { fpu::save(area) }
}

/// Restore FPU/SIMD state from `area`.
///
/// # Safety
///
/// `area` must be 64-byte aligned, readable, and a prior [`save`] image
/// for this CPU's XCR0. [`init`] must have succeeded on this CPU.
pub unsafe fn restore(area: *const XsaveArea) -> Result<(), &'static str> {
    unsafe { fpu::restore(area) }
}

/// Save/restore round-trip check. [`init`] already runs this once.
pub fn verify_save_restore() -> Result<(), &'static str> {
    fpu::verify_save_restore()
}

/// #NM handler. Eager save/restore treats this as a fault, not a lazy
/// switch. IDT vector 7 calls this, then faults.
pub fn handle_nm() {
    fpu::handle_nm();
}

/// #XM handler. IDT vector 19 calls this, then faults.
pub fn handle_xm() {
    fpu::handle_xm();
}

/// True after [`handle_nm`] has run.
pub fn nm_seen() -> bool {
    fpu::nm_seen()
}

/// True after [`handle_xm`] has run.
pub fn xm_seen() -> bool {
    fpu::xm_seen()
}

/// Count of [`handle_nm`] calls.
pub fn nm_hits() -> u32 {
    fpu::nm_hits()
}

/// Count of [`handle_xm`] calls.
pub fn xm_hits() -> u32 {
    fpu::xm_hits()
}

/// Keep the P8-4 entry points in the release image. `kernel_main` calls
/// [`init`]; save/restore stay reachable for the later thread switch.
#[used]
static KEEP_INIT: fn() -> Result<(), &'static str> = init;
#[used]
static KEEP_SAVE: unsafe fn(*mut XsaveArea) -> Result<(), &'static str> = save;
#[used]
static KEEP_RESTORE: unsafe fn(*const XsaveArea) -> Result<(), &'static str> = restore;
#[used]
static KEEP_VERIFY: fn() -> Result<(), &'static str> = verify_save_restore;
#[used]
static KEEP_NM: fn() = handle_nm;
#[used]
static KEEP_XM: fn() = handle_xm;
