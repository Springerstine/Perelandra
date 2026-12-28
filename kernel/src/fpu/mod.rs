// SPDX-License-Identifier: MIT OR Apache-2.0

//! P8-4 FPU/XSAVE implementation.
//!
//! Setup: CR4.OSFXSR and CR4.OSXMMEXCPT, CR0.MP/EM/TS for eager use,
//! FCW/MXCSR init values, and an XSAVE area sized from CPUID leaf 0xD.
//! Save and restore use standard-format `xsave64`/`xrstor64`. The kernel
//! stays SIMD-free.

mod area;
mod cpuid;
mod except;
mod regs;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::uart::{com1_hex_u32, com1_log};
use crate::xsave::{XsaveArea, FCW_INIT, MXCSR_INIT, XSAVE_AREA_BYTES};

pub use except::{handle_nm, handle_xm, nm_hits, nm_seen, xm_hits, xm_seen};

static READY: AtomicBool = AtomicBool::new(false);
static AREA_BYTES: AtomicUsize = AtomicUsize::new(0);

/// BSP-only scratch images. Each is one `XsaveArea` (4 KiB plus metadata).
static mut AREA_A: XsaveArea = XsaveArea::empty();
static mut AREA_B: XsaveArea = XsaveArea::empty();
static mut AREA_C: XsaveArea = XsaveArea::empty();

pub fn init() -> Result<(), &'static str> {
    if !cpuid::xsave_supported() {
        return Err("xsave is not available");
    }
    if !cpuid::osxsave_enabled() {
        return Err("osxsave is not enabled");
    }
    let xcr0 = regs::xgetbv_xcr0();
    if xcr0 & u64::from(cpuid::XCR0_AVX) != u64::from(cpuid::XCR0_AVX) {
        return Err("xcr0 bits 0-2 are not enabled");
    }

    regs::configure_cr4()?;
    regs::configure_cr0();
    if !regs::cr4_sse_ok() {
        return Err("cr4 osfxsr/osxmmexcpt/osxsave mismatch");
    }
    if !regs::cr0_eager_ok() {
        return Err("cr0 mp/em/ts mismatch");
    }

    regs::load_init_control();
    if regs::read_fcw() != FCW_INIT {
        return Err("fcw init mismatch");
    }
    if regs::read_mxcsr() != MXCSR_INIT {
        return Err("mxcsr init mismatch");
    }

    let bytes = cpuid::xsave_bytes_enabled()?;
    if bytes > XSAVE_AREA_BYTES {
        return Err("xsave area exceeds frozen buffer");
    }
    AREA_BYTES.store(bytes, Ordering::Release);
    READY.store(true, Ordering::Release);

    com1_log("perelandra: xsave area ");
    com1_hex_u32(bytes as u32);
    com1_log(" osfxsr 1 osxmmexcpt 1 mp 1 em 0 ts 0 fcw ");
    com1_hex_u32(FCW_INIT as u32);
    com1_log(" mxcsr ");
    com1_hex_u32(MXCSR_INIT);
    com1_log("\n");

    verify_save_restore()
}

pub fn area_bytes() -> Result<usize, &'static str> {
    if !READY.load(Ordering::Acquire) {
        return Err("p8-4 xsave is not installed");
    }
    let bytes = AREA_BYTES.load(Ordering::Acquire);
    if bytes == 0 {
        return Err("p8-4 xsave size is not installed");
    }
    Ok(bytes)
}

pub unsafe fn save(area: *mut XsaveArea) -> Result<(), &'static str> {
    let used = area_bytes()?;
    if area.is_null() {
        return Err("xsave area is null");
    }
    let image = area::image_ptr(area);
    if !area::aligned(image) {
        return Err("xsave area is not 64-byte aligned");
    }
    if (area as u64) & 63 != 0 {
        return Err("xsave area is not 64-byte aligned");
    }
    unsafe {
        core::ptr::write_bytes(image, 0, used);
        area::xsave64(image);
        (*area).used = used as u32;
    }
    Ok(())
}

pub unsafe fn restore(area: *const XsaveArea) -> Result<(), &'static str> {
    let live = area_bytes()?;
    if area.is_null() {
        return Err("xsave area is null");
    }
    let image = area::image_const_ptr(area);
    if !area::aligned(image) {
        return Err("xsave area is not 64-byte aligned");
    }
    let used = unsafe { (*area).used } as usize;
    if used < area::min_image_bytes() || used > live || used > XSAVE_AREA_BYTES {
        return Err("xsave area used size is invalid");
    }
    if !area::header_ok_for_restore(image) {
        return Err("xsave header is not standard format");
    }
    unsafe {
        area::xrstor64(image);
    }
    Ok(())
}

/// Per-CPU FPU/XSAVE bring-up without the BSP COM1 round trip.
pub fn init_cpu() -> Result<(), &'static str> {
    if !READY.load(Ordering::Acquire) {
        return Err("p8-4 xsave is not installed");
    }
    if !cpuid::xsave_supported() {
        return Err("xsave is not available");
    }
    if !cpuid::osxsave_enabled() {
        return Err("osxsave is not enabled");
    }
    let xcr0 = regs::xgetbv_xcr0();
    if xcr0 & u64::from(cpuid::XCR0_AVX) != u64::from(cpuid::XCR0_AVX) {
        return Err("xcr0 bits 0-2 are not enabled");
    }
    regs::configure_cr4()?;
    regs::configure_cr0();
    if !regs::cr4_sse_ok() {
        return Err("cr4 osfxsr/osxmmexcpt/osxsave mismatch");
    }
    if !regs::cr0_eager_ok() {
        return Err("cr0 mp/em/ts mismatch");
    }
    regs::load_init_control();
    if regs::read_fcw() != FCW_INIT {
        return Err("fcw init mismatch");
    }
    if regs::read_mxcsr() != MXCSR_INIT {
        return Err("mxcsr init mismatch");
    }
    Ok(())
}

/// Zero XMM/YMM and reload the P8-4 control words.
pub fn scrub_domain() {
    unsafe {
        core::arch::asm!("vzeroall", options(nomem, nostack, preserves_flags));
    }
    regs::load_init_control();
}

/// Round-trip FCW, MXCSR, and the XSAVE image without kernel SIMD math.
///
/// Sequence: save A, dirty FCW and MXCSR, save B (must differ), restore A,
/// check control words, save C (must match A).
pub fn verify_save_restore() -> Result<(), &'static str> {
    let used = area_bytes()?;
    // SAFETY: BSP bring-up, IF clear, one CPU. The scratch areas are not
    // aliased while this function runs.
    unsafe {
        let a = &raw mut AREA_A;
        let b = &raw mut AREA_B;
        let c = &raw mut AREA_C;
        *a = XsaveArea::empty();
        *b = XsaveArea::empty();
        *c = XsaveArea::empty();

        save(a)?;
        let image_a = area::image_const_ptr(a);
        if area::read_u16(image_a, area::LEGACY_FCW_OFF) != FCW_INIT {
            return Err("saved fcw is not the init value");
        }
        if area::read_u32(image_a, area::LEGACY_MXCSR_OFF) != MXCSR_INIT {
            return Err("saved mxcsr is not the init value");
        }
        if !area::header_looks_standard(image_a) {
            return Err("xsave header is not standard format");
        }

        // Dirty control state. FTZ (MXCSR bit 15) and x87 RC=11 are legal.
        const FCW_DIRTY: u16 = 0x0f7f;
        const MXCSR_DIRTY: u32 = MXCSR_INIT | (1 << 15);
        regs::write_fcw(FCW_DIRTY);
        regs::write_mxcsr(MXCSR_DIRTY);
        if regs::read_fcw() != FCW_DIRTY || regs::read_mxcsr() != MXCSR_DIRTY {
            return Err("could not dirty fcw/mxcsr");
        }
        save(b)?;
        let image_b = area::image_const_ptr(b);
        if area::read_u16(image_b, area::LEGACY_FCW_OFF) != FCW_DIRTY {
            return Err("dirty fcw was not saved");
        }
        if area::read_u32(image_b, area::LEGACY_MXCSR_OFF) != MXCSR_DIRTY {
            return Err("dirty mxcsr was not saved");
        }
        if area::images_equal(image_a, image_b, used) {
            return Err("dirty xsave image matches init image");
        }

        restore(a)?;
        if regs::read_fcw() != FCW_INIT {
            return Err("restore did not recover fcw");
        }
        if regs::read_mxcsr() != MXCSR_INIT {
            return Err("restore did not recover mxcsr");
        }
        save(c)?;
        let image_c = area::image_const_ptr(c);
        if !area::images_equal(image_a, image_c, used) {
            return Err("save/restore xsave image mismatch");
        }
    }

    if nm_seen() || xm_seen() {
        return Err("unexpected #NM or #XM during xsave verify");
    }

    com1_log("perelandra: xsave save restore ok\n");
    Ok(())
}
