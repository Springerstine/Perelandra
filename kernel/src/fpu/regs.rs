// SPDX-License-Identifier: MIT OR Apache-2.0

//! CR0, CR4, FCW, and MXCSR programming for P8-4.
//!
//! The kernel stays SIMD-free: these helpers use GPR moves, `fninit`,
//! `fnstcw`/`fldcw`, and `stmxcsr`/`ldmxcsr`. They do not touch XMM or YMM
//! registers from Rust.

use crate::xsave::{
    CR0_EM, CR0_MP, CR0_TS, CR4_OSFXSR, CR4_OSXMMEXCPT, CR4_OSXSAVE, FCW_INIT, MXCSR_INIT,
};

/// CR0.NE: native x87 exceptions via #MF. Set with the P8-4 MP/EM/TS bits.
const CR0_NE: u64 = 1 << 5;

pub fn read_cr0() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mov {value}, cr0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

pub fn write_cr0(value: u64) {
    unsafe {
        core::arch::asm!(
            "mov cr0, {value}",
            value = in(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

pub fn read_cr4() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mov {value}, cr4",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

pub fn write_cr4(value: u64) {
    unsafe {
        core::arch::asm!(
            "mov cr4, {value}",
            value = in(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

pub fn xgetbv_xcr0() -> u64 {
    let eax: u32;
    let edx: u32;
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") eax,
            out("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((edx as u64) << 32) | eax as u64
}

/// Eager FPU: MP=1, EM=0, TS=0, NE=1. `clts` clears TS after the write.
pub fn configure_cr0() {
    let mut cr0 = read_cr0();
    cr0 |= CR0_MP | CR0_NE;
    cr0 &= !(CR0_EM | CR0_TS);
    write_cr0(cr0);
    unsafe {
        core::arch::asm!("clts", options(nomem, nostack, preserves_flags));
    }
}

/// OSFXSR and OSXMMEXCPT. OSXSAVE is left as `avx` (or P9-1) set it.
pub fn configure_cr4() -> Result<(), &'static str> {
    let mut cr4 = read_cr4();
    if cr4 & CR4_OSXSAVE == 0 {
        return Err("cr4.osxsave is clear");
    }
    cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT;
    write_cr4(cr4);
    Ok(())
}

pub fn fninit() {
    unsafe {
        core::arch::asm!("fninit", options(nomem, nostack, preserves_flags));
    }
}

pub fn read_fcw() -> u16 {
    let mut fcw = 0u16;
    unsafe {
        core::arch::asm!(
            "fnstcw [{fcw}]",
            fcw = in(reg) &mut fcw,
            options(nostack, preserves_flags),
        );
    }
    fcw
}

pub fn write_fcw(fcw: u16) {
    unsafe {
        core::arch::asm!(
            "fldcw [{fcw}]",
            fcw = in(reg) &fcw,
            options(nostack, preserves_flags),
        );
    }
}

pub fn read_mxcsr() -> u32 {
    let mut mxcsr = 0u32;
    unsafe {
        core::arch::asm!(
            "stmxcsr [{mxcsr}]",
            mxcsr = in(reg) &mut mxcsr,
            options(nostack, preserves_flags),
        );
    }
    mxcsr
}

pub fn write_mxcsr(mxcsr: u32) {
    unsafe {
        core::arch::asm!(
            "ldmxcsr [{mxcsr}]",
            mxcsr = in(reg) &mxcsr,
            options(nostack, preserves_flags),
        );
    }
}

/// Reset x87 and SIMD control to the P8-4 init values.
pub fn load_init_control() {
    fninit();
    write_fcw(FCW_INIT);
    write_mxcsr(MXCSR_INIT);
}

pub fn cr0_eager_ok() -> bool {
    let cr0 = read_cr0();
    cr0 & CR0_MP != 0 && cr0 & CR0_EM == 0 && cr0 & CR0_TS == 0
}

pub fn cr4_sse_ok() -> bool {
    let cr4 = read_cr4();
    cr4 & CR4_OSFXSR != 0 && cr4 & CR4_OSXMMEXCPT != 0 && cr4 & CR4_OSXSAVE != 0
}
