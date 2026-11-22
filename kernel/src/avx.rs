// SPDX-License-Identifier: MIT OR Apache-2.0

//! Enable AVX2 on the BSP.
//!
//! Architect §4, day 5: check CPUID for XSAVE, AVX, and AVX2, set
//! CR4.OSXSAVE, then XSETBV XCR0 bits 0–2. The APs do this on day 7.
//! The kernel stays SIMD-free; this only turns the CPU state on.

use crate::uart::{com1_hex_u32, com1_log};

const XSAVE: u32 = 1 << 26;
const OSXSAVE: u32 = 1 << 27;
const AVX: u32 = 1 << 28;
const AVX2: u32 = 1 << 5;
const CR4_OSXSAVE: u64 = 1 << 18;
/// x87 | SSE | AVX. Bit 2 requires bits 0 and 1.
const XCR0_AVX: u64 = 0b111;

pub fn init() -> Result<(), &'static str> {
    let (_, _, ecx, _) = cpuid(1, 0);
    let xsave = ecx & XSAVE != 0;
    let avx = ecx & AVX != 0;
    if !xsave {
        return Err("xsave is not available");
    }
    if !avx {
        return Err("avx is not available");
    }
    if !avx2_supported() {
        return Err("avx2 is not available");
    }

    set_cr4_osxsave();
    xsetbv_xcr0();

    let cr4_osxsave = read_cr4() & CR4_OSXSAVE != 0;
    let cpuid_osxsave = cpuid(1, 0).2 & OSXSAVE != 0;
    let xcr0 = xgetbv_xcr0();
    let ok = cr4_osxsave && cpuid_osxsave && xcr0 == XCR0_AVX;

    com1_log("perelandra: avx2 xsave 1 avx 1 avx2 1 osxsave ");
    com1_log(if cr4_osxsave && cpuid_osxsave {
        "1"
    } else {
        "0"
    });
    com1_log(" xcr0 ");
    com1_hex_u32(xcr0 as u32);
    com1_log(if ok { "\n" } else { " mismatch\n" });
    if !ok {
        return Err("avx2 enable mismatch");
    }
    Ok(())
}

fn avx2_supported() -> bool {
    let (max, _, _, _) = cpuid(0, 0);
    if max < 7 {
        return false;
    }
    cpuid(7, 0).1 & AVX2 != 0
}

fn set_cr4_osxsave() {
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr4",
            "or {tmp}, {bit}",
            "mov cr4, {tmp}",
            bit = in(reg) CR4_OSXSAVE,
            tmp = out(reg) _,
            options(nomem, nostack),
        );
    }
}

fn xsetbv_xcr0() {
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") XCR0_AVX as u32,
            in("edx") 0u32,
            options(nomem, nostack, preserves_flags),
        );
    }
}

fn xgetbv_xcr0() -> u64 {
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

fn read_cr4() -> u64 {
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

/// CPUID with `rbx` saved in `r11` and the four results copied to `r8`–`r11`
/// before `rbx` is restored. `cpuid` itself writes `ebx`.
fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u64;
    let ebx: u64;
    let ecx: u64;
    let edx: u64;
    unsafe {
        core::arch::asm!(
            "mov r11, rbx",
            "cpuid",
            "mov r8, rax",
            "mov r9, rbx",
            "mov r10, rcx",
            "mov rbx, r11",
            "mov r11, rdx",
            inout("eax") leaf => _,
            inout("ecx") subleaf => _,
            out("r8") eax,
            out("r9") ebx,
            out("r10") ecx,
            out("r11") edx,
            options(nostack, preserves_flags, nomem),
        );
    }
    (eax as u32, ebx as u32, ecx as u32, edx as u32)
}
