// SPDX-License-Identifier: MIT OR Apache-2.0

//! CPUID helpers for the P8-4 XSAVE area size.
//!
//! Leaf 0xD subleaf 0 reports the bytes required for the features currently
//! enabled in XCR0 (EBX) and the bytes required for every feature this CPU
//! supports (ECX). The live area uses EBX after XCR0 bits 0–2 are on.

use core::arch::x86_64::__cpuid_count;

/// CPUID.1:ECX.XSAVE
const CPUID1_XSAVE: u32 = 1 << 26;
/// CPUID.1:ECX.OSXSAVE
const CPUID1_OSXSAVE: u32 = 1 << 27;
/// x87 | SSE | AVX. Matches the BSP XCR0 mask.
pub const XCR0_AVX: u32 = 0b111;

pub fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let result = __cpuid_count(leaf, subleaf);
    (result.eax, result.ebx, result.ecx, result.edx)
}

pub fn max_leaf() -> u32 {
    cpuid(0, 0).0
}

pub fn xsave_supported() -> bool {
    cpuid(1, 0).2 & CPUID1_XSAVE != 0
}

pub fn osxsave_enabled() -> bool {
    cpuid(1, 0).2 & CPUID1_OSXSAVE != 0
}

/// XCR0 bits this CPU allows XSETBV to set, from CPUID.0DH.0:EAX/EDX.
pub fn xcr0_supported_mask() -> Result<u64, &'static str> {
    if max_leaf() < 0x0d {
        return Err("cpuid leaf 0xd is not available");
    }
    let (eax, _, _, edx) = cpuid(0x0d, 0);
    Ok(((edx as u64) << 32) | eax as u64)
}

/// Bytes needed for the features currently enabled in XCR0.
///
/// Intel SDM Vol. 1, CPUID leaf 0DH: EBX is the size for XCR0, ECX is the
/// maximum size for all supported features. P8-4 sizes the live area from
/// EBX and rejects a value that cannot hold the legacy region plus header.
pub fn xsave_bytes_enabled() -> Result<usize, &'static str> {
    if max_leaf() < 0x0d {
        return Err("cpuid leaf 0xd is not available");
    }
    let supported = xcr0_supported_mask()?;
    if supported & u64::from(XCR0_AVX) != u64::from(XCR0_AVX) {
        return Err("xcr0 bits 0-2 are not supported");
    }
    let (_, ebx, ecx, _) = cpuid(0x0d, 0);
    let enabled = ebx as usize;
    let max = ecx as usize;
    if enabled < 512 + 64 {
        return Err("cpuid 0xd xsave size is too small");
    }
    if enabled > max {
        return Err("cpuid 0xd enabled size exceeds max");
    }
    Ok(enabled)
}

pub fn xsave_bytes_max() -> Result<usize, &'static str> {
    if max_leaf() < 0x0d {
        return Err("cpuid leaf 0xd is not available");
    }
    Ok(cpuid(0x0d, 0).2 as usize)
}
