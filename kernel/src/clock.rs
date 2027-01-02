// SPDX-License-Identifier: MIT OR Apache-2.0

//! Monotonic clock. The TSC is measured against PIT channel 2 at boot.
//! Before calibration, or when calibration fails, [`now_ms`] is `None`
//! and every caller that needs a deadline fails closed.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::x86::{inb, outb};

const PIT_HZ: u64 = 1_193_182;
const PIT_COUNT: u16 = 11_932; // 10 ms
const CALIBRATE_SPINS: u32 = 50_000_000;

static TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);
static START: AtomicU64 = AtomicU64::new(0);

pub fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

pub fn init() -> Result<(), &'static str> {
    // SAFETY: ports 0x42, 0x43, and 0x61 are the PIT channel 2 gate. The
    // speaker bit stays clear and the saved gate value is restored.
    let elapsed = unsafe {
        let saved = inb(0x61);
        outb(0x61, saved & !0x03);
        outb(0x43, 0xb0);
        outb(0x42, PIT_COUNT as u8);
        outb(0x42, (PIT_COUNT >> 8) as u8);
        outb(0x61, (saved & !0x02) | 0x01);
        let start = rdtsc();
        let mut spins = 0u32;
        while inb(0x61) & 0x20 == 0 {
            spins += 1;
            if spins > CALIBRATE_SPINS {
                outb(0x61, saved);
                return Err("clock calibration timed out");
            }
            core::hint::spin_loop();
        }
        let end = rdtsc();
        outb(0x61, saved);
        end.wrapping_sub(start)
    };
    let per_ms = elapsed.saturating_mul(PIT_HZ) / (u64::from(PIT_COUNT) * 1000);
    // Accept 50 MHz to 20 GHz only.
    if !(50_000..=20_000_000).contains(&per_ms) {
        return Err("clock calibration out of range");
    }
    START.store(rdtsc(), Ordering::Release);
    TICKS_PER_MS.store(per_ms, Ordering::Release);
    Ok(())
}

pub fn ticks_per_ms() -> u64 {
    TICKS_PER_MS.load(Ordering::Acquire)
}

/// Milliseconds since calibration.
pub fn now_ms() -> Option<u64> {
    let per_ms = ticks_per_ms();
    if per_ms == 0 {
        return None;
    }
    Some(rdtsc().saturating_sub(START.load(Ordering::Acquire)) / per_ms)
}

/// Wait until `done` is true or `ms` pass. Answers shootdowns meanwhile.
pub fn wait_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let Some(start) = now_ms() else {
        return done();
    };
    loop {
        if done() {
            return true;
        }
        if now_ms().unwrap_or(u64::MAX).saturating_sub(start) >= ms {
            return done();
        }
        crate::sync::spin_wait();
    }
}

/// One RDRAND word. `None` when the CPU has no RDRAND or it fails.
pub fn random_u64() -> Option<u64> {
    #[allow(unused_unsafe)]
    let ecx = unsafe { core::arch::x86_64::__cpuid(1) }.ecx;
    if ecx & (1 << 30) == 0 {
        return None;
    }
    for _ in 0..16 {
        let value: u64;
        let ok: u8;
        unsafe {
            core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) value, ok = out(reg_byte) ok, options(nomem, nostack));
        }
        if ok != 0 && value != 0 {
            return Some(value);
        }
    }
    None
}
