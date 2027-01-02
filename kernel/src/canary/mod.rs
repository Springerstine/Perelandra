// SPDX-License-Identifier: MIT OR Apache-2.0

//! Injection tripwire. A canary string in a file blocks agent output that
//! contains that string.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

/// Maximum canary length in bytes. Longer installs fail closed.
pub const CANARY_MAX: usize = 64;

/// Maximum installed canaries for month 1.
pub const CANARY_SLOTS: usize = 8;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static mut CANARIES: [[u8; CANARY_MAX]; CANARY_SLOTS] = [[0; CANARY_MAX]; CANARY_SLOTS];
static mut LENS: [usize; CANARY_SLOTS] = [0; CANARY_SLOTS];
static mut COUNT: usize = 0;

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        if hay[i..i + needle.len()] == *needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Clear the tripwire table. Safe to call more than once.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        CANARIES = [[0; CANARY_MAX]; CANARY_SLOTS];
        LENS = [0; CANARY_SLOTS];
        COUNT = 0;
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// Install one canary. Empty, oversize, or a full table fails closed.
pub fn install(canary: &[u8]) -> Result<(), &'static str> {
    if canary.is_empty() || canary.len() > CANARY_MAX {
        return Err("canary length rejected");
    }
    if !INSTALLED.load(Ordering::Acquire) {
        init()?;
    }
    let _guard = lock();
    unsafe {
        if COUNT >= CANARY_SLOTS {
            return Err("canary table full");
        }
        let mut i = 0;
        while i < COUNT {
            if LENS[i] == canary.len() && CANARIES[i][..canary.len()] == *canary {
                return Ok(());
            }
            i += 1;
        }
        CANARIES[COUNT][..canary.len()].copy_from_slice(canary);
        LENS[COUNT] = canary.len();
        COUNT += 1;
    }
    Ok(())
}

/// True when `output` contains any installed canary.
pub fn output_blocked(output: &[u8]) -> bool {
    if !INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    let _guard = lock();
    unsafe {
        let mut i = 0;
        while i < COUNT {
            let len = LENS[i];
            let slot = CANARIES[i];
            if contains(output, &slot[..len]) {
                return true;
            }
            i += 1;
        }
    }
    false
}

/// Check output and fail closed on a hit.
pub fn check_output(output: &[u8]) -> Result<(), &'static str> {
    if output_blocked(output) {
        Err("canary tripwire blocked output")
    } else {
        Ok(())
    }
}
