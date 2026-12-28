// SPDX-License-Identifier: MIT OR Apache-2.0

//! #NM and #XM bookkeeping for P8-4.
//!
//! Eager save/restore keeps CR0.TS clear, so #NM is a fault, not a lazy
//! switch. #XM is the SIMD floating-point exception once CR4.OSXMMEXCPT
//! is set. The IDT still lives in `idt`; these handlers only record that
//! the vector ran. Wiring vectors 7 and 19 is an integration request.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static NM_HITS: AtomicU32 = AtomicU32::new(0);
static XM_HITS: AtomicU32 = AtomicU32::new(0);
static NM_SEEN: AtomicBool = AtomicBool::new(false);
static XM_SEEN: AtomicBool = AtomicBool::new(false);

pub fn handle_nm() {
    NM_HITS.fetch_add(1, Ordering::Release);
    NM_SEEN.store(true, Ordering::Release);
}

pub fn handle_xm() {
    XM_HITS.fetch_add(1, Ordering::Release);
    XM_SEEN.store(true, Ordering::Release);
}

pub fn nm_hits() -> u32 {
    NM_HITS.load(Ordering::Acquire)
}

pub fn xm_hits() -> u32 {
    XM_HITS.load(Ordering::Acquire)
}

pub fn nm_seen() -> bool {
    NM_SEEN.load(Ordering::Acquire)
}

pub fn xm_seen() -> bool {
    XM_SEEN.load(Ordering::Acquire)
}
