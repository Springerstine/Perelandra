// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fault-safe user copy.
//!
//! Copy-in/copy-out is the only kernel access to user memory (T-09). A
//! bad user pointer must not panic the kernel. The recovery table names
//! the instruction pointer of each live copy. A #PF (vector 14) or #GP
//! (vector 13) whose RIP hits a live slot rewrites the resume path so
//! the copy returns [`ERR_FAULT`]. Any other fault stays fatal.
//!
//! Stubs only. This commit does not register recovery slots, walk user
//! pages, copy bytes, or change the IDT. `kernel_main` does not call
//! this module. IDT wiring of [`recover_fault`] is an orchestrator
//! integration request; Wave 2 workers must not edit `kernel/src/idt.rs`.

#![allow(dead_code)]

use crate::syscall::{self, ERR_FAULT};

/// #GP. A non-canonical or privileged user access can raise this.
pub const VECTOR_GP: u8 = 13;

/// #PF. An unmapped or protected user page raises this.
pub const VECTOR_PF: u8 = 14;

/// Frozen recovery-table size. One slot per CPU is enough for month 1
/// because a copy runs with the recovery slot installed on that CPU.
pub const RECOVERY_SLOTS: usize = crate::cpu::MAX_CPUS;

/// Negative result written when a user copy faults. Same value as
/// [`ERR_FAULT`].
pub const COPY_FAULT: u64 = ERR_FAULT;

/// One live copy. `copy_rip` is the faulting RIP range start.
/// `copy_rip_end` is exclusive. `recover_rip` is the resume RIP that
/// makes the copy return [`ERR_FAULT`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RecoverySlot {
    pub cpu: u8,
    pub active: bool,
    pub copy_rip: u64,
    pub copy_rip_end: u64,
    pub recover_rip: u64,
    pub fault_addr: u64,
    pub vector: u8,
}

impl RecoverySlot {
    pub const fn empty() -> Self {
        Self {
            cpu: 0,
            active: false,
            copy_rip: 0,
            copy_rip_end: 0,
            recover_rip: 0,
            fault_addr: 0,
            vector: 0,
        }
    }

    /// True when `rip` sits inside this live copy.
    pub fn hits(self, rip: u64) -> bool {
        self.active && rip >= self.copy_rip && rip < self.copy_rip_end
    }
}

static mut TABLE: [RecoverySlot; RECOVERY_SLOTS] = [RecoverySlot::empty(); RECOVERY_SLOTS];

/// Install an empty recovery table.
///
/// Stub: zeroes the table. Does not touch the IDT.
pub fn init() -> Result<(), &'static str> {
    unsafe {
        TABLE = [RecoverySlot::empty(); RECOVERY_SLOTS];
    }
    Ok(())
}

/// Arm a recovery slot for this CPU around a user copy.
///
/// Stub: returns `Err` and does not arm a slot.
pub fn arm(
    _cpu: usize,
    _copy_rip: u64,
    _copy_rip_end: u64,
    _recover_rip: u64,
) -> Result<(), &'static str> {
    Err("user copy recovery arm is not implemented")
}

/// Disarm this CPU's recovery slot.
///
/// Stub: returns `Err`.
pub fn disarm(_cpu: usize) -> Result<(), &'static str> {
    Err("user copy recovery disarm is not implemented")
}

/// Look up a live slot for `cpu`.
pub fn slot(_cpu: usize) -> Option<RecoverySlot> {
    None
}

/// IDT contract: on #PF or #GP, if `rip` hits a live recovery slot,
/// return the recover RIP. The handler then resumes there and the copy
/// yields [`ERR_FAULT`]. Returns `None` when the fault is not a live
/// user copy.
///
/// Stub: always returns `None`. Does not rewrite a trap frame.
pub fn recover_fault(_vector: u8, _rip: u64, _fault_addr: u64) -> Option<u64> {
    None
}

/// True when `vector` is a user-copy fault the recovery table may catch.
pub const fn is_copy_fault(vector: u8) -> bool {
    vector == VECTOR_GP || vector == VECTOR_PF
}

/// Copy `len` bytes from user memory. A fault returns [`ERR_FAULT`].
///
/// # Safety
///
/// `dst` must be a kernel buffer of `len` bytes.
///
/// Stub: returns `Err` without copying. Does not call
/// [`syscall::copy_from_user`].
pub unsafe fn copy_from_user(_dst: *mut u8, user_src: u64, len: usize) -> Result<(), u64> {
    if !syscall::user_range_ok(user_src, len as u64) {
        return Err(ERR_FAULT);
    }
    Err(ERR_FAULT)
}

/// Copy `len` bytes to user memory. A fault returns [`ERR_FAULT`].
///
/// # Safety
///
/// `src` must be a kernel buffer of `len` bytes.
///
/// Stub: returns `Err` without copying. Does not call
/// [`syscall::copy_to_user`].
pub unsafe fn copy_to_user(user_dst: u64, _src: *const u8, len: usize) -> Result<(), u64> {
    if !syscall::user_range_ok(user_dst, len as u64) {
        return Err(ERR_FAULT);
    }
    Err(ERR_FAULT)
}

/// Keep the Wave 2 entry points in the release image. `kernel_main` does
/// not call them.
#[used]
static KEEP_INIT: fn() -> Result<(), &'static str> = init;
#[used]
static KEEP_RECOVER: fn(u8, u64, u64) -> Option<u64> = recover_fault;
#[used]
static KEEP_FROM: unsafe fn(*mut u8, u64, usize) -> Result<(), u64> = copy_from_user;
#[used]
static KEEP_TO: unsafe fn(u64, *const u8, usize) -> Result<(), u64> = copy_to_user;
