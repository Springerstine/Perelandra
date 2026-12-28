// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fault-safe user copy.
//!
//! Copy-in/copy-out is the only kernel access to user memory (T-09). A
//! bad user pointer must not panic the kernel. The recovery table names
//! the instruction pointer of each live copy. A #PF (vector 14) or #GP
//! (vector 13) whose RIP hits a live slot rewrites the resume path so
//! the copy returns [`ERR_FAULT`]. Any other fault stays fatal.
//!
//! `kernel_main` calls [`init`]. IDT wiring of [`recover_fault`] is an
//! integrator request; this worker must not edit `kernel/src/idt.rs`.
//! Syscall dispatch already copies through these helpers.

#![allow(dead_code)]

use core::sync::atomic::{compiler_fence, Ordering};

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

const CR4_SMAP: u64 = 1 << 21;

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
static mut READY: bool = false;

core::arch::global_asm!(
    r#"
.section .text
.global uaccess_copy_bytes
.global uaccess_copy_start
.global uaccess_copy_end
.global uaccess_copy_recover
# rdi = dst, rsi = src, rdx = len. Returns 0 or COPY_FAULT in rax.
# The IDT resumes a live copy fault at uaccess_copy_recover with the
# interrupted kernel stack, so `ret` returns to the copy wrapper.
uaccess_copy_bytes:
    test rdx, rdx
    jz .Luaccess_copy_ok
    mov rcx, rdx
    cld
uaccess_copy_start:
    rep movsb
uaccess_copy_end:
.Luaccess_copy_ok:
    xor eax, eax
    ret
uaccess_copy_recover:
    cld
    mov rax, cr4
    test rax, 0x200000
    jz .Luaccess_recover_done
    clac
.Luaccess_recover_done:
    mov rax, -3
    ret
"#
);

unsafe extern "C" {
    fn uaccess_copy_bytes(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn uaccess_copy_recover();
    static uaccess_copy_start: u8;
    static uaccess_copy_end: u8;
}

fn copy_start_rip() -> u64 {
    (&raw const uaccess_copy_start) as u64
}

fn copy_end_rip() -> u64 {
    (&raw const uaccess_copy_end) as u64
}

fn copy_recover_rip() -> u64 {
    uaccess_copy_recover as *const () as u64
}

fn this_cpu() -> usize {
    crate::cpu::this_index().unwrap_or(0)
}

fn table_slot(cpu: usize) -> Option<*mut RecoverySlot> {
    if cpu >= RECOVERY_SLOTS {
        return None;
    }
    Some(unsafe { (&raw mut TABLE).cast::<RecoverySlot>().add(cpu) })
}

fn read_cr4() -> u64 {
    let cr4: u64;
    unsafe {
        core::arch::asm!(
            "mov {cr4}, cr4",
            cr4 = out(reg) cr4,
            options(nomem, nostack, preserves_flags),
        );
    }
    cr4
}

fn smap_on() -> bool {
    read_cr4() & CR4_SMAP != 0
}

fn stac() {
    if smap_on() {
        unsafe {
            core::arch::asm!("stac", options(nomem, nostack));
        }
    }
}

fn clac() {
    if smap_on() {
        unsafe {
            // CLAC writes AC. Do not claim preserves_flags (P15R2-3).
            core::arch::asm!("clac", options(nomem, nostack));
        }
    }
}

/// Install an empty recovery table.
pub fn init() -> Result<(), &'static str> {
    unsafe {
        TABLE = [RecoverySlot::empty(); RECOVERY_SLOTS];
        READY = true;
    }
    Ok(())
}

/// True after [`init`].
pub fn is_ready() -> bool {
    unsafe { READY }
}

/// Arm a recovery slot for this CPU around a user copy.
pub fn arm(
    cpu: usize,
    copy_rip: u64,
    copy_rip_end: u64,
    recover_rip: u64,
) -> Result<(), &'static str> {
    if copy_rip == 0 || recover_rip == 0 || copy_rip >= copy_rip_end {
        return Err("user copy recovery range rejected");
    }
    let slot = table_slot(cpu).ok_or("user copy recovery cpu")?;
    unsafe {
        if (*slot).active {
            return Err("user copy recovery slot busy");
        }
        *slot = RecoverySlot {
            cpu: cpu as u8,
            active: true,
            copy_rip,
            copy_rip_end,
            recover_rip,
            fault_addr: 0,
            vector: 0,
        };
    }
    compiler_fence(Ordering::SeqCst);
    Ok(())
}

/// Disarm this CPU's recovery slot.
pub fn disarm(cpu: usize) -> Result<(), &'static str> {
    let slot = table_slot(cpu).ok_or("user copy recovery cpu")?;
    compiler_fence(Ordering::SeqCst);
    unsafe {
        *slot = RecoverySlot::empty();
        (*slot).cpu = cpu as u8;
    }
    Ok(())
}

/// Look up a live slot for `cpu`.
pub fn slot(cpu: usize) -> Option<RecoverySlot> {
    let ptr = table_slot(cpu)?;
    let slot = unsafe { *ptr };
    if slot.active {
        Some(slot)
    } else {
        None
    }
}

/// IDT contract: on #PF or #GP, if `rip` hits a live recovery slot,
/// return the recover RIP. The handler then resumes there and the copy
/// yields [`ERR_FAULT`]. Returns `None` when the fault is not a live
/// user copy.
///
/// The handler must rewrite the trap-frame RIP to the returned value
/// and `iretq`. It must not panic. `fault_addr` is CR2 on #PF and 0 on
/// #GP.
pub fn recover_fault(vector: u8, rip: u64, fault_addr: u64) -> Option<u64> {
    if !is_copy_fault(vector) {
        return None;
    }
    let cpu = this_cpu();
    let ptr = table_slot(cpu)?;
    unsafe {
        let slot = &mut *ptr;
        if !slot.hits(rip) {
            return None;
        }
        slot.fault_addr = fault_addr;
        slot.vector = vector;
        Some(slot.recover_rip)
    }
}

/// True when `vector` is a user-copy fault the recovery table may catch.
pub const fn is_copy_fault(vector: u8) -> bool {
    vector == VECTOR_GP || vector == VECTOR_PF
}

/// Last recorded copy-fault address on this CPU. Zero when none.
pub fn last_fault_addr() -> u64 {
    slot(this_cpu()).map(|s| s.fault_addr).unwrap_or(0)
}

const RFLAGS_IF: u64 = 1 << 9;

fn irq_save() -> u64 {
    let flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            "cli",
            flags = out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

fn irq_restore(flags: u64) {
    if flags & RFLAGS_IF != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

struct CopySession {
    cpu: usize,
    flags: u64,
}

impl Drop for CopySession {
    fn drop(&mut self) {
        clac();
        let _ = disarm(self.cpu);
        irq_restore(self.flags);
    }
}

fn copy_user(dst: *mut u8, src: *const u8, user: u64, len: usize) -> Result<(), u64> {
    if !syscall::user_range_ok(user, len as u64) {
        return Err(ERR_FAULT);
    }
    if len == 0 {
        return Ok(());
    }
    if dst.is_null() || src.is_null() {
        return Err(ERR_FAULT);
    }
    if !is_ready() {
        if init().is_err() {
            return Err(ERR_FAULT);
        }
    }
    // P15R2-3: pin the CPU after IRQs are closed so this_cpu() cannot race
    // a migration between the index read and the recovery-slot arm.
    let flags = irq_save();
    let cpu = this_cpu();
    if arm(cpu, copy_start_rip(), copy_end_rip(), copy_recover_rip()).is_err() {
        irq_restore(flags);
        return Err(ERR_FAULT);
    }
    let session = CopySession { cpu, flags };
    stac();
    compiler_fence(Ordering::SeqCst);
    let status = unsafe { uaccess_copy_bytes(dst, src, len) };
    compiler_fence(Ordering::SeqCst);
    drop(session);
    if status == 0 {
        Ok(())
    } else {
        Err(ERR_FAULT)
    }
}

/// Copy `len` bytes from user memory. A fault returns [`ERR_FAULT`].
///
/// # Safety
///
/// `dst` must be a kernel buffer of `len` bytes.
pub unsafe fn copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> Result<(), u64> {
    copy_user(dst, user_src as *const u8, user_src, len)
}

/// Copy `len` bytes to user memory. A fault returns [`ERR_FAULT`].
///
/// # Safety
///
/// `src` must be a kernel buffer of `len` bytes.
pub unsafe fn copy_to_user(user_dst: u64, src: *const u8, len: usize) -> Result<(), u64> {
    copy_user(user_dst as *mut u8, src, user_dst, len)
}

/// Keep the copy-recovery entry points in the release image.
#[used]
static KEEP_INIT: fn() -> Result<(), &'static str> = init;
#[used]
static KEEP_RECOVER: fn(u8, u64, u64) -> Option<u64> = recover_fault;
#[used]
static KEEP_FROM: unsafe fn(*mut u8, u64, usize) -> Result<(), u64> = copy_from_user;
#[used]
static KEEP_TO: unsafe fn(u64, *const u8, usize) -> Result<(), u64> = copy_to_user;
#[used]
static KEEP_ARM: fn(usize, u64, u64, u64) -> Result<(), &'static str> = arm;
#[used]
static KEEP_DISARM: fn(usize) -> Result<(), &'static str> = disarm;
