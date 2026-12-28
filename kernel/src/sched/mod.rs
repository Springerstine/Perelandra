// SPDX-License-Identifier: MIT OR Apache-2.0

//! SMP scheduler contract.
//!
//! One global run queue with one spinlock for month 1 (architect §3).
//! Each [`Thread`] owns a kernel stack, a TSS.rsp0 value, a user CR3, and
//! a 64-byte-aligned [`crate::xsave::XsaveArea`]. Context switch is eager
//! XSAVE/XRSTOR: save the outgoing thread, restore the incoming thread.
//! The LAPIC timer hook and the IPI shootdown hook live here.
//!
//! Spinlock order, never reversed:
//! scheduler → capability → address_space → frame_allocator.
//! A holder may take a later lock. Taking an earlier lock while a later
//! lock is held is a fault. Spinlocks disable local interrupts. No
//! allocation in IRQ handlers.
//!
//! Stubs only. This commit does not enqueue threads, switch stacks, save
//! XSAVE state, program TSS.rsp0, arm a scheduler tick, or send IPIs.
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::cpu::{KERNEL_STACK_BYTES, LAPIC_TIMER_VECTOR, MAX_CPUS, STACK_GUARD_BYTES};
use crate::xsave::XsaveArea;

/// Frozen month-1 thread cap. Hitting it fails the create call (R-10).
pub const MAX_THREADS: usize = 32;

/// Run-queue capacity. Same as [`MAX_THREADS`].
pub const RUN_QUEUE_CAP: usize = MAX_THREADS;

/// Scheduler lock rank. Outermost Wave 2 spinlock.
pub const LOCK_RANK_SCHEDULER: u8 = 1;

/// Capability-table lock rank. After scheduler, before address space.
pub const LOCK_RANK_CAPABILITY: u8 = 2;

/// Address-space lock rank.
pub const LOCK_RANK_ADDRESS_SPACE: u8 = 3;

/// Frame-allocator lock rank. Innermost Wave 2 spinlock.
pub const LOCK_RANK_FRAME_ALLOCATOR: u8 = 4;

/// LAPIC vector the timer hook expects. Matches [`LAPIC_TIMER_VECTOR`].
pub const TIMER_VECTOR: u8 = LAPIC_TIMER_VECTOR;

/// IPI vector reserved for TLB shootdown. IDT wiring is an orchestrator
/// integration request; Wave 2 workers must not edit `kernel/src/idt.rs`.
pub const SHOOTDOWN_VECTOR: u8 = 0x41;

/// Opaque thread id. Zero is never handed out.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadId(pub u64);

impl ThreadId {
    pub const NONE: Self = Self(0);

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Thread lifecycle. Month 1 has no sleepable mutex wait beyond Blocked.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Empty = 0,
    Ready = 1,
    Running = 2,
    Blocked = 3,
    Exited = 4,
}

/// One schedulable thread.
///
/// `xsave` is the per-thread eager save/restore slot. `kernel_stack_top`
/// is the guarded 16 KiB kernel stack. `rsp0` is written to this CPU's
/// TSS on switch and matches `kernel_stack_top`. `user_cr3` is the
/// process [`crate::uaddr::UserSpace`] CR3.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Thread {
    pub id: ThreadId,
    pub state: ThreadState,
    pub cpu: u8,
    pub user_cr3: u64,
    pub kernel_stack_top: u64,
    pub rsp0: u64,
    pub user_rsp: u64,
    pub user_rip: u64,
    pub tls_base: u64,
    pub xsave: XsaveArea,
}

const _: () = assert!(core::mem::align_of::<Thread>() >= 64);

impl Thread {
    pub const fn empty() -> Self {
        Self {
            id: ThreadId::NONE,
            state: ThreadState::Empty,
            cpu: 0,
            user_cr3: 0,
            kernel_stack_top: 0,
            rsp0: 0,
            user_rsp: 0,
            user_rip: 0,
            tls_base: 0,
            xsave: XsaveArea::empty(),
        }
    }
}

/// Global run queue. Guarded by the scheduler spinlock.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RunQueue {
    pub ids: [ThreadId; RUN_QUEUE_CAP],
    pub head: usize,
    pub len: usize,
}

impl RunQueue {
    pub const fn empty() -> Self {
        Self {
            ids: [ThreadId::NONE; RUN_QUEUE_CAP],
            head: 0,
            len: 0,
        }
    }
}

/// Shootdown request. Unmap or downgrade fills this, then the IPI hook
/// waits for acks before frames are freed (architect §3).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Shootdown {
    pub cr3: u64,
    pub virt: u64,
    pub pages: u64,
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut QUEUE: RunQueue = RunQueue::empty();
static mut THREADS: [Thread; MAX_THREADS] = [Thread::empty(); MAX_THREADS];
static mut CURRENT: [ThreadId; MAX_CPUS] = [ThreadId::NONE; MAX_CPUS];
static mut READY: bool = false;

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

/// Take the scheduler spinlock. Outermost Wave 2 lock.
///
/// Stub: the lock itself is live so later bodies can share it. Taking it
/// does not disable interrupts in this commit.
pub fn lock() -> impl Drop {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

/// True after [`init`].
pub fn is_ready() -> bool {
    unsafe { READY }
}

/// Install an empty run queue. Safe to call more than once.
///
/// Stub: marks the module ready and does not start a timer or spawn a
/// thread. `kernel_main` does not call this.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        QUEUE = RunQueue::empty();
        THREADS = [Thread::empty(); MAX_THREADS];
        CURRENT = [ThreadId::NONE; MAX_CPUS];
        READY = true;
    }
    Ok(())
}

/// Create a thread with `user_cr3`, a kernel stack, and an empty XSAVE
/// slot. `rsp0` is set to the kernel stack top.
///
/// Stub: returns `Err` and does not allocate a stack.
pub fn create(_user_cr3: u64, _user_rip: u64, _user_rsp: u64) -> Result<ThreadId, &'static str> {
    Err("thread create is not implemented")
}

/// Push `id` onto the run queue. Caller holds the scheduler lock.
///
/// Stub: returns `Err` and does not mutate the queue.
pub fn enqueue(_id: ThreadId) -> Result<(), &'static str> {
    Err("run queue enqueue is not implemented")
}

/// Pop the next ready thread. Caller holds the scheduler lock.
///
/// Stub: returns `None`.
pub fn dequeue() -> Option<ThreadId> {
    None
}

/// Look up a live thread.
pub fn get(_id: ThreadId) -> Option<Thread> {
    None
}

/// Currently running thread on `cpu`.
pub fn current(cpu_index: usize) -> ThreadId {
    if cpu_index >= MAX_CPUS {
        return ThreadId::NONE;
    }
    unsafe { CURRENT[cpu_index] }
}

/// Eager save of the outgoing thread's XSAVE area.
///
/// Stub: returns `Err` and does not execute `xsave64`.
pub fn save_xsave(_id: ThreadId) -> Result<(), &'static str> {
    Err("thread xsave save is not implemented")
}

/// Eager restore of the incoming thread's XSAVE area.
///
/// Stub: returns `Err` and does not execute `xrstor64`.
pub fn restore_xsave(_id: ThreadId) -> Result<(), &'static str> {
    Err("thread xsave restore is not implemented")
}

/// Write `thread.rsp0` into this CPU's TSS.rsp0.
///
/// Stub: returns `Err` and does not write TSS.rsp0.
pub fn set_rsp0(_cpu_index: usize, _thread: &Thread) -> Result<(), &'static str> {
    Err("tss rsp0 switch is not implemented")
}

/// Switch to `id`: save XSAVE, write TSS.rsp0, load user CR3, restore
/// XSAVE, and resume. Not called from `kernel_main`.
///
/// Stub: returns `Err` and does not switch.
pub fn switch_to(_id: ThreadId) -> Result<(), &'static str> {
    Err("thread switch is not implemented")
}

/// LAPIC timer hook. The IDT timer vector calls this after EOI wiring.
///
/// Stub: returns without scheduling. Vector is [`TIMER_VECTOR`].
pub fn on_lapic_timer() {}

/// IPI shootdown hook. Sends the shootdown IPI and waits for acks.
///
/// Stub: returns `Err` and does not send an IPI.
pub fn ipi_shootdown(_req: Shootdown) -> Result<(), &'static str> {
    Err("ipi shootdown is not implemented")
}

/// True when `held` may take `want` under the frozen lock order.
pub const fn lock_order_ok(held: u8, want: u8) -> bool {
    want > held
}

/// Kernel stack bytes for a thread. Same size as the BSP stack.
pub const THREAD_STACK_BYTES: u64 = KERNEL_STACK_BYTES;

/// Guard page under each thread kernel stack.
pub const THREAD_STACK_GUARD_BYTES: u64 = STACK_GUARD_BYTES;

/// Keep the Wave 2 entry points in the release image. `kernel_main` does
/// not call them.
#[used]
static KEEP_INIT: fn() -> Result<(), &'static str> = init;
#[used]
static KEEP_CREATE: fn(u64, u64, u64) -> Result<ThreadId, &'static str> = create;
#[used]
static KEEP_SWITCH: fn(ThreadId) -> Result<(), &'static str> = switch_to;
#[used]
static KEEP_TIMER: fn() = on_lapic_timer;
#[used]
static KEEP_SHOOTDOWN: fn(Shootdown) -> Result<(), &'static str> = ipi_shootdown;
#[used]
static KEEP_SAVE: fn(ThreadId) -> Result<(), &'static str> = save_xsave;
#[used]
static KEEP_RESTORE: fn(ThreadId) -> Result<(), &'static str> = restore_xsave;
