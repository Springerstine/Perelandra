// SPDX-License-Identifier: MIT OR Apache-2.0

//! SMP scheduler.
//!
//! One global run queue with one spinlock. Each [`Thread`] owns a kernel
//! stack, a TSS.rsp0 value, a user CR3, and a 64-byte-aligned
//! [`crate::xsave::XsaveArea`]. Context switch is eager XSAVE/XRSTOR:
//! save the outgoing thread, restore the incoming thread.
//!
//! A kernel caller runs a thread with [`run`]. The call returns when the
//! thread yields, exits, faults, or is stopped. Threads that share one
//! address space take turns on the same CPU.
//!
//! Spinlock order, never reversed:
//! scheduler → capability → address_space → frame_allocator.
//! Every lock is held with interrupts off. A CPU that waits for a lock
//! answers pending TLB shootdowns in its wait loop, so no lock path has
//! to turn interrupts on. No allocation in IRQ handlers.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::cpu::{self, KERNEL_STACK_BYTES, LAPIC_EOI, LAPIC_MMIO_BASE, LAPIC_TIMER_VECTOR, MAX_CPUS, STACK_GUARD_BYTES};
use crate::sync::{irq_restore, irq_save};
use crate::xsave::{self, XsaveArea};

/// Thread cap. Hitting it fails the create call.
pub const MAX_THREADS: usize = 32;

/// Run-queue capacity. Same as [`MAX_THREADS`].
pub const RUN_QUEUE_CAP: usize = MAX_THREADS;

/// Scheduler lock rank. Outermost SMP spinlock.
pub const LOCK_RANK_SCHEDULER: u8 = 1;
/// Capability-table lock rank. After scheduler, before address space.
pub const LOCK_RANK_CAPABILITY: u8 = 2;
/// Address-space lock rank.
pub const LOCK_RANK_ADDRESS_SPACE: u8 = 3;
/// Frame-allocator lock rank. Innermost SMP spinlock.
pub const LOCK_RANK_FRAME_ALLOCATOR: u8 = 4;

/// LAPIC vector the timer hook expects.
pub const TIMER_VECTOR: u8 = LAPIC_TIMER_VECTOR;
/// IPI vector for TLB shootdown.
pub const SHOOTDOWN_VECTOR: u8 = 0x41;
/// IPI vector that wakes an idle CPU or stops a running thread.
pub const KICK_VECTOR: u8 = 0x42;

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

/// Thread lifecycle. Blocked marks a slot that `create` reserved.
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
/// is the guarded 64 KiB kernel stack. `rsp0` is written to this CPU's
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
const _: () = assert!(core::mem::offset_of!(Thread, xsave) % 64 == 0);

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


/// Shootdown request. Unmap fills this, then waits for every remote ack
/// before it frees frames. `cr3` 0 means any address space. `pages`
/// equal to [`SHOOT_ALL`] drops every user translation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Shootdown {
    pub cr3: u64,
    pub virt: u64,
    pub pages: u64,
}

pub const SHOOT_ALL: u64 = u64::MAX;

/// Why [`run`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Yield,
    Exit(u64),
    Fault(u8),
    Killed,
}

pub const THREAD_STACK_BYTES: u64 = KERNEL_STACK_BYTES;
pub const THREAD_STACK_GUARD_BYTES: u64 = STACK_GUARD_BYTES;

const PAGE: u64 = 4096;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
const IA32_FS_BASE: u32 = 0xc000_0100;
const LAPIC_ICR_LOW: u32 = 0x300;
const LAPIC_ICR_HIGH: u32 = 0x310;
const ICR_PENDING: u32 = 1 << 12;
const ICR_ASSERT: u32 = 1 << 14;
const ICR_NMI: u32 = 4 << 8;
const ICR_SPINS: u32 = 1_000_000;
const SHOOTDOWN_TIMEOUT_MS: u64 = 1000;
const STOP_TIMEOUT_MS: u64 = 2000;

#[repr(C, align(4096))]
struct ThreadStack {
    guard: [u8; 4096],
    bytes: [u8; THREAD_STACK_BYTES as usize],
}

#[derive(Clone, Copy)]
struct KernelCtx {
    rsp: u64,
    /// Set for threads that belong to a supervised session.
    supervised: bool,
    kill: bool,
}

impl KernelCtx {
    const fn empty() -> Self {
        Self { rsp: 0, supervised: false, kill: false }
    }
}

#[derive(Clone, Copy)]
struct Session {
    rsp: u64,
    lead: ThreadId,
    stop: Stop,
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut QUEUE: RunQueue = RunQueue::empty();
static mut THREADS: [Thread; MAX_THREADS] = [Thread::empty(); MAX_THREADS];
static CURRENT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static READY: AtomicBool = AtomicBool::new(false);
static mut STACKS: [ThreadStack; MAX_THREADS] = [const {
    ThreadStack { guard: [0; 4096], bytes: [0; THREAD_STACK_BYTES as usize] }
}; MAX_THREADS];
static mut KCTX: [KernelCtx; MAX_THREADS] = [KernelCtx::empty(); MAX_THREADS];
static mut SESSIONS: [Session; MAX_CPUS] = [Session { rsp: 0, lead: ThreadId::NONE, stop: Stop::Yield }; MAX_CPUS];
static mut IDLE_XSAVE: [XsaveArea; MAX_CPUS] = [XsaveArea::empty(); MAX_CPUS];

static SHOOT_LOCK: AtomicBool = AtomicBool::new(false);
static SHOOT_CR3: AtomicU64 = AtomicU64::new(0);
static SHOOT_VIRT: AtomicU64 = AtomicU64::new(0);
static SHOOT_PAGES: AtomicU64 = AtomicU64::new(0);
static SHOOT_SEQ: AtomicU64 = AtomicU64::new(0);
static SHOOT_SEEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static SHOOT_FLUSHES: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static SHOOT_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

static mut CLEAN_LIVE: XsaveArea = XsaveArea::empty();
static mut CLEAN_TEMPLATE: XsaveArea = XsaveArea::empty();
static CLEAN_READY: AtomicBool = AtomicBool::new(false);
static CLEAN_BUILDS: AtomicU32 = AtomicU32::new(0);

static JOB: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static JOB_BUSY: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static IDLE_ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

struct Guard {
    flags: u64,
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
        irq_restore(self.flags);
    }
}

fn take(lock: &AtomicBool) -> u64 {
    let flags = irq_save();
    while lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::sync::spin_wait();
    }
    flags
}

fn lock_guard() -> Guard {
    Guard { flags: take(&LOCK) }
}

fn thread(slot: usize) -> *mut Thread {
    unsafe { (&raw mut THREADS).cast::<Thread>().add(slot) }
}

fn kctx(slot: usize) -> *mut KernelCtx {
    unsafe { (&raw mut KCTX).cast::<KernelCtx>().add(slot) }
}

fn session(cpu: usize) -> *mut Session {
    unsafe { (&raw mut SESSIONS).cast::<Session>().add(cpu) }
}

fn queue() -> &'static mut RunQueue {
    unsafe { &mut *(&raw mut QUEUE) }
}

pub fn is_ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// Build the clean XSAVE template once. A second call fails and leaves
/// the template and every live thread unchanged.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock_guard();
    if is_ready() {
        return Err("scheduler already installed");
    }
    build_clean_template()?;
    READY.store(true, Ordering::Release);
    Ok(())
}

/// Create a thread with a kernel stack and a clean XSAVE slot.
pub fn create(user_cr3: u64, user_rip: u64, user_rsp: u64) -> Result<ThreadId, &'static str> {
    create_inner(user_cr3, user_rip, user_rsp, false)
}

/// Create a thread that [`run`] can start.
pub fn create_supervised(user_cr3: u64, user_rip: u64, user_rsp: u64) -> Result<ThreadId, &'static str> {
    if !crate::syscall::user_range_ok(user_rip, 1) || !crate::syscall::user_range_ok(user_rsp, 1) {
        return Err("user rip or rsp rejected");
    }
    create_inner(user_cr3, user_rip, user_rsp, true)
}

fn create_inner(user_cr3: u64, user_rip: u64, user_rsp: u64, supervised: bool) -> Result<ThreadId, &'static str> {
    if !is_ready() {
        return Err("scheduler is not installed");
    }
    if user_cr3 == 0 || user_cr3 & (PAGE - 1) != 0 {
        return Err("user cr3");
    }
    if !CLEAN_READY.load(Ordering::Acquire) {
        return Err("clean xsave template");
    }
    let slot = {
        let _guard = lock_guard();
        let slot = (0..MAX_THREADS)
            .find(|&i| unsafe { (*thread(i)).state } == ThreadState::Empty)
            .ok_or("thread cap")?;
        unsafe {
            (*thread(slot)).state = ThreadState::Blocked;
            (*thread(slot)).id = ThreadId(slot as u64 + 1);
        }
        slot
    };
    let id = ThreadId(slot as u64 + 1);
    let fresh = match unmap_guard(stack_guard(slot)) {
        Ok(fresh) => fresh,
        Err(err) => {
            let _guard = lock_guard();
            clear_slot(slot);
            return Err(err);
        }
    };
    if fresh && ipi_shootdown(Shootdown { cr3: 0, virt: stack_guard(slot), pages: 1 }).is_err() {
        let _guard = lock_guard();
        clear_slot(slot);
        return Err("stack guard shootdown");
    }
    let top = stack_top(slot);
    let primed = prime_stack(top, thread_trampoline as *const () as u64);
    let _guard = lock_guard();
    unsafe {
        let t = thread(slot);
        if (*t).state != ThreadState::Blocked || (*t).id != id {
            return Err("thread slot raced");
        }
        (*t).cpu = 0;
        (*t).user_cr3 = user_cr3;
        (*t).kernel_stack_top = top;
        (*t).rsp0 = top;
        (*t).user_rsp = user_rsp;
        (*t).user_rip = user_rip;
        (*t).tls_base = 0;
        // Copy in place. The 4 KiB image never sits on the stack.
        core::ptr::copy_nonoverlapping(&raw const CLEAN_TEMPLATE, &raw mut (*t).xsave, 1);
        (*t).state = ThreadState::Ready;
        *kctx(slot) = KernelCtx { rsp: primed, supervised, kill: false };
    }
    if let Err(err) = enqueue_locked(id) {
        clear_slot(slot);
        return Err(err);
    }
    Ok(id)
}

fn clear_slot(slot: usize) {
    unsafe {
        let t = thread(slot);
        (*t).id = ThreadId::NONE;
        (*t).state = ThreadState::Empty;
        (*t).user_cr3 = 0;
        (*t).kernel_stack_top = 0;
        (*t).rsp0 = 0;
        (*t).user_rsp = 0;
        (*t).user_rip = 0;
        (*t).tls_base = 0;
        core::ptr::write_bytes(&raw mut (*t).xsave, 0, 1);
        *kctx(slot) = KernelCtx::empty();
    }
}

fn live_slot(id: ThreadId) -> Result<usize, &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    unsafe {
        if (*thread(slot)).state == ThreadState::Empty || (*thread(slot)).id != id {
            return Err("thread is not live");
        }
    }
    Ok(slot)
}

/// Drop a live thread that is not running and not reserved.
pub fn destroy(id: ThreadId) -> Result<(), &'static str> {
    let _guard = lock_guard();
    let slot = live_slot(id)?;
    match unsafe { (*thread(slot)).state } {
        ThreadState::Running => return Err("thread is running"),
        ThreadState::Blocked => return Err("thread slot is reserved"),
        _ => {}
    }
    if (0..MAX_CPUS).any(|c| current(c) == id) {
        return Err("thread is current");
    }
    dequeue_id_locked(id);
    clear_slot(slot);
    Ok(())
}

pub fn state(id: ThreadId) -> Option<ThreadState> {
    let _guard = lock_guard();
    live_slot(id).ok().map(|s| unsafe { (*thread(s)).state })
}

/// Currently running thread on `cpu`.
pub fn current(cpu_index: usize) -> ThreadId {
    if cpu_index >= MAX_CPUS {
        return ThreadId::NONE;
    }
    ThreadId(CURRENT[cpu_index].load(Ordering::Acquire))
}

/// Thread that runs on this CPU, and its CR3.
pub fn this_thread() -> Option<(ThreadId, u64)> {
    let _guard = lock_guard();
    let id = current(cpu_index());
    let slot = live_slot(id).ok()?;
    Some((id, unsafe { (*thread(slot)).user_cr3 }))
}

pub fn save_xsave(id: ThreadId) -> Result<(), &'static str> {
    let _guard = lock_guard();
    let slot = live_slot(id)?;
    unsafe { xsave::save(&raw mut (*thread(slot)).xsave) }
}

pub fn restore_xsave(id: ThreadId) -> Result<(), &'static str> {
    let _guard = lock_guard();
    let slot = live_slot(id)?;
    unsafe { xsave::restore(&raw const (*thread(slot)).xsave) }
}

/// True when the saved XSAVE image of `id` equals the clean template.
pub fn xsave_is_clean(id: ThreadId) -> bool {
    let _guard = lock_guard();
    let Ok(slot) = live_slot(id) else { return false };
    unsafe {
        let a = &*(&raw const (*thread(slot)).xsave);
        let b = &*(&raw const CLEAN_TEMPLATE);
        a.used == b.used && a.used != 0 && a.bytes == b.bytes
    }
}

pub fn clean_template_builds() -> u32 {
    CLEAN_BUILDS.load(Ordering::Acquire)
}

/// Run `id` on this CPU until it stops. Call from kernel idle context.
pub fn run(id: ThreadId) -> Result<Stop, &'static str> {
    if !is_ready() {
        return Err("scheduler is not installed");
    }
    let guard = lock_guard();
    let cpu = cpu::this_index().ok_or("cpu index")?;
    if !current(cpu).is_none() {
        return Err("run called from a thread");
    }
    let slot = live_slot(id)?;
    unsafe {
        if !(*kctx(slot)).supervised {
            return Err("thread is not supervised");
        }
        if (*kctx(slot)).kill {
            return Ok(Stop::Killed);
        }
        if (*thread(slot)).state != ThreadState::Ready {
            return Err("thread is not runnable");
        }
        xsave::save(&raw mut IDLE_XSAVE[cpu])?;
        (*session(cpu)).lead = id;
        (*session(cpu)).stop = Stop::Yield;
    }
    dequeue_id_locked(id);
    enter_locked(cpu, slot)?;
    let flags = guard.flags;
    core::mem::forget(guard);
    unsafe {
        switch_stacks(&raw mut (*session(cpu)).rsp, (*kctx(slot)).rsp);
    }
    // Back on the idle stack. The outgoing thread left LOCK held.
    let stop = unsafe { (*session(cpu)).stop };
    unsafe {
        (*session(cpu)).lead = ThreadId::NONE;
    }
    drop(Guard { flags });
    Ok(stop)
}

fn enter_locked(cpu: usize, slot: usize) -> Result<(), &'static str> {
    unsafe {
        let t = thread(slot);
        if (*kctx(slot)).rsp == 0 {
            return Err("thread stack");
        }
        cpu::set_rsp0(cpu, (*t).rsp0)?;
        crate::syscall::set_kernel_rsp(cpu, (*t).kernel_stack_top);
        xsave::restore(&raw const (*t).xsave)?;
        load_cr3((*t).user_cr3)?;
        write_fs_base((*t).tls_base);
        (*t).state = ThreadState::Running;
        (*t).cpu = cpu as u8;
        CURRENT[cpu].store((*t).id.0, Ordering::Release);
    }
    Ok(())
}

/// Leave the current thread for the idle context. LOCK stays held.
fn leave_to_idle(cpu: usize, slot: usize, stop: Stop) {
    unsafe {
        let t = thread(slot);
        if xsave::save(&raw mut (*t).xsave).is_err() {
            fatal("xsave save");
        }
        if (*kctx(slot)).kill {
            (*t).state = ThreadState::Exited;
        } else if (*t).state == ThreadState::Running {
            (*t).state = ThreadState::Ready;
            let _ = enqueue_locked((*t).id);
        }
        let kernel_cr3 = cpu::get(cpu).map(|c| c.cr3).unwrap_or(0);
        if load_cr3(kernel_cr3).is_err() {
            fatal("kernel cr3");
        }
        crate::syscall::enforce_kernel_gs(cpu);
        if xsave::restore(&raw const IDLE_XSAVE[cpu]).is_err() {
            fatal("xsave restore");
        }
        (*session(cpu)).stop = stop;
        CURRENT[cpu].store(0, Ordering::Release);
        switch_stacks(&raw mut (*kctx(slot)).rsp, (*session(cpu)).rsp);
    }
}

/// Next ready supervised thread in the same address space.
fn next_in_group(cr3: u64) -> Option<usize> {
    let q = queue();
    for i in 0..q.len {
        let id = q.ids[(q.head + i) % RUN_QUEUE_CAP];
        if let Some(slot) = slot_of(id) {
            unsafe {
                if (*thread(slot)).state == ThreadState::Ready
                    && (*thread(slot)).user_cr3 == cr3
                    && (*kctx(slot)).supervised
                    && !(*kctx(slot)).kill
                {
                    dequeue_id_locked(id);
                    return Some(slot);
                }
            }
        }
    }
    None
}

fn switch_locked(cpu: usize, from: usize, to: usize) {
    unsafe {
        if xsave::save(&raw mut (*thread(from)).xsave).is_err() {
            fatal("xsave save");
        }
        if (*thread(from)).state == ThreadState::Running {
            (*thread(from)).state = ThreadState::Ready;
            let _ = enqueue_locked((*thread(from)).id);
        }
        if enter_locked(cpu, to).is_err() {
            fatal("thread switch");
        }
        switch_stacks(&raw mut (*kctx(from)).rsp, (*kctx(to)).rsp);
    }
}

/// Give the CPU back to the caller of [`run`]. Returns when resumed.
pub fn yield_current() -> Result<(), &'static str> {
    let guard = lock_guard();
    let cpu = cpu_index();
    let slot = live_slot(current(cpu))?;
    leave_to_idle(cpu, slot, Stop::Yield);
    // `leave_to_idle` reset GS. The syscall exit path needs the scratch.
    unsafe { core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags)) };
    drop(guard);
    check_killed();
    Ok(())
}

/// End the current thread. The lead thread ends the session.
pub fn exit_current(stop: Stop) -> ! {
    let guard = lock_guard();
    let cpu = cpu_index();
    let id = current(cpu);
    let Ok(slot) = live_slot(id) else { fatal("exit outside a thread") };
    core::mem::forget(guard);
    unsafe {
        (*thread(slot)).state = ThreadState::Exited;
        let cr3 = (*thread(slot)).user_cr3;
        if (*session(cpu)).lead != id && !(*kctx(slot)).kill {
            if let Some(next) = next_in_group(cr3) {
                switch_locked(cpu, slot, next);
                fatal("exited thread resumed");
            }
        }
    }
    leave_to_idle(cpu, slot, stop);
    fatal("exited thread resumed");
}

/// Leave for idle if a stop was requested. Call with no lock held.
pub fn check_killed() {
    let guard = lock_guard();
    let cpu = cpu_index();
    let Ok(slot) = live_slot(current(cpu)) else { return };
    if unsafe { (*kctx(slot)).kill } {
        core::mem::forget(guard);
        leave_to_idle(cpu, slot, Stop::Killed);
        fatal("killed thread resumed");
    }
}

/// Mark every supervised thread in `cr3` for stop and kick remote CPUs.
/// Safe in IRQ context. Does not wait.
pub fn request_stop(cr3: u64) {
    let mut kick = [false; MAX_CPUS];
    {
        let _guard = lock_guard();
        let me = cpu_index();
        for slot in 0..MAX_THREADS {
            unsafe {
                let t = thread(slot);
                if cr3 == 0 || (*t).user_cr3 != cr3 || !(*kctx(slot)).supervised {
                    continue;
                }
                (*kctx(slot)).kill = true;
                match (*t).state {
                    ThreadState::Running => {
                        let c = (*t).cpu as usize;
                        if c != me && c < MAX_CPUS {
                            kick[c] = true;
                        }
                    }
                    ThreadState::Ready => {
                        (*t).state = ThreadState::Exited;
                        dequeue_id_locked((*t).id);
                    }
                    _ => {}
                }
            }
        }
    }
    for (c, k) in kick.iter().enumerate() {
        if *k {
            let _ = send_ipi_to(c, u32::from(KICK_VECTOR));
        }
    }
}

fn group_running(cr3: u64) -> bool {
    let _guard = lock_guard();
    (0..MAX_THREADS).any(|s| unsafe {
        (*thread(s)).user_cr3 == cr3 && (*thread(s)).state == ThreadState::Running
    })
}

/// Stop and destroy every thread in `cr3`. On error some thread may
/// still run, and the caller must keep the address space.
pub fn stop_and_destroy(cr3: u64) -> Result<(), &'static str> {
    if cr3 == 0 {
        return Err("cr3");
    }
    if let Some((_, mine)) = this_thread() {
        if mine == cr3 {
            return Err("cannot stop the current thread");
        }
    }
    request_stop(cr3);
    if !crate::clock::wait_until(STOP_TIMEOUT_MS, || !group_running(cr3)) {
        return Err("thread stop timeout");
    }
    for slot in 0..MAX_THREADS {
        let id = {
            let _guard = lock_guard();
            let t = thread(slot);
            unsafe {
                if (*t).state != ThreadState::Empty && (*t).user_cr3 == cr3 {
                    Some((*t).id)
                } else {
                    None
                }
            }
        };
        if let Some(id) = id {
            destroy(id)?;
        }
    }
    Ok(())
}

/// Count of live threads in `cr3`.
pub fn group_len(cr3: u64) -> usize {
    let _guard = lock_guard();
    (0..MAX_THREADS)
        .filter(|&s| unsafe { (*thread(s)).state != ThreadState::Empty && (*thread(s)).user_cr3 == cr3 })
        .count()
}

/// LAPIC timer hook. `from_user` is true when the tick hit ring 3.
pub fn on_lapic_timer(from_user: bool) {
    if !is_ready() {
        return;
    }
    let cpu = cpu_index();
    TICKS[cpu].fetch_add(1, Ordering::Relaxed);
    if !from_user || current(cpu).is_none() {
        return;
    }
    crate::input::poll_irq();
    check_killed();
    let guard = lock_guard();
    let Ok(slot) = live_slot(current(cpu)) else { return };
    let cr3 = unsafe { (*thread(slot)).user_cr3 };
    if let Some(next) = next_in_group(cr3) {
        switch_locked(cpu, slot, next);
    }
    drop(guard);
    check_killed();
}

pub fn on_kick_ipi(from_user: bool) {
    lapic_eoi();
    if from_user {
        check_killed();
    }
}

pub fn ticks(cpu: usize) -> u64 {
    TICKS.get(cpu).map(|t| t.load(Ordering::Relaxed)).unwrap_or(0)
}

// ---- AP idle loop and one-slot job mailbox ----

/// Idle loop for an application processor. Waits for the scheduler,
/// then sleeps with interrupts on and runs posted jobs.
pub fn ap_idle(cpu: usize) -> ! {
    while !GATES_READY.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    IDLE_ONLINE[cpu].store(true, Ordering::Release);
    loop {
        irq_save();
        let job = JOB[cpu].swap(0, Ordering::AcqRel);
        if job != 0 {
            // SAFETY: only `post_job` stores here, and it stores a `fn()`.
            let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(job) };
            irq_restore(1 << 9);
            f();
            irq_save();
            JOB_BUSY[cpu].store(false, Ordering::Release);
            continue;
        }
        unsafe {
            core::arch::asm!("sti", "hlt", "cli", options(nostack));
        }
    }
}

static GATES_READY: AtomicBool = AtomicBool::new(false);

/// Release the APs into their idle loop after the IDT gates are in place.
pub fn start_aps() -> Result<(), &'static str> {
    GATES_READY.store(true, Ordering::Release);
    let me = cpu_index();
    let ok = crate::clock::wait_until(2000, || {
        (0..MAX_CPUS).all(|c| c == me || !cpu::ready(c) || IDLE_ONLINE[c].load(Ordering::Acquire))
    });
    if ok { Ok(()) } else { Err("ap idle loop did not start") }
}

/// First ready CPU other than this one.
pub fn other_cpu() -> Option<usize> {
    let me = cpu_index();
    (0..MAX_CPUS).find(|&c| c != me && IDLE_ONLINE[c].load(Ordering::Acquire))
}

pub fn post_job(cpu: usize, job: fn()) -> Result<(), &'static str> {
    if cpu >= MAX_CPUS || !IDLE_ONLINE[cpu].load(Ordering::Acquire) {
        return Err("cpu has no idle loop");
    }
    if JOB_BUSY[cpu].swap(true, Ordering::AcqRel) {
        return Err("cpu job busy");
    }
    JOB[cpu].store(job as usize, Ordering::Release);
    send_ipi_to(cpu, u32::from(KICK_VECTOR))
}

pub fn wait_job(cpu: usize, ms: u64) -> Result<(), &'static str> {
    if cpu >= MAX_CPUS {
        return Err("cpu index");
    }
    if crate::clock::wait_until(ms, || !JOB_BUSY[cpu].load(Ordering::Acquire)) {
        Ok(())
    } else {
        Err("cpu job timeout")
    }
}

// ---- TLB shootdown ----

/// Answer a pending shootdown on this CPU. Safe with interrupts off.
pub fn poll_shootdown() {
    let seq = SHOOT_SEQ.load(Ordering::Acquire);
    if seq == 0 {
        return;
    }
    let flags = irq_save();
    if let Some(cpu) = cpu::this_index() {
        let seq = SHOOT_SEQ.load(Ordering::Acquire);
        if SHOOT_SEEN[cpu].load(Ordering::Acquire) < seq {
            let req = Shootdown {
                cr3: SHOOT_CR3.load(Ordering::Acquire),
                virt: SHOOT_VIRT.load(Ordering::Acquire),
                pages: SHOOT_PAGES.load(Ordering::Acquire),
            };
            // After a timeout the request may be changing. A full flush
            // covers any mix of old and new fields.
            if SHOOT_SEQ.load(Ordering::Acquire) != seq || SHOOT_TIMEOUTS.load(Ordering::Acquire) != 0 {
                invalidate(Shootdown { cr3: 0, virt: 0, pages: SHOOT_ALL });
                invalidate(req);
            } else {
                invalidate(req);
            }
            SHOOT_FLUSHES[cpu].fetch_add(1, Ordering::AcqRel);
            SHOOT_SEEN[cpu].store(seq, Ordering::Release);
        }
    }
    irq_restore(flags);
}

pub fn on_shootdown_ipi() {
    poll_shootdown();
    lapic_eoi();
}

pub fn shootdown_flushes(cpu: usize) -> u64 {
    SHOOT_FLUSHES.get(cpu).map(|f| f.load(Ordering::Acquire)).unwrap_or(0)
}

/// Send the shootdown IPI and wait for each remote CPU. On timeout the
/// caller must not free the frames (P15R2-1 / DA-PER15-10).
pub fn ipi_shootdown(req: Shootdown) -> Result<(), &'static str> {
    if req.pages == 0 {
        return Ok(());
    }
    let flags = take(&SHOOT_LOCK);
    let result = shootdown_locked(req);
    SHOOT_LOCK.store(false, Ordering::Release);
    irq_restore(flags);
    result
}

fn shootdown_locked(req: Shootdown) -> Result<(), &'static str> {
    let cpu = cpu::this_index().ok_or("cpu index")?;
    SHOOT_CR3.store(req.cr3, Ordering::Release);
    SHOOT_VIRT.store(req.virt, Ordering::Release);
    SHOOT_PAGES.store(req.pages, Ordering::Release);
    let seq = SHOOT_SEQ.load(Ordering::Acquire) + 1;
    // The initiator never counts as a remote ack.
    SHOOT_SEEN[cpu].store(seq, Ordering::Release);
    invalidate(req);
    SHOOT_SEQ.store(seq, Ordering::Release);
    let remote = |c: usize| c != cpu && cpu::ready(c);
    for c in (0..MAX_CPUS).filter(|&c| remote(c)) {
        if let Err(err) = send_ipi_to(c, u32::from(SHOOTDOWN_VECTOR)) {
            SHOOT_TIMEOUTS.fetch_add(1, Ordering::AcqRel);
            return Err(err);
        }
    }
    let acked = || (0..MAX_CPUS).filter(|&c| remote(c)).all(|c| SHOOT_SEEN[c].load(Ordering::Acquire) >= seq);
    if crate::clock::wait_until(SHOOTDOWN_TIMEOUT_MS, acked) {
        Ok(())
    } else {
        SHOOT_TIMEOUTS.fetch_add(1, Ordering::AcqRel);
        Err("shootdown ack timeout")
    }
}

/// True when `held` may take `want` under the lock order.
pub const fn lock_order_ok(held: u8, want: u8) -> bool {
    want > held
}

fn cpu_index() -> usize {
    cpu::this_index().unwrap_or(0)
}

fn slot_of(id: ThreadId) -> Option<usize> {
    if id.is_none() || id.0 > MAX_THREADS as u64 {
        return None;
    }
    Some(id.0 as usize - 1)
}

fn queue_contains(id: ThreadId) -> bool {
    let q = queue();
    (0..q.len).any(|i| q.ids[(q.head + i) % RUN_QUEUE_CAP] == id)
}

fn enqueue_locked(id: ThreadId) -> Result<(), &'static str> {
    if queue_contains(id) {
        return Ok(());
    }
    let q = queue();
    if q.len >= RUN_QUEUE_CAP {
        return Err("run queue full");
    }
    q.ids[(q.head + q.len) % RUN_QUEUE_CAP] = id;
    q.len += 1;
    Ok(())
}

fn dequeue_id_locked(id: ThreadId) {
    let q = queue();
    let mut kept = 0;
    for i in 0..q.len {
        let v = q.ids[(q.head + i) % RUN_QUEUE_CAP];
        if v != id {
            q.ids[(q.head + kept) % RUN_QUEUE_CAP] = v;
            kept += 1;
        }
    }
    for i in kept..q.len {
        q.ids[(q.head + i) % RUN_QUEUE_CAP] = ThreadId::NONE;
    }
    q.len = kept;
}

fn stack_guard(slot: usize) -> u64 {
    unsafe { (&raw const STACKS).cast::<ThreadStack>().add(slot) as u64 }
}

fn stack_top(slot: usize) -> u64 {
    stack_guard(slot) + THREAD_STACK_GUARD_BYTES + THREAD_STACK_BYTES
}

fn prime_stack(top: u64, trampoline: u64) -> u64 {
    // `ret` into the trampoline must leave rsp 8 mod 16.
    let mut sp = (top & !0xf) - 8;
    unsafe {
        sp -= 8;
        (sp as *mut u64).write(trampoline);
        for _ in 0..6 {
            sp -= 8;
            (sp as *mut u64).write(0);
        }
    }
    sp
}

extern "C" fn thread_trampoline() {
    let cpu = cpu_index();
    let id = current(cpu);
    let Ok(slot) = live_slot(id) else { fatal("trampoline") };
    let user = unsafe {
        let t = thread(slot);
        crate::syscall::UserThread {
            tid: id.0,
            cr3: (*t).user_cr3,
            kernel_stack_top: (*t).kernel_stack_top,
            user_rsp: (*t).user_rsp,
            user_rip: (*t).user_rip,
            tls_base: (*t).tls_base,
            cap: crate::cap::CapHandle { index: 0, generation: 0 },
        }
    };
    LOCK.store(false, Ordering::Release);
    check_killed();
    let _ = crate::syscall::enter_user(&user);
    exit_current(Stop::Fault(0xff));
}

fn fatal(what: &str) -> ! {
    crate::uart::com1_log("perelandra: sched fatal ");
    crate::uart::com1_log(what);
    crate::uart::com1_log("\n");
    crate::x86::debug_exit(0x11)
}

#[unsafe(naked)]
unsafe extern "C" fn switch_stacks(_save: *mut u64, _load: u64) {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, rsi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    );
}

fn load_cr3(cr3: u64) -> Result<(), &'static str> {
    if cr3 == 0 || cr3 & (PAGE - 1) != 0 {
        return Err("cr3");
    }
    unsafe {
        core::arch::asm!(
            "mov cr3, {cr3}",
            cr3 = in(reg) cr3,
            options(nostack, preserves_flags),
        );
    }
    Ok(())
}

fn write_fs_base(base: u64) {
    let value = if base <= crate::syscall::USER_VA_MAX {
        base
    } else {
        0
    };
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") IA32_FS_BASE,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Built once at init, so `create` never scrubs live FPU state on a
/// second CPU (P15R2-2 / DA-PER15-11).
fn build_clean_template() -> Result<(), &'static str> {
    unsafe {
        xsave::save(&raw mut CLEAN_LIVE)?;
    }
    xsave::scrub_user_state();
    unsafe {
        let saved = xsave::save(&raw mut CLEAN_TEMPLATE);
        xsave::restore(&raw const CLEAN_LIVE)?;
        saved?;
        core::ptr::write_bytes(&raw mut CLEAN_LIVE, 0, 1);
    }
    CLEAN_BUILDS.fetch_add(1, Ordering::AcqRel);
    CLEAN_READY.store(true, Ordering::Release);
    Ok(())
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Unmap a stack guard page. Returns true when it was mapped.
fn unmap_guard(virt: u64) -> Result<bool, &'static str> {
    let hhdm = crate::limine_req::hhdm_offset().ok_or("hhdm")?;
    let mut table = read_cr3() & ADDR;
    if table == 0 {
        return Err("cr3");
    }
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let current = unsafe { core::ptr::read_volatile(entry(table, index, hhdm)) };
        if current & PRESENT == 0 {
            return Ok(false);
        }
        if current & (1 << 7) != 0 {
            return Err("huge page under stack guard");
        }
        table = current & ADDR;
    }
    let slot = entry(table, ((virt >> 12) & 0x1ff) as usize, hhdm);
    unsafe {
        if core::ptr::read_volatile(slot) & PRESENT == 0 {
            return Ok(false);
        }
        core::ptr::write_volatile(slot, 0);
        core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
    }
    Ok(true)
}

fn entry(table: u64, index: usize, hhdm: u64) -> *mut u64 {
    (table.wrapping_add(hhdm) as *mut u64).wrapping_add(index)
}

fn invalidate(req: Shootdown) {
    let live = read_cr3() & ADDR;
    if req.cr3 != 0 && live != (req.cr3 & ADDR) {
        return;
    }
    if req.pages == SHOOT_ALL || req.pages > 64 {
        // User pages are never global, so a CR3 reload drops them all.
        let _ = load_cr3(live);
        return;
    }
    for page in 0..req.pages {
        let virt = req.virt.wrapping_add(page * PAGE);
        unsafe {
            core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
        }
    }
}

fn lapic_base() -> Result<u64, &'static str> {
    let hhdm = crate::limine_req::hhdm_offset().ok_or("hhdm")?;
    Ok(hhdm.wrapping_add(LAPIC_MMIO_BASE))
}

fn lapic_eoi() {
    if let Ok(base) = lapic_base() {
        unsafe { core::ptr::write_volatile((base + u64::from(LAPIC_EOI)) as *mut u32, 0) };
    }
}

fn send_ipi_to(cpu: usize, low: u32) -> Result<(), &'static str> {
    let slot = cpu::get(cpu).ok_or("cpu slot")?;
    let base = lapic_base()?;
    let icr = (base + u64::from(LAPIC_ICR_LOW)) as *mut u32;
    let flags = irq_save();
    let mut spins = 0u32;
    let mut result = Ok(());
    unsafe {
        while core::ptr::read_volatile(icr) & ICR_PENDING != 0 {
            spins += 1;
            if spins >= ICR_SPINS {
                result = Err("lapic icr busy");
                break;
            }
            core::hint::spin_loop();
        }
        if result.is_ok() {
            core::ptr::write_volatile((base + u64::from(LAPIC_ICR_HIGH)) as *mut u32, slot.lapic_id << 24);
            core::ptr::write_volatile(icr, low | ICR_ASSERT);
        }
    }
    irq_restore(flags);
    result
}

/// Send an NMI to `cpu`. Used by the NMI self-test only.
#[cfg(feature = "qemu")]
pub fn send_nmi(cpu: usize) -> Result<(), &'static str> {
    send_ipi_to(cpu, ICR_NMI)
}
