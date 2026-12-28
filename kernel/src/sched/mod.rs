// SPDX-License-Identifier: MIT OR Apache-2.0

//! SMP scheduler.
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
//! lock is held is a fault. The scheduler lock disables local interrupts
//! for the hold. [`SHOOT_LOCK`] keeps IF=1 while spinning so a remote
//! shootdown IPI is not lost. No allocation in IRQ handlers.
//!
//! `kernel_main` calls [`init`] after SMP start. IDT gates for
//! [`on_lapic_timer`] and [`on_shootdown_ipi`] are installed by the
//! integrator.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::cpu::{
    self, KERNEL_STACK_BYTES, LAPIC_EOI, LAPIC_MMIO_BASE, LAPIC_TIMER_VECTOR, MAX_CPUS,
    STACK_GUARD_BYTES,
};
use crate::xsave::{self, XsaveArea};

/// Frozen month-1 thread cap. Hitting it fails the create call (R-10).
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

/// LAPIC vector the timer hook expects. Matches [`LAPIC_TIMER_VECTOR`].
pub const TIMER_VECTOR: u8 = LAPIC_TIMER_VECTOR;

/// IPI vector reserved for TLB shootdown. IDT wiring is an integrator
/// request; this worker must not edit `kernel/src/idt.rs`.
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

/// Shootdown request. Unmap or downgrade fills this, then the IPI hook
/// waits for acks before frames are freed (architect §3).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Shootdown {
    pub cr3: u64,
    pub virt: u64,
    pub pages: u64,
}

/// Kernel stack bytes for a thread. Same size as the BSP stack.
pub const THREAD_STACK_BYTES: u64 = KERNEL_STACK_BYTES;

/// Guard page under each thread kernel stack.
pub const THREAD_STACK_GUARD_BYTES: u64 = STACK_GUARD_BYTES;

const PAGE: u64 = 4096;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
const IA32_FS_BASE: u32 = 0xc000_0100;
const LAPIC_ICR_LOW: u32 = 0x300;
const LAPIC_ICR_HIGH: u32 = 0x310;
const ICR_PENDING: u32 = 1 << 12;
const ICR_ASSERT: u32 = 1 << 14;
const SHOOTDOWN_SPINS: u32 = 1_000_000;
const RFLAGS_IF: u64 = 1 << 9;

const _: () = assert!(THREAD_STACK_BYTES == 16 * 1024);
const _: () = assert!(THREAD_STACK_GUARD_BYTES == PAGE);

#[repr(C, align(4096))]
struct ThreadStack {
    guard: [u8; 4096],
    bytes: [u8; 16 * 1024],
}

/// Private kernel resume state. The frozen [`Thread`] record does not
/// carry a kernel RSP, so the switch path keeps it here.
#[derive(Clone, Copy)]
struct KernelCtx {
    rsp: u64,
    started: bool,
    lock_flags: u64,
}

impl KernelCtx {
    const fn empty() -> Self {
        Self {
            rsp: 0,
            started: false,
            lock_flags: 0,
        }
    }
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut QUEUE: RunQueue = RunQueue::empty();
static mut THREADS: [Thread; MAX_THREADS] = [Thread::empty(); MAX_THREADS];
static mut CURRENT: [ThreadId; MAX_CPUS] = [ThreadId::NONE; MAX_CPUS];
static mut READY: bool = false;
static mut STACKS: [ThreadStack; MAX_THREADS] = [const {
    ThreadStack {
        guard: [0; 4096],
        bytes: [0; 16 * 1024],
    }
}; MAX_THREADS];
static mut KCTX: [KernelCtx; MAX_THREADS] = [KernelCtx::empty(); MAX_THREADS];
static mut IDLE_RSP: [u64; MAX_CPUS] = [0; MAX_CPUS];
static mut IDLE_XSAVE: [XsaveArea; MAX_CPUS] = [XsaveArea::empty(); MAX_CPUS];
static mut IDLE_STARTED: [bool; MAX_CPUS] = [false; MAX_CPUS];
static mut HELD_FLAGS: [u64; MAX_CPUS] = [0; MAX_CPUS];
static mut LOCK_HELD: [bool; MAX_CPUS] = [false; MAX_CPUS];

static mut SHOOT: Shootdown = Shootdown {
    cr3: 0,
    virt: 0,
    pages: 0,
};
static SHOOT_SEQ: AtomicU64 = AtomicU64::new(0);
static SHOOT_ACKS: AtomicU32 = AtomicU32::new(0);
static SHOOT_EXPECT: AtomicU32 = AtomicU32::new(0);
static mut SHOOT_SEEN: [u64; MAX_CPUS] = [0; MAX_CPUS];
static SHOOT_LOCK: AtomicBool = AtomicBool::new(false);
static mut CLEAN_LIVE: XsaveArea = XsaveArea::empty();
static mut CLEAN_TEMPLATE: XsaveArea = XsaveArea::empty();
static CLEAN_READY: AtomicBool = AtomicBool::new(false);
static mut IDLE_HOOK: Option<fn()> = None;

struct Guard {
    flags: u64,
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
        irq_restore(self.flags);
    }
}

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

fn lock_guard() -> Guard {
    let flags = irq_save();
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard { flags }
}

struct ShootGuard {
    flags: u64,
}

impl Drop for ShootGuard {
    fn drop(&mut self) {
        SHOOT_LOCK.store(false, Ordering::Release);
        irq_restore(self.flags);
    }
}

fn rflags() -> u64 {
    let flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            flags = out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

fn irq_enable() {
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

fn shoot_guard() -> ShootGuard {
    let flags = rflags();
    // Keep IF=1 while spinning so a remote shootdown IPI is delivered.
    irq_enable();
    while SHOOT_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
    }
    ShootGuard { flags }
}

/// Take the scheduler spinlock. Outermost SMP lock.
///
/// Disables local interrupts for the hold. Restores the previous IF on drop.
pub fn lock() -> impl Drop {
    lock_guard()
}

/// True after [`init`].
pub fn is_ready() -> bool {
    unsafe { READY }
}

/// Install an empty run queue and the read-only clean XSAVE template.
/// Safe to call more than once.
///
/// Does not start a timer or spawn a thread. `kernel_main` calls this
/// after `xsave::init` and `mp::start`.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock_guard();
    unsafe {
        QUEUE = RunQueue::empty();
        THREADS = [Thread::empty(); MAX_THREADS];
        CURRENT = [ThreadId::NONE; MAX_CPUS];
        KCTX = [KernelCtx::empty(); MAX_THREADS];
        IDLE_RSP = [0; MAX_CPUS];
        IDLE_XSAVE = [XsaveArea::empty(); MAX_CPUS];
        IDLE_STARTED = [false; MAX_CPUS];
        HELD_FLAGS = [0; MAX_CPUS];
        LOCK_HELD = [false; MAX_CPUS];
        SHOOT = Shootdown {
            cr3: 0,
            virt: 0,
            pages: 0,
        };
        SHOOT_SEEN = [0; MAX_CPUS];
        IDLE_HOOK = None;
        READY = true;
    }
    SHOOT_SEQ.store(0, Ordering::Release);
    SHOOT_ACKS.store(0, Ordering::Release);
    SHOOT_EXPECT.store(0, Ordering::Release);
    build_clean_template()?;
    Ok(())
}

/// Idle-CPU callback used by the W2 exit tests. IRQ context: no allocation.
pub fn set_idle_hook(hook: Option<fn()>) {
    unsafe {
        IDLE_HOOK = hook;
    }
}

/// Create a thread with `user_cr3`, a kernel stack, and an empty XSAVE
/// slot. `rsp0` is set to the kernel stack top.
pub fn create(user_cr3: u64, user_rip: u64, user_rsp: u64) -> Result<ThreadId, &'static str> {
    if !is_ready() {
        return Err("scheduler is not installed");
    }
    if user_cr3 == 0 || user_cr3 & (PAGE - 1) != 0 {
        return Err("user cr3");
    }
    // Reserve the slot under LOCK before `prime_stack` so two creates
    // cannot claim the same empty thread.
    let slot = {
        let _guard = lock_guard();
        let slot = find_empty_slot().ok_or("thread cap")?;
        unsafe {
            THREADS[slot].state = ThreadState::Blocked;
            THREADS[slot].id = ThreadId((slot as u64) + 1);
        }
        slot
    };
    if let Err(err) = unmap_guard(stack_guard(slot)) {
        release_reserved(slot);
        return Err(err);
    }
    let top = stack_top(slot);
    let primed = prime_stack(top, thread_trampoline as *const () as u64);
    let xsave = match clean_xsave() {
        Ok(area) => area,
        Err(err) => {
            release_reserved(slot);
            return Err(err);
        }
    };
    let id = ThreadId((slot as u64) + 1);
    let _guard = lock_guard();
    if unsafe { THREADS[slot].state } != ThreadState::Blocked || unsafe { THREADS[slot].id } != id {
        return Err("thread slot raced");
    }
    unsafe {
        THREADS[slot] = Thread {
            id,
            state: ThreadState::Ready,
            cpu: 0,
            user_cr3,
            kernel_stack_top: top,
            rsp0: top,
            user_rsp,
            user_rip,
            tls_base: 0,
            xsave,
        };
        KCTX[slot] = KernelCtx {
            rsp: primed,
            started: false,
            lock_flags: 0,
        };
    }
    enqueue_locked(id)?;
    Ok(id)
}

/// Drop a live thread that is not running and not reserved.
///
/// Rejects the current thread on any CPU and a [`ThreadState::Blocked`]
/// slot reserved by [`create`]. The boot AVX probe destroys Ready threads.
pub fn destroy(id: ThreadId) -> Result<(), &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    let _guard = lock_guard();
    unsafe {
        if THREADS[slot].state == ThreadState::Empty || THREADS[slot].id != id {
            return Err("thread is not live");
        }
        if THREADS[slot].state == ThreadState::Running {
            return Err("thread is running");
        }
        if THREADS[slot].state == ThreadState::Blocked {
            return Err("thread slot is reserved");
        }
        let mut cpu = 0usize;
        while cpu < MAX_CPUS {
            if CURRENT[cpu] == id {
                return Err("thread is current");
            }
            cpu += 1;
        }
        dequeue_id_locked(id);
        THREADS[slot] = Thread::empty();
        KCTX[slot] = KernelCtx::empty();
    }
    Ok(())
}

/// Push `id` onto the run queue. Caller holds the scheduler lock.
pub fn enqueue(id: ThreadId) -> Result<(), &'static str> {
    enqueue_locked(id)
}

/// Pop the next ready thread. Caller holds the scheduler lock.
pub fn dequeue() -> Option<ThreadId> {
    dequeue_locked()
}

/// Look up a live thread.
pub fn get(id: ThreadId) -> Option<Thread> {
    let slot = slot_of(id)?;
    let _guard = lock_guard();
    let thread = unsafe { THREADS[slot] };
    if thread.state == ThreadState::Empty || thread.id != id {
        None
    } else {
        Some(thread)
    }
}

/// Currently running thread on `cpu`.
pub fn current(cpu_index: usize) -> ThreadId {
    if cpu_index >= MAX_CPUS {
        return ThreadId::NONE;
    }
    unsafe { CURRENT[cpu_index] }
}

/// Eager save of the outgoing thread's XSAVE area.
pub fn save_xsave(id: ThreadId) -> Result<(), &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    let _guard = lock_guard();
    save_xsave_locked(slot)
}

/// Eager restore of the incoming thread's XSAVE area.
pub fn restore_xsave(id: ThreadId) -> Result<(), &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    let _guard = lock_guard();
    restore_xsave_locked(slot)
}

/// Write `thread.rsp0` into this CPU's TSS.rsp0.
pub fn set_rsp0(cpu_index: usize, thread: &Thread) -> Result<(), &'static str> {
    if thread.rsp0 == 0 {
        return Err("rsp0");
    }
    cpu::set_rsp0(cpu_index, thread.rsp0)
}

/// Switch to `id`: save XSAVE, write TSS.rsp0, load user CR3, restore
/// XSAVE, and resume. Not called from `kernel_main`.
pub fn switch_to(id: ThreadId) -> Result<(), &'static str> {
    if !is_ready() {
        return Err("scheduler is not installed");
    }
    let cpu = cpu_index();
    let guard = lock_guard();
    switch_to_locked(cpu, id, guard)
}

/// LAPIC timer hook. The IDT timer vector calls this after EOI wiring.
///
/// Vector is [`TIMER_VECTOR`]. No heap allocation.
pub fn on_lapic_timer() {
    if !is_ready() {
        return;
    }
    let cpu = cpu_index();
    let guard = lock_guard();
    let current = unsafe { CURRENT[cpu] };
    // Idle CPUs stay idle. Boot APs halt after bring-up; picking a Ready
    // probe thread here would `enter_user` on the AP with a kernel CR3.
    if current.is_none() {
        let hook = unsafe { IDLE_HOOK };
        drop(guard);
        if let Some(hook) = hook {
            hook();
        }
        return;
    }
    if let Some(slot) = slot_of(current) {
        let state = unsafe { THREADS[slot].state };
        if state == ThreadState::Running {
            unsafe {
                THREADS[slot].state = ThreadState::Ready;
            }
            let _ = enqueue_locked(current);
        }
    }
    let Some(next) = dequeue_locked() else {
        return;
    };
    if next == current {
        if let Some(slot) = slot_of(next) {
            unsafe {
                THREADS[slot].state = ThreadState::Running;
            }
        }
        return;
    }
    let _ = switch_to_locked(cpu, next, guard);
}

/// Remote CPU shootdown hook. Invalidates the recorded range and acks.
///
/// IDT vector [`SHOOTDOWN_VECTOR`] must call this, then EOI. No allocation.
pub fn on_shootdown_ipi() {
    let cpu = cpu_index();
    let seq = SHOOT_SEQ.load(Ordering::Acquire);
    if seq == 0 || unsafe { SHOOT_SEEN[cpu] } == seq {
        lapic_eoi();
        return;
    }
    let req = unsafe { SHOOT };
    invalidate(req);
    unsafe {
        SHOOT_SEEN[cpu] = seq;
    }
    SHOOT_ACKS.fetch_add(1, Ordering::Release);
    lapic_eoi();
}

/// IPI shootdown hook. Sends the shootdown IPI and waits for acks.
///
/// No heap allocation. Fails closed if a remote CPU does not ack, which
/// happens until the IDT shootdown vector is wired.
pub fn ipi_shootdown(req: Shootdown) -> Result<(), &'static str> {
    if req.pages == 0 {
        return Ok(());
    }
    // Hold one shootdown lock across publish, send, and wait. Do not take
    // the scheduler lock: unmap holds the address-space lock, and a remote
    // timer spinning on the scheduler lock with IF clear would miss the IPI.
    let _shoot = shoot_guard();
    let cpu = cpu_index();
    let expect = remote_ready_count(cpu);
    unsafe {
        SHOOT = req;
    }
    SHOOT_ACKS.store(0, Ordering::Release);
    SHOOT_EXPECT.store(expect, Ordering::Release);
    SHOOT_SEQ.fetch_add(1, Ordering::AcqRel);
    invalidate(req);
    if expect == 0 {
        return Ok(());
    }
    send_shootdown_ipis(cpu)?;
    let mut spins = 0u32;
    while SHOOT_ACKS.load(Ordering::Acquire) < expect {
        if spins >= SHOOTDOWN_SPINS {
            return Err("shootdown ack timeout");
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
    }
    Ok(())
}

/// True when `held` may take `want` under the frozen lock order.
pub const fn lock_order_ok(held: u8, want: u8) -> bool {
    want > held
}

fn cpu_index() -> usize {
    cpu::this_index().unwrap_or(0)
}

fn slot_of(id: ThreadId) -> Option<usize> {
    if id.is_none() {
        return None;
    }
    let slot = (id.0 as usize).wrapping_sub(1);
    if slot >= MAX_THREADS {
        None
    } else {
        Some(slot)
    }
}

fn find_empty_slot() -> Option<usize> {
    let mut i = 0;
    while i < MAX_THREADS {
        if unsafe { THREADS[i].state } == ThreadState::Empty {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn enqueue_locked(id: ThreadId) -> Result<(), &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    unsafe {
        if THREADS[slot].state == ThreadState::Empty || THREADS[slot].id != id {
            return Err("thread is not live");
        }
        if THREADS[slot].state == ThreadState::Exited {
            return Err("thread has exited");
        }
        if queue_contains(id) {
            return Ok(());
        }
        if QUEUE.len >= RUN_QUEUE_CAP {
            return Err("run queue full");
        }
        let tail = (QUEUE.head + QUEUE.len) % RUN_QUEUE_CAP;
        QUEUE.ids[tail] = id;
        QUEUE.len += 1;
        if THREADS[slot].state != ThreadState::Running {
            THREADS[slot].state = ThreadState::Ready;
        }
    }
    Ok(())
}

fn dequeue_locked() -> Option<ThreadId> {
    unsafe {
        while QUEUE.len > 0 {
            let id = QUEUE.ids[QUEUE.head];
            QUEUE.ids[QUEUE.head] = ThreadId::NONE;
            QUEUE.head = (QUEUE.head + 1) % RUN_QUEUE_CAP;
            QUEUE.len -= 1;
            if let Some(slot) = slot_of(id) {
                let state = THREADS[slot].state;
                if state == ThreadState::Ready || state == ThreadState::Running {
                    return Some(id);
                }
            }
        }
    }
    None
}

fn queue_contains(id: ThreadId) -> bool {
    unsafe {
        let mut i = 0;
        while i < QUEUE.len {
            let idx = (QUEUE.head + i) % RUN_QUEUE_CAP;
            if QUEUE.ids[idx] == id {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn save_xsave_locked(slot: usize) -> Result<(), &'static str> {
    unsafe {
        if THREADS[slot].state == ThreadState::Empty {
            return Err("thread is not live");
        }
        xsave::save(&raw mut THREADS[slot].xsave)
    }
}

fn restore_xsave_locked(slot: usize) -> Result<(), &'static str> {
    unsafe {
        if THREADS[slot].state == ThreadState::Empty {
            return Err("thread is not live");
        }
        xsave::restore(&raw const THREADS[slot].xsave)
    }
}

fn switch_to_locked(cpu: usize, id: ThreadId, guard: Guard) -> Result<(), &'static str> {
    let slot = slot_of(id).ok_or("thread id")?;
    unsafe {
        if THREADS[slot].state == ThreadState::Empty || THREADS[slot].id != id {
            return Err("thread is not live");
        }
        if THREADS[slot].state == ThreadState::Exited || THREADS[slot].state == ThreadState::Blocked
        {
            return Err("thread is not runnable");
        }
    }
    let outgoing = unsafe { CURRENT[cpu] };
    if outgoing == id {
        unsafe {
            THREADS[slot].state = ThreadState::Running;
            THREADS[slot].cpu = cpu as u8;
        }
        return Ok(());
    }

    let out_slot = if outgoing.is_none() {
        None
    } else {
        Some(slot_of(outgoing).ok_or("outgoing thread")?)
    };

    if outgoing.is_none() {
        unsafe {
            xsave::save(&raw mut IDLE_XSAVE[cpu])?;
            IDLE_STARTED[cpu] = true;
        }
    } else if let Some(out_slot) = out_slot {
        save_xsave_locked(out_slot)?;
        unsafe {
            if THREADS[out_slot].state == ThreadState::Running {
                THREADS[out_slot].state = ThreadState::Ready;
            }
        }
    }

    let thread = unsafe { THREADS[slot] };
    set_rsp0(cpu, &thread)?;
    crate::syscall::set_kernel_rsp(cpu, thread.kernel_stack_top);
    load_cr3(thread.user_cr3)?;
    write_fs_base(thread.tls_base);
    restore_xsave_locked(slot)?;
    unsafe {
        THREADS[slot].state = ThreadState::Running;
        THREADS[slot].cpu = cpu as u8;
        CURRENT[cpu] = id;
        HELD_FLAGS[cpu] = guard.flags;
        LOCK_HELD[cpu] = true;
        if let Some(out_slot) = out_slot {
            KCTX[out_slot].lock_flags = guard.flags;
        }
    }
    core::mem::forget(guard);

    let incoming = unsafe { KCTX[slot].rsp };
    if incoming == 0 {
        finish_switch();
        return Err("thread stack");
    }
    let out_rsp = if let Some(out_slot) = out_slot {
        unsafe { &raw mut KCTX[out_slot].rsp }
    } else {
        unsafe { &raw mut IDLE_RSP[cpu] }
    };
    unsafe {
        switch_stacks(out_rsp, incoming);
    }
    finish_switch();
    Ok(())
}

fn finish_switch() {
    let cpu = cpu_index();
    unsafe {
        if LOCK_HELD[cpu] {
            LOCK.store(false, Ordering::Release);
            let flags = HELD_FLAGS[cpu];
            LOCK_HELD[cpu] = false;
            irq_restore(flags);
        }
    }
}

fn stack_guard(slot: usize) -> u64 {
    unsafe { &raw const STACKS[slot].guard as u64 }
}

fn stack_top(slot: usize) -> u64 {
    stack_guard(slot)
        .wrapping_add(THREAD_STACK_GUARD_BYTES)
        .wrapping_add(THREAD_STACK_BYTES)
}

fn prime_stack(top: u64, trampoline: u64) -> u64 {
    let mut sp = top & !0xf;
    unsafe {
        sp -= 8;
        (sp as *mut u64).write(trampoline);
        // r15, r14, r13, r12, rbx, rbp
        let mut i = 0;
        while i < 6 {
            sp -= 8;
            (sp as *mut u64).write(0);
            i += 1;
        }
    }
    sp
}

extern "C" fn thread_trampoline() {
    finish_switch();
    let cpu = cpu_index();
    let id = current(cpu);
    let Some(thread) = get(id) else {
        park();
    };
    let user = crate::syscall::UserThread {
        tid: thread.id.0,
        cr3: thread.user_cr3,
        kernel_stack_top: thread.kernel_stack_top,
        user_rsp: thread.user_rsp,
        user_rip: thread.user_rip,
        tls_base: thread.tls_base,
        cap: crate::cap::CapHandle {
            index: 0,
            generation: 0,
        },
    };
    let _ = crate::syscall::enter_user(&user);
    park();
}

fn park() -> ! {
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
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

fn release_reserved(slot: usize) {
    let _guard = lock_guard();
    unsafe {
        if THREADS[slot].state == ThreadState::Blocked {
            THREADS[slot] = Thread::empty();
        }
    }
}

fn build_clean_template() -> Result<(), &'static str> {
    // Keep the 4 KiB images off the 16 KiB kernel stack. Two stack locals
    // overflow the guard and double-fault. Built once at init so create()
    // never scrubs live FPU state on a second CPU (P15R2-2 / DA-PER15-11).
    unsafe {
        xsave::save(&raw mut CLEAN_LIVE)?;
    }
    xsave::scrub_user_state();
    unsafe {
        xsave::save(&raw mut CLEAN_TEMPLATE)?;
        xsave::restore(&raw const CLEAN_LIVE)?;
    }
    CLEAN_READY.store(true, Ordering::Release);
    Ok(())
}

fn clean_xsave() -> Result<XsaveArea, &'static str> {
    if !CLEAN_READY.load(Ordering::Acquire) {
        return Err("clean xsave template");
    }
    Ok(unsafe { CLEAN_TEMPLATE })
}

fn dequeue_id_locked(id: ThreadId) {
    unsafe {
        let mut kept = 0usize;
        let mut i = 0usize;
        while i < QUEUE.len {
            let idx = (QUEUE.head + i) % RUN_QUEUE_CAP;
            let queued = QUEUE.ids[idx];
            if queued != id {
                let dst = (QUEUE.head + kept) % RUN_QUEUE_CAP;
                QUEUE.ids[dst] = queued;
                kept += 1;
            }
            i += 1;
        }
        let mut clear = kept;
        while clear < QUEUE.len {
            let idx = (QUEUE.head + clear) % RUN_QUEUE_CAP;
            QUEUE.ids[idx] = ThreadId::NONE;
            clear += 1;
        }
        QUEUE.len = kept;
    }
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn unmap_guard(virt: u64) -> Result<(), &'static str> {
    let hhdm = crate::limine_req::hhdm_offset().ok_or("hhdm")?;
    let mut table = read_cr3() & ADDR;
    if table == 0 {
        return Err("cr3");
    }
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let current = unsafe { core::ptr::read_volatile(entry(table, index, hhdm)) };
        if current & PRESENT == 0 {
            return Ok(());
        }
        if current & (1 << 7) != 0 {
            return Err("huge page under stack guard");
        }
        table = current & ADDR;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    unsafe {
        core::ptr::write_volatile(entry(table, index, hhdm), 0);
        core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
    }
    Ok(())
}

fn entry(table: u64, index: usize, hhdm: u64) -> *mut u64 {
    (table.wrapping_add(hhdm) as *mut u64).wrapping_add(index)
}

fn invalidate(req: Shootdown) {
    if req.cr3 != 0 {
        let live = read_cr3() & ADDR;
        if live != (req.cr3 & ADDR) {
            return;
        }
    }
    let mut page = 0u64;
    while page < req.pages {
        let virt = req.virt.wrapping_add(page.wrapping_mul(PAGE));
        unsafe {
            core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
        }
        page += 1;
    }
}

fn lapic_base() -> Result<u64, &'static str> {
    let hhdm = crate::limine_req::hhdm_offset().ok_or("hhdm")?;
    Ok(hhdm.wrapping_add(LAPIC_MMIO_BASE))
}

fn lapic_eoi() {
    if let Ok(base) = lapic_base() {
        unsafe {
            lapic_write(base, LAPIC_EOI, 0);
        }
    }
}

fn remote_ready_count(self_cpu: usize) -> u32 {
    let mut n = 0u32;
    let mut i = 0;
    while i < MAX_CPUS {
        if i != self_cpu && cpu::ready(i) {
            n += 1;
        }
        i += 1;
    }
    n
}

fn send_shootdown_ipis(self_cpu: usize) -> Result<(), &'static str> {
    let base = lapic_base()?;
    let mut i = 0;
    while i < MAX_CPUS {
        if i != self_cpu && cpu::ready(i) {
            let slot = cpu::get(i).ok_or("cpu slot")?;
            send_ipi(base, slot.lapic_id, SHOOTDOWN_VECTOR)?;
        }
        i += 1;
    }
    Ok(())
}

fn send_ipi(base: u64, lapic_id: u32, vector: u8) -> Result<(), &'static str> {
    let mut spins = 0u32;
    while unsafe { lapic_read(base, LAPIC_ICR_LOW) } & ICR_PENDING != 0 {
        if spins >= SHOOTDOWN_SPINS {
            return Err("lapic icr busy");
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
    }
    unsafe {
        lapic_write(base, LAPIC_ICR_HIGH, lapic_id << 24);
        lapic_write(base, LAPIC_ICR_LOW, u32::from(vector) | ICR_ASSERT);
    }
    Ok(())
}

unsafe fn lapic_write(base: u64, offset: u32, value: u32) {
    unsafe {
        core::ptr::write_volatile((base + u64::from(offset)) as *mut u32, value);
    }
}

unsafe fn lapic_read(base: u64, offset: u32) -> u32 {
    unsafe { core::ptr::read_volatile((base + u64::from(offset)) as *const u32) }
}

/// Keep the scheduler entry points in the release image. `kernel_main`
/// calls [`init`]; create/switch stay reachable for the boot AVX probe.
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
#[used]
static KEEP_SHOOT_IPI: fn() = on_shootdown_ipi;
