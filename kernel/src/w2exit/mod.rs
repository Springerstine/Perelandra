// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wave 2 exit tests and SMP checks. QEMU build only.
//!
//! Each case uses the production scheduler, page tables, IDT, approval
//! gate, and store on two CPUs.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use crate::approval::{self, Purpose};
use crate::audit::{AuditKind, AuditRecord};
use crate::clock::wait_until;
use crate::sched::{self, Shootdown, Stop, ThreadId};
use crate::sha512::{DIGEST_LEN, Digest};
use crate::store::{self, Change, Op};
use crate::sync::SpinLock;
use crate::uaddr::{self, PAGE, UserProt, UserSpace};
use crate::uart::com1_log;
use crate::{cpu, syscall, uaccess};

type R = Result<(), &'static str>;

const WAIT: u64 = 5000;
const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x60_0000;
const PATTERN: u64 = 0x5a5a_1234_dead_beef;

static STEP: AtomicU64 = AtomicU64::new(0);
static CR3: AtomicU64 = AtomicU64::new(0);
static TID: AtomicU64 = AtomicU64::new(0);
static OK: AtomicU64 = AtomicU64::new(0);
static BAD: AtomicU64 = AtomicU64::new(0);

fn check(ok: bool, why: &'static str) -> R {
    if ok { Ok(()) } else { Err(why) }
}

fn ap() -> Result<usize, &'static str> {
    sched::other_cpu().ok_or("second cpu missing")
}

fn reset() {
    for v in [&STEP, &CR3, &TID, &OK, &BAD] {
        v.store(0, SeqCst);
    }
}

fn reach(n: u64) -> R {
    check(wait_until(WAIT, || STEP.load(SeqCst) >= n), "second cpu did not answer")
}

fn space() -> Result<UserSpace, &'static str> {
    UserSpace::create(crate::cpu::kernel_cr3())
}

fn load(addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    unsafe { uaccess::copy_from_user(b.as_mut_ptr(), addr, 8) }.ok()?;
    Some(u64::from_le_bytes(b))
}

fn set_cr3(cr3: u64) {
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags)) };
}

/// Cases that need no disk. They run before any agent thread exists.
pub fn run_smp() -> R {
    tlb_shootdown_two_cpus()?;
    shootdown_while_waiting()?;
    shootdown_timeout()?;
    stack_rollback()?;
    xsave_template()?;
    cross_cpu_stop()?;
    nmi_swapgs()
}

// ---- TLB shootdown ----

fn tlb_reader() {
    set_cr3(CR3.load(SeqCst));
    if load(DATA) == Some(PATTERN) {
        OK.fetch_add(1, SeqCst);
    }
    STEP.store(1, SeqCst);
    wait_until(WAIT, || STEP.load(SeqCst) == 2);
    if load(DATA).is_none() {
        OK.fetch_add(1, SeqCst);
    }
    set_cr3(crate::cpu::kernel_cr3());
}

/// The second CPU caches the translation. After the unmap it must fault.
fn tlb_shootdown_two_cpus() -> R {
    reset();
    let ap = ap()?;
    let mut s = space()?;
    s.map_new(DATA, UserProt::ReadWrite, &PATTERN.to_le_bytes())?;
    CR3.store(s.cr3(), SeqCst);
    sched::post_job(ap, tlb_reader)?;
    reach(1)?;
    let before = sched::shootdown_flushes(ap);
    s.unmap_page(DATA)?;
    let flushed = sched::shootdown_flushes(ap) > before;
    STEP.store(2, SeqCst);
    sched::wait_job(ap, WAIT)?;
    check(flushed && OK.load(SeqCst) == 2, "tlb shootdown left a stale mapping")
        .inspect(|()| com1_log("perelandra: w2exit tlb shootdown two cpus ok\n"))
}

fn lock_waiter() {
    STEP.store(1, SeqCst);
    // Spins on the address-space lock with interrupts off.
    if space().is_ok() {
        OK.fetch_add(1, SeqCst);
    }
}

/// A CPU that waits for a lock with interrupts off still answers.
fn shootdown_while_waiting() -> R {
    reset();
    let ap = ap()?;
    let mut result = Ok(());
    uaddr::with_lock_held(|| {
        result = sched::post_job(ap, lock_waiter).and_then(|()| reach(1));
        wait_until(20, || false);
        if result.is_ok() {
            result = sched::ipi_shootdown(Shootdown { cr3: 0, virt: 0, pages: sched::SHOOT_ALL });
        }
    });
    result?;
    sched::wait_job(ap, WAIT)?;
    check(OK.load(SeqCst) == 1, "lock waiter failed")?;
    com1_log("perelandra: smp shootdown during lock wait ok\n");
    Ok(())
}

fn deaf_cpu() {
    crate::sync::irq_save();
    STEP.store(1, SeqCst);
    let end = crate::clock::rdtsc() + crate::clock::ticks_per_ms() * WAIT;
    while STEP.load(SeqCst) == 1 && crate::clock::rdtsc() < end {
        core::hint::spin_loop();
    }
    crate::sync::irq_restore(1 << 9);
}

/// A timed-out shootdown keeps the frame out of the free list.
fn shootdown_timeout() -> R {
    reset();
    let ap = ap()?;
    let mut s = space()?;
    s.map_new(DATA, UserProt::ReadWrite, &[])?;
    s.map_new(DATA + PAGE, UserProt::ReadWrite, &[])?;
    sched::post_job(ap, deaf_cpu)?;
    reach(1)?;
    let (free, held) = (uaddr::recycled_frames(), uaddr::quarantined_frames());
    let r = s.unmap_page(DATA);
    let kept = uaddr::recycled_frames() == free && uaddr::quarantined_frames() == held + 1;
    STEP.store(2, SeqCst);
    sched::wait_job(ap, WAIT)?;
    check(r.is_err() && kept, "shootdown timeout reclaimed a frame")?;
    s.unmap_page(DATA + PAGE)?;
    check(uaddr::recycled_frames() == free + 1, "shootdown did not recover")?;
    com1_log("perelandra: smp shootdown timeout quarantine ok\n");
    Ok(())
}

/// A failed stack map removes only its own pages.
fn stack_rollback() -> R {
    let mut s = space()?;
    let bottom = uaddr::USER_STACK_TOP - uaddr::USER_STACK_BYTES;
    let taken = bottom + 3 * PAGE;
    s.map_new(taken, UserProt::ReadWrite, &[])?;
    check(s.map_stack().is_err(), "stack map ignored a conflict")?;
    check(s.frame_alias(taken).is_some(), "rollback removed a foreign page")?;
    check((0..3).all(|i| s.frame_alias(bottom + i * PAGE).is_none()), "rollback left a page")?;
    com1_log("perelandra: smp stack rollback ok\n");
    Ok(())
}

// ---- XSAVE template ----

fn churn() {
    let pattern = [0xa5u8; 32];
    let mut seen = [0u8; 32];
    let flags = crate::sync::irq_save();
    unsafe { core::arch::asm!("vmovdqu ymm0, [{}]", in(reg) pattern.as_ptr(), options(nostack, preserves_flags)) };
    for _ in 0..16 {
        match sched::create(CR3.load(SeqCst), CODE, DATA) {
            Ok(id) => {
                let clean = sched::xsave_is_clean(id);
                let gone = sched::destroy(id).is_ok();
                (if clean && gone { &OK } else { &BAD }).fetch_add(1, SeqCst);
            }
            Err(_) => {
                BAD.fetch_add(1, SeqCst);
            }
        }
    }
    unsafe { core::arch::asm!("vmovdqu [{}], ymm0", in(reg) seen.as_mut_ptr(), options(nostack, preserves_flags)) };
    crate::sync::irq_restore(flags);
    if seen != pattern {
        BAD.fetch_add(1, SeqCst);
    }
}

fn xsave_template() -> R {
    reset();
    let ap = ap()?;
    let s = space()?;
    CR3.store(s.cr3(), SeqCst);
    check(sched::init().is_err(), "second scheduler init accepted")?;
    sched::post_job(ap, churn)?;
    churn();
    sched::wait_job(ap, WAIT)?;
    check(OK.load(SeqCst) == 32 && BAD.load(SeqCst) == 0, "concurrent thread create failed")?;
    check(sched::clean_template_builds() == 1, "xsave template rebuilt")?;
    com1_log("perelandra: smp clean xsave template ok\n");
    Ok(())
}

// ---- Stop and NMI ----

// mov ebx, DATA ; 1: inc qword [rbx] ; jmp 1b
const SPINNER: [u8; 10] = [0xbb, 0x00, 0x00, 0x60, 0x00, 0x48, 0xff, 0x03, 0xeb, 0xfb];

fn runner() {
    if sched::run(ThreadId(TID.load(SeqCst))) == Ok(Stop::Killed) {
        OK.fetch_add(1, SeqCst);
    }
}

fn start_spinner(ap: usize) -> Result<(UserSpace, ThreadId), &'static str> {
    let mut s = space()?;
    s.map_new(CODE, UserProt::ReadExec, &SPINNER)?;
    s.map_new(DATA, UserProt::ReadWrite, &[])?;
    let counter = s.frame_alias(DATA).ok_or("counter")? as *const u64;
    let id = sched::create_supervised(s.cr3(), CODE, DATA + 2048)?;
    TID.store(id.0, SeqCst);
    sched::post_job(ap, runner)?;
    if !wait_until(WAIT, || unsafe { counter.read_volatile() } != 0) {
        core::mem::forget(s);
        return Err("ring-3 spinner did not start");
    }
    Ok((s, id))
}

fn stop_spinner(ap: usize, s: UserSpace) -> R {
    if let Err(err) = sched::stop_and_destroy(s.cr3()).and_then(|()| sched::wait_job(ap, WAIT)) {
        core::mem::forget(s);
        return Err(err);
    }
    check(OK.load(SeqCst) == 1 && sched::group_len(s.cr3()) == 0, "remote thread did not stop")
}

fn cross_cpu_stop() -> R {
    reset();
    let ap = ap()?;
    let (s, id) = start_spinner(ap)?;
    let refused = sched::destroy(id).is_err();
    stop_spinner(ap, s)?;
    check(refused, "destroy accepted a running thread")?;
    com1_log("perelandra: smp cross-cpu thread stop ok\n");
    Ok(())
}

static NMI_ARMED: AtomicBool = AtomicBool::new(false);
static NMI_HITS: AtomicU64 = AtomicU64::new(0);
static NMI_USER: AtomicBool = AtomicBool::new(false);
static NMI_GS: AtomicU64 = AtomicU64::new(0);

/// Called by the production NMI handler.
pub fn on_nmi(from_user: bool, gs: u64) -> bool {
    if !NMI_ARMED.swap(false, SeqCst) {
        return false;
    }
    NMI_USER.store(from_user, SeqCst);
    NMI_GS.store(gs, SeqCst);
    NMI_HITS.fetch_add(1, SeqCst);
    true
}

fn nmi(target: usize, user: bool) -> R {
    let before = NMI_HITS.load(SeqCst);
    NMI_ARMED.store(true, SeqCst);
    sched::send_nmi(target)?;
    check(wait_until(WAIT, || NMI_HITS.load(SeqCst) == before + 1), "nmi not delivered")?;
    check(NMI_USER.load(SeqCst) == user, "nmi hit the wrong mode")?;
    check(NMI_GS.load(SeqCst) == syscall::scratch_ptr(target), "nmi handler saw the wrong gs")
}

fn gs(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn nmi_swapgs() -> R {
    reset();
    let ap = ap()?;
    let me = cpu::this_index().ok_or("cpu index")?;
    let intact = || gs(0xc000_0101) == 0 && gs(0xc000_0102) == syscall::scratch_ptr(me);
    // Kernel mode with GS base 0.
    nmi(me, false)?;
    check(intact(), "nmi changed kernel gs")?;
    // Kernel mode inside the syscall entry window, GS already swapped.
    unsafe { core::arch::asm!("swapgs", options(nostack, preserves_flags)) };
    let r = nmi(me, false);
    let kept = gs(0xc000_0101) == syscall::scratch_ptr(me);
    unsafe { core::arch::asm!("swapgs", options(nostack, preserves_flags)) };
    r?;
    check(kept && intact(), "nmi broke the syscall gs window")?;
    // Ring 3 on the second CPU. The spinner must keep running after it.
    let (s, _) = start_spinner(ap)?;
    let r = nmi(ap, true);
    let counter = s.frame_alias(DATA).ok_or("counter")? as *const u64;
    let at = unsafe { counter.read_volatile() };
    let alive = wait_until(WAIT, || unsafe { counter.read_volatile() } != at);
    stop_spinner(ap, s)?;
    r?;
    check(alive, "ring 3 did not resume after nmi")?;
    com1_log("perelandra: w2exit nmi swapgs ok\n");
    Ok(())
}

// ---- One token, one commit ----

static RACE: SpinLock<(Digest, u64)> = SpinLock::new(([0; DIGEST_LEN], 0));

fn race_change(command_id: u64) -> Change<'static> {
    Change { op: Op::Put, path: b"system/race", content: b"one commit", expect: 0, command_id, bind: [0; DIGEST_LEN] }
}

fn racer() {
    let (d, cmd) = *RACE.lock();
    STEP.fetch_add(1, SeqCst);
    wait_until(WAIT, || STEP.load(SeqCst) >= 2);
    match approval::consume(Purpose::Agent, &d, cmd) {
        Ok(grant) => {
            if store::commit(grant, &race_change(cmd), &AuditRecord::new(AuditKind::Intent)).is_ok() {
                OK.fetch_add(1, SeqCst);
            }
        }
        Err("denied:token-used") => {
            BAD.fetch_add(1, SeqCst);
        }
        Err(_) => {}
    }
}

/// Open the request for the race. The caller then supplies a key press.
pub fn race_open() -> R {
    let cmd = crate::supervisor::next_command();
    let c = race_change(cmd);
    let p = store::preview(&c)?;
    approval::request(Purpose::Agent, &p.digest, cmd)?;
    crate::broker::show_preview(&c, &p);
    *RACE.lock() = (p.digest, cmd);
    Ok(())
}

/// Two CPUs present one approved token. Exactly one commit lands.
pub fn one_token_one_commit() -> R {
    reset();
    let ap = ap()?;
    let before = store::records();
    sched::post_job(ap, racer)?;
    racer();
    sched::wait_job(ap, WAIT)?;
    check(OK.load(SeqCst) == 1 && BAD.load(SeqCst) == 1 && store::records() == before + 1, "token race expected one commit")?;
    com1_log("perelandra: w2exit one token one commit\n");
    Ok(())
}
