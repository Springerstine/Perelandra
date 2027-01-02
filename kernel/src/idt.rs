// SPDX-License-Identifier: MIT OR Apache-2.0

//! BSP interrupt descriptor table.
//!
//! NMI, double fault, and machine check use dedicated IST stacks. Other
//! vectors use the stack in effect at the interrupt. Interrupt gates clear
//! IF, the common stub runs `cli`, and the handler rejects a set IF. The
//! bring-up check is two software breakpoints that both return.
//!
//! A transition from ring 3 `swapgs` onto the kernel GS before the handler
//! runs. The matching `swapgs` runs only when `iretq` returns to ring 3.
//! NMI can land inside the syscall entry window, so it picks the swap from
//! the live GS base and not from CS.

#[cfg(feature = "qemu")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::uart::{com1_dec, com1_log};
use crate::x86;

const IDT_LEN: usize = 256;
const IST_DOUBLE_FAULT: u8 = 1;
const IST_NMI: u8 = 2;
const IST_MACHINE_CHECK: u8 = 3;

static mut IDT: [Entry; IDT_LEN] = [Entry::empty(); IDT_LEN];
static BREAKPOINT_HITS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu")]
static DF_TEST: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "qemu")]
static DF_HITS: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(include_str!(concat!(env!("OUT_DIR"), "/isr_stubs.s")));

#[cfg(feature = "qemu")]
core::arch::global_asm!(
    r#"
.section .text
.global stack_overflow_df
.global stack_overflow_df_done
stack_overflow_df:
    mov r11, rsp
    mov rsp, rdi
    push rax
    ud2
stack_overflow_df_done:
    ret
"#
);

unsafe extern "C" {
    static isr_addrs: [u64; IDT_LEN];
}

#[cfg(feature = "qemu")]
unsafe extern "C" {
    fn stack_overflow_df(bottom: u64);
    static stack_overflow_df_done: u8;
    static kernel_stack_kernel: [u8; 0];
    static kernel_stack_top: [u8; 0];
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Entry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl Entry {
    const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn gate(handler: u64, ist: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector: 0x08,
            ist: ist & 0x7,
            type_attr: 0x8e,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

#[repr(C)]
struct Saved {
    _r15: u64,
    _r14: u64,
    _r13: u64,
    _r12: u64,
    _r11: u64,
    _r10: u64,
    _r9: u64,
    _r8: u64,
    _rdi: u64,
    _rsi: u64,
    _rbp: u64,
    _rbx: u64,
    _rdx: u64,
    _rcx: u64,
    _rax: u64,
    vector: u64,
    _error: u64,
    rip: u64,
    _cs: u64,
    _rflags: u64,
    rsp: u64,
    _ss: u64,
}

pub fn init() -> Result<(), &'static str> {
    // SAFETY: BSP-only, before `lidt`. `isr_addrs` is the stub table emitted
    // next to the IDT gates, and the IDT is not mutated after `lidt`.
    unsafe {
        let addrs = core::ptr::read_volatile(&raw const isr_addrs);
        let idt = &raw mut IDT;
        for vector in 0..IDT_LEN {
            let ist = match vector {
                2 => IST_NMI,
                8 => IST_DOUBLE_FAULT,
                18 => IST_MACHINE_CHECK,
                _ => 0,
            };
            (*idt)[vector] = Entry::gate(addrs[vector], ist);
        }
        let mut idtr = [0u8; 10];
        let limit = (IDT_LEN * core::mem::size_of::<Entry>() - 1) as u16;
        idtr[0..2].copy_from_slice(&limit.to_le_bytes());
        idtr[2..10].copy_from_slice(&((&raw const IDT as u64).to_le_bytes()));
        core::arch::asm!(
            "lidt [{idtr}]",
            idtr = in(reg) &idtr,
            options(readonly, preserves_flags, nostack),
        );
        core::arch::asm!("int3", "int3");
    }

    let mut idt_buf = [0u8; 10];
    unsafe {
        core::arch::asm!(
            "sidt [{buf}]",
            buf = in(reg) idt_buf.as_mut_ptr(),
            options(preserves_flags),
        );
    }
    let limit = u16::from_le_bytes([idt_buf[0], idt_buf[1]]);
    com1_log("perelandra: idt limit ");
    com1_dec(limit as u64);
    com1_log("\n");
    if limit != (IDT_LEN * core::mem::size_of::<Entry>() - 1) as u16 {
        return Err("idt limit mismatch");
    }
    let hits = BREAKPOINT_HITS.load(Ordering::Acquire);
    com1_log("perelandra: idt breakpoint handled ");
    com1_dec(hits as u64);
    com1_log("\n");
    if hits < 2 {
        return Err("breakpoint was not delivered twice");
    }
    Ok(())
}

/// Point every live CPU IDT at the common stubs for the scheduler vectors.
///
/// Per-CPU bring-up copies the BSP IDT, then replaces vector `0x40` with a
/// stub that only EOIs. Call this after `mp::start` so the BSP and AP timer
/// and shootdown gates reach [`exception_entry`].
pub fn install_sched_gates() -> Result<(), &'static str> {
    let addrs = unsafe { core::ptr::read_volatile(&raw const isr_addrs) };
    let mut patched = 0usize;
    let mut index = 0usize;
    while index < crate::cpu::MAX_CPUS {
        if let Some(cpu) = crate::cpu::get(index) {
            if cpu.idt != 0 {
                unsafe {
                    patch_sched_gates(cpu.idt as *mut Entry, &addrs);
                }
                patched += 1;
            }
        }
        index += 1;
    }
    let mut idtr = [0u8; 10];
    unsafe {
        core::arch::asm!(
            "sidt [{buf}]",
            buf = in(reg) idtr.as_mut_ptr(),
            options(preserves_flags),
        );
    }
    let base = u64::from_le_bytes(idtr[2..10].try_into().unwrap());
    if base == 0 {
        return Err("idt base");
    }
    unsafe {
        patch_sched_gates(base as *mut Entry, &addrs);
    }
    if patched == 0 {
        return Err("no cpu idt");
    }
    Ok(())
}

unsafe fn patch_sched_gates(idt: *mut Entry, addrs: &[u64; IDT_LEN]) {
    unsafe {
        (*idt.add(0x40)) = Entry::gate(addrs[0x40], 0);
        (*idt.add(0x41)) = Entry::gate(addrs[0x41], 0);
        (*idt.add(0x42)) = Entry::gate(addrs[0x42], 0);
    }
}

/// Overflow the stack `_start` is running on.
///
/// `rsp` must already sit in the 64 KiB kernel stack. The push moves to
/// that stack's bottom, so the store and the #PF frame both land in the
/// unmapped guard. #DF is delivered on IST1. Resuming is a QEMU test only.
#[cfg(feature = "qemu")]
pub fn overflow_df_test() -> Result<(), &'static str> {
    let bottom = &raw const kernel_stack_kernel as u64;
    let top = &raw const kernel_stack_top as u64;
    let rsp = read_rsp();
    if rsp <= bottom || rsp > top {
        return Err("overflow is not on the live kernel stack");
    }
    DF_HITS.store(0, Ordering::Relaxed);
    DF_TEST.store(true, Ordering::Release);
    unsafe { stack_overflow_df(bottom) };
    let hits = DF_HITS.load(Ordering::Acquire);
    com1_log("perelandra: stack overflow df ");
    com1_dec(hits as u64);
    com1_log("\n");
    if hits != 1 || DF_TEST.load(Ordering::Acquire) {
        return Err("stack overflow did not double-fault");
    }
    Ok(())
}

#[cfg(feature = "qemu")]
fn read_rsp() -> u64 {
    let rsp: u64;
    unsafe {
        core::arch::asm!(
            "mov {rsp}, rsp",
            rsp = out(reg) rsp,
            options(nomem, nostack, preserves_flags),
        );
    }
    rsp
}

/// Common entry from every interrupt stub.
#[unsafe(no_mangle)]
extern "C" fn exception_entry(frame: *mut Saved) {
    // Live IF, not the interrupted RFLAGS. An interrupt gate clears it, and
    // the stub also runs `cli` before this call.
    let flags = rflags();
    if flags & 0x200 != 0 {
        com1_log("perelandra: if set\n");
        x86::debug_exit(0x11);
    }
    clac_if_smap();
    // SAFETY: the stub passes the register frame it just built on the
    // interrupt stack. The frame lives until `iretq`.
    let from_user = unsafe { (*frame)._cs & 3 == 3 };
    let vector = unsafe { (*frame).vector };
    if vector == 2 {
        nmi_entry(from_user);
        return;
    }
    if from_user {
        swapgs();
    }
    if vector == 0x40 {
        // EOI before a possible switch so the incoming thread never inherits
        // a pending LAPIC timer, including `thread_trampoline` -> `sysretq`.
        lapic_eoi();
        crate::sched::on_lapic_timer(from_user);
        swapgs_back_if_user(frame, from_user);
        return;
    }
    if vector == u64::from(crate::sched::KICK_VECTOR) {
        crate::sched::on_kick_ipi(from_user);
        swapgs_back_if_user(frame, from_user);
        return;
    }
    if vector == 0xff {
        // Spurious LAPIC interrupt. No EOI.
        swapgs_back_if_user(frame, from_user);
        return;
    }
    if vector == 0x41 {
        crate::sched::on_shootdown_ipi();
        swapgs_back_if_user(frame, from_user);
        return;
    }
    // The resume path exists only in the QEMU build. A real PC does not
    // catch a test #DF and return.
    #[cfg(feature = "qemu")]
    if vector == 8 && DF_TEST.load(Ordering::Acquire) {
        DF_TEST.store(false, Ordering::Release);
        DF_HITS.fetch_add(1, Ordering::Release);
        // r11 is the live rsp from before the overflow. iretq lands on
        // `ret` with that stack, which still holds the return address.
        unsafe {
            let safe = (*frame)._r11;
            (*frame).rip = &raw const stack_overflow_df_done as u64;
            (*frame).rsp = safe;
        }
        swapgs_back_if_user(frame, from_user);
        return;
    }
    if vector == 3 {
        BREAKPOINT_HITS.fetch_add(1, Ordering::Release);
        // `exception_entry` returns `()`. Zero caller-saved rax and tell
        // LLVM it was written. A bare `mov rax` without an output operand
        // is undefined behaviour.
        unsafe {
            core::arch::asm!(
                "mov rax, 0",
                out("rax") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        swapgs_back_if_user(frame, from_user);
        return;
    }
    if vector == 13 || vector == 14 {
        let fault_addr = if vector == 14 { read_cr2() } else { 0 };
        let rip = unsafe { (*frame).rip };
        if !from_user {
            if let Some(recover) = crate::uaccess::recover_fault(vector as u8, rip, fault_addr) {
                unsafe {
                    (*frame).rip = recover;
                }
                swapgs_back_if_user(frame, from_user);
                return;
            }
        }
        if from_user && crate::utest::running() {
            let resume_rsp = crate::utest::resume_rsp();
            if resume_rsp == 0 {
                com1_log("perelandra: utest resume rsp 0\n");
                x86::debug_exit(0x11);
            }
            let _ = crate::utest::on_user_fault(vector as u8, rip);
            unsafe {
                (*frame).rip = crate::utest::resume_rip();
                (*frame).rsp = resume_rsp;
                (*frame)._cs = 0x08;
                (*frame)._ss = 0x10;
                // Kernel resume: reserved bit 1 only. Clear IF, TF, DF, AC, NT.
                (*frame)._rflags = 0x2;
            }
            // Resume is kernel CS. Restore the pre-entry GS base (0).
            swapgs();
            return;
        }
    }
    // Any other exception in a supervised ring-3 thread ends that thread.
    if from_user && vector < 32 && vector != 8 && vector != 18 && crate::sched::this_thread().is_some() {
        crate::sched::exit_current(crate::sched::Stop::Fault(vector as u8));
    }
    // Eager XSAVE keeps CR0.TS clear, so #NM is a fault, not a lazy switch.
    // #XM is the SIMD floating-point exception. Record the hit, then fail.
    if vector == 7 {
        crate::xsave::handle_nm();
    }
    if vector == 19 {
        crate::xsave::handle_xm();
    }
    com1_log("perelandra: exception ");
    com1_dec(vector);
    com1_log("\n");
    x86::debug_exit(0x11);
}

/// NMI. Outside a self-test an NMI is fatal.
fn nmi_entry(from_user: bool) {
    let swapped = gs_base() == 0;
    if swapped {
        swapgs();
    }
    #[cfg(feature = "qemu")]
    if crate::w2exit::on_nmi(from_user, gs_base()) {
        if swapped {
            swapgs();
        }
        return;
    }
    let _ = from_user;
    com1_log("perelandra: exception 2\n");
    x86::debug_exit(0x11);
}

fn gs_base() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") 0xc000_0101u32, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn swapgs() {
    unsafe {
        core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags));
    }
}

fn swapgs_back_if_user(_frame: *mut Saved, from_user: bool) {
    // Kernel GS base stays 0. Scratch lives in KERNEL_GS_BASE and is
    // visible only after `swapgs`. Always undo the entry swap.
    if from_user {
        swapgs();
    }
}

fn read_cr2() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mov {value}, cr2",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

fn lapic_eoi() {
    let Some(hhdm) = crate::limine_req::hhdm_offset() else {
        return;
    };
    let base = hhdm.wrapping_add(crate::cpu::LAPIC_MMIO_BASE);
    unsafe {
        core::ptr::write_volatile((base + 0xb0) as *mut u32, 0);
    }
}

fn clac_if_smap() {
    let cr4: u64;
    unsafe {
        core::arch::asm!(
            "mov {cr4}, cr4",
            cr4 = out(reg) cr4,
            options(nomem, nostack, preserves_flags),
        );
    }
    if cr4 & (1 << 21) != 0 {
        unsafe {
            core::arch::asm!("clac", options(nomem, nostack, preserves_flags));
        }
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
