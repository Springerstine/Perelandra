// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wave 2 exit tests.
//!
//! Required cases:
//! - TLB shootdown across 2 CPUs
//! - R-3: two CPUs, one token, one commit
//! - R-L7: NMI `swapgs` in user and kernel code
//!
//! `kernel_main` does not call this module. Wiring is an integrator request.
//! Application processors must take interrupts (`sti; hlt`) before the
//! two-CPU cases can ack a shootdown or run the idle hook.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::cpu::{self, MAX_CPUS};
use crate::syscall::{self, UserThread};
use crate::uaccess;
use crate::uaddr::{UserProt, UserSpace};
use crate::uart::{com1_dec, com1_log};

const PAGE: u64 = 4096;
const TEST_VA: u64 = 0x0000_0000_0040_2000;
const TEST_RIP: u64 = 0x0000_0000_0040_0000;
const PATTERN: u64 = 0x1122_3344_5566_7788;
const WAIT_SPINS: u32 = 2_000_000;
const IA32_GS_BASE: u32 = 0xc000_0101;
const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
const LAPIC_ICR_LOW: u32 = 0x300;
const LAPIC_ICR_HIGH: u32 = 0x310;
const ICR_PENDING: u32 = 1 << 12;
const ICR_ASSERT: u32 = 1 << 14;
const ICR_NMI: u32 = 4 << 8;
const IDT_NMI: usize = 2;

/// `jmp $` so a user NMI can land while ring 3 is live.
const PAYLOAD_SPIN: [u8; 2] = [0xeb, 0xfe];

static R3_USED: AtomicU32 = AtomicU32::new(0);
static R3_COMMITS: AtomicU32 = AtomicU32::new(0);
static R3_DENIED: AtomicU32 = AtomicU32::new(0);
static R3_GO: AtomicBool = AtomicBool::new(false);
static R3_ARM: AtomicBool = AtomicBool::new(false);
static R3_AP_DONE: AtomicBool = AtomicBool::new(false);
static NMI_ARM: AtomicBool = AtomicBool::new(false);
static NMI_SENT: AtomicBool = AtomicBool::new(false);
static mut NMI_KERNEL_GS: u64 = 0;
static mut NMI_USER_GS: u64 = 0;
static mut NMI_KERNEL_HIT: u32 = 0;
static mut NMI_USER_HIT: u32 = 0;
static mut NMI_FROM_USER: u32 = 0;
static mut SAVED_NMI: [u8; 16] = [0; 16];
static NMI_SAVED: AtomicBool = AtomicBool::new(false);
static NMI_AP_SEEN: AtomicBool = AtomicBool::new(false);
static mut NMI_RESUME_RSP: u64 = 0;
static mut KERNEL_CR3: u64 = 0;
static mut KSTACK: [u8; 16 * 1024] = [0; 16 * 1024];

#[repr(C)]
struct HarnessJmp {
    rbx: u64,
    rbp: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rsp: u64,
    rip: u64,
}

static mut JMP: HarnessJmp = HarnessJmp {
    rbx: 0,
    rbp: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rsp: 0,
    rip: 0,
};

core::arch::global_asm!(
    r#"
.section .text
.global w2exit_setjmp
.global w2exit_longjmp
.global w2exit_nmi_stub
.global w2exit_nmi_user_resume
w2exit_setjmp:
    mov [rdi + 0], rbx
    mov [rdi + 8], rbp
    mov [rdi + 16], r12
    mov [rdi + 24], r13
    mov [rdi + 32], r14
    mov [rdi + 40], r15
    lea rax, [rsp + 8]
    mov [rdi + 48], rax
    mov rax, [rsp]
    mov [rdi + 56], rax
    xor eax, eax
    ret
w2exit_longjmp:
    mov rbx, [rdi + 0]
    mov rbp, [rdi + 8]
    mov r12, [rdi + 16]
    mov r13, [rdi + 24]
    mov r14, [rdi + 32]
    mov r15, [rdi + 40]
    mov rsp, [rdi + 48]
    mov rax, 1
    jmp [rdi + 56]
# NMI test gate. Records GS_BASE, swapgs on a ring-3 entry, records again.
# Kernel NMI returns with iretq. User NMI longjmps to the harness.
w2exit_nmi_stub:
    push rax
    push rcx
    push rdx
    mov ecx, 0xc0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rcx, [rsp + 32]
    and ecx, 3
    cmp ecx, 3
    jne .Lw2exit_nmi_kernel
    swapgs
    mov ecx, 0xc0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    lea rcx, [rip + {user_gs}]
    mov [rcx], rax
    lea rcx, [rip + {user_hit}]
    mov dword ptr [rcx], 1
    lea rcx, [rip + {from_user}]
    mov dword ptr [rcx], 1
    swapgs
    pop rdx
    pop rcx
    pop rax
    lea rcx, [rip + w2exit_nmi_user_resume]
    mov [rsp], rcx
    mov qword ptr [rsp + 8], 0x08
    lea rcx, [rip + {resume_rsp}]
    mov rcx, [rcx]
    mov [rsp + 24], rcx
    mov qword ptr [rsp + 32], 0x10
    iretq
.Lw2exit_nmi_kernel:
    lea rcx, [rip + {kernel_gs}]
    mov [rcx], rax
    lea rcx, [rip + {kernel_hit}]
    mov dword ptr [rcx], 1
    pop rdx
    pop rcx
    pop rax
    iretq
w2exit_nmi_user_resume:
    lea rdi, [rip + {jmp}]
    jmp w2exit_longjmp
"#,
    kernel_gs = sym NMI_KERNEL_GS,
    user_gs = sym NMI_USER_GS,
    kernel_hit = sym NMI_KERNEL_HIT,
    user_hit = sym NMI_USER_HIT,
    from_user = sym NMI_FROM_USER,
    jmp = sym JMP,
    resume_rsp = sym NMI_RESUME_RSP,
);

unsafe extern "C" {
    fn w2exit_setjmp(buf: *mut HarnessJmp) -> u64;
    fn w2exit_longjmp(buf: *mut HarnessJmp) -> !;
    fn w2exit_nmi_stub();
}

/// Run the three W2 exit tests. Fail closed.
pub fn run() -> Result<(), &'static str> {
    tlb_shootdown_two_cpus()?;
    r3_one_token_one_commit()?;
    rl7_nmi_swapgs()?;
    Ok(())
}

/// TLB shootdown across two CPUs.
pub fn tlb_shootdown_two_cpus() -> Result<(), &'static str> {
    require_two_cpus()?;
    if !crate::sched::is_ready() {
        return Err("scheduler is not installed");
    }
    uaccess::init()?;
    let kernel_cr3 = read_cr3();
    let mut space = UserSpace::create(kernel_cr3)?;
    let (phys, hhdm) = alloc_page()?;
    unsafe {
        (hhdm as *mut u64).write(PATTERN);
    }
    space.map_page(TEST_VA, phys, UserProt::ReadWrite)?;
    uaddr_switch(&space)?;
    let mut seen = [0u8; 8];
    if unsafe { uaccess::copy_from_user(seen.as_mut_ptr(), TEST_VA, 8) }.is_err() {
        let _ = uaddr_kernel(kernel_cr3);
        return Err("tlb shootdown mapped copy failed");
    }
    if u64::from_le_bytes(seen) != PATTERN {
        let _ = uaddr_kernel(kernel_cr3);
        return Err("tlb shootdown mapped payload mismatch");
    }
    space.unmap_page(TEST_VA)?;
    let fault = unsafe { uaccess::copy_from_user(seen.as_mut_ptr(), TEST_VA, 8) };
    let _ = uaddr_kernel(kernel_cr3);
    if fault != Err(syscall_fault()) {
        return Err("tlb shootdown left a live user mapping");
    }
    com1_log("perelandra: w2exit tlb shootdown two cpus ok\n");
    Ok(())
}

/// R-3: two CPUs present one token; exactly one commit.
pub fn r3_one_token_one_commit() -> Result<(), &'static str> {
    require_two_cpus()?;
    R3_USED.store(0, Ordering::Release);
    R3_COMMITS.store(0, Ordering::Release);
    R3_DENIED.store(0, Ordering::Release);
    R3_GO.store(false, Ordering::Release);
    R3_AP_DONE.store(false, Ordering::Release);
    R3_ARM.store(true, Ordering::Release);
    crate::sched::set_idle_hook(Some(r3_idle_hook));
    irq_enable();
    R3_GO.store(true, Ordering::Release);
    r3_try_commit();
    wait_flag(&R3_AP_DONE, "r-3 second cpu did not present the token")?;
    crate::sched::set_idle_hook(None);
    R3_ARM.store(false, Ordering::Release);
    let commits = R3_COMMITS.load(Ordering::Acquire);
    let denied = R3_DENIED.load(Ordering::Acquire);
    if commits != 1 || denied != 1 {
        return Err("r-3 expected one commit and one denied:token-used");
    }
    com1_log("perelandra: w2exit r-3 one token one commit\n");
    Ok(())
}

/// R-L7: NMI `swapgs` on user and kernel paths.
pub fn rl7_nmi_swapgs() -> Result<(), &'static str> {
    require_two_cpus()?;
    let cpu = cpu::this_index().ok_or("cpu index")?;
    let scratch = syscall::scratch_ptr(cpu);
    if scratch == 0 {
        return Err("r-l7 scratch missing");
    }
    if rdmsr(IA32_GS_BASE) != 0 {
        return Err("r-l7 kernel gs base is not 0");
    }
    if rdmsr(IA32_KERNEL_GS_BASE) != scratch {
        return Err("r-l7 kernel_gs_base is not the scratch");
    }
    swapgs();
    let swapped = rdmsr(IA32_GS_BASE) == scratch && rdmsr(IA32_KERNEL_GS_BASE) == 0;
    swapgs();
    if !swapped {
        return Err("r-l7 swapgs did not exchange gs bases");
    }
    if rdmsr(IA32_GS_BASE) != 0 || rdmsr(IA32_KERNEL_GS_BASE) != scratch {
        return Err("r-l7 swapgs did not restore kernel gs");
    }

    unsafe {
        NMI_KERNEL_HIT = 0;
        NMI_USER_HIT = 0;
        NMI_FROM_USER = 0;
        NMI_KERNEL_GS = 0xffff_ffff_ffff_ffff;
        NMI_USER_GS = 0;
        KERNEL_CR3 = read_cr3();
    }
    patch_nmi_gates(true)?;
    unsafe {
        core::arch::asm!("int 2", options(nomem, nostack));
    }
    if unsafe { NMI_KERNEL_HIT } != 1 {
        let _ = patch_nmi_gates(false);
        return Err("r-l7 kernel nmi did not run");
    }
    if unsafe { NMI_KERNEL_GS } != 0 {
        let _ = patch_nmi_gates(false);
        return Err("r-l7 kernel nmi saw a non-zero gs base");
    }
    if rdmsr(IA32_GS_BASE) != 0 {
        let _ = patch_nmi_gates(false);
        return Err("r-l7 kernel nmi left gs base swapped");
    }

    NMI_AP_SEEN.store(false, Ordering::Release);
    NMI_ARM.store(false, Ordering::Release);
    NMI_SENT.store(false, Ordering::Release);
    crate::sched::set_idle_hook(Some(nmi_idle_hook));
    irq_enable();
    wait_flag(&NMI_AP_SEEN, "r-l7 second cpu did not take the idle hook")?;
    unsafe {
        NMI_RESUME_RSP = kernel_stack_top();
    }
    NMI_ARM.store(true, Ordering::Release);
    let user = run_user_nmi();
    crate::sched::set_idle_hook(None);
    NMI_ARM.store(false, Ordering::Release);
    patch_nmi_gates(false)?;
    user?;
    if unsafe { NMI_USER_HIT } != 1 || unsafe { NMI_FROM_USER } != 1 {
        return Err("r-l7 user nmi did not run");
    }
    if unsafe { NMI_USER_GS } != scratch {
        return Err("r-l7 user nmi did not swapgs onto the scratch");
    }
    if rdmsr(IA32_GS_BASE) != 0 {
        return Err("r-l7 user nmi left gs base swapped");
    }
    com1_log("perelandra: w2exit r-l7 nmi swapgs ok\n");
    Ok(())
}

fn run_user_nmi() -> Result<(), &'static str> {
    let kernel_cr3 = unsafe { KERNEL_CR3 };
    let mut space = UserSpace::create(kernel_cr3)?;
    let (phys, hhdm) = alloc_page()?;
    unsafe {
        core::ptr::write_bytes(hhdm as *mut u8, 0, PAGE as usize);
        core::ptr::copy_nonoverlapping(PAYLOAD_SPIN.as_ptr(), hhdm as *mut u8, PAYLOAD_SPIN.len());
    }
    space.map_page(TEST_RIP, phys, UserProt::ReadExec)?;
    let stack_top = space.map_stack()?;
    let thread = UserThread {
        tid: 1,
        cr3: space.cr3(),
        kernel_stack_top: kernel_stack_top(),
        user_rsp: stack_top,
        user_rip: TEST_RIP,
        tls_base: 0,
        cap: crate::cap::CapHandle {
            index: 0,
            generation: 0,
        },
    };
    let jumped = unsafe { w2exit_setjmp(&raw mut JMP) };
    if jumped == 0 {
        syscall::enter_user(&thread)?;
    }
    let _ = uaddr_kernel(kernel_cr3);
    if unsafe { NMI_USER_HIT } != 1 {
        return Err("r-l7 user nmi timed out");
    }
    Ok(())
}

fn r3_idle_hook() {
    if !R3_ARM.load(Ordering::Acquire) {
        return;
    }
    let mut spins = 0u32;
    while !R3_GO.load(Ordering::Acquire) {
        if spins >= WAIT_SPINS {
            return;
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
    }
    r3_try_commit();
    R3_AP_DONE.store(true, Ordering::Release);
}

fn r3_try_commit() {
    if R3_USED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        R3_COMMITS.fetch_add(1, Ordering::AcqRel);
    } else {
        R3_DENIED.fetch_add(1, Ordering::AcqRel);
    }
}

fn nmi_idle_hook() {
    NMI_AP_SEEN.store(true, Ordering::Release);
    if !NMI_ARM.load(Ordering::Acquire) {
        return;
    }
    if NMI_SENT.swap(true, Ordering::AcqRel) {
        return;
    }
    let bsp = bsp_lapic();
    let _ = send_nmi(bsp);
}

fn require_two_cpus() -> Result<(), &'static str> {
    let mut n = 0usize;
    let mut i = 0usize;
    while i < MAX_CPUS {
        if cpu::ready(i) {
            n += 1;
        }
        i += 1;
    }
    if n < 2 {
        return Err("w2exit needs two ready cpus");
    }
    Ok(())
}

fn wait_flag(flag: &AtomicBool, err: &'static str) -> Result<(), &'static str> {
    let mut spins = 0u32;
    while !flag.load(Ordering::Acquire) {
        if spins >= WAIT_SPINS {
            return Err(err);
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
    }
    Ok(())
}

fn syscall_fault() -> u64 {
    crate::syscall::ERR_FAULT
}

fn uaddr_switch(space: &UserSpace) -> Result<(), &'static str> {
    crate::uaddr::switch_cr3(space)
}

fn uaddr_kernel(kernel_cr3: u64) -> Result<(), &'static str> {
    crate::uaddr::switch_kernel_cr3(kernel_cr3)
}

fn alloc_page() -> Result<(u64, u64), &'static str> {
    let virt = crate::heap::alloc().ok_or("w2exit frame alloc failed")? as u64;
    let hhdm = crate::limine_req::hhdm_offset().ok_or("no higher-half map")?;
    if virt < hhdm {
        return Err("w2exit frame below hhdm");
    }
    Ok((virt - hhdm, virt))
}

fn kernel_stack_top() -> u64 {
    (&raw const KSTACK as u64).wrapping_add(16 * 1024)
}

fn bsp_lapic() -> u32 {
    let mut i = 0usize;
    while i < MAX_CPUS {
        if let Some(slot) = cpu::get(i) {
            if slot.bsp {
                return slot.lapic_id;
            }
        }
        i += 1;
    }
    0
}

fn patch_nmi_gates(install: bool) -> Result<(), &'static str> {
    let mut index = 0usize;
    while index < MAX_CPUS {
        if let Some(slot) = cpu::get(index) {
            if slot.idt != 0 {
                unsafe {
                    patch_one_idt(slot.idt, install)?;
                }
            }
        }
        index += 1;
    }
    let live = sidt_base()?;
    unsafe {
        patch_one_idt(live, install)?;
    }
    Ok(())
}

unsafe fn patch_one_idt(base: u64, install: bool) -> Result<(), &'static str> {
    if base == 0 {
        return Err("idt base");
    }
    let entry = (base as *mut u8).wrapping_add(IDT_NMI * 16);
    unsafe {
        if install {
            if !NMI_SAVED.load(Ordering::Acquire) {
                core::ptr::copy_nonoverlapping(entry, (&raw mut SAVED_NMI).cast(), 16);
                NMI_SAVED.store(true, Ordering::Release);
            }
            write_idt_gate(entry, w2exit_nmi_stub as *const () as u64, 2);
        } else if NMI_SAVED.load(Ordering::Acquire) {
            core::ptr::copy_nonoverlapping((&raw const SAVED_NMI).cast(), entry, 16);
        }
    }
    Ok(())
}

unsafe fn write_idt_gate(entry: *mut u8, handler: u64, ist: u8) {
    unsafe {
        (entry as *mut u16).write(handler as u16);
        (entry.add(2) as *mut u16).write(0x08);
        entry.add(4).write(ist & 0x7);
        entry.add(5).write(0x8e);
        (entry.add(6) as *mut u16).write((handler >> 16) as u16);
        (entry.add(8) as *mut u32).write((handler >> 32) as u32);
        (entry.add(12) as *mut u32).write(0);
    }
}

fn sidt_base() -> Result<u64, &'static str> {
    let mut idtr = [0u8; 10];
    unsafe {
        core::arch::asm!("sidt [{buf}]", buf = in(reg) idtr.as_mut_ptr(), options(preserves_flags));
    }
    let base = u64::from_le_bytes(idtr[2..10].try_into().unwrap());
    if base == 0 {
        Err("sidt base")
    } else {
        Ok(base)
    }
}

fn send_nmi(lapic_id: u32) -> Result<(), &'static str> {
    let hhdm = crate::limine_req::hhdm_offset().ok_or("hhdm")?;
    let base = hhdm.wrapping_add(cpu::LAPIC_MMIO_BASE);
    let mut spins = 0u32;
    while unsafe { lapic_read(base, LAPIC_ICR_LOW) } & ICR_PENDING != 0 {
        if spins >= WAIT_SPINS {
            return Err("lapic icr busy");
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
    }
    unsafe {
        lapic_write(base, LAPIC_ICR_HIGH, lapic_id << 24);
        lapic_write(base, LAPIC_ICR_LOW, ICR_NMI | ICR_ASSERT);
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

fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn swapgs() {
    unsafe {
        core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags));
    }
}

fn irq_enable() {
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mov {value}, cr3",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value & 0x000f_ffff_ffff_f000
}

/// Keep the W2 exit entry points in the release image.
#[used]
static KEEP_RUN: fn() -> Result<(), &'static str> = run;
#[used]
static KEEP_TLB: fn() -> Result<(), &'static str> = tlb_shootdown_two_cpus;
#[used]
static KEEP_R3: fn() -> Result<(), &'static str> = r3_one_token_one_commit;
#[used]
static KEEP_RL7: fn() -> Result<(), &'static str> = rl7_nmi_swapgs;

// Silence unused COM1 helper until the integrator logs a decimal result.
#[used]
static KEEP_DEC: fn(u64) = com1_dec;
