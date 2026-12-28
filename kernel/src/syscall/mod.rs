// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 and syscall core.
//!
//! User mode is not entered from `kernel_main` in this commit. This module
//! installs the capability table, and each CPU later loads a 7-entry GDT
//! plus `syscall` MSRs. `swapgs` reaches a per-CPU scratch in
//! `IA32_KERNEL_GS_BASE`.
//!
//! Arguments follow the System V order in rdi, rsi, rdx, r10, r8, r9.
//! `rax` is the number and the result. Every call that names an object
//! takes a [`crate::cap::CapHandle`]. There is no ambient path, no user
//! port I/O, and IOPL stays 0.
//!
//! Copy helpers are the only kernel access to user memory (T-09). SMEP
//! and SMAP are enabled from paging / per-CPU bring-up when CPUID
//! advertises them.

#![allow(dead_code)]

use crate::cap::{self, CapHandle};
use crate::cpu::{self, MAX_CPUS};
use crate::limine_req;
use crate::xsave;

/// Kernel selectors already loaded by `gdt`.
pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const TSS_SEL: u16 = 0x18;

/// User selectors with RPL 3. Slot 5 is data, slot 6 is code, after the
/// 16-byte TSS at slots 3 and 4.
pub const USER_DS: u16 = 0x2b;
pub const USER_CS: u16 = 0x33;

/// Canonical user half. The kernel half starts at `0xffff_8000_0000_0000`.
pub const USER_VA_MAX: u64 = 0x0000_7fff_ffff_ffff;

pub const SYS_CAP_INVOKE: u64 = 1;
pub const SYS_THREAD_CREATE: u64 = 2;
pub const SYS_THREAD_EXIT: u64 = 3;
pub const SYS_FUTEX_WAIT: u64 = 4;
pub const SYS_FUTEX_WAKE: u64 = 5;
pub const SYS_SET_TLS: u64 = 6;
pub const SYS_MMAP: u64 = 7;
pub const SYS_MUNMAP: u64 = 8;
pub const SYS_CLOCK_GETTIME: u64 = 9;

pub const CLOCK_MONOTONIC: u64 = 1;

/// Negative results written to `rax`. Success is 0.
pub const ERR_NOSYS: u64 = (-1i64) as u64;
pub const ERR_BADCAP: u64 = (-2i64) as u64;
pub const ERR_FAULT: u64 = (-3i64) as u64;
pub const ERR_INVAL: u64 = (-4i64) as u64;

const IA32_EFER: u32 = 0xc000_0080;
const IA32_STAR: u32 = 0xc000_0081;
const IA32_LSTAR: u32 = 0xc000_0082;
const IA32_FMASK: u32 = 0xc000_0084;
const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
const EFER_SCE: u64 = 1;
/// Clear IF, TF, DF, AC, NT on syscall entry.
const SFMASK: u64 = 0x0000_4700 | (1 << 18);

const PAGE: u64 = 4096;
const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const ADDR: u64 = 0x000f_ffff_ffff_f000;

const GDT_ENTRIES: usize = 7;

/// User RFLAGS: reserved bit 1, IF=1, IOPL=0.
const USER_RFLAGS: u64 = 0x202;
/// Bits `sysretq` may restore: CF, PF, AF, ZF, SF, TF, IF, DF, OF, RF, AC, ID.
const RFLAGS_USER_MASK: u64 = 0x0024_4cd5;

/// Register frame `syscall` entry saves. Not installed on an IDT gate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallFrame {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

const _: () = assert!(core::mem::size_of::<SyscallFrame>() == 80);

/// Per-CPU `swapgs` scratch. Offset 0 is the kernel stack, offset 8 is the
/// saved user stack. Loaded into `IA32_KERNEL_GS_BASE`.
#[repr(C)]
pub struct SyscallScratch {
    pub kernel_rsp: u64,
    pub user_rsp: u64,
}

/// User thread record. XSAVE state lives in [`crate::xsave::XsaveArea`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserThread {
    pub tid: u64,
    pub cr3: u64,
    pub kernel_stack_top: u64,
    pub user_rsp: u64,
    pub user_rip: u64,
    pub tls_base: u64,
    pub cap: CapHandle,
}

const _: () = assert!(core::mem::offset_of!(UserThread, cr3) == 8);
const _: () = assert!(core::mem::offset_of!(UserThread, user_rsp) == 24);
const _: () = assert!(core::mem::offset_of!(UserThread, user_rip) == 32);

static mut READY: bool = false;
static mut GDT: [u64; GDT_ENTRIES] = [0; GDT_ENTRIES];
static mut SCRATCH: [SyscallScratch; MAX_CPUS] = [const {
    SyscallScratch {
        kernel_rsp: 0,
        user_rsp: 0,
    }
}; MAX_CPUS];

core::arch::global_asm!(
    r#"
.section .text
.global syscall_entry
syscall_entry:
    swapgs
    mov gs:[8], rsp
    mov rsp, gs:[0]
    push r11
    push qword ptr gs:[8]
    push rcx
    push r9
    push r8
    push r10
    push rdx
    push rsi
    push rdi
    push rax
    mov rdi, rsp
    call {dispatch}
    pop rax
    pop rdi
    pop rsi
    pop rdx
    pop r10
    pop r8
    pop r9
    pop rcx
    add rsp, 8
    pop r11
    push r8
    mov r8, 0x00007fffffffffff
    cmp rcx, r8
    ja 2f
    cmp qword ptr gs:[8], r8
    ja 2f
    pop r8
    and r11, 0x00244cd5
    or r11, 0x202
    mov rsp, gs:[8]
    swapgs
    sysretq
2:
    pop r8
    and r11, 0x00244cd5
    or r11, 0x202
    push 0x2b
    push qword ptr gs:[8]
    push r11
    push 0x33
    push rcx
    swapgs
    iretq
"#,
    dispatch = sym syscall_dispatch_entry,
);

unsafe extern "C" {
    fn syscall_entry();
}

/// True when `[addr, addr+len)` sits entirely in the user half.
pub fn user_range_ok(addr: u64, len: u64) -> bool {
    if addr > USER_VA_MAX {
        return false;
    }
    if len == 0 {
        return true;
    }
    match addr.checked_add(len - 1) {
        Some(end) => end <= USER_VA_MAX,
        None => false,
    }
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

fn wrmsr(msr: u32, value: u64) {
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags),
        );
    }
}

fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        core::arch::asm!("mov {cr3}, cr3", cr3 = out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

/// Install the capability table. Per-CPU GDT and syscall MSRs land later.
pub fn init() -> Result<(), &'static str> {
    cap::install();
    cap::self_check()?;
    install_user_gdt()?;
    program_syscall_msrs()?;
    unsafe {
        READY = true;
    }
    Ok(())
}

pub fn is_ready() -> bool {
    unsafe { READY }
}

/// Kernel GS scratch for `index`. `cpu` records this as `gs_base`.
pub fn scratch_ptr(index: usize) -> u64 {
    if index >= MAX_CPUS {
        return 0;
    }
    unsafe { (&raw const SCRATCH[index]) as u64 }
}

/// Point this CPU at its scratch and program the syscall MSRs.
pub fn install_cpu(index: usize, kernel_rsp: u64) -> Result<(), &'static str> {
    if index >= MAX_CPUS || kernel_rsp == 0 {
        return Err("syscall cpu");
    }
    unsafe {
        SCRATCH[index].kernel_rsp = kernel_rsp;
        SCRATCH[index].user_rsp = 0;
    }
    program_syscall_msrs()?;
    wrmsr(IA32_KERNEL_GS_BASE, scratch_ptr(index));
    if rdmsr(IA32_KERNEL_GS_BASE) != scratch_ptr(index) {
        return Err("kernel gs base");
    }
    Ok(())
}

fn set_kernel_rsp(index: usize, kernel_rsp: u64) {
    if index < MAX_CPUS {
        unsafe {
            SCRATCH[index].kernel_rsp = kernel_rsp;
        }
    }
}

fn install_user_gdt() -> Result<(), &'static str> {
    let mut gdtr = [0u8; 10];
    unsafe {
        core::arch::asm!("sgdt [{buf}]", buf = in(reg) gdtr.as_mut_ptr(), options(preserves_flags));
    }
    let limit = u16::from_le_bytes([gdtr[0], gdtr[1]]);
    let mut base_bytes = [0u8; 8];
    base_bytes.copy_from_slice(&gdtr[2..10]);
    let base = u64::from_le_bytes(base_bytes);
    if limit < 39 {
        return Err("gdt too small for tss");
    }
    unsafe {
        let src = base as *const u64;
        let dst = &raw mut GDT as *mut u64;
        for i in 0..5 {
            dst.add(i).write(src.add(i).read());
        }
        dst.add(5).write(0x0000_f200_0000_0000);
        dst.add(6).write(0x0020_fa00_0000_0000);
        let mut next = [0u8; 10];
        next[0..2].copy_from_slice(&((GDT_ENTRIES * 8 - 1) as u16).to_le_bytes());
        next[2..10].copy_from_slice(&(dst as u64).to_le_bytes());
        core::arch::asm!("lgdt [{gdt}]", gdt = in(reg) next.as_ptr(), options(preserves_flags));
    }
    Ok(())
}

fn program_syscall_msrs() -> Result<(), &'static str> {
    let star = (u64::from(KERNEL_CS) << 32) | (0x23u64 << 48);
    wrmsr(IA32_STAR, star);
    wrmsr(IA32_LSTAR, syscall_entry as *const () as u64);
    wrmsr(IA32_FMASK, SFMASK);
    let efer = rdmsr(IA32_EFER);
    wrmsr(IA32_EFER, efer | EFER_SCE);
    if rdmsr(IA32_EFER) & EFER_SCE == 0 {
        return Err("efer sce not set");
    }
    Ok(())
}

fn leaf_user(virt: u64, hhdm: u64, write: bool) -> Result<u64, &'static str> {
    let mut table = read_cr3() & ADDR;
    for shift in [39u8, 30, 21, 12] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let table_virt = table.checked_add(hhdm).ok_or("hhdm overflow")?;
        let entry = unsafe { core::ptr::read_volatile((table_virt as *const u64).add(index)) };
        if entry & PRESENT == 0 {
            return Err("user page not present");
        }
        if entry & USER == 0 {
            return Err("user page supervisor only");
        }
        if write && entry & WRITE == 0 {
            return Err("user page not writable");
        }
        if shift > 12 && entry & (1 << 7) != 0 {
            return Err("user large page rejected");
        }
        if shift == 12 {
            return Ok((entry & ADDR) | (virt & (PAGE - 1)));
        }
        table = entry & ADDR;
    }
    Err("user walk failed")
}

fn copy_user(
    dst_user: bool,
    user: u64,
    kernel: *mut u8,
    len: usize,
    write: bool,
) -> Result<(), &'static str> {
    if !user_range_ok(user, len as u64) {
        return Err("user range rejected");
    }
    if len == 0 {
        return Ok(());
    }
    let hhdm = limine_req::hhdm_offset().ok_or("no higher-half map")?;
    let mut done = 0usize;
    while done < len {
        let va = user + done as u64;
        let phys = leaf_user(va, hhdm, write)?;
        let user_addr = phys.checked_add(hhdm).ok_or("hhdm overflow")?;
        let page_off = (va & (PAGE - 1)) as usize;
        let chunk = (PAGE as usize - page_off).min(len - done);
        unsafe {
            let user_ptr = user_addr as *mut u8;
            let kern_ptr = kernel.add(done);
            if dst_user {
                core::ptr::copy_nonoverlapping(kern_ptr, user_ptr, chunk);
            } else {
                core::ptr::copy_nonoverlapping(user_ptr, kern_ptr, chunk);
            }
        }
        done += chunk;
    }
    Ok(())
}

/// Copy `len` bytes from user memory.
///
/// # Safety
///
/// `dst` must be a kernel buffer of `len` bytes. A fault returns an error
/// instead of panicking the kernel.
pub unsafe fn copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> Result<(), &'static str> {
    if dst.is_null() && len != 0 {
        return Err("copy destination missing");
    }
    unsafe { crate::uaccess::copy_from_user(dst, user_src, len) }.map_err(|_| "user copy fault")
}

/// Copy `len` bytes to user memory.
///
/// # Safety
///
/// `src` must be a kernel buffer of `len` bytes. A fault returns an error
/// instead of panicking the kernel.
pub unsafe fn copy_to_user(user_dst: u64, src: *const u8, len: usize) -> Result<(), &'static str> {
    if src.is_null() && len != 0 {
        return Err("copy source missing");
    }
    unsafe { crate::uaccess::copy_to_user(user_dst, src, len) }.map_err(|_| "user copy fault")
}

fn pack_handle(frame: &SyscallFrame) -> Result<CapHandle, u64> {
    if frame.rdi >> 32 != 0 || frame.rsi >> 32 != 0 {
        return Err(ERR_INVAL);
    }
    Ok(CapHandle {
        index: frame.rdi as u32,
        generation: frame.rsi as u32,
    })
}

/// Decode and run one syscall. Writes the result into `frame.rax`.
pub fn dispatch(frame: &mut SyscallFrame) -> Result<(), &'static str> {
    let result = match frame.rax {
        SYS_CAP_INVOKE => {
            if frame.rdx >> 32 != 0 {
                ERR_INVAL
            } else {
                match pack_handle(frame) {
                    Ok(handle) => match cap::lookup_installed(handle, frame.rdx as u32) {
                        Ok(_) => 0,
                        Err(_) => ERR_BADCAP,
                    },
                    Err(err) => err,
                }
            }
        }
        SYS_THREAD_EXIT => {
            if crate::utest::running() {
                // syscall_entry swapped onto the kernel GS. Restore GS base 0
                // before the harness longjmp, which never reaches sysretq.
                unsafe {
                    core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags));
                }
                crate::utest::on_thread_exit();
            }
            ERR_NOSYS
        }
        SYS_THREAD_CREATE | SYS_FUTEX_WAIT | SYS_FUTEX_WAKE | SYS_SET_TLS | SYS_MMAP
        | SYS_MUNMAP => ERR_NOSYS,
        SYS_CLOCK_GETTIME => {
            if frame.rdi != CLOCK_MONOTONIC {
                ERR_INVAL
            } else {
                let ts = [0u8; 16];
                match unsafe { crate::uaccess::copy_to_user(frame.rsi, ts.as_ptr(), 16) } {
                    Ok(()) => 0,
                    Err(_) => ERR_FAULT,
                }
            }
        }
        _ => ERR_NOSYS,
    };
    frame.rax = result;
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn syscall_dispatch_entry(frame: *mut SyscallFrame) {
    if frame.is_null() {
        return;
    }
    unsafe {
        let _ = dispatch(&mut *frame);
    }
}

/// Enter ring 3 with `sysretq`. Not called from `kernel_main` in this commit.
pub fn enter_user(thread: &UserThread) -> Result<(), &'static str> {
    if !is_ready() {
        return Err("ring-3 entry is not installed");
    }
    if !user_range_ok(thread.user_rip, 1) || !user_range_ok(thread.user_rsp, 1) {
        return Err("user rip or rsp rejected");
    }
    if thread.kernel_stack_top == 0 || thread.cr3 == 0 {
        return Err("user thread incomplete");
    }
    let index = cpu::this_index().ok_or("cpu index")?;
    cpu::set_rsp0(index, thread.kernel_stack_top)?;
    set_kernel_rsp(index, thread.kernel_stack_top);
    xsave::scrub_user_state();
    // Load CR3/RSP/RIP from the thread record inside the asm. A separate
    // GPR scrub can clobber the registers LLVM picked for those operands.
    unsafe {
        core::arch::asm!(
            "xor eax, eax",
            "xor ebx, ebx",
            "xor edx, edx",
            "xor esi, esi",
            "xor ebp, ebp",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r12d, r12d",
            "xor r13d, r13d",
            "xor r14d, r14d",
            "xor r15d, r15d",
            "mov r11, {rflags}",
            "mov rcx, [rdi + 32]",
            "mov rsp, [rdi + 24]",
            "mov rax, [rdi + 8]",
            "mov cr3, rax",
            "xor eax, eax",
            "xor edi, edi",
            "sysretq",
            rflags = const USER_RFLAGS,
            in("rdi") thread as *const UserThread,
            options(noreturn),
        );
    }
}
