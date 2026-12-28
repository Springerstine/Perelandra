// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 and syscall core.
//!
//! User mode is not entered from `kernel_main` in this commit. This module
//! can grow a GDT with the frozen user selectors, program `syscall`/`sysret`
//! MSRs, copy through the higher-half map, and dispatch a frame. The
//! orchestrator wires those calls; this file does not.
//!
//! Arguments follow the System V order in rdi, rsi, rdx, r10, r8, r9.
//! `rax` is the number and the result. Every call that names an object
//! takes a [`crate::cap::CapHandle`]. There is no ambient path, no user
//! port I/O, and IOPL stays 0.
//!
//! Copy helpers are the only kernel access to user memory (T-09). SMEP
//! and SMAP stay P1 and are not enabled here. `swapgs` waits on per-CPU
//! GS base (R-L7).

#![allow(dead_code)]

use crate::cap::{self, CapHandle};
use crate::limine_req;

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
const EFER_SCE: u64 = 1;
/// Clear IF, TF, DF, AC, NT on syscall entry.
const SFMASK: u64 = 0x0000_4700 | (1 << 18);

const PAGE: u64 = 4096;
const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const ADDR: u64 = 0x000f_ffff_ffff_f000;

const GDT_ENTRIES: usize = 7;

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

static mut READY: bool = false;
static mut GDT: [u64; GDT_ENTRIES] = [0; GDT_ENTRIES];
static mut KERNEL_RSP: u64 = 0;
static mut USER_RSP: u64 = 0;

core::arch::global_asm!(
    r#"
.section .text
.global syscall_entry
syscall_entry:
    mov [rip + {user_rsp}], rsp
    mov rsp, [rip + {kernel_rsp}]
    push r11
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
    pop r11
    mov rsp, [rip + {user_rsp}]
    sysretq
"#,
    user_rsp = sym USER_RSP,
    kernel_rsp = sym KERNEL_RSP,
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

/// Install user GDT slots and `syscall` MSRs. Does not enter ring 3.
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
        // User data: present, DPL3, writable. Selector 0x28, RPL3 = 0x2b.
        dst.add(5).write(0x0000_f200_0000_0000);
        // User code: present, DPL3, 64-bit, readable. Selector 0x30, RPL3 = 0x33.
        dst.add(6).write(0x0020_fa00_0000_0000);
        let mut next = [0u8; 10];
        next[0..2].copy_from_slice(&((GDT_ENTRIES * 8 - 1) as u16).to_le_bytes());
        next[2..10].copy_from_slice(&(dst as u64).to_le_bytes());
        core::arch::asm!("lgdt [{gdt}]", gdt = in(reg) next.as_ptr(), options(preserves_flags));
    }
    Ok(())
}

fn program_syscall_msrs() -> Result<(), &'static str> {
    // STAR[47:32] = kernel CS 0x08. STAR[63:48] = 0x23 so SYSRET CS=0x33 SS=0x2b.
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
        let entry = unsafe { core::ptr::read_volatile(((table + hhdm) as *const u64).add(index)) };
        if entry & PRESENT == 0 {
            return Err("user page not present");
        }
        if shift > 12 && entry & (1 << 7) != 0 {
            return Err("user large page rejected");
        }
        if shift == 12 {
            if entry & USER == 0 {
                return Err("user page supervisor only");
            }
            if write && entry & WRITE == 0 {
                return Err("user page not writable");
            }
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
        let page_off = (va & (PAGE - 1)) as usize;
        let chunk = (PAGE as usize - page_off).min(len - done);
        unsafe {
            let user_ptr = (phys + hhdm) as *mut u8;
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
/// `dst` must be a kernel buffer of `len` bytes. The user range must pass
/// [`user_range_ok`]. Each touched page must be present and user-accessible.
pub unsafe fn copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> Result<(), &'static str> {
    if dst.is_null() && len != 0 {
        return Err("copy destination missing");
    }
    copy_user(false, user_src, dst, len, false)
}

/// Copy `len` bytes to user memory.
///
/// # Safety
///
/// `src` must be a kernel buffer of `len` bytes. The user range must pass
/// [`user_range_ok`]. Each touched page must be present, user, and writable.
pub unsafe fn copy_to_user(user_dst: u64, src: *const u8, len: usize) -> Result<(), &'static str> {
    if src.is_null() && len != 0 {
        return Err("copy source missing");
    }
    copy_user(true, user_dst, src as *mut u8, len, true)
}

fn pack_handle(frame: &SyscallFrame) -> CapHandle {
    CapHandle {
        index: frame.rdi as u32,
        generation: frame.rsi as u32,
    }
}

/// Decode and run one syscall. Writes the result into `frame.rax`.
pub fn dispatch(frame: &mut SyscallFrame) -> Result<(), &'static str> {
    let result = match frame.rax {
        SYS_CAP_INVOKE => {
            let rights = frame.rdx as u32;
            match cap::lookup_installed(pack_handle(frame), rights) {
                Ok(_) => 0,
                Err(_) => ERR_BADCAP,
            }
        }
        SYS_THREAD_CREATE | SYS_THREAD_EXIT | SYS_FUTEX_WAIT | SYS_FUTEX_WAKE | SYS_SET_TLS
        | SYS_MMAP | SYS_MUNMAP => ERR_NOSYS,
        SYS_CLOCK_GETTIME => {
            if frame.rdi != CLOCK_MONOTONIC {
                ERR_INVAL
            } else {
                ERR_NOSYS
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
    unsafe {
        KERNEL_RSP = thread.kernel_stack_top;
        core::arch::asm!(
            "mov cr3, {cr3}",
            "mov rsp, {rsp}",
            "mov rcx, {rip}",
            "mov r11, {flags}",
            "sysretq",
            cr3 = in(reg) thread.cr3,
            rsp = in(reg) thread.user_rsp,
            rip = in(reg) thread.user_rip,
            flags = in(reg) 0x2u64,
            options(noreturn),
        );
    }
}
