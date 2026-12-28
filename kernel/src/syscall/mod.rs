// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 and syscall contract.
//!
//! User mode is not entered in this commit. The GDT still holds only the
//! BSP kernel code, kernel data, and TSS. These selectors are the frozen
//! numbers ring 3 will load after the GDT grows past the TSS pair.
//!
//! Syscall entry is `syscall`/`sysret`. Arguments follow the System V
//! order in rdi, rsi, rdx, r10, r8, r9. `rax` is the number and the
//! result. Every call that names an object takes a [`crate::cap::CapHandle`].
//! There is no ambient path, no user port I/O, and IOPL stays 0.
//!
//! Copy helpers are the only kernel access to user memory (T-09). SMEP
//! and SMAP stay P1 and are not enabled here.

#![allow(dead_code)]

use crate::cap::CapHandle;

/// Kernel selectors already loaded by `gdt`.
pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const TSS_SEL: u16 = 0x18;

/// User selectors with RPL 3. Slot 5 is data, slot 6 is code, after the
/// 16-byte TSS at slots 3 and 4. Not written into the live GDT here.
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

/// Register frame `syscall` entry will save. Not installed on an IDT gate.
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

/// True when `[addr, addr+len)` sits entirely in the user half.
pub fn user_range_ok(addr: u64, len: u64) -> bool {
    if len == 0 {
        return addr <= USER_VA_MAX;
    }
    match addr.checked_add(len - 1) {
        Some(end) => end <= USER_VA_MAX,
        None => false,
    }
}

/// Copy `len` bytes from user memory. Wave 0 does not read user pages.
///
/// # Safety
///
/// Ring 3 requires `dst` to be a kernel buffer of `len` bytes. The user
/// range must pass [`user_range_ok`].
pub unsafe fn copy_from_user(
    _dst: *mut u8,
    _user_src: u64,
    _len: usize,
) -> Result<(), &'static str> {
    Err("ring-3 copy-in is not installed")
}

/// Copy `len` bytes to user memory. Wave 0 does not write user pages.
///
/// # Safety
///
/// Ring 3 requires `src` to be a kernel buffer of `len` bytes. The user
/// range must pass [`user_range_ok`].
pub unsafe fn copy_to_user(
    _user_dst: u64,
    _src: *const u8,
    _len: usize,
) -> Result<(), &'static str> {
    Err("ring-3 copy-out is not installed")
}

/// Decode and run one syscall. Wave 0 does not write a result into `rax`.
pub fn dispatch(_frame: &mut SyscallFrame) -> Result<(), &'static str> {
    Err("syscall dispatch is not installed")
}

/// Enter ring 3. Does not execute `sysret` or `iretq`.
pub fn enter_user(_thread: &UserThread) -> Result<(), &'static str> {
    Err("ring-3 entry is not installed")
}
