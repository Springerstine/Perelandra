// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-process user address space.
//!
//! Each process owns a 4-level page table. Construction clones the kernel
//! upper-half PML4 entries `256..512` so the kernel map stays shared.
//! Lower-half entries `0..256` hold isolated user mappings. A user leaf
//! sets the USER bit and obeys strict W^X: a page is writable or
//! executable, never both. The user stack sits above an unmapped guard
//! page.
//!
//! Stubs only. This commit does not allocate frames, clone PML4 entries,
//! map user pages, install a user stack, or write CR3. `kernel_main` does
//! not call this module. Wave 2 fills the bodies. Do not edit
//! `kernel/src/paging.rs` from a Wave 2 worker; paging exports stay frozen
//! unless the contract commit listed a declaration.

#![allow(dead_code)]

use crate::syscall::USER_VA_MAX;

/// 4 KiB pages only. Matches the kernel map.
pub const PAGE: u64 = 4096;

/// First kernel PML4 index. Entries `[0, 256)` are the user half.
pub const PML4_KERNEL_START: usize = 256;

/// Exclusive end of the kernel PML4 clone range.
pub const PML4_KERNEL_END: usize = 512;

/// User-half PML4 count.
pub const PML4_USER_END: usize = 256;

pub const PRESENT: u64 = 1;
pub const WRITE: u64 = 1 << 1;
/// USER bit. Every user leaf and every user-half walk entry sets this.
pub const USER: u64 = 1 << 2;
pub const NX: u64 = 1 << 63;

/// User pages must leave GLOBAL clear so a CR3 load drops them from the TLB.
pub const GLOBAL: u64 = 1 << 8;

/// Canonical user half. Same bound as [`USER_VA_MAX`].
pub const USER_HALF_MAX: u64 = USER_VA_MAX;

/// Kernel half starts here. User mappings must stay below this.
pub const KERNEL_HALF_START: u64 = 0xffff_8000_0000_0000;

/// Guard page under the user stack. Left unmapped.
pub const USER_STACK_GUARD_BYTES: u64 = PAGE;

/// Default user stack. One page of guard sits below the lowest mapped byte.
pub const USER_STACK_BYTES: u64 = 64 * 1024;

/// Highest user stack top. Leaves the last user page unused so a wrap fails.
pub const USER_STACK_TOP: u64 = USER_HALF_MAX - PAGE + 1;

/// Address-space lock rank. Taken after the capability lock and before the
/// frame-allocator lock. See [`crate::sched`] lock order.
pub const LOCK_RANK_ADDRESS_SPACE: u8 = 3;

/// Frame-allocator lock rank. Innermost of the Wave 2 spinlocks.
pub const LOCK_RANK_FRAME_ALLOCATOR: u8 = 4;

/// User leaf permission. W^X is mandatory.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserProt {
    /// Present, USER, NX. Not writable.
    Read = 1,
    /// Present, USER, WRITE, NX. Not executable.
    ReadWrite = 2,
    /// Present, USER. Not writable. Executable.
    ReadExec = 3,
}

impl UserProt {
    /// Leaf flags for this protection. Always includes PRESENT | USER.
    /// Never includes WRITE and NX together as a writable executable page.
    pub const fn leaf_flags(self) -> u64 {
        match self {
            Self::Read => PRESENT | USER | NX,
            Self::ReadWrite => PRESENT | USER | WRITE | NX,
            Self::ReadExec => PRESENT | USER,
        }
    }

    pub const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    pub const fn executable(self) -> bool {
        matches!(self, Self::ReadExec)
    }
}

/// One process page table. `cr3` is the physical PML4 address.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserSpace {
    /// Physical address loaded into CR3. Zero until [`UserSpace::create`].
    pub cr3: u64,
    /// HHDM virtual address of the process PML4. Zero until create.
    pub pml4: u64,
    /// Kernel CR3 whose upper-half PML4 entries were cloned.
    pub kernel_cr3: u64,
    /// Top of the guarded user stack. Zero until [`UserSpace::map_stack`].
    pub stack_top: u64,
    /// Unmapped guard page immediately below the user stack.
    pub stack_guard: u64,
}

impl UserSpace {
    pub const fn empty() -> Self {
        Self {
            cr3: 0,
            pml4: 0,
            kernel_cr3: 0,
            stack_top: 0,
            stack_guard: 0,
        }
    }

    /// Allocate a PML4 and clone kernel upper-half entries `256..512`.
    ///
    /// Stub: returns `Err` and does not allocate or clone.
    pub fn create(_kernel_cr3: u64) -> Result<Self, &'static str> {
        Err("user space create is not implemented")
    }

    /// Map one 4 KiB user page. `virt` must sit in the user half, be
    /// page-aligned, and not overlap the stack guard. `prot` is W^X.
    ///
    /// Stub: returns `Err` and does not walk or write page tables.
    pub fn map_page(
        &mut self,
        _virt: u64,
        _phys: u64,
        _prot: UserProt,
    ) -> Result<(), &'static str> {
        Err("user page map is not implemented")
    }

    /// Unmap one user page. Shootdown is the scheduler IPI hook.
    ///
    /// Stub: returns `Err` and does not unmap.
    pub fn unmap_page(&mut self, _virt: u64) -> Result<(), &'static str> {
        Err("user page unmap is not implemented")
    }

    /// Map a guarded user stack. The guard page stays unmapped.
    ///
    /// Stub: returns `Err` and does not map stack pages.
    pub fn map_stack(&mut self) -> Result<u64, &'static str> {
        Err("user stack map is not implemented")
    }

    /// True when this space has a live CR3.
    pub fn is_live(&self) -> bool {
        self.cr3 != 0
    }
}

/// True when `[addr, addr+len)` sits entirely in the canonical user half.
pub fn user_range_ok(addr: u64, len: u64) -> bool {
    crate::syscall::user_range_ok(addr, len)
}

/// True when `virt` is a user-half, page-aligned address.
pub fn user_page_ok(virt: u64) -> bool {
    virt & (PAGE - 1) == 0 && virt <= USER_HALF_MAX && virt < KERNEL_HALF_START
}

/// True when `prot` is a legal W^X user permission.
pub fn wx_ok(prot: UserProt) -> bool {
    !(prot.writable() && prot.executable())
}

/// Clone kernel PML4 entries `256..512` from `kernel_cr3` into `dst_pml4`.
///
/// Stub: returns `Err` and does not read or write PML4 slots.
pub fn clone_kernel_half(_kernel_cr3: u64, _dst_pml4: u64) -> Result<(), &'static str> {
    Err("kernel half clone is not implemented")
}

/// Load `space.cr3` into CR3. Helper for a later thread switch.
///
/// Stub: returns `Err` and does not write CR3. A live kernel CR3 stays
/// loaded.
pub fn switch_cr3(_space: &UserSpace) -> Result<(), &'static str> {
    Err("user cr3 switch is not implemented")
}

/// Restore the recorded kernel CR3.
///
/// Stub: returns `Err` and does not write CR3.
pub fn switch_kernel_cr3(_kernel_cr3: u64) -> Result<(), &'static str> {
    Err("kernel cr3 switch is not implemented")
}

/// Keep the Wave 2 entry points in the release image. `kernel_main` does
/// not call them.
#[used]
static KEEP_CREATE: fn(u64) -> Result<UserSpace, &'static str> = UserSpace::create;
#[used]
static KEEP_SWITCH: fn(&UserSpace) -> Result<(), &'static str> = switch_cr3;
#[used]
static KEEP_CLONE: fn(u64, u64) -> Result<(), &'static str> = clone_kernel_half;
