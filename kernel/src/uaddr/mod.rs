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
//!
//! `UserSpace` is not `Copy` or `Clone`: [`Drop`] reclaims owned frames,
//! and a bitwise copy would double-free.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::heap;
use crate::limine_req;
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

/// Frame-allocator lock rank. Innermost of the SMP spinlocks.
pub const LOCK_RANK_FRAME_ALLOCATOR: u8 = 4;

const ADDR: u64 = 0x000f_ffff_ffff_f000;
const PS: u64 = 1 << 7;
/// Intermediate user-half walk. NX is illegal on a non-leaf entry.
const TABLE: u64 = PRESENT | WRITE | USER;
/// Guard page that [`UserSpace::map_stack`] always leaves unmapped.
const STACK_GUARD: u64 = USER_STACK_TOP - USER_STACK_BYTES - PAGE;

/// Stack pages mapped by [`UserSpace::map_stack`].
const STACK_PAGES: usize = (USER_STACK_BYTES / PAGE) as usize;

/// Frames this module owns after `heap::alloc`. `heap::free` is private, so
/// reclaimed frames stay on this list and are handed out again. Zero is the
/// empty-list sentinel; physical page 0 is never recycled.
static RECYCLE_HEAD: AtomicU64 = AtomicU64::new(0);
static RECYCLED: AtomicU64 = AtomicU64::new(0);
static QUARANTINED: AtomicU64 = AtomicU64::new(0);
static AS_LOCK: AtomicBool = AtomicBool::new(false);
static FRAME_LOCK: AtomicBool = AtomicBool::new(false);

struct SpinGuard<'a> {
    lock: &'a AtomicBool,
    flags: u64,
}

impl Drop for SpinGuard<'_> {
    fn drop(&mut self) {
        self.lock.store(false, Ordering::Release);
        crate::sync::irq_restore(self.flags);
    }
}

/// Take a lock with interrupts off. The wait loop answers shootdowns.
fn spin_lock(lock: &AtomicBool) -> SpinGuard<'_> {
    let flags = crate::sync::irq_save();
    while lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::sync::spin_wait();
    }
    SpinGuard { lock, flags }
}

fn lock_address_space() -> SpinGuard<'static> {
    spin_lock(&AS_LOCK)
}

fn lock_frames() -> SpinGuard<'static> {
    spin_lock(&FRAME_LOCK)
}

/// Frames on the recycle list.
pub fn recycled_frames() -> u64 {
    RECYCLED.load(Ordering::Acquire)
}

/// Frames held back because a shootdown timed out.
pub fn quarantined_frames() -> u64 {
    QUARANTINED.load(Ordering::Acquire)
}

/// Hold the address-space lock while `f` runs. Test hook for the
/// lock-wait shootdown case.
#[cfg(feature = "qemu")]
pub fn with_lock_held(f: impl FnOnce()) {
    let _as = lock_address_space();
    f();
}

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
pub struct UserSpace {
    /// Physical address loaded into CR3. Zero until [`UserSpace::create`].
    cr3: u64,
    /// HHDM virtual address of the process PML4. Zero until create.
    pml4: u64,
    /// Kernel CR3 whose upper-half PML4 entries were cloned.
    kernel_cr3: u64,
    /// Top of the guarded user stack. Zero until [`UserSpace::map_stack`].
    stack_top: u64,
    /// Unmapped guard page immediately below the user stack.
    stack_guard: u64,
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
    pub fn create(kernel_cr3: u64) -> Result<Self, &'static str> {
        let _as = lock_address_space();
        if kernel_cr3 == 0 || kernel_cr3 & (PAGE - 1) != 0 {
            return Err("kernel cr3");
        }
        let hhdm = hhdm()?;
        let pml4 = alloc_frame(hhdm)?;
        if let Err(err) = clone_kernel_half_locked(kernel_cr3, pml4, hhdm) {
            reclaim_frame(pml4 - hhdm, hhdm);
            return Err(err);
        }
        Ok(Self {
            cr3: pml4 - hhdm,
            pml4,
            kernel_cr3,
            stack_top: 0,
            stack_guard: 0,
        })
    }

    /// Map one 4 KiB user page. `virt` must sit in the user half, be
    /// page-aligned, and not overlap the stack guard. `prot` is W^X.
    ///
    /// The mapped frame becomes owned by this space. `Drop` and
    /// [`UserSpace::unmap_page`] reclaim it.
    pub fn map_page(&mut self, virt: u64, phys: u64, prot: UserProt) -> Result<(), &'static str> {
        let _as = lock_address_space();
        self.map_page_locked(virt, phys, prot)
    }

    /// Unmap one user page. Shootdown is the scheduler IPI hook.
    ///
    /// Drops [`AS_LOCK`] before the shootdown wait. A timeout never
    /// reclaims the frame (P15R2-1 / DA-PER15-10).
    pub fn unmap_page(&mut self, virt: u64) -> Result<(), &'static str> {
        let (cr3, phys, hhdm) = {
            let _as = lock_address_space();
            if !self.is_live() {
                return Err("user space is not live");
            }
            if !user_page_ok(virt) || virt == 0 {
                return Err("user page");
            }
            let hhdm = hhdm()?;
            let leaf = walk_leaf(self.pml4, virt, hhdm)?.ok_or("user page is unmapped")?;
            let entry = read_entry(leaf, hhdm);
            if entry & PRESENT == 0 {
                return Err("user page is unmapped");
            }
            if entry & USER == 0 {
                return Err("user leaf missing USER");
            }
            write_entry(leaf, hhdm, 0);
            invlpg(virt);
            (self.cr3, entry & ADDR, hhdm)
        };
        shootdown_then_reclaim(cr3, virt, phys, hhdm)
    }

    /// Allocate a zeroed frame, copy `bytes` into it, and map it.
    pub fn map_new(&mut self, virt: u64, prot: UserProt, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() as u64 > PAGE {
            return Err("page contents too long");
        }
        let _as = lock_address_space();
        let hhdm = hhdm()?;
        let frame = alloc_frame(hhdm)?;
        if let Err(err) = self.map_page_locked(virt, frame - hhdm, prot) {
            reclaim_frame(frame - hhdm, hhdm);
            return Err(err);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), frame as *mut u8, bytes.len());
        }
        Ok(())
    }

    /// Kernel alias of the frame behind a mapped user page.
    pub fn frame_alias(&self, virt: u64) -> Option<u64> {
        let _as = lock_address_space();
        if !self.is_live() || !user_page_ok(virt) {
            return None;
        }
        let hhdm = hhdm().ok()?;
        let leaf = walk_leaf(self.pml4, virt, hhdm).ok()??;
        Some((read_entry(leaf, hhdm) & ADDR) + hhdm)
    }

    /// Map a guarded user stack. The guard page stays unmapped.
    ///
    /// A failed map rolls back only the pages this call installed
    /// (DA-PER15-8). Shootdown runs after [`AS_LOCK`] is dropped.
    pub fn map_stack(&mut self) -> Result<u64, &'static str> {
        let mut cleared = [(0u64, 0u64); STACK_PAGES];
        let mut cleared_len = 0usize;
        let bottom = USER_STACK_TOP - USER_STACK_BYTES;
        let fail = {
            let _as = lock_address_space();
            if !self.is_live() {
                return Err("user space is not live");
            }
            if self.stack_top != 0 {
                return Err("user stack already mapped");
            }
            let hhdm = hhdm()?;
            if walk_leaf(self.pml4, STACK_GUARD, hhdm)?.is_some() {
                return Err("stack guard is mapped");
            }
            let mut page = bottom;
            let mut err: Option<&'static str> = None;
            while page < USER_STACK_TOP {
                let frame = match alloc_frame(hhdm) {
                    Ok(frame) => frame,
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                };
                if let Err(e) = self.map_page_locked(page, frame - hhdm, UserProt::ReadWrite) {
                    reclaim_frame(frame - hhdm, hhdm);
                    err = Some(e);
                    break;
                }
                page += PAGE;
            }
            if let Some(e) = err {
                cleared_len = self.clear_stack_locked(bottom, page, hhdm, &mut cleared);
                Some((e, hhdm, self.cr3))
            } else {
                self.stack_top = USER_STACK_TOP;
                self.stack_guard = STACK_GUARD;
                None
            }
        };
        if let Some((err, hhdm, cr3)) = fail {
            if cleared_len > 0 {
                let req = crate::sched::Shootdown { cr3, virt: bottom, pages: cleared_len as u64 };
                let timed_out = crate::sched::ipi_shootdown(req).is_err();
                for &(_, phys) in &cleared[..cleared_len] {
                    reclaim_or_quarantine(phys, hhdm, timed_out);
                }
            }
            return Err(err);
        }
        Ok(USER_STACK_TOP)
    }

    /// True when this space has a live CR3.
    pub fn is_live(&self) -> bool {
        self.cr3 != 0
    }

    /// Physical CR3 for this space. Zero until [`UserSpace::create`].
    pub fn cr3(&self) -> u64 {
        self.cr3
    }

    fn map_page_locked(
        &mut self,
        virt: u64,
        phys: u64,
        prot: UserProt,
    ) -> Result<(), &'static str> {
        if !self.is_live() {
            return Err("user space is not live");
        }
        if !user_page_ok(virt) || virt == 0 || virt >= KERNEL_HALF_START {
            return Err("user page");
        }
        if virt == STACK_GUARD || (self.stack_guard != 0 && virt == self.stack_guard) {
            return Err("stack guard");
        }
        if phys == 0 || phys & (PAGE - 1) != 0 {
            return Err("user frame");
        }
        if !wx_ok(prot) {
            return Err("writable executable page");
        }
        let flags = prot.leaf_flags();
        if flags & WRITE != 0 && flags & NX == 0 {
            return Err("writable executable page");
        }
        if flags & USER == 0 || flags & GLOBAL != 0 || flags & PRESENT == 0 {
            return Err("user leaf flags");
        }
        let hhdm = hhdm()?;
        if walk_leaf(self.pml4, virt, hhdm)?.is_some() {
            return Err("user page already mapped");
        }
        zero_phys(phys, hhdm);
        let leaf = ensure_leaf(self.pml4, virt, hhdm)?;
        write_entry(leaf, hhdm, (phys & ADDR) | flags);
        invlpg(virt);
        Ok(())
    }

    /// Clear `[start, end)` stack leaves under [`AS_LOCK`]. Records
    /// `(virt, phys)` so the caller can shoot down after dropping the lock.
    fn clear_stack_locked(
        &mut self,
        start: u64,
        end: u64,
        hhdm: u64,
        out: &mut [(u64, u64); STACK_PAGES],
    ) -> usize {
        let mut page = start;
        let mut n = 0usize;
        while page < end && n < STACK_PAGES {
            if let Ok(Some(leaf)) = walk_leaf(self.pml4, page, hhdm) {
                let entry = read_entry(leaf, hhdm);
                if entry & PRESENT != 0 {
                    write_entry(leaf, hhdm, 0);
                    invlpg(page);
                    out[n] = (page, entry & ADDR);
                    n += 1;
                }
            }
            page = page.wrapping_add(PAGE);
        }
        n
    }

    fn teardown(&mut self) {
        if !self.is_live() {
            return;
        }
        let kernel_cr3 = self.kernel_cr3;
        let live = read_cr3() & ADDR;
        if live == self.cr3 && kernel_cr3 != 0 {
            let _ = load_cr3(kernel_cr3);
        }
        let Ok(hhdm) = hhdm() else {
            self.clear();
            return;
        };
        // Detach the user half, shoot down once, then free.
        let mut detached = false;
        {
            let _as = lock_address_space();
            for i in 0..PML4_USER_END {
                let e = read_table(self.pml4, i);
                if e & PRESENT != 0 {
                    write_table(self.pml4, i, e & !PRESENT);
                    detached = true;
                }
            }
        }
        let req = crate::sched::Shootdown { cr3: self.cr3, virt: 0, pages: crate::sched::SHOOT_ALL };
        let timed_out = detached && crate::sched::ipi_shootdown(req).is_err();
        for i in 0..PML4_USER_END {
            let e = read_table(self.pml4, i) & ADDR;
            if e != 0 {
                free_table(e, 3, hhdm, timed_out);
            }
        }
        reclaim_or_quarantine(self.cr3, hhdm, timed_out);
        self.clear();
    }

    /// Zero the handle without assigning `Self::empty()`.
    ///
    /// `*self = Self::empty()` drops the live `UserSpace` again and would
    /// recurse through [`Drop`].
    fn clear(&mut self) {
        self.cr3 = 0;
        self.pml4 = 0;
        self.kernel_cr3 = 0;
        self.stack_top = 0;
        self.stack_guard = 0;
    }
}

impl Drop for UserSpace {
    fn drop(&mut self) {
        self.teardown();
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
pub fn clone_kernel_half(kernel_cr3: u64, dst_pml4: u64) -> Result<(), &'static str> {
    let _as = lock_address_space();
    let hhdm = hhdm()?;
    clone_kernel_half_locked(kernel_cr3, dst_pml4, hhdm)
}

/// Load `space.cr3` into CR3. Helper for a later thread switch.
pub fn switch_cr3(space: &UserSpace) -> Result<(), &'static str> {
    if !space.is_live() || space.cr3 & (PAGE - 1) != 0 {
        return Err("user cr3");
    }
    load_cr3(space.cr3)
}

/// Restore the recorded kernel CR3.
pub fn switch_kernel_cr3(kernel_cr3: u64) -> Result<(), &'static str> {
    if kernel_cr3 == 0 || kernel_cr3 & (PAGE - 1) != 0 {
        return Err("kernel cr3");
    }
    load_cr3(kernel_cr3)
}

fn clone_kernel_half_locked(kernel_cr3: u64, dst_pml4: u64, hhdm: u64) -> Result<(), &'static str> {
    if kernel_cr3 == 0 || kernel_cr3 & (PAGE - 1) != 0 {
        return Err("kernel cr3");
    }
    if dst_pml4 == 0 || dst_pml4 & (PAGE - 1) != 0 {
        return Err("destination pml4");
    }
    let src = kernel_cr3.wrapping_add(hhdm);
    if src == dst_pml4 {
        return Err("destination pml4");
    }
    let mut index = PML4_KERNEL_START;
    while index < PML4_KERNEL_END {
        let value = read_table(src, index);
        write_table(dst_pml4, index, value);
        index += 1;
    }
    let mut user = 0;
    while user < PML4_USER_END {
        if read_table(dst_pml4, user) != 0 {
            return Err("user half is not clear");
        }
        user += 1;
    }
    Ok(())
}

fn hhdm() -> Result<u64, &'static str> {
    limine_req::hhdm_offset().ok_or("no higher-half map")
}

fn alloc_frame(hhdm: u64) -> Result<u64, &'static str> {
    let recycled = {
        let _frames = lock_frames();
        pop_recycled(hhdm)
    };
    if recycled != 0 {
        let virt = recycled.wrapping_add(hhdm);
        zero_virt(virt);
        return Ok(virt);
    }
    let ptr = heap::alloc().ok_or("out of frames")?;
    Ok(ptr as u64)
}

fn reclaim_frame(phys: u64, hhdm: u64) {
    if phys == 0 || phys & (PAGE - 1) != 0 {
        return;
    }
    zero_phys(phys, hhdm);
    let _frames = lock_frames();
    push_recycled(phys, hhdm);
}

fn pop_recycled(hhdm: u64) -> u64 {
    let head = RECYCLE_HEAD.load(Ordering::Relaxed);
    if head == 0 {
        return 0;
    }
    let next = unsafe { core::ptr::read_volatile(head.wrapping_add(hhdm) as *const u64) };
    RECYCLE_HEAD.store(next, Ordering::Relaxed);
    RECYCLED.fetch_sub(1, Ordering::AcqRel);
    head
}

fn push_recycled(phys: u64, hhdm: u64) {
    let head = RECYCLE_HEAD.load(Ordering::Relaxed);
    unsafe {
        core::ptr::write_volatile(phys.wrapping_add(hhdm) as *mut u64, head);
    }
    RECYCLE_HEAD.store(phys, Ordering::Relaxed);
    RECYCLED.fetch_add(1, Ordering::AcqRel);
}

fn shootdown_page(cr3: u64, virt: u64) -> Result<(), &'static str> {
    crate::sched::ipi_shootdown(crate::sched::Shootdown {
        cr3,
        virt,
        pages: 1,
    })
}

/// Never recycle a frame whose shootdown timed out (P15R2-1 / DA-PER15-10).
/// The frame stays allocated for the rest of the boot.
fn quarantine_frame(_phys: u64) {
    QUARANTINED.fetch_add(1, Ordering::AcqRel);
}

fn shootdown_then_reclaim(
    cr3: u64,
    virt: u64,
    phys: u64,
    hhdm: u64,
) -> Result<(), &'static str> {
    match shootdown_page(cr3, virt) {
        Ok(()) => {
            reclaim_frame(phys, hhdm);
            Ok(())
        }
        Err(err) => {
            quarantine_frame(phys);
            Err(err)
        }
    }
}

fn reclaim_or_quarantine(phys: u64, hhdm: u64, timed_out: bool) {
    if timed_out {
        quarantine_frame(phys);
    } else {
        reclaim_frame(phys, hhdm);
    }
}

fn free_table(phys: u64, level: u32, hhdm: u64, timed_out: bool) {
    for i in 0..512 {
        let e = read_table(phys + hhdm, i);
        if e & PRESENT == 0 {
            continue;
        }
        if level > 1 {
            free_table(e & ADDR, level - 1, hhdm, timed_out);
        } else {
            reclaim_or_quarantine(e & ADDR, hhdm, timed_out);
        }
    }
    reclaim_or_quarantine(phys, hhdm, timed_out);
}

fn ensure_leaf(pml4: u64, virt: u64, hhdm: u64) -> Result<u64, &'static str> {
    let mut table = pml4;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let current = read_table(table, index);
        let next = if current & PRESENT == 0 {
            let frame = alloc_frame(hhdm)?;
            write_table(table, index, (frame - hhdm) | TABLE);
            frame
        } else {
            if current & PS != 0 {
                return Err("huge user page");
            }
            if current & USER == 0 {
                return Err("user walk missing USER");
            }
            (current & ADDR).wrapping_add(hhdm)
        };
        table = next;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    Ok(table.wrapping_add((index as u64) * 8))
}

fn walk_leaf(pml4: u64, virt: u64, hhdm: u64) -> Result<Option<u64>, &'static str> {
    let mut table = pml4;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let current = read_table(table, index);
        if current & PRESENT == 0 {
            return Ok(None);
        }
        if current & PS != 0 {
            return Err("huge user page");
        }
        table = (current & ADDR).wrapping_add(hhdm);
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    let leaf = table.wrapping_add((index as u64) * 8);
    let entry = read_entry(leaf, hhdm);
    if entry & PRESENT == 0 {
        Ok(None)
    } else {
        Ok(Some(leaf))
    }
}

fn read_table(table: u64, index: usize) -> u64 {
    unsafe { core::ptr::read_volatile((table as *const u64).wrapping_add(index)) }
}

fn write_table(table: u64, index: usize, value: u64) {
    unsafe { core::ptr::write_volatile((table as *mut u64).wrapping_add(index), value) }
}

fn read_entry(entry: u64, _hhdm: u64) -> u64 {
    unsafe { core::ptr::read_volatile(entry as *const u64) }
}

fn write_entry(entry: u64, _hhdm: u64, value: u64) {
    unsafe { core::ptr::write_volatile(entry as *mut u64, value) }
}

fn zero_phys(phys: u64, hhdm: u64) {
    zero_virt(phys.wrapping_add(hhdm));
}

fn zero_virt(virt: u64) {
    unsafe {
        core::ptr::write_bytes(virt as *mut u8, 0, PAGE as usize);
    }
}

fn invlpg(virt: u64) {
    unsafe {
        core::arch::asm!(
            "invlpg [{virt}]",
            virt = in(reg) virt,
            options(nostack, preserves_flags),
        );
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
    value
}

fn load_cr3(cr3: u64) -> Result<(), &'static str> {
    unsafe {
        core::arch::asm!(
            "mov cr3, {cr3}",
            cr3 = in(reg) cr3,
            options(nostack, preserves_flags),
        );
    }
    if read_cr3() & ADDR != cr3 {
        return Err("cr3 load");
    }
    Ok(())
}

/// Keep the user-space entry points in the release image. The ring-3
/// harness calls create, map, and switch.
#[used]
static KEEP_CREATE: fn(u64) -> Result<UserSpace, &'static str> = UserSpace::create;
#[used]
static KEEP_SWITCH: fn(&UserSpace) -> Result<(), &'static str> = switch_cr3;
#[used]
static KEEP_CLONE: fn(u64, u64) -> Result<(), &'static str> = clone_kernel_half;
