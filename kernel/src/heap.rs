// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bitmap frame heap over usable RAM, reached through the higher-half map.
//!
//! A set bit in [`BITMAP`] is a free frame. [`OWNED`] records frames this
//! heap is allowed to free. `alloc` zeroes a frame before returning it.
//! Region starts are rounded up so a partial first page is not claimed.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::limine_req::{self, MemRegion};
use crate::uart::{com1_hex_u32, com1_hex_u64, com1_log};

const PAGE: u64 = 4096;
const MAX_PHYS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PFN: usize = (MAX_PHYS / PAGE) as usize;
const WORDS: usize = MAX_PFN / 64;
const USABLE: u64 = 0;

static mut BITMAP: [u64; WORDS] = [0; WORDS];
static mut OWNED: [u64; WORDS] = [0; WORDS];
static mut HHDM: u64 = 0;
static LOCK: AtomicBool = AtomicBool::new(false);

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

pub fn init(
    hhdm: u64,
    regions: &[MemRegion],
    guard: u64,
    taken: &[(u64, u64)],
) -> Result<(), &'static str> {
    // SAFETY: BSP-only, after the kernel page tables are live. The bitmap is
    // not shared with another CPU.
    unsafe {
        HHDM = hhdm;
        for region in regions {
            if region.kind != USABLE {
                continue;
            }
            let Some(mut phys) = limine_req::page_round_up(region.base) else {
                continue;
            };
            let end = region.base.wrapping_add(region.length) & !(PAGE - 1);
            while phys + PAGE <= end && phys < MAX_PHYS {
                if phys != guard
                    && !taken
                        .iter()
                        .any(|&(start, stop)| phys >= start && phys < stop)
                {
                    mark_owned(phys >> 12);
                    mark_free(phys >> 12);
                }
                phys = phys.wrapping_add(PAGE);
            }
        }
    }
    Ok(())
}

pub fn round_trip() -> Result<(), &'static str> {
    let first = alloc().ok_or("heap alloc failed")?;
    let zero = unsafe { core::ptr::read_volatile(first) };
    if zero != 0 {
        return Err("alloc was not zero");
    }
    let misaligned = (first as u64).wrapping_add(8) as *mut u32;
    if free(misaligned).is_ok() {
        return Err("free accepted a misaligned pointer");
    }
    unsafe { core::ptr::write_volatile(first, 0xc0ff_ee11) };
    let read_first = unsafe { core::ptr::read_volatile(first) };
    free(first)?;
    if free(first).is_ok() {
        return Err("double free");
    }
    let second = alloc().ok_or("heap alloc after free failed")?;
    unsafe { core::ptr::write_volatile(second, 0x11ee_f00c) };
    let read_second = unsafe { core::ptr::read_volatile(second) };

    com1_log("perelandra: heap ");
    com1_hex_u64(first as u64);
    com1_log(" zero ");
    com1_hex_u32(zero);
    com1_log(" write 0xc0ffee11 read ");
    com1_hex_u32(read_first);
    com1_log(" free ");
    com1_hex_u64(second as u64);
    com1_log(" write 0x11eef00c read ");
    com1_hex_u32(read_second);
    com1_log(
        if second == first && read_first == 0xc0ff_ee11 && read_second == 0x11ee_f00c {
            " ok\n"
        } else {
            " mismatch\n"
        },
    );

    if second != first || read_first != 0xc0ff_ee11 || read_second != 0x11ee_f00c {
        return Err("heap round trip failed");
    }
    Ok(())
}

/// Allocate one zeroed frame. The pointer is the HHDM address of usable RAM.
pub(crate) fn alloc() -> Option<*mut u32> {
    let _guard = lock();
    let pfn = unsafe { take_free()? };
    let phys = (pfn as u64) << 12;
    let virt = phys.wrapping_add(unsafe { HHDM });
    unsafe { core::ptr::write_bytes(virt as *mut u8, 0, PAGE as usize) };
    Some(virt as *mut u32)
}

fn free(ptr: *mut u32) -> Result<(), &'static str> {
    let addr = ptr as u64;
    if addr == 0 || addr & (PAGE - 1) != 0 {
        return Err("free pointer");
    }
    let hhdm = unsafe { HHDM };
    if addr < hhdm {
        return Err("free pointer");
    }
    let phys = addr.wrapping_sub(hhdm);
    let pfn = phys >> 12;
    if pfn >= MAX_PFN as u64 || phys & (PAGE - 1) != 0 {
        return Err("free pointer");
    }
    let pfn = pfn as usize;
    let _guard = lock();
    unsafe {
        if !is_owned(pfn) || is_free(pfn) {
            return Err("free pointer");
        }
        mark_free(pfn as u64);
    }
    Ok(())
}

unsafe fn take_free() -> Option<usize> {
    let bitmap = unsafe { &mut *&raw mut BITMAP };
    for (word_index, word) in bitmap.iter_mut().enumerate() {
        if *word == 0 {
            continue;
        }
        let bit = word.trailing_zeros() as usize;
        *word &= !(1u64 << bit);
        return Some(word_index * 64 + bit);
    }
    None
}

unsafe fn is_free(pfn: usize) -> bool {
    let bitmap = unsafe { &*(&raw const BITMAP) };
    bitmap[pfn / 64] & (1u64 << (pfn % 64)) != 0
}

unsafe fn is_owned(pfn: usize) -> bool {
    let owned = unsafe { &*(&raw const OWNED) };
    owned[pfn / 64] & (1u64 << (pfn % 64)) != 0
}

unsafe fn mark_free(pfn: u64) {
    let pfn = pfn as usize;
    if pfn >= MAX_PFN {
        return;
    }
    let bitmap = unsafe { &mut *&raw mut BITMAP };
    bitmap[pfn / 64] |= 1u64 << (pfn % 64);
}

unsafe fn mark_owned(pfn: u64) {
    let pfn = pfn as usize;
    if pfn >= MAX_PFN {
        return;
    }
    let owned = unsafe { &mut *&raw mut OWNED };
    owned[pfn / 64] |= 1u64 << (pfn % 64);
}
