// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bitmap frame heap over usable RAM, reached through the higher-half map.
//!
//! A set bit is a free frame. Page-table frames and the guard page stay clear.

use crate::limine_req::MemRegion;
use crate::uart::{com1_hex_u32, com1_hex_u64, com1_log};

const PAGE: u64 = 4096;
const MAX_PHYS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PFN: usize = (MAX_PHYS / PAGE) as usize;
const WORDS: usize = MAX_PFN / 64;
const USABLE: u64 = 0;

static mut BITMAP: [u64; WORDS] = [0; WORDS];
static mut HHDM: u64 = 0;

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
            let mut phys = region.base & !(PAGE - 1);
            let end = region.base.wrapping_add(region.length) & !(PAGE - 1);
            while phys + PAGE <= end && phys < MAX_PHYS {
                if phys != guard
                    && !taken
                        .iter()
                        .any(|&(start, stop)| phys >= start && phys < stop)
                {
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
    unsafe { core::ptr::write_volatile(first, 0xc0ff_ee11) };
    let read_first = unsafe { core::ptr::read_volatile(first) };
    free(first);
    let second = alloc().ok_or("heap alloc after free failed")?;
    unsafe { core::ptr::write_volatile(second, 0x11ee_f00c) };
    let read_second = unsafe { core::ptr::read_volatile(second) };

    com1_log("perelandra: heap ");
    com1_hex_u64(first as u64);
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

fn alloc() -> Option<*mut u32> {
    let pfn = unsafe { take_free()? };
    let phys = (pfn as u64) << 12;
    let virt = phys.wrapping_add(unsafe { HHDM });
    Some(virt as *mut u32)
}

fn free(ptr: *mut u32) {
    let hhdm = unsafe { HHDM };
    let phys = (ptr as u64).wrapping_sub(hhdm);
    unsafe { mark_free(phys >> 12) };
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

unsafe fn mark_free(pfn: u64) {
    let pfn = pfn as usize;
    if pfn >= MAX_PFN {
        return;
    }
    let bitmap = unsafe { &mut *&raw mut BITMAP };
    bitmap[pfn / 64] |= 1u64 << (pfn % 64);
}
