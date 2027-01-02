// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kernel 4-level page tables.
//!
//! 4 KiB pages only. Kernel text is executable and not writable. Data is
//! writable and not executable. `map_page` refuses a leaf that is both.
//! Each kernel and IST stack is its own frame, with the page below left
//! unmapped. CR0.WP and CR4.PGE are set and read back. One page at the
//! start of usable RAM stays unmapped as well. This is the kernel address
//! space; there is no per-process table yet.

use crate::heap;
use crate::limine_req::{self, MemRegion};
use crate::uart::{com1_hex_u64, com1_log};

const PAGE: u64 = 4096;
const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
/// PTE global bit. Honoured only while CR4.PGE is set. User pages must
/// leave this clear; a global mapping stays in the TLB across CR3 loads
/// and has to be dropped with INVLPG.
const GLOBAL: u64 = 1 << 8;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
const CR0_WP: u64 = 1 << 16;
const CR4_PGE: u64 = 1 << 7;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const CPUID7_SMEP: u32 = 1 << 7;
const CPUID7_SMAP: u32 = 1 << 20;

const USABLE: u64 = 0;
const ACPI_RECLAIMABLE: u64 = 2;
const ACPI_NVS: u64 = 3;
const BOOTLOADER_RECLAIMABLE: u64 = 5;
const EXECUTABLE_AND_MODULES: u64 = 6;
const FRAMEBUFFER: u64 = 7;
const RESERVED_MAPPED: u64 = 8;

const TABLE: u64 = PRESENT | WRITE | ACCESSED;
const RW: u64 = PRESENT | WRITE | ACCESSED | DIRTY | NX | GLOBAL;
const RX: u64 = PRESENT | ACCESSED | GLOBAL;
const RO: u64 = PRESENT | ACCESSED | NX | GLOBAL;

const MAX_REGIONS: usize = 64;

unsafe extern "C" {
    static kernel_req_start: [u8; 0];
    static kernel_req_end: [u8; 0];
    static kernel_text_start: [u8; 0];
    static kernel_text_end: [u8; 0];
    static kernel_rodata_start: [u8; 0];
    static kernel_rodata_end: [u8; 0];
    static kernel_data_start: [u8; 0];
    static kernel_data_end: [u8; 0];
    static kernel_bss_start: [u8; 0];
    static kernel_bss_end: [u8; 0];
    static kernel_guard_kernel: [u8; 0];
    static kernel_stack_kernel: [u8; 0];
    static kernel_guard_df: [u8; 0];
    static kernel_stack_df: [u8; 0];
    static kernel_guard_nmi: [u8; 0];
    static kernel_stack_nmi: [u8; 0];
    static kernel_guard_mc: [u8; 0];
    static kernel_stack_mc: [u8; 0];
    static kernel_stacks_end: [u8; 0];
}

struct Taken {
    spans: [(u64, u64); 8],
    len: usize,
}

pub fn init() -> Result<(), &'static str> {
    let hhdm = limine_req::hhdm_offset().ok_or("no higher-half map")?;
    let mut regions = [MemRegion {
        base: 0,
        length: 0,
        kind: 0,
    }; MAX_REGIONS];
    let count = limine_req::copy_memmap(&mut regions)?;
    enable_nx()?;

    let kernel_phys = phys_of(sym(&raw const kernel_req_start), hhdm)?;
    let kernel_end = phys_of(sym(&raw const kernel_stacks_end).wrapping_sub(1), hhdm)? + 1;
    let guard = first_usable_page(&regions[..count]).ok_or("no usable ram")?;

    let mut taken = Taken {
        spans: [(0, 0); 8],
        len: 0,
    };
    let pml4 = take_frame(&regions[..count], guard, &mut taken)?;
    zero(pml4, hhdm);

    map_ram(
        &regions[..count],
        hhdm,
        pml4,
        guard,
        kernel_phys,
        kernel_end,
        &mut taken,
    )?;
    map_kernel(hhdm, pml4, guard, &mut taken, &regions[..count])?;
    enable_wp();

    // SAFETY: PML4 is the tables just built. Interrupts are still masked.
    // The kernel stack, GDT, and IDT stay mapped. Load CR3 before PGE is
    // set. Clearing PGE first drops global TLB entries Limine may have
    // left behind; a CR3 load does not drop those while PGE stays 1.
    unsafe {
        core::arch::asm!(
            "mov cr3, {pml4}",
            pml4 = in(reg) pml4,
            options(nostack, preserves_flags),
        );
    }
    clear_pge();
    enable_pge()?;
    enable_smep_smap();

    report(pml4, hhdm, guard)?;
    report_smep_smap();
    reject_write_exec()?;
    check_stacks(hhdm)?;
    heap::init(hhdm, &regions[..count], guard, &taken.spans[..taken.len])?;
    heap::round_trip()
}

fn report(pml4: u64, hhdm: u64, guard: u64) -> Result<(), &'static str> {
    let cr0 = read_cr0();
    let cr3 = read_cr3() & ADDR;
    let cr4 = read_cr4();
    let efer = read_efer();
    let pg = (cr0 >> 31) & 1;
    let wp = (cr0 >> 16) & 1;
    let pae = (cr4 >> 5) & 1;
    let pge = (cr4 >> 7) & 1;
    let nx = (efer >> 11) & 1;
    let wx = write_xor_exec(hhdm);
    com1_log("perelandra: paging pg ");
    com1_log(if pg == 1 { "1" } else { "0" });
    com1_log(" pae ");
    com1_log(if pae == 1 { "1" } else { "0" });
    com1_log(" nx ");
    com1_log(if nx == 1 { "1" } else { "0" });
    com1_log(" wp ");
    com1_log(if wp == 1 { "1" } else { "0" });
    com1_log(" pge ");
    com1_log(if pge == 1 { "1" } else { "0" });
    com1_log(if wx { " wx ok cr3 " } else { " wx bad cr3 " });
    com1_hex_u64(cr3);
    com1_log(" guard ");
    com1_hex_u64(guard.wrapping_add(hhdm));
    com1_log("\n");
    if pg != 1 || pae != 1 || nx != 1 || wp != 1 || pge != 1 || !wx || cr3 != pml4 {
        return Err("paging mismatch");
    }
    Ok(())
}

fn write_xor_exec(hhdm: u64) -> bool {
    let text = leaf_flags(sym(&raw const kernel_text_start), hhdm);
    let data = leaf_flags(sym(&raw const kernel_bss_start), hhdm);
    let Some(text) = text else { return false };
    let Some(data) = data else { return false };
    text & PRESENT != 0
        && text & WRITE == 0
        && text & NX == 0
        && data & PRESENT != 0
        && data & WRITE != 0
        && data & NX != 0
}

fn map_ram(
    regions: &[MemRegion],
    hhdm: u64,
    pml4: u64,
    guard: u64,
    kernel_phys: u64,
    kernel_end: u64,
    taken: &mut Taken,
) -> Result<(), &'static str> {
    for region in regions {
        if !mapped_kind(region.kind) {
            continue;
        }
        let Some(mut phys) = limine_req::page_round_up(region.base) else {
            continue;
        };
        let end = (region.base.wrapping_add(region.length) + PAGE - 1) & !(PAGE - 1);
        while phys < end {
            let skip = phys == guard || (phys >= kernel_phys && phys < kernel_end);
            if !skip {
                map_page(
                    pml4,
                    phys.wrapping_add(hhdm),
                    phys,
                    RW,
                    hhdm,
                    regions,
                    guard,
                    taken,
                )?;
            }
            phys = phys.wrapping_add(PAGE);
            if phys < PAGE {
                break;
            }
        }
    }
    Ok(())
}

fn map_kernel(
    hhdm: u64,
    pml4: u64,
    guard: u64,
    taken: &mut Taken,
    regions: &[MemRegion],
) -> Result<(), &'static str> {
    map_sym(
        &raw const kernel_req_start,
        &raw const kernel_req_end,
        RO,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_text_start,
        &raw const kernel_text_end,
        RX,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_rodata_start,
        &raw const kernel_rodata_end,
        RO,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_data_start,
        &raw const kernel_data_end,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_bss_start,
        &raw const kernel_bss_end,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_stack_kernel,
        &raw const kernel_guard_df,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_stack_df,
        &raw const kernel_guard_nmi,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_stack_nmi,
        &raw const kernel_guard_mc,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )?;
    map_sym(
        &raw const kernel_stack_mc,
        &raw const kernel_stacks_end,
        RW,
        hhdm,
        pml4,
        guard,
        taken,
        regions,
    )
}

fn map_sym(
    start: *const [u8; 0],
    end: *const [u8; 0],
    flags: u64,
    hhdm: u64,
    pml4: u64,
    guard: u64,
    taken: &mut Taken,
    regions: &[MemRegion],
) -> Result<(), &'static str> {
    let mut virt = sym(start) & !(PAGE - 1);
    let end = (sym(end) + PAGE - 1) & !(PAGE - 1);
    while virt < end {
        let phys = phys_of(virt, hhdm)?;
        map_page(pml4, virt, phys, flags, hhdm, regions, guard, taken)?;
        virt = virt.wrapping_add(PAGE);
    }
    Ok(())
}

fn map_page(
    pml4: u64,
    virt: u64,
    phys: u64,
    flags: u64,
    hhdm: u64,
    regions: &[MemRegion],
    guard: u64,
    taken: &mut Taken,
) -> Result<(), &'static str> {
    if flags & WRITE != 0 && flags & NX == 0 {
        return Err("writable executable page");
    }
    let mut table = pml4;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let slot = entry(table, index, hhdm);
        let current = unsafe { core::ptr::read_volatile(slot) };
        let next = if current & PRESENT == 0 {
            let frame = take_frame(regions, guard, taken)?;
            zero(frame, hhdm);
            unsafe { core::ptr::write_volatile(slot, frame | TABLE) };
            frame
        } else {
            current & ADDR
        };
        table = next;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    unsafe { core::ptr::write_volatile(entry(table, index, hhdm), (phys & ADDR) | flags) };
    Ok(())
}

fn entry(table: u64, index: usize, hhdm: u64) -> *mut u64 {
    (table.wrapping_add(hhdm) as *mut u64).wrapping_add(index)
}

fn take_frame(regions: &[MemRegion], guard: u64, taken: &mut Taken) -> Result<u64, &'static str> {
    for region in regions {
        if region.kind != USABLE {
            continue;
        }
        let Some(mut phys) = limine_req::page_round_up(region.base) else {
            continue;
        };
        let end = region.base.wrapping_add(region.length) & !(PAGE - 1);
        while phys + PAGE <= end {
            if phys != guard && !covers(taken, phys) {
                note(taken, phys)?;
                return Ok(phys);
            }
            phys = phys.wrapping_add(PAGE);
        }
    }
    Err("out of frames for page tables")
}

fn covers(taken: &Taken, phys: u64) -> bool {
    taken.spans[..taken.len]
        .iter()
        .any(|&(start, end)| phys >= start && phys < end)
}

fn note(taken: &mut Taken, phys: u64) -> Result<(), &'static str> {
    if let Some(last) = taken.spans[..taken.len].last_mut()
        && last.1 == phys
    {
        last.1 = phys + PAGE;
        return Ok(());
    }
    if taken.len == taken.spans.len() {
        return Err("too many table spans");
    }
    taken.spans[taken.len] = (phys, phys + PAGE);
    taken.len += 1;
    Ok(())
}

fn first_usable_page(regions: &[MemRegion]) -> Option<u64> {
    regions.iter().find_map(|region| {
        if region.kind != USABLE {
            return None;
        }
        let start = limine_req::page_round_up(region.base)?;
        let end = region.base.wrapping_add(region.length) & !(PAGE - 1);
        (end.saturating_sub(start) >= PAGE * 2).then_some(start)
    })
}

fn mapped_kind(kind: u64) -> bool {
    matches!(
        kind,
        USABLE
            | ACPI_RECLAIMABLE
            | ACPI_NVS
            | BOOTLOADER_RECLAIMABLE
            | EXECUTABLE_AND_MODULES
            | FRAMEBUFFER
            | RESERVED_MAPPED
    )
}

fn zero(phys: u64, hhdm: u64) {
    unsafe {
        core::ptr::write_bytes(phys.wrapping_add(hhdm) as *mut u8, 0, PAGE as usize);
    }
}

fn phys_of(virt: u64, hhdm: u64) -> Result<u64, &'static str> {
    let flags = leaf_flags(virt, hhdm).ok_or("unmapped kernel page")?;
    let page = flags & ADDR;
    Ok(page + (virt & (PAGE - 1)))
}

fn leaf_flags(virt: u64, hhdm: u64) -> Option<u64> {
    let mut table = read_cr3() & ADDR;
    for shift in [39u8, 30, 21, 12] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let entry = unsafe { core::ptr::read_volatile(entry(table, index, hhdm)) };
        if entry & PRESENT == 0 {
            return None;
        }
        if shift > 12 && entry & (1 << 7) != 0 {
            let mask = (1u64 << shift) - 1;
            return Some((entry & !mask & ADDR) | (virt & mask) | (entry & !ADDR));
        }
        if shift == 12 {
            return Some(entry);
        }
        table = entry & ADDR;
    }
    None
}

fn sym(ptr: *const [u8; 0]) -> u64 {
    ptr as u64
}

fn reject_write_exec() -> Result<(), &'static str> {
    // The leaf check returns before it walks, so the dummy addresses are unused.
    match map_page(
        0,
        0,
        0,
        PRESENT | WRITE,
        0,
        &[],
        0,
        &mut Taken {
            spans: [(0, 0); 8],
            len: 0,
        },
    ) {
        Err("writable executable page") => {
            com1_log("perelandra: w+x rejected\n");
            Ok(())
        }
        Ok(()) => Err("w+x was mapped"),
        Err(err) => Err(err),
    }
}

fn check_stacks(hhdm: u64) -> Result<(), &'static str> {
    check_stack(
        &raw const kernel_guard_kernel,
        &raw const kernel_stack_kernel,
        16,
        hhdm,
    )?;
    check_stack(
        &raw const kernel_guard_df,
        &raw const kernel_stack_df,
        1,
        hhdm,
    )?;
    check_stack(
        &raw const kernel_guard_nmi,
        &raw const kernel_stack_nmi,
        1,
        hhdm,
    )?;
    check_stack(
        &raw const kernel_guard_mc,
        &raw const kernel_stack_mc,
        1,
        hhdm,
    )?;
    com1_log("perelandra: stack guards kernel ");
    com1_hex_u64(sym(&raw const kernel_guard_kernel));
    com1_log(" df ");
    com1_hex_u64(sym(&raw const kernel_guard_df));
    com1_log(" nmi ");
    com1_hex_u64(sym(&raw const kernel_guard_nmi));
    com1_log(" mc ");
    com1_hex_u64(sym(&raw const kernel_guard_mc));
    com1_log("\n");
    Ok(())
}

fn check_stack(
    guard: *const [u8; 0],
    stack: *const [u8; 0],
    pages: u64,
    hhdm: u64,
) -> Result<(), &'static str> {
    let guard = sym(guard);
    let stack = sym(stack);
    if pages == 0 || stack != guard.wrapping_add(PAGE) || stack & (PAGE - 1) != 0 {
        return Err("stack is not above its guard");
    }
    if leaf_flags(guard, hhdm).is_some() {
        return Err("stack guard is mapped");
    }
    let mut page = stack;
    let end = stack.wrapping_add(pages * PAGE);
    while page < end {
        let leaf = leaf_flags(page, hhdm).ok_or("stack is unmapped")?;
        if leaf & PRESENT == 0 || leaf & WRITE == 0 || leaf & NX == 0 || leaf & GLOBAL == 0 {
            return Err("stack flags");
        }
        page = page.wrapping_add(PAGE);
    }
    Ok(())
}

fn enable_wp() {
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr0",
            "or {tmp}, {bit}",
            "mov cr0, {tmp}",
            bit = in(reg) CR0_WP,
            tmp = out(reg) _,
            options(nomem, nostack),
        );
    }
}

fn clear_pge() {
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr4",
            "and {tmp}, {mask}",
            "mov cr4, {tmp}",
            mask = in(reg) !CR4_PGE,
            tmp = out(reg) _,
            options(nomem, nostack),
        );
    }
}

fn report_smep_smap() {
    let cr4 = read_cr4();
    com1_log("perelandra: smep ");
    com1_log(if cr4 & CR4_SMEP != 0 { "1" } else { "0" });
    com1_log(" smap ");
    com1_log(if cr4 & CR4_SMAP != 0 { "1" } else { "0" });
    com1_log("\n");
}

fn enable_smep_smap() {
    let max = cpuid(0).0;
    if max < 7 {
        return;
    }
    let ebx = cpuid7_ebx();
    unsafe {
        if ebx & CPUID7_SMEP != 0 {
            core::arch::asm!(
                "mov {tmp}, cr4",
                "or {tmp}, {bit}",
                "mov cr4, {tmp}",
                bit = in(reg) CR4_SMEP,
                tmp = out(reg) _,
                options(nomem, nostack),
            );
        }
        if ebx & CPUID7_SMAP != 0 {
            core::arch::asm!(
                "mov {tmp}, cr4",
                "or {tmp}, {bit}",
                "mov cr4, {tmp}",
                bit = in(reg) CR4_SMAP,
                tmp = out(reg) _,
                options(nomem, nostack),
            );
        }
    }
}

fn cpuid7_ebx() -> u32 {
    let result = core::arch::x86_64::__cpuid_count(7, 0);
    result.ebx
}

fn enable_pge() -> Result<(), &'static str> {
    if !pge_supported() {
        return Err("pge is not available");
    }
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr4",
            "or {tmp}, {bit}",
            "mov cr4, {tmp}",
            bit = in(reg) CR4_PGE,
            tmp = out(reg) _,
            options(nomem, nostack),
        );
    }
    Ok(())
}

fn pge_supported() -> bool {
    let (_, edx) = cpuid(1);
    edx & (1 << 13) != 0
}

fn enable_nx() -> Result<(), &'static str> {
    if !nx_supported() {
        return Err("nx is not available");
    }
    let mut low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xc000_0080u32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
        low |= 1 << 11;
        core::arch::asm!(
            "wrmsr",
            in("ecx") 0xc000_0080u32,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack),
        );
    }
    Ok(())
}

fn nx_supported() -> bool {
    let (max, _) = cpuid(0x8000_0000);
    if max < 0x8000_0001 {
        return false;
    }
    let (_, edx) = cpuid(0x8000_0001);
    edx & (1 << 20) != 0
}

fn cpuid(leaf: u32) -> (u32, u32) {
    let eax: u32;
    let edx: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {eax:e}, eax",
            "mov {edx:e}, edx",
            "pop rbx",
            inout("eax") leaf => _,
            eax = lateout(reg) eax,
            edx = lateout(reg) edx,
            lateout("ecx") _,
            lateout("edx") _,
            options(nomem, preserves_flags),
        );
    }
    (eax, edx)
}

fn read_cr0() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr0", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_cr4() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr4", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_efer() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xc000_0080u32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | low as u64
}
