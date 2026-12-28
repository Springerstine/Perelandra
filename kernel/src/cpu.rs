// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-CPU state contract for P9-1.
//!
//! Wave 0 freezes the types and API. Wave 1 fills the tables. This file does
//! not load CR3, GDT, TSS, IDT, XCR0, or the LAPIC timer.
//!
//! Each CPU owns: the kernel CR3, a GDT, a TSS with IST stacks, an IDT, a
//! kernel stack, GS-base data, XCR0 bits 0–2, and a LAPIC timer. The BSP
//! tables that already boot stay in `gdt`, `idt`, and `paging` until P9-1
//! moves them onto this record.
//!
//! DA-PER9-1: an application processor must not report on COM1, and must not
//! take an interrupt, until it has loaded the kernel CR3 and its own GDT,
//! TSS, IDT, and stacks. The current Limine MP path prints and halts on the
//! bootloader tables. That path is unchanged in this contract commit.
//!
//! DA-PER9-2: every COM1 record, from every CPU, is written under the COM1
//! lock in `uart`. A line lock around the CPU report alone is not enough
//! once APs emit more than that one line.

#![allow(dead_code)]

/// Matches the Limine MP copy buffer in `mp`. Cut line: SMP beyond 2 CPUs.
pub const MAX_CPUS: usize = 8;

/// Kernel stack bytes. Same size as the BSP stack `_start` switches onto.
pub const KERNEL_STACK_BYTES: u64 = 16 * 1024;

/// IST stack bytes. Same size as the BSP double-fault, NMI, and #MC stacks.
pub const IST_STACK_BYTES: u64 = 4096;

/// Guard page under each kernel and IST stack.
pub const STACK_GUARD_BYTES: u64 = 4096;

/// x87 | SSE | AVX. Bit 2 requires bits 0 and 1. Same value the BSP writes.
pub const XCR0_AVX: u64 = 0b111;

/// Local APIC MMIO base. Never mapped in ring 3 (architect R-11).
pub const LAPIC_MMIO_BASE: u64 = 0xfee0_0000;

/// LAPIC register offsets used by the P9-1 timer contract.
pub const LAPIC_ID: u32 = 0x020;
pub const LAPIC_EOI: u32 = 0x0b0;
pub const LAPIC_SVR: u32 = 0x0f0;
pub const LAPIC_LVT_TIMER: u32 = 0x320;
pub const LAPIC_TIMER_INIT: u32 = 0x380;
pub const LAPIC_TIMER_CURRENT: u32 = 0x390;
pub const LAPIC_TIMER_DIVIDE: u32 = 0x3e0;

/// IDT vector reserved for the per-CPU LAPIC timer. Not installed here.
pub const LAPIC_TIMER_VECTOR: u8 = 0x40;

/// One CPU's frozen bring-up record. Pointers are kernel virtual addresses.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PerCpu {
    pub index: u64,
    pub lapic_id: u32,
    pub bsp: bool,
    /// Physical address loaded into CR3. The kernel address space, not a
    /// process table. User pages are a later ring-3 contract.
    pub cr3: u64,
    pub gdt: u64,
    pub tss: u64,
    pub idt: u64,
    pub kernel_stack_top: u64,
    pub ist_df_top: u64,
    pub ist_nmi_top: u64,
    pub ist_mc_top: u64,
    /// GS base for this CPU's `PerCpu` pointer. `swapgs` is a ring-3 rule
    /// (R-L7) and is not installed by this contract.
    pub gs_base: u64,
    pub xcr0: u64,
    pub lapic_timer_ready: bool,
}

impl PerCpu {
    pub const fn empty() -> Self {
        Self {
            index: 0,
            lapic_id: 0,
            bsp: false,
            cr3: 0,
            gdt: 0,
            tss: 0,
            idt: 0,
            kernel_stack_top: 0,
            ist_df_top: 0,
            ist_nmi_top: 0,
            ist_mc_top: 0,
            gs_base: 0,
            xcr0: 0,
            lapic_timer_ready: false,
        }
    }
}

/// BSP fills slot 0 after paging. P9-1 later fills one slot per AP.
pub fn bsp_slot() -> PerCpu {
    PerCpu {
        bsp: true,
        xcr0: XCR0_AVX,
        ..PerCpu::empty()
    }
}

/// Look up a frozen slot. Wave 0 returns `None` for every index: the table
/// is not allocated yet.
pub fn get(_index: usize) -> Option<PerCpu> {
    None
}

/// Record the live kernel CR3 for `index`. Does not write CR3.
pub fn set_cr3(_index: usize, _cr3: u64) -> Result<(), &'static str> {
    Err("p9-1 per-cpu cr3 is not installed")
}

/// Install this CPU's GDT, TSS, IDT, and stacks. Does not execute `lgdt`.
pub fn load_tables(_index: usize) -> Result<(), &'static str> {
    Err("p9-1 per-cpu tables are not installed")
}

/// Enable XCR0 bits 0–2 on this CPU. Does not execute `xsetbv`.
pub fn enable_xcr0(_index: usize) -> Result<(), &'static str> {
    Err("p9-1 per-cpu xcr0 is not installed")
}

/// Arm the LAPIC timer for this CPU. Does not touch LAPIC MMIO.
pub fn arm_lapic_timer(_index: usize) -> Result<(), &'static str> {
    Err("p9-1 lapic timer is not installed")
}
