// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-CPU state for P9-1.
//!
//! Each CPU owns: the kernel CR3, a GDT, a TSS with IST stacks, an IDT, a
//! kernel stack, GS-base data, XCR0 bits 0–2, and a LAPIC timer. The BSP
//! boot path still builds the first tables in `gdt`, `idt`, and `paging`.
//! P9-1 copies those IDT gates, installs a per-CPU GDT/TSS/IDT, and records
//! the live kernel CR3.
//!
//! DA-PER9-1: an application processor must not report on COM1, and must not
//! take an interrupt, until it has loaded the kernel CR3 and its own GDT,
//! TSS, IDT, and stacks.
//!
//! DA-PER9-2: every COM1 record, from every CPU, is written under the COM1
//! lock in `uart`.

#![allow(dead_code)]

#[path = "smp/mod.rs"]
mod smp;

use crate::limine_req::MpCpu;

/// Matches the Limine MP copy buffer in `mp`. Cut line: SMP beyond 2 CPUs.
pub const MAX_CPUS: usize = 8;

/// Kernel stack bytes. Same size as the BSP stack `_start` switches onto.
pub const KERNEL_STACK_BYTES: u64 = 64 * 1024;

/// IST stack bytes. Same size as the BSP double-fault, NMI, and #MC stacks.
pub const IST_STACK_BYTES: u64 = 4096;

/// Guard page under each kernel and IST stack.
pub const STACK_GUARD_BYTES: u64 = 4096;

/// x87 | SSE | AVX. Bit 2 requires bits 0 and 1. Same value the BSP writes.
pub const XCR0_AVX: u64 = 0b111;

/// Local APIC MMIO base. Never mapped in ring 3.
pub const LAPIC_MMIO_BASE: u64 = 0xfee0_0000;

/// LAPIC register offsets used by the P9-1 timer contract.
pub const LAPIC_ID: u32 = 0x020;
pub const LAPIC_EOI: u32 = 0x0b0;
pub const LAPIC_SVR: u32 = 0x0f0;
pub const LAPIC_LVT_TIMER: u32 = 0x320;
pub const LAPIC_TIMER_INIT: u32 = 0x380;
pub const LAPIC_TIMER_CURRENT: u32 = 0x390;
pub const LAPIC_TIMER_DIVIDE: u32 = 0x3e0;

/// IDT vector reserved for the per-CPU LAPIC timer.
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
    /// Per-CPU syscall scratch loaded into `IA32_KERNEL_GS_BASE`. Kernel
    /// `IA32_GS_BASE` stays 0 so `swapgs` does not leak a kernel pointer.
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

static mut SLOTS: [PerCpu; MAX_CPUS] = [PerCpu::empty(); MAX_CPUS];
static mut SLOT_LIVE: [bool; MAX_CPUS] = [false; MAX_CPUS];
static mut READY: [bool; MAX_CPUS] = [false; MAX_CPUS];
static mut INSTALLED: bool = false;

/// BSP fills slot 0 after paging. P9-1 later fills one slot per AP.
pub fn bsp_slot() -> PerCpu {
    PerCpu {
        bsp: true,
        xcr0: XCR0_AVX,
        ..PerCpu::empty()
    }
}

/// Look up a live slot.
pub fn get(index: usize) -> Option<PerCpu> {
    if index >= MAX_CPUS {
        return None;
    }
    unsafe {
        if SLOT_LIVE[index] {
            Some(SLOTS[index])
        } else {
            None
        }
    }
}

pub fn ready(index: usize) -> bool {
    index < MAX_CPUS && unsafe { READY[index] }
}

pub fn mark_ready(index: usize) {
    if index < MAX_CPUS {
        unsafe {
            READY[index] = true;
        }
    }
}

/// Map the LAPIC, snapshot the kernel CR3, and build every CPU's tables.
/// Must run on the BSP after paging, GDT, IDT, and AVX2, before any AP is
/// released.
pub fn prepare(cpus: &[MpCpu]) -> Result<(), &'static str> {
    if cpus.is_empty() || cpus.len() > MAX_CPUS {
        return Err("cpu count");
    }
    let cr3 = smp::install_kernel_map()?;
    for cpu in cpus {
        let index = cpu.index as usize;
        if index >= MAX_CPUS {
            return Err("cpu index");
        }
        let tables = smp::build_cpu_tables(index, cpu.bsp)?;
        let slot = PerCpu {
            index: cpu.index,
            lapic_id: cpu.lapic_id,
            bsp: cpu.bsp,
            cr3,
            gdt: tables.gdt,
            tss: tables.tss,
            idt: tables.idt,
            kernel_stack_top: tables.kernel_stack_top,
            ist_df_top: tables.ist_df_top,
            ist_nmi_top: tables.ist_nmi_top,
            ist_mc_top: tables.ist_mc_top,
            gs_base: crate::syscall::scratch_ptr(index),
            xcr0: 0,
            lapic_timer_ready: false,
        };
        unsafe {
            SLOTS[index] = slot;
            SLOT_LIVE[index] = true;
        }
    }
    unsafe {
        INSTALLED = true;
    }
    Ok(())
}

/// Finish BSP bring-up on the tables `prepare` built: load them, keep the
/// kernel CR3, enable XCR0, and arm the LAPIC timer.
pub fn bring_up_bsp(index: usize) -> Result<PerCpu, &'static str> {
    if unsafe { !INSTALLED } {
        return Err("per-cpu state is not installed");
    }
    set_cr3(index, smp::kernel_cr3())?;
    load_tables(index)?;
    enable_xcr0(index)?;
    crate::xsave::init_cpu()?;
    let slot = *slot_ref(index)?;
    crate::syscall::install_cpu(index, slot.kernel_stack_top)?;
    arm_lapic_timer(index)?;
    mark_ready(index);
    get(index).ok_or("bsp slot")
}

/// CR3 of the kernel address space.
pub fn kernel_cr3() -> u64 {
    smp::kernel_cr3()
}

/// Index of the CPU that is running, from its LAPIC id.
pub fn this_index() -> Option<usize> {
    let id = smp::this_lapic_id();
    for index in 0..MAX_CPUS {
        if let Some(slot) = get(index) {
            if slot.lapic_id == id {
                return Some(index);
            }
        }
    }
    None
}

/// Write this CPU's TSS RSP0.
pub fn set_rsp0(index: usize, rsp0: u64) -> Result<(), &'static str> {
    smp::set_rsp0(index, rsp0)
}

/// Record the live kernel CR3 for `index`. Does not write CR3.
pub fn set_cr3(index: usize, cr3: u64) -> Result<(), &'static str> {
    let slot = slot_mut(index)?;
    if cr3 == 0 {
        return Err("cr3");
    }
    slot.cr3 = cr3;
    Ok(())
}

/// Install this CPU's GDT, TSS, IDT, stacks, and GS base.
pub fn load_tables(index: usize) -> Result<(), &'static str> {
    let slot = *slot_ref(index)?;
    if smp::this_lapic_id() != slot.lapic_id && smp::lapic_virt() != 0 {
        // Limine lapic ids are the architectural ids. A mismatch means this
        // CPU is running the wrong slot.
        let live = smp::this_lapic_id();
        if live != slot.lapic_id {
            return Err("lapic id");
        }
    }
    smp::load_cpu_tables(slot.gdt, slot.tss, slot.idt, slot.gs_base)
}

/// Enable XCR0 bits 0–2 on this CPU.
pub fn enable_xcr0(index: usize) -> Result<(), &'static str> {
    let xcr0 = smp::enable_xcr0()?;
    slot_mut(index)?.xcr0 = xcr0;
    Ok(())
}

/// Arm the LAPIC timer for this CPU.
pub fn arm_lapic_timer(index: usize) -> Result<(), &'static str> {
    smp::arm_lapic_timer()?;
    slot_mut(index)?.lapic_timer_ready = true;
    Ok(())
}

/// Switch onto the recorded kernel CR3.
pub fn load_cr3(index: usize) -> Result<(), &'static str> {
    let cr3 = slot_ref(index)?.cr3;
    smp::load_cr3(cr3)
}

fn slot_ref(index: usize) -> Result<&'static PerCpu, &'static str> {
    if index >= MAX_CPUS || unsafe { !SLOT_LIVE[index] } {
        return Err("cpu slot");
    }
    Ok(unsafe { &SLOTS[index] })
}

fn slot_mut(index: usize) -> Result<&'static mut PerCpu, &'static str> {
    if index >= MAX_CPUS || unsafe { !SLOT_LIVE[index] } {
        return Err("cpu slot");
    }
    Ok(unsafe { &mut SLOTS[index] })
}
