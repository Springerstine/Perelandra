// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-CPU tables, stacks, kernel CR3 helpers, and the LAPIC timer.
//!
//! Declared from `cpu` so `main.rs` stays unchanged. Paging, GDT, and IDT
//! keep their BSP boot path; this module copies those tables and loads a
//! private GDT, TSS, and IDT on each CPU.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::cpu::{
    IST_STACK_BYTES, KERNEL_STACK_BYTES, LAPIC_EOI, LAPIC_ID, LAPIC_LVT_TIMER, LAPIC_MMIO_BASE,
    LAPIC_SVR, LAPIC_TIMER_CURRENT, LAPIC_TIMER_DIVIDE, LAPIC_TIMER_INIT, LAPIC_TIMER_VECTOR,
    MAX_CPUS, STACK_GUARD_BYTES, XCR0_AVX,
};
use crate::heap;
use crate::limine_req;

const PAGE: u64 = 4096;
const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const GLOBAL: u64 = 1 << 8;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
const TABLE: u64 = PRESENT | WRITE | ACCESSED;
const MMIO: u64 = PRESENT | WRITE | ACCESSED | DIRTY | NX | GLOBAL | PCD | PWT;
const CR0_WP: u64 = 1 << 16;
const CR4_PGE: u64 = 1 << 7;
const CR4_OSXSAVE: u64 = 1 << 18;
const EFER_NXE: u64 = 1 << 11;
const IA32_APIC_BASE: u32 = 0x1b;
const IA32_GS_BASE: u32 = 0xc000_0101;
const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
const APIC_ENABLE: u64 = 1 << 11;
const APIC_X2: u64 = 1 << 10;
const GDT_ENTRIES: usize = 7;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const CPUID7_SMEP: u32 = 1 << 7;
const CPUID7_SMAP: u32 = 1 << 20;
const TSS_BYTES: usize = 104;
const IDT_LEN: usize = 256;
const KERNEL_CODE: u16 = 0x08;
const KERNEL_DATA: u16 = 0x10;
const TSS_SELECTOR: u16 = 0x18;
const KERNEL_STACK_PAGES: usize = (KERNEL_STACK_BYTES / PAGE) as usize;
const IST_STACK_PAGES: usize = (IST_STACK_BYTES / PAGE) as usize;
const TIMER_INIT_COUNT: u32 = 0x0010_0000;

const _: () = assert!(STACK_GUARD_BYTES == PAGE);
const _: () = assert!(KERNEL_STACK_BYTES == 64 * 1024);
const _: () = assert!(IST_STACK_BYTES == 4096);
const _: () = assert!(KERNEL_STACK_PAGES == 16);
const _: () = assert!(IST_STACK_PAGES == 1);

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn gate(handler: u64, ist: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector: KERNEL_CODE,
            ist: ist & 0x7,
            type_attr: 0x8e,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

#[repr(C, align(16))]
struct GdtTable([u64; GDT_ENTRIES]);

#[repr(C, align(16))]
struct TssBlock([u8; TSS_BYTES]);

#[repr(C, align(16))]
struct IdtTable([IdtEntry; IDT_LEN]);

struct StackBlock {
    kernel: KernelStackPages,
    df: IstStackPages,
    nmi: IstStackPages,
    mc: IstStackPages,
}

#[repr(C, align(4096))]
struct KernelStackPages([u8; (KERNEL_STACK_PAGES + 1) * 4096]);

#[repr(C, align(4096))]
struct IstStackPages([u8; 2 * 4096]);

static mut GDT: [GdtTable; MAX_CPUS] = [const { GdtTable([0; GDT_ENTRIES]) }; MAX_CPUS];
static mut TSS: [TssBlock; MAX_CPUS] = [const { TssBlock([0; TSS_BYTES]) }; MAX_CPUS];
static mut IDT: [IdtTable; MAX_CPUS] = [const { IdtTable([IdtEntry::empty(); IDT_LEN]) }; MAX_CPUS];
static mut STACKS: [StackBlock; MAX_CPUS] = [const {
    StackBlock {
        kernel: KernelStackPages([0; (KERNEL_STACK_PAGES + 1) * 4096]),
        df: IstStackPages([0; 2 * 4096]),
        nmi: IstStackPages([0; 2 * 4096]),
        mc: IstStackPages([0; 2 * 4096]),
    }
}; MAX_CPUS];
static mut HHDM: u64 = 0;
static mut KERNEL_CR3: u64 = 0;
#[unsafe(no_mangle)]
static mut LAPIC_VIRT: u64 = 0;
static mut IDT_TEMPLATE: [IdtEntry; IDT_LEN] = [IdtEntry::empty(); IDT_LEN];
static mut IDT_TEMPLATE_READY: bool = false;

/// Stack tops published for `ap_entry`. Index is the Limine CPU index.
#[unsafe(no_mangle)]
pub static AP_STACK_TOP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

unsafe extern "C" {
    static kernel_stack_top: [u8; 0];
    static kernel_stack_df: [u8; 0];
    static kernel_stack_nmi: [u8; 0];
    static kernel_stack_mc: [u8; 0];
    fn lapic_timer_isr();
}

core::arch::global_asm!(
    r#"
.section .text
.global lapic_timer_isr
lapic_timer_isr:
    push rax
    push rdx
    mov rdx, [rip + LAPIC_VIRT]
    test rdx, rdx
    jz 1f
    mov dword ptr [rdx + 0xb0], 0
1:
    pop rdx
    pop rax
    iretq
"#
);

/// Record HHDM and the live kernel CR3. Map the local APIC. BSP only.
pub fn install_kernel_map() -> Result<u64, &'static str> {
    let hhdm = limine_req::hhdm_offset().ok_or("no higher-half map")?;
    let cr3 = read_cr3() & ADDR;
    if cr3 == 0 {
        return Err("kernel cr3 is zero");
    }
    unsafe {
        HHDM = hhdm;
        KERNEL_CR3 = cr3;
    }
    enable_apic_msr()?;
    let virt = hhdm.wrapping_add(LAPIC_MMIO_BASE);
    map_page(virt, LAPIC_MMIO_BASE, MMIO)?;
    unsafe {
        LAPIC_VIRT = virt;
    }
    snapshot_idt()?;
    Ok(cr3)
}

pub fn kernel_cr3() -> u64 {
    unsafe { KERNEL_CR3 }
}

pub fn lapic_virt() -> u64 {
    unsafe { LAPIC_VIRT }
}

/// Fill GDT, TSS, IDT, and stacks for `index`. BSP keeps the linker stacks.
pub fn build_cpu_tables(index: usize, bsp: bool) -> Result<CpuTables, &'static str> {
    if index >= MAX_CPUS {
        return Err("cpu index");
    }
    if unsafe { !IDT_TEMPLATE_READY } {
        snapshot_idt()?;
    }
    unsafe {
        copy_idt(index);
        if bsp {
            let kernel_top = &raw const kernel_stack_top as u64;
            let df = (&raw const kernel_stack_df as u64).wrapping_add(IST_STACK_BYTES);
            let nmi = (&raw const kernel_stack_nmi as u64).wrapping_add(IST_STACK_BYTES);
            let mc = (&raw const kernel_stack_mc as u64).wrapping_add(IST_STACK_BYTES);
            write_tss(index, kernel_top, df, nmi, mc);
            write_gdt(index);
            Ok(CpuTables {
                gdt: (&raw const GDT[index]) as u64,
                tss: (&raw const TSS[index]) as u64,
                idt: (&raw const IDT[index]) as u64,
                kernel_stack_top: kernel_top,
                ist_df_top: df,
                ist_nmi_top: nmi,
                ist_mc_top: mc,
            })
        } else {
            let stacks = ap_stack_tops(index);
            unmap_guard(stacks.kernel_guard)?;
            unmap_guard(stacks.df_guard)?;
            unmap_guard(stacks.nmi_guard)?;
            unmap_guard(stacks.mc_guard)?;
            write_tss(
                index,
                stacks.kernel_top,
                stacks.df_top,
                stacks.nmi_top,
                stacks.mc_top,
            );
            write_gdt(index);
            AP_STACK_TOP[index].store(stacks.kernel_top, Ordering::Release);
            Ok(CpuTables {
                gdt: (&raw const GDT[index]) as u64,
                tss: (&raw const TSS[index]) as u64,
                idt: (&raw const IDT[index]) as u64,
                kernel_stack_top: stacks.kernel_top,
                ist_df_top: stacks.df_top,
                ist_nmi_top: stacks.nmi_top,
                ist_mc_top: stacks.mc_top,
            })
        }
    }
}

pub struct CpuTables {
    pub gdt: u64,
    pub tss: u64,
    pub idt: u64,
    pub kernel_stack_top: u64,
    pub ist_df_top: u64,
    pub ist_nmi_top: u64,
    pub ist_mc_top: u64,
}

struct ApStacks {
    kernel_guard: u64,
    kernel_top: u64,
    df_guard: u64,
    df_top: u64,
    nmi_guard: u64,
    nmi_top: u64,
    mc_guard: u64,
    mc_top: u64,
}

unsafe fn ap_stack_tops(index: usize) -> ApStacks {
    unsafe {
        let block = &raw mut STACKS[index];
        let kernel_guard = &raw const (*block).kernel as u64;
        let df_guard = &raw const (*block).df as u64;
        let nmi_guard = &raw const (*block).nmi as u64;
        let mc_guard = &raw const (*block).mc as u64;
        ApStacks {
            kernel_guard,
            kernel_top: kernel_guard.wrapping_add(PAGE + KERNEL_STACK_BYTES),
            df_guard,
            df_top: df_guard.wrapping_add(PAGE + IST_STACK_BYTES),
            nmi_guard,
            nmi_top: nmi_guard.wrapping_add(PAGE + IST_STACK_BYTES),
            mc_guard,
            mc_top: mc_guard.wrapping_add(PAGE + IST_STACK_BYTES),
        }
    }
}

/// Load this CPU's GDT, TSS, IDT, GS base, WP, PGE, and NXE.
pub fn load_cpu_tables(gdt: u64, tss: u64, idt: u64, gs_base: u64) -> Result<(), &'static str> {
    if gdt == 0 || tss == 0 || idt == 0 {
        return Err("per-cpu tables missing");
    }
    unsafe {
        lgdt_ltr(gdt);
        lidt(idt);
        // Kernel GS stays 0. The per-CPU syscall scratch lives in
        // IA32_KERNEL_GS_BASE so `swapgs` can reach it from ring 3.
        wrmsr(IA32_GS_BASE, 0);
        wrmsr(IA32_KERNEL_GS_BASE, gs_base);
        clear_iopl();
    }
    enable_wp();
    enable_nxe()?;
    enable_pge()?;
    enable_smep_smap();
    let tr = read_tr();
    if tr != TSS_SELECTOR {
        return Err("tss selector");
    }
    let _ = tss;
    Ok(())
}

pub fn load_cr3(cr3: u64) -> Result<(), &'static str> {
    if cr3 == 0 || cr3 & (PAGE - 1) != 0 {
        return Err("cr3");
    }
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

pub fn enable_xcr0() -> Result<u64, &'static str> {
    let ecx = cpuid(1, 0).2;
    if ecx & (1 << 26) == 0 {
        return Err("xsave is not available");
    }
    if ecx & (1 << 28) == 0 {
        return Err("avx is not available");
    }
    if cpuid(0, 0).0 < 7 || cpuid(7, 0).1 & (1 << 5) == 0 {
        return Err("avx2 is not available");
    }
    if cpuid(0, 0).0 < 0x0d || cpuid(0x0d, 0).0 & 0b111 != 0b111 {
        return Err("xcr0 bits 0-2 are not supported");
    }
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr4",
            "or {tmp}, {bit}",
            "mov cr4, {tmp}",
            bit = in(reg) CR4_OSXSAVE,
            tmp = out(reg) _,
            options(nomem, nostack),
        );
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") XCR0_AVX as u32,
            in("edx") 0u32,
            options(nomem, nostack, preserves_flags),
        );
    }
    let xcr0 = xgetbv();
    if xcr0 != XCR0_AVX {
        return Err("xcr0 mismatch");
    }
    Ok(xcr0)
}

pub fn arm_lapic_timer() -> Result<(), &'static str> {
    let base = lapic_virt();
    if base == 0 {
        return Err("lapic is not mapped");
    }
    enable_apic_msr()?;
    unsafe {
        lapic_write(base, LAPIC_SVR, 0x1ff);
        lapic_write(base, LAPIC_TIMER_DIVIDE, 0x3);
        lapic_write(
            base,
            LAPIC_LVT_TIMER,
            u32::from(LAPIC_TIMER_VECTOR) | (1 << 17),
        );
        lapic_write(base, LAPIC_TIMER_INIT, TIMER_INIT_COUNT);
    }
    let svr = unsafe { lapic_read(base, LAPIC_SVR) };
    let lvt = unsafe { lapic_read(base, LAPIC_LVT_TIMER) };
    let current = unsafe { lapic_read(base, LAPIC_TIMER_CURRENT) };
    if svr & 0x100 == 0 {
        return Err("lapic software enable");
    }
    if lvt & 0xff != u32::from(LAPIC_TIMER_VECTOR) {
        return Err("lapic timer vector");
    }
    if current == 0 {
        return Err("lapic timer idle");
    }
    let _ = LAPIC_ID;
    let _ = LAPIC_EOI;
    Ok(())
}

pub fn this_lapic_id() -> u32 {
    let base = lapic_virt();
    if base != 0 {
        unsafe { lapic_read(base, LAPIC_ID) >> 24 }
    } else {
        cpuid(1, 0).1 >> 24
    }
}

fn snapshot_idt() -> Result<(), &'static str> {
    let mut idtr = [0u8; 10];
    unsafe {
        core::arch::asm!("sidt [{buf}]", buf = in(reg) idtr.as_mut_ptr(), options(preserves_flags));
    }
    let limit = u16::from_le_bytes([idtr[0], idtr[1]]);
    let base = u64::from_le_bytes(idtr[2..10].try_into().unwrap());
    let expect = (IDT_LEN * core::mem::size_of::<IdtEntry>() - 1) as u16;
    if limit != expect || base == 0 {
        return Err("bsp idt");
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            base as *const IdtEntry,
            (&raw mut IDT_TEMPLATE).cast(),
            IDT_LEN,
        );
        IDT_TEMPLATE_READY = true;
    }
    Ok(())
}

unsafe fn copy_idt(index: usize) {
    unsafe {
        let dst = &raw mut IDT[index];
        core::ptr::copy_nonoverlapping(
            (&raw const IDT_TEMPLATE).cast::<IdtEntry>(),
            (*dst).0.as_mut_ptr(),
            IDT_LEN,
        );
        (*dst).0[LAPIC_TIMER_VECTOR as usize] =
            IdtEntry::gate(lapic_timer_isr as *const () as u64, 0);
    }
}

unsafe fn write_tss(index: usize, rsp0: u64, df: u64, nmi: u64, mc: u64) {
    unsafe {
        let tss = &raw mut TSS[index];
        core::ptr::write_bytes(tss, 0, 1);
        write_u64((*tss).0.as_mut_ptr(), 4, rsp0);
        write_u64((*tss).0.as_mut_ptr(), 36, df);
        write_u64((*tss).0.as_mut_ptr(), 44, nmi);
        write_u64((*tss).0.as_mut_ptr(), 52, mc);
        let iomap = (TSS_BYTES as u16).to_le_bytes();
        core::ptr::copy_nonoverlapping(iomap.as_ptr(), (*tss).0.as_mut_ptr().add(102), 2);
    }
}

unsafe fn write_gdt(index: usize) {
    unsafe {
        let gdt = &raw mut GDT[index];
        (*gdt).0[1] = 0x0020_9a00_0000_0000;
        (*gdt).0[2] = 0x0000_9200_0000_0000;
        let tss_base = &raw const TSS[index] as u64;
        let desc = tss_descriptor(tss_base, (TSS_BYTES as u32) - 1);
        (*gdt).0[3] = desc[0];
        (*gdt).0[4] = desc[1];
        // User slots stay after the 16-byte TSS: USER_DS 0x2b, USER_CS 0x33.
        (*gdt).0[5] = 0x0000_f200_0000_0000;
        (*gdt).0[6] = 0x0020_fa00_0000_0000;
    }
}

/// Point this CPU's TSS RSP0 at `rsp0`. Used before a ring-3 switch.
pub fn set_rsp0(index: usize, rsp0: u64) -> Result<(), &'static str> {
    if index >= MAX_CPUS || rsp0 == 0 {
        return Err("rsp0");
    }
    unsafe {
        write_u64((*(&raw mut TSS[index])).0.as_mut_ptr(), 4, rsp0);
    }
    Ok(())
}

unsafe fn lgdt_ltr(gdt: u64) {
    unsafe {
        let mut gdtr = [0u8; 10];
        gdtr[0..2].copy_from_slice(&((GDT_ENTRIES * 8 - 1) as u16).to_le_bytes());
        gdtr[2..10].copy_from_slice(&gdt.to_le_bytes());
        core::arch::asm!(
            "lgdt [{gdtr}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov {data:x}, {data_sel:x}",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov ss, {data:x}",
            "xor {data:x}, {data:x}",
            "mov fs, {data:x}",
            "mov gs, {data:x}",
            "ltr {tss:x}",
            gdtr = in(reg) &gdtr,
            code = in(reg) KERNEL_CODE as u64,
            data_sel = in(reg) KERNEL_DATA as u16,
            tss = in(reg) TSS_SELECTOR,
            data = out(reg) _,
            tmp = out(reg) _,
        );
    }
}

unsafe fn lidt(idt: u64) {
    unsafe {
        let mut idtr = [0u8; 10];
        let limit = (IDT_LEN * core::mem::size_of::<IdtEntry>() - 1) as u16;
        idtr[0..2].copy_from_slice(&limit.to_le_bytes());
        idtr[2..10].copy_from_slice(&idt.to_le_bytes());
        core::arch::asm!(
            "lidt [{idtr}]",
            idtr = in(reg) &idtr,
            options(readonly, preserves_flags, nostack),
        );
    }
}

unsafe fn clear_iopl() {
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            "and {flags}, {mask}",
            "push {flags}",
            "popfq",
            flags = out(reg) _,
            mask = in(reg) !0x3000u64,
        );
    }
}

fn map_page(virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
    let hhdm = unsafe { HHDM };
    if hhdm == 0 {
        return Err("hhdm");
    }
    let mut table = read_cr3() & ADDR;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let slot = entry(table, index, hhdm);
        let current = unsafe { core::ptr::read_volatile(slot) };
        let next = if current & PRESENT == 0 {
            let frame = take_pt_frame()?;
            unsafe { core::ptr::write_volatile(slot, frame | TABLE) };
            frame
        } else if current & (1 << 7) != 0 {
            return Err("huge page in lapic walk");
        } else {
            current & ADDR
        };
        table = next;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    unsafe {
        core::ptr::write_volatile(entry(table, index, hhdm), (phys & ADDR) | flags);
        core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
    }
    Ok(())
}

fn unmap_guard(virt: u64) -> Result<(), &'static str> {
    let hhdm = unsafe { HHDM };
    let mut table = read_cr3() & ADDR;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let current = unsafe { core::ptr::read_volatile(entry(table, index, hhdm)) };
        if current & PRESENT == 0 {
            return Ok(());
        }
        if current & (1 << 7) != 0 {
            return Err("huge page under stack guard");
        }
        table = current & ADDR;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    unsafe {
        core::ptr::write_volatile(entry(table, index, hhdm), 0);
        core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
    }
    Ok(())
}

fn take_pt_frame() -> Result<u64, &'static str> {
    // Page-table walks use the HHDM. Kernel BSS is not mapped there, so the
    // new tables must come from usable RAM.
    let virt = heap::alloc().ok_or("out of smp page-table frames")? as u64;
    let hhdm = unsafe { HHDM };
    if virt < hhdm {
        return Err("smp page-table frame");
    }
    Ok(virt - hhdm)
}

fn entry(table: u64, index: usize, hhdm: u64) -> *mut u64 {
    (table.wrapping_add(hhdm) as *mut u64).wrapping_add(index)
}

fn enable_apic_msr() -> Result<(), &'static str> {
    let mut base = rdmsr(IA32_APIC_BASE);
    if base & APIC_X2 != 0 {
        return Err("x2apic is on");
    }
    base |= APIC_ENABLE;
    wrmsr(IA32_APIC_BASE, base);
    if rdmsr(IA32_APIC_BASE) & APIC_ENABLE == 0 {
        return Err("apic enable");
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

fn enable_smep_smap() {
    if cpuid(0, 0).0 < 7 {
        return;
    }
    let ebx = cpuid(7, 0).1;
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

fn enable_pge() -> Result<(), &'static str> {
    if cpuid(1, 0).3 & (1 << 13) == 0 {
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

fn enable_nxe() -> Result<(), &'static str> {
    if cpuid(0x8000_0000, 0).0 < 0x8000_0001 || cpuid(0x8000_0001, 0).3 & (1 << 20) == 0 {
        return Err("nx is not available");
    }
    let efer = rdmsr(0xc000_0080);
    wrmsr(0xc000_0080, efer | EFER_NXE);
    Ok(())
}

unsafe fn lapic_write(base: u64, offset: u32, value: u32) {
    unsafe {
        core::ptr::write_volatile((base + u64::from(offset)) as *mut u32, value);
    }
}

unsafe fn lapic_read(base: u64, offset: u32) -> u32 {
    unsafe { core::ptr::read_volatile((base + u64::from(offset)) as *const u32) }
}

fn tss_descriptor(base: u64, limit: u32) -> [u64; 2] {
    let limit = limit as u64;
    let low = (limit & 0xffff)
        | ((base & 0x00ff_ffff) << 16)
        | (0x89 << 40)
        | (((limit >> 16) & 0xf) << 48)
        | (((base >> 24) & 0xff) << 56);
    let high = base >> 32;
    [low, high]
}

unsafe fn write_u64(base: *mut u8, offset: usize, value: u64) {
    unsafe {
        core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), base.add(offset), 8);
    }
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_tr() -> u16 {
    let tr: u16;
    unsafe {
        core::arch::asm!("str {tr:x}", tr = out(reg) tr, options(nomem, nostack, preserves_flags));
    }
    tr
}

fn xgetbv() -> u64 {
    let eax: u32;
    let edx: u32;
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") eax,
            out("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((edx as u64) << 32) | eax as u64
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
    ((high as u64) << 32) | low as u64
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

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let result = core::arch::x86_64::__cpuid_count(leaf, subleaf);
    (result.eax, result.ebx, result.ecx, result.edx)
}
