// SPDX-License-Identifier: MIT OR Apache-2.0

//! BSP global descriptor table and 64-bit task state.
//!
//! The TSS limit stops at the end of the hardware TSS. The I/O map base sits
//! at that limit, so there is no I/O permission bitmap. IOPL is cleared to 0.

use crate::uart::{com1_dec, com1_hex_u32, com1_log};

const GDT_ENTRIES: usize = 5;
const TSS_BYTES: usize = 104;
const KERNEL_CODE: u16 = 0x08;
const KERNEL_DATA: u16 = 0x10;
const TSS_SELECTOR: u16 = 0x18;

static mut GDT: [u64; GDT_ENTRIES] = [0; GDT_ENTRIES];
static mut TSS: [u8; TSS_BYTES] = [0; TSS_BYTES];

const STACK_BYTES: u64 = 4096;

unsafe extern "C" {
    static kernel_stack_kernel: [u8; 0];
    static kernel_stack_df: [u8; 0];
    static kernel_stack_nmi: [u8; 0];
    static kernel_stack_mc: [u8; 0];
}

pub fn init() -> Result<(), &'static str> {
    // SAFETY: the BSP runs this once, before `lgdt` / `ltr` and before any
    // other CPU exists. The tables are not mutated after the CPU loads them.
    unsafe {
        write_tss();
        write_gdt();
        load();
        clear_iopl();
    }
    report()
}

unsafe fn write_tss() {
    unsafe {
        let tss = &raw mut TSS;
        core::ptr::write_bytes(tss, 0, 1);
        // Hardware TSS: RSP0 at byte 4, IST1 at byte 36, I/O map base at byte 102.
        // Each top is one frame above an unmapped guard. Paging maps the frame.
        write_u64(
            tss.cast::<u8>(),
            4,
            stack_top(&raw const kernel_stack_kernel),
        );
        let (df, nmi, mc) = (
            stack_top(&raw const kernel_stack_df),
            stack_top(&raw const kernel_stack_nmi),
            stack_top(&raw const kernel_stack_mc),
        );
        write_u64(tss.cast::<u8>(), 36, df);
        write_u64(tss.cast::<u8>(), 44, nmi);
        write_u64(tss.cast::<u8>(), 52, mc);
        let iomap = (TSS_BYTES as u16).to_le_bytes();
        core::ptr::copy_nonoverlapping(iomap.as_ptr(), tss.cast::<u8>().add(102), 2);
    }
}

unsafe fn write_gdt() {
    unsafe {
        let gdt = &raw mut GDT as *mut u64;
        gdt.add(1).write(0x0020_9a00_0000_0000);
        gdt.add(2).write(0x0000_9200_0000_0000);
        let tss_base = &raw mut TSS as u64;
        let desc = tss_descriptor(tss_base, (TSS_BYTES as u32) - 1);
        gdt.add(3).write(desc[0]);
        gdt.add(4).write(desc[1]);
    }
}

unsafe fn load() {
    unsafe {
        let mut gdtr = [0u8; 10];
        gdtr[0..2].copy_from_slice(&((GDT_ENTRIES * 8 - 1) as u16).to_le_bytes());
        gdtr[2..10].copy_from_slice(&((&raw const GDT as u64).to_le_bytes()));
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
            // Written by `lea` before `data_sel` and `tss` are read.
            tmp = out(reg) _,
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
            // Written by `pop` before `mask` is read.
            flags = out(reg) _,
            mask = in(reg) !0x3000u64,
        );
    }
}

fn report() -> Result<(), &'static str> {
    let (gdt_limit, cs, tr, iopl) = read_cpu();
    com1_log("perelandra: gdt limit ");
    com1_dec(gdt_limit as u64);
    com1_log(" cs ");
    com1_hex_u32(cs as u32);
    com1_log(" tr ");
    com1_hex_u32(tr as u32);
    com1_log(" tss limit ");
    com1_dec((TSS_BYTES as u64) - 1);
    com1_log(" iopb ");
    com1_dec(TSS_BYTES as u64);
    com1_log(" iopl ");
    com1_dec(iopl);
    com1_log("\n");

    if gdt_limit != (GDT_ENTRIES * 8 - 1) as u16
        || cs != KERNEL_CODE
        || tr != TSS_SELECTOR
        || iopl != 0
    {
        return Err("gdt mismatch");
    }
    Ok(())
}

fn read_cpu() -> (u16, u16, u16, u64) {
    let mut gdt_buf = [0u8; 10];
    let mut cs: u16;
    let mut tr: u16;
    let mut flags: u64;
    unsafe {
        core::arch::asm!("sgdt [{buf}]", buf = in(reg) gdt_buf.as_mut_ptr(), options(preserves_flags));
        core::arch::asm!("mov {cs:x}, cs", cs = out(reg) cs, options(nomem, nostack, preserves_flags));
        core::arch::asm!("str {tr:x}", tr = out(reg) tr, options(nomem, nostack, preserves_flags));
        core::arch::asm!("pushfq", "pop {flags}", flags = lateout(reg) flags, options(preserves_flags));
    }
    let gdt_limit = u16::from_le_bytes([gdt_buf[0], gdt_buf[1]]);
    let iopl = (flags >> 12) & 0b11;
    (gdt_limit, cs, tr, iopl)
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

fn stack_top(bottom: *const [u8; 0]) -> u64 {
    (bottom as u64).wrapping_add(STACK_BYTES)
}

unsafe fn write_u64(base: *mut u8, offset: usize, value: u64) {
    unsafe {
        core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), base.add(offset), 8);
    }
}
