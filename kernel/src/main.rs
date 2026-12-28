// SPDX-License-Identifier: MIT OR Apache-2.0

//! Boot through Limine, log on COM1, mark COM2, and draw the kernel band.

#![no_std]
#![no_main]

mod ap;
mod avx;
mod band;
mod cap;
mod cpu;
mod gdt;
mod heap;
mod idt;
mod limine_req;
mod mp;
mod paging;
mod pci;
mod sched;
mod syscall;
mod uaccess;
mod uaddr;
mod uart;
mod utest;
mod x86;
mod xsave;

use core::panic::PanicInfo;

const KERNEL_STACK_BYTES: u64 = 16 * 1024;

unsafe extern "C" {
    static kernel_guard_kernel: [u8; 0];
    static kernel_stack_kernel: [u8; 0];
    static kernel_stack_top: [u8; 0];
}

/// Guest write for a finished run. QEMU exits with `(0x10 << 1) | 1` = 33.
/// 33 means the run ended. The host grader decides whether it passed.
const EXIT_OK: u32 = 0x10;
/// Guest failure, also written by the panic handler. QEMU exits with
/// `(0x11 << 1) | 1` = 35.
const EXIT_FAIL: u32 = 0x11;

/// Limine enters here on its own stack. Leave that stack before any Rust
/// frame is built, and run the kernel on the guarded 16 KiB stack.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "xor rbp, rbp",
        "lea rsp, [{top}]",
        "call {main}",
        "ud2",
        top = sym kernel_stack_top,
        main = sym kernel_main,
    );
}

extern "C" fn kernel_main() -> ! {
    if !x86::cli_and_if_clear() {
        uart::init();
        uart::com1_log("perelandra: if set at entry\n");
        x86::debug_exit(EXIT_FAIL);
    }
    x86::mask_pic();
    uart::init();
    uart::com1_log("perelandra: hello from COM1\n");
    uart::com1_log("perelandra: COM1 0x3F8 COM2 0x2F8\n");
    uart::com1_log("perelandra: if clear pic masked\n");
    if let Err(err) = log_stack_switch() {
        uart::com1_log("perelandra: stack ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    uart::com2_raw(b"perelandra: COM2 ready\r\n");

    if let Err(err) = gdt::init() {
        uart::com1_log("perelandra: gdt ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    if let Err(err) = idt::init() {
        uart::com1_log("perelandra: idt ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = paging::init() {
        uart::com1_log("perelandra: memory ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    // Install the capability table and the early user GDT slots.
    // Each CPU later reloads a 7-entry GDT and programs syscall MSRs.
    // Ring 3 stays closed until a user address space exists.
    if let Err(err) = syscall::init() {
        uart::com1_log("perelandra: syscall ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    #[cfg(feature = "qemu")]
    if let Err(err) = idt::overflow_df_test() {
        uart::com1_log("perelandra: stack ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = avx::init() {
        uart::com1_log("perelandra: avx2 ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = xsave::init() {
        uart::com1_log("perelandra: xsave ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = mp::start() {
        uart::com1_log("perelandra: mp ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = pci::apply() {
        uart::com1_log("perelandra: pci ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = limine_req::log_response_revisions() {
        uart::com1_log("perelandra: limine ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = band::draw() {
        uart::com1_log("perelandra: band ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if limine_req::base_revision_supported() {
        uart::com1_log("perelandra: limine base revision 6\n");
        x86::debug_exit(EXIT_OK);
    }
    uart::com1_log("perelandra: limine base revision not acknowledged\n");
    x86::debug_exit(EXIT_FAIL);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart::init();
    uart::com1_log("perelandra: panic\n");
    x86::debug_exit(EXIT_FAIL);
}

fn log_stack_switch() -> Result<(), &'static str> {
    let rsp: u64;
    unsafe {
        core::arch::asm!(
            "mov {rsp}, rsp",
            rsp = out(reg) rsp,
            options(nomem, nostack, preserves_flags),
        );
    }
    let guard = &raw const kernel_guard_kernel as u64;
    let bottom = &raw const kernel_stack_kernel as u64;
    let top = &raw const kernel_stack_top as u64;
    uart::com1_log("perelandra: stack switch rsp ");
    uart::com1_hex_u64(rsp);
    uart::com1_log(" guard ");
    uart::com1_hex_u64(guard);
    uart::com1_log(" top ");
    uart::com1_hex_u64(top);
    uart::com1_log("\n");
    if bottom != guard.wrapping_add(4096)
        || top.wrapping_sub(bottom) < KERNEL_STACK_BYTES
        || rsp <= bottom
        || rsp > top
    {
        return Err("rsp is not on the kernel stack");
    }
    Ok(())
}
