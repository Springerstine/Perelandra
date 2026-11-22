// SPDX-License-Identifier: MIT OR Apache-2.0

//! Boot through Limine, log on COM1, mark COM2, and draw the kernel band.

#![no_std]
#![no_main]

mod band;
mod gdt;
mod heap;
mod idt;
mod limine_req;
mod paging;
mod uart;
mod x86;

use core::panic::PanicInfo;

/// Guest success code for `isa-debug-exit`. QEMU exits with `(0x10 << 1) | 1` = 33.
const EXIT_OK: u32 = 0x10;
/// Guest failure code. QEMU exits with `(0x11 << 1) | 1` = 35.
const EXIT_FAIL: u32 = 0x11;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    uart::init();
    uart::com1_log("perelandra: hello from COM1\n");
    uart::com1_log("perelandra: COM1 0x3F8 COM2 0x2F8\n");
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

    if let Err(err) = idt::overflow_df_test(paging::kernel_stack_bottom()) {
        uart::com1_log("perelandra: stack ");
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
