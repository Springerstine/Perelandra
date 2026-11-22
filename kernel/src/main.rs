// SPDX-License-Identifier: MIT OR Apache-2.0

//! Day-1 kernel: boot through Limine and print one line on COM1.

#![no_std]
#![no_main]

mod limine_req;
mod serial;
mod x86;

use core::panic::PanicInfo;

/// Guest success code for `isa-debug-exit`. QEMU exits with `(0x10 << 1) | 1` = 33.
const EXIT_OK: u32 = 0x10;
/// Guest failure code. QEMU exits with `(0x11 << 1) | 1` = 35.
const EXIT_FAIL: u32 = 0x11;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    serial::init();
    serial::write_str("perelandra: hello from COM1\n");
    if limine_req::base_revision_supported() {
        serial::write_str("perelandra: limine base revision 6\n");
        x86::debug_exit(EXIT_OK);
    }
    serial::write_str("perelandra: limine base revision not acknowledged\n");
    x86::debug_exit(EXIT_FAIL);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial::init();
    serial::write_str("perelandra: panic\n");
    x86::debug_exit(EXIT_FAIL);
}
