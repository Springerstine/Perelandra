// SPDX-License-Identifier: MIT OR Apache-2.0

//! Port I/O on the BSP. COM1 is the ISA 16550 at 0x3F8. The debug-exit port
//! is the QEMU `isa-debug-exit` device at 0xF4 (4 bytes).

pub fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(preserves_flags, nostack),
        );
    }
}

pub fn inb(port: u16) -> u8 {
    unsafe {
        let value: u8;
        core::arch::asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(preserves_flags, nostack),
        );
        value
    }
}

/// Write `code` to the debug-exit port, then halt if QEMU did not leave.
pub fn debug_exit(code: u32) -> ! {
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") 0xf4u16,
            in("eax") code,
            options(preserves_flags, nostack),
        );
    }
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
