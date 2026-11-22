// SPDX-License-Identifier: MIT OR Apache-2.0

//! Port I/O on the BSP.
//!
//! `outb` and `inb` are unsafe: the caller names the port. The 8259 PIC mask
//! is always programmed. The QEMU `isa-debug-exit` device at 0xF4 is written
//! only when the `qemu` feature is on. Without that feature [`debug_exit`]
//! halts and does not touch 0xF4.

/// Write one byte to `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to program. On hardware an
/// arbitrary port write can change firmware or device state.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(preserves_flags, nostack),
        );
    }
}

/// Read one byte from `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to read. A read can have
/// side effects on the device.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn inb(port: u16) -> u8 {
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

/// Write one 16-bit word to `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to program.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn outw(port: u16, value: u16) {
    unsafe {
        core::arch::asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(preserves_flags, nostack),
        );
    }
}

/// Read one 16-bit word from `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to read.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn inw(port: u16) -> u16 {
    unsafe {
        let value: u16;
        core::arch::asm!(
            "in ax, dx",
            out("ax") value,
            in("dx") port,
            options(preserves_flags, nostack),
        );
        value
    }
}

/// Write one 32-bit dword to `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to program.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn outl(port: u16, value: u32) {
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(preserves_flags, nostack),
        );
    }
}

/// Read one 32-bit dword from `port`.
///
/// # Safety
///
/// `port` must be a device this build is allowed to read.
#[cfg_attr(not(feature = "qemu"), allow(dead_code))]
pub unsafe fn inl(port: u16) -> u32 {
    unsafe {
        let value: u32;
        core::arch::asm!(
            "in eax, dx",
            out("eax") value,
            in("dx") port,
            options(preserves_flags, nostack),
        );
        value
    }
}

/// `cli`, then report whether IF is clear. This kernel has no `sti`.
pub fn cli_and_if_clear() -> bool {
    let flags: u64;
    unsafe {
        core::arch::asm!(
            "cli",
            "pushfq",
            "pop {flags}",
            flags = out(reg) flags,
            options(nomem),
        );
    }
    flags & 0x200 == 0
}

/// Mask every IRQ line on both 8259 controllers.
///
/// The mask is installed while IF is clear, and before any future `sti`.
pub fn mask_pic() {
    unsafe {
        outb(0x21, 0xff);
        outb(0xa1, 0xff);
    }
}

/// Leave the guest. With the `qemu` feature, write `code` to port 0xF4
/// (`isa-debug-exit`) and then halt. Without that feature, only halt.
pub fn debug_exit(code: u32) -> ! {
    #[cfg(feature = "qemu")]
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") 0xf4u16,
            in("eax") code,
            options(preserves_flags, nostack),
        );
    }
    #[cfg(not(feature = "qemu"))]
    {
        let _ = code;
    }
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
