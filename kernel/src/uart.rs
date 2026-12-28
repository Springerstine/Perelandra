// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISA 16550 UARTs.
//!
//! COM1 (`0x3F8`) and COM2 (`0x2F8`) are programmed only when the `qemu`
//! feature is on. That feature is the QEMU q35 build. It is not a PCIe
//! serial driver, it does not record a card id, and it does not build the
//! day-30 guest image, so it does not close C-1, T-3, or R-13.
//!
//! COM1 is the log. Its payload is escaped so a later kill sequence cannot
//! be produced by ordinary log text: printable ASCII passes through, `\`
//! becomes `\\`, and every other byte becomes `\xHH`. A newline is still a
//! CR LF. COM2 is the port a QEMU host bridge may use later. This slice does
//! not speak that protocol. Both ports leave the interrupt enable register
//! at 0 and never read the receive buffer.
//!
//! COM1 lock contract (P9-1, DA-PER9-2): every COM1 record from every CPU
//! is written while the lock is held. The lock is not recursive. Wave 0
//! publishes [`com1_lock`] and [`com1_unlock`]. Today only
//! [`com1_cpu_report`] takes the lock; `com1_log` and the hex/dec helpers
//! stay unlocked so this commit does not change boot output. P9-1 holds
//! the lock across a whole record, including those helpers.
//!
//! DA-PER9-1 is not a UART change: an AP loads kernel CR3 and its own
//! GDT/TSS/IDT/stacks before it prints. See `ap` and `cpu`.

#[cfg(feature = "qemu")]
use crate::x86::{inb, outb};

const COM1_BASE: u16 = 0x3f8;
const COM2_BASE: u16 = 0x2f8;

pub fn init() {
    #[cfg(feature = "qemu")]
    {
        init_port(COM1_BASE);
        init_port(COM2_BASE);
    }
}

#[cfg(feature = "qemu")]
fn init_port(base: u16) {
    unsafe {
        outb(base + 1, 0x00);
        outb(base + 3, 0x80);
        outb(base + 0, 0x01);
        outb(base + 1, 0x00);
        outb(base + 3, 0x03);
        outb(base + 2, 0xc7);
        outb(base + 4, 0x0b);
    }
}

/// Escaped COM1 log text.
pub fn com1_log(text: &str) {
    for byte in text.bytes() {
        match byte {
            b'\n' => {
                put(COM1_BASE, b'\r');
                put(COM1_BASE, b'\n');
            }
            0x20..=0x7e if byte != b'\\' => put(COM1_BASE, byte),
            b'\\' => {
                put(COM1_BASE, b'\\');
                put(COM1_BASE, b'\\');
            }
            _ => {
                put(COM1_BASE, b'\\');
                put(COM1_BASE, b'x');
                put(COM1_BASE, hex(byte >> 4));
                put(COM1_BASE, hex(byte & 0x0f));
            }
        }
    }
}

pub fn com1_dec(mut value: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if value == 0 {
        put(COM1_BASE, b'0');
        return;
    }
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    for byte in &buf[i..] {
        put(COM1_BASE, *byte);
    }
}

pub fn com1_hex_u32(value: u32) {
    put(COM1_BASE, b'0');
    put(COM1_BASE, b'x');
    for shift in (0..8).rev() {
        put(COM1_BASE, hex(((value >> (shift * 4)) & 0x0f) as u8));
    }
}

pub fn com1_hex_u64(value: u64) {
    put(COM1_BASE, b'0');
    put(COM1_BASE, b'x');
    for shift in (0..16).rev() {
        put(COM1_BASE, hex(((value >> (shift * 4)) & 0x0f) as u8));
    }
}

/// One COM1 line for a CPU. The lock covers the whole line so two CPUs
/// do not split it.
pub fn com1_cpu_report(index: u64, lapic: u32, bsp: bool) {
    lock_com1();
    com1_log("perelandra: cpu ");
    com1_dec(index);
    com1_log(" lapic ");
    com1_hex_u32(lapic);
    if bsp {
        com1_log(" bsp");
    }
    com1_log("\n");
    unlock_com1();
}

static COM1_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Acquire the COM1 lock. P9-1 callers hold it for one whole record.
/// Not recursive. Pair with [`com1_unlock`].
#[allow(dead_code)]
pub fn com1_lock() {
    lock_com1();
}

/// Release the COM1 lock taken by [`com1_lock`].
#[allow(dead_code)]
pub fn com1_unlock() {
    unlock_com1();
}

fn lock_com1() {
    while COM1_LOCK
        .compare_exchange_weak(
            false,
            true,
            core::sync::atomic::Ordering::Acquire,
            core::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock_com1() {
    COM1_LOCK.store(false, core::sync::atomic::Ordering::Release);
}

/// Raw COM2 bytes. No escape layer: the bridge will frame this port itself.
pub fn com2_raw(bytes: &[u8]) {
    for byte in bytes {
        put(COM2_BASE, *byte);
    }
}

fn hex(nibble: u8) -> u8 {
    let nibble = nibble & 0x0f;
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

fn put(base: u16, byte: u8) {
    #[cfg(feature = "qemu")]
    unsafe {
        let mut spins = 0u32;
        while inb(base + 5) & 0x20 == 0 {
            spins += 1;
            if spins > 100_000 {
                return;
            }
        }
        outb(base, byte);
    }
    #[cfg(not(feature = "qemu"))]
    {
        let _ = (base, byte);
    }
}
