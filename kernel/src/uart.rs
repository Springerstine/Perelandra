// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISA 16550 UARTs.
//!
//! COM1 (`0x3F8`) is the log. In QEMU its payload is escaped so a later
//! kill sequence cannot be produced by ordinary log text: printable ASCII
//! passes through, `\` becomes `\\`, and every other byte becomes `\xHH`.
//! A newline is still a CR LF.
//!
//! COM2 (`0x2F8`) is the QEMU-only port a host bridge may use later. This
//! slice does not speak that protocol. Both ports leave the interrupt
//! enable register at 0 and never read the receive buffer.

use crate::x86::{inb, outb};

const COM1_BASE: u16 = 0x3f8;
const COM2_BASE: u16 = 0x2f8;

pub fn init() {
    init_port(COM1_BASE);
    init_port(COM2_BASE);
}

fn init_port(base: u16) {
    outb(base + 1, 0x00);
    outb(base + 3, 0x80);
    outb(base + 0, 0x01);
    outb(base + 1, 0x00);
    outb(base + 3, 0x03);
    outb(base + 2, 0xc7);
    outb(base + 4, 0x0b);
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
    let mut spins = 0u32;
    while inb(base + 5) & 0x20 == 0 {
        spins += 1;
        if spins > 100_000 {
            return;
        }
    }
    outb(base, byte);
}
