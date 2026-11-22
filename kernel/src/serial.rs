// SPDX-License-Identifier: MIT OR Apache-2.0

//! COM1, 115200 8N1. This is the D1 logger.

use crate::x86::{inb, outb};

const COM1: u16 = 0x3f8;

pub fn init() {
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x80);
    outb(COM1 + 0, 0x01);
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03);
    outb(COM1 + 2, 0xc7);
    outb(COM1 + 4, 0x0b);
}

pub fn write_str(text: &str) {
    for byte in text.bytes() {
        if byte == b'\n' {
            write_byte(b'\r');
        }
        write_byte(byte);
    }
}

fn write_byte(byte: u8) {
    let mut spins = 0u32;
    while inb(COM1 + 5) & 0x20 == 0 {
        spins += 1;
        if spins > 100_000 {
            return;
        }
    }
    outb(COM1, byte);
}
