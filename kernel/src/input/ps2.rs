// SPDX-License-Identifier: MIT OR Apache-2.0

//! Polled PS/2 keyboard driver on the 8042 controller.
//!
//! The controller translates to scan code set 1. Interrupts and the
//! second port stay off. The driver never sends the commands that put
//! software bytes into the output buffer (0xD2, 0xD3).

use crate::clock;
use crate::x86::{inb, outb};

const DATA: u16 = 0x60;
const STATUS: u16 = 0x64;

const OUT_FULL: u8 = 1 << 0;
const IN_FULL: u8 = 1 << 1;
const AUX: u8 = 1 << 5;
const ERRORS: u8 = 0xc0;

const WAIT_MS: u64 = 200;

fn status() -> u8 {
    // SAFETY: 0x64 is the 8042 status port.
    unsafe { inb(STATUS) }
}

fn data() -> u8 {
    // SAFETY: 0x60 is the 8042 data port.
    unsafe { inb(DATA) }
}

fn send(port: u16, value: u8) -> Result<(), &'static str> {
    if !clock::wait_until(WAIT_MS, || status() & IN_FULL == 0) {
        return Err("ps2 controller busy");
    }
    // SAFETY: callers pass only 0x60 or 0x64.
    unsafe { outb(port, value) };
    Ok(())
}

fn recv() -> Result<u8, &'static str> {
    if !clock::wait_until(WAIT_MS, || status() & OUT_FULL != 0) {
        return Err("ps2 no reply");
    }
    Ok(data())
}

fn drain() {
    for _ in 0..64 {
        if status() & OUT_FULL == 0 {
            break;
        }
        data();
    }
}

pub(super) fn init() -> Result<(), &'static str> {
    if status() == 0xff {
        return Err("ps2 controller absent");
    }
    send(STATUS, 0xad)?;
    send(STATUS, 0xa7)?;
    drain();
    send(STATUS, 0x20)?;
    let config = recv()?;
    // No interrupts, port 1 clock on, port 2 clock off, translation on.
    let want = (config & !0x13) | 0x20 | 0x40;
    send(STATUS, 0x60)?;
    send(DATA, want)?;
    send(STATUS, 0x20)?;
    if recv()? & 0x73 != want & 0x73 {
        return Err("ps2 config rejected");
    }
    send(STATUS, 0xae)?;
    drain();
    send(DATA, 0xf4)?;
    if recv()? != 0xfa {
        return Err("ps2 keyboard did not ack");
    }
    drain();
    Ok(())
}

/// One scan code from the keyboard, if one waits. Bytes from the second
/// port and bytes with an error flag are dropped.
pub(super) fn read() -> Option<u8> {
    for _ in 0..16 {
        let s = status();
        if s == 0xff || s & OUT_FULL == 0 {
            return None;
        }
        let b = data();
        if s & (AUX | ERRORS) == 0 {
            return Some(b);
        }
    }
    None
}
