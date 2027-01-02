// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISA 16550 UARTs.
//!
//! COM1 (`0x3F8`) and COM2 (`0x2F8`) are programmed only when the `qemu`
//! feature is on. That feature is the QEMU q35 build. It is not a PCIe
//! serial driver.
//!
//! COM1 is the log. Its payload is escaped so a later kill sequence cannot
//! be produced by ordinary log text: printable ASCII passes through, `\`
//! becomes `\\`, and every other byte becomes `\xHH`. A newline is still a
//! CR LF. COM2 is the port a QEMU host bridge may use later. This slice does
//! not speak that protocol. Both ports leave the interrupt enable register
//! at 0. Only the QEMU build polls the COM1 receive buffer, for the kill
//! byte sequence. Serial input never approves an action.
//!
//! COM1 lock contract (P9-1, DA-PER9-2): every COM1 record from every CPU
//! is written while the lock is held. The lock is not recursive across
//! CPUs. A record stays locked until its newline, so a multi-call line from
//! one CPU cannot be split by another CPU. [`com1_lock`] / [`com1_unlock`]
//! still cover an explicit whole-record hold.
//!
//! DA-PER9-1 is not a UART change: an AP loads kernel CR3 and its own
//! GDT/TSS/IDT/stacks before it prints. See `ap` and `cpu`.

#[cfg(feature = "qemu")]
use crate::x86::{inb, outb};

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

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
    if text.is_empty() {
        return;
    }
    begin_write();
    let mut ended_nl = false;
    for byte in text.bytes() {
        match byte {
            b'\n' => {
                put(COM1_BASE, b'\r');
                put(COM1_BASE, b'\n');
                ended_nl = true;
            }
            0x20..=0x7e if byte != b'\\' => {
                put(COM1_BASE, byte);
                ended_nl = false;
            }
            b'\\' => {
                put(COM1_BASE, b'\\');
                put(COM1_BASE, b'\\');
                ended_nl = false;
            }
            _ => {
                put(COM1_BASE, b'\\');
                put(COM1_BASE, b'x');
                put(COM1_BASE, hex(byte >> 4));
                put(COM1_BASE, hex(byte & 0x0f));
                ended_nl = false;
            }
        }
    }
    finish_write(ended_nl);
}

pub fn com1_dec(mut value: u64) {
    begin_write();
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if value == 0 {
        put(COM1_BASE, b'0');
        finish_write(false);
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
    finish_write(false);
}

pub fn com1_hex_u32(value: u32) {
    begin_write();
    put(COM1_BASE, b'0');
    put(COM1_BASE, b'x');
    for shift in (0..8).rev() {
        put(COM1_BASE, hex(((value >> (shift * 4)) & 0x0f) as u8));
    }
    finish_write(false);
}

pub fn com1_hex_u64(value: u64) {
    begin_write();
    put(COM1_BASE, b'0');
    put(COM1_BASE, b'x');
    for shift in (0..16).rev() {
        put(COM1_BASE, hex(((value >> (shift * 4)) & 0x0f) as u8));
    }
    finish_write(false);
}

/// Lower-case hex bytes with no prefix.
pub fn com1_hex(bytes: &[u8]) {
    begin_write();
    for &b in bytes {
        put(COM1_BASE, hex(b >> 4));
        put(COM1_BASE, hex(b & 0x0f));
    }
    finish_write(false);
}

/// Guest text on one line. Printable ASCII passes through, `\` becomes
/// `\\`, and every other byte, newline included, becomes `\xHH`.
pub fn com1_text(bytes: &[u8]) {
    begin_write();
    for &b in bytes {
        if b == b'\\' {
            put(COM1_BASE, b'\\');
            put(COM1_BASE, b'\\');
        } else if (0x20..=0x7e).contains(&b) {
            put(COM1_BASE, b);
        } else {
            for c in [b'\\', b'x', hex(b >> 4), hex(b & 0x0f)] {
                put(COM1_BASE, c);
            }
        }
    }
    finish_write(false);
}

/// One received COM1 byte. Exists only in the QEMU build.
#[cfg(feature = "qemu")]
pub fn com1_rx() -> Option<u8> {
    unsafe {
        let lsr = inb(COM1_BASE + 5);
        if lsr != 0xff && lsr & 1 != 0 { Some(inb(COM1_BASE)) } else { None }
    }
}

/// One COM1 line for a CPU. The lock covers the whole line so two CPUs
/// do not split it.
pub fn com1_cpu_report(index: u64, lapic: u32, bsp: bool) {
    com1_lock();
    com1_log("perelandra: cpu ");
    com1_dec(index);
    com1_log(" lapic ");
    com1_hex_u32(lapic);
    if bsp {
        com1_log(" bsp");
    }
    com1_log("\n");
    com1_unlock();
}

static COM1_LOCK: AtomicBool = AtomicBool::new(false);
static COM1_OWNER: AtomicU32 = AtomicU32::new(0);
static COM1_EXPLICIT: AtomicU32 = AtomicU32::new(0);
static COM1_OPEN: AtomicBool = AtomicBool::new(false);

/// Acquire the COM1 lock. P9-1 callers hold it for one whole record.
/// Not recursive. Pair with [`com1_unlock`].
pub fn com1_lock() {
    acquire_owner();
    COM1_EXPLICIT.fetch_add(1, Ordering::Relaxed);
}

/// Release the COM1 lock taken by [`com1_lock`].
pub fn com1_unlock() {
    let prev = COM1_EXPLICIT.load(Ordering::Relaxed);
    if prev > 0 {
        COM1_EXPLICIT.store(prev - 1, Ordering::Relaxed);
    }
    release_if_idle();
}

fn begin_write() {
    acquire_owner();
}

fn finish_write(ended_nl: bool) {
    COM1_OPEN.store(!ended_nl, Ordering::Relaxed);
    release_if_idle();
}

fn this_owner() -> u32 {
    // CPUID.01H:EBX[31:24] is the initial APIC id. That identity is stable
    // before the LAPIC is mapped, and it is unique for the CPUs this kernel supports.
    let ebx: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx:e}, ebx",
            "pop rbx",
            inout("eax") 1u32 => _,
            ebx = lateout(reg) ebx,
            lateout("ecx") _,
            lateout("edx") _,
            options(nomem, preserves_flags),
        );
    }
    (ebx >> 24) + 1
}

fn acquire_owner() {
    let me = this_owner();
    loop {
        let owner = COM1_OWNER.load(Ordering::Acquire);
        if owner == me {
            return;
        }
        if owner == 0
            && COM1_LOCK
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            COM1_OWNER.store(me, Ordering::Release);
            return;
        }
        crate::sync::spin_wait();
    }
}

fn release_if_idle() {
    if COM1_EXPLICIT.load(Ordering::Relaxed) == 0 && !COM1_OPEN.load(Ordering::Relaxed) {
        COM1_OWNER.store(0, Ordering::Release);
        COM1_LOCK.store(false, Ordering::Release);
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
