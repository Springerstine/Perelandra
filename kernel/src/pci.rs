// SPDX-License-Identifier: MIT OR Apache-2.0

//! PCI allow-list for bus 0.
//!
//! Every function that is not qemu-xhci, a QEMU display, or virtio-blk
//! (`1af4:1001` transitional, `1af4:1042` modern) has I/O decode, memory
//! decode, and bus master cleared in the command register. The command
//! word is read back. Bridges are not walked. No other virtio ID is
//! allowed, including virtio-net.

use crate::uart::{com1_dec, com1_hex_u32, com1_log};
use crate::x86::{inl, inw, outl, outw};

const ADDR: u16 = 0xcf8;
const DATA: u16 = 0xcfc;
const IO_SPACE: u16 = 1;
const MEM_SPACE: u16 = 1 << 1;
const BUS_MASTER: u16 = 1 << 2;
const DECODE: u16 = IO_SPACE | MEM_SPACE | BUS_MASTER;

pub fn apply() -> Result<(), &'static str> {
    let mut cleared = 0u64;
    let mut functions = 0u64;
    for dev in 0..32u8 {
        let header = read32(0, dev, 0, 0x0c);
        let multi = ((header >> 16) & 0x80) != 0;
        let funcs = if multi { 8 } else { 1 };
        for func in 0..funcs {
            let id = read32(0, dev, func, 0x00);
            let vendor = (id & 0xffff) as u16;
            if vendor == 0xffff {
                continue;
            }
            let device = (id >> 16) as u16;
            let allow = allowed(vendor, device);
            if !allow {
                let command = read16(0, dev, func, 0x04);
                write16(0, dev, func, 0x04, command & !DECODE);
            }
            let back = read16(0, dev, func, 0x04);
            report(dev, func, vendor, device, back, allow);
            functions += 1;
            if !allow {
                if back & DECODE != 0 {
                    com1_log("perelandra: pci readback bad\n");
                    return Err("pci command not cleared");
                }
                cleared += 1;
            }
        }
    }
    if functions == 0 || cleared == 0 {
        return Err("pci scan saw nothing to clear");
    }
    com1_log("perelandra: pci readback ok cleared ");
    com1_dec(cleared);
    com1_log("\n");
    Ok(())
}

fn allowed(vendor: u16, device: u16) -> bool {
    matches!(
        (vendor, device),
        (0x1b36, 0x000d)
            | (0x1234, 0x1111)
            | (0x1b36, 0x0100)
            | (0x1af4, 0x1001)
            | (0x1af4, 0x1042)
    )
}

fn report(dev: u8, func: u8, vendor: u16, device: u16, command: u16, allow: bool) {
    let io = u64::from(command & IO_SPACE != 0);
    let mem = u64::from(command & MEM_SPACE != 0);
    let bm = u64::from(command & BUS_MASTER != 0);
    com1_log("perelandra: pci dev ");
    com1_dec(dev as u64);
    com1_log(" func ");
    com1_dec(func as u64);
    com1_log(" id ");
    com1_hex_u32(vendor as u32);
    com1_log(":");
    com1_hex_u32(device as u32);
    com1_log(" cmd ");
    com1_hex_u32(command as u32);
    com1_log(" io ");
    com1_dec(io);
    com1_log(" mem ");
    com1_dec(mem);
    com1_log(" bm ");
    com1_dec(bm);
    com1_log(if allow { " allow\n" } else { " cleared\n" });
}

fn read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    unsafe {
        outl(ADDR, address(bus, dev, func, offset));
        inl(DATA)
    }
}

fn read16(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    unsafe {
        outl(ADDR, address(bus, dev, func, offset));
        inw(DATA + u16::from(offset & 2))
    }
}

fn write16(bus: u8, dev: u8, func: u8, offset: u8, value: u16) {
    unsafe {
        outl(ADDR, address(bus, dev, func, offset));
        outw(DATA + u16::from(offset & 2), value);
    }
}

fn address(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    (1 << 31)
        | (u32::from(bus) << 16)
        | (u32::from(dev) << 11)
        | (u32::from(func) << 8)
        | u32::from(offset & 0xfc)
}
