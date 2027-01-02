// SPDX-License-Identifier: MIT OR Apache-2.0

//! QEMU virtio-blk driver, modern PCI transport. Allow-listed IDs only:
//! `1af4:1001` and `1af4:1042`.
//!
//! Opcodes: IN, OUT, FLUSH, GET_ID. DISCARD, WRITE_ZEROES, and
//! SECURE_ERASE are denied. Every write checks the write guard here, at
//! the last step before the device. The driver binds only in the QEMU
//! build and only when exactly one allow-listed function exists.

#![allow(dead_code)]

use core::sync::atomic::{Ordering, fence};

use crate::heap;
use crate::limine_req;
use crate::sync::SpinLock;
use crate::x86::{inl, inw, outl, outw};

pub const VENDOR: u16 = 0x1af4;
pub const DEVICE_TRANSITIONAL: u16 = 0x1001;
pub const DEVICE_MODERN: u16 = 0x1042;

pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;
pub const VIRTIO_BLK_T_WRITE_ZEROES: u32 = 13;
pub const VIRTIO_BLK_T_SECURE_ERASE: u32 = 14;

const SECTOR: usize = 512;
const PAGE: u64 = 4096;
const QUEUE_SIZE: u16 = 8;
const IO_TIMEOUT_MS: u64 = 5000;
const MAX_BAR_MAP: u32 = 1 << 20;

const PCI_ADDR: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;
const PCI_CMD_MEM: u16 = 1 << 1;
const PCI_CMD_BM: u16 = 1 << 2;
const PCI_CMD_INTX_OFF: u16 = 1 << 10;

const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_FAILED: u8 = 128;

const VIRTIO_BLK_F_RO: u32 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_F_VERSION_1_HI: u32 = 1;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const GLOBAL: u64 = 1 << 8;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
const TABLE: u64 = PRESENT | WRITE | ACCESSED;
const MMIO: u64 = PRESENT | WRITE | ACCESSED | DIRTY | NX | GLOBAL | PCD | PWT;

/// True only for the allow-list pair.
pub const fn id_allowed(vendor: u16, device: u16) -> bool {
    vendor == VENDOR && (device == DEVICE_TRANSITIONAL || device == DEVICE_MODERN)
}

/// True for IN, OUT, FLUSH, and GET_ID only.
pub const fn opcode_allowed(opcode: u32) -> bool {
    matches!(opcode, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_FLUSH | VIRTIO_BLK_T_GET_ID)
}

#[derive(Clone, Copy)]
struct Device {
    bound: bool,
    tried: bool,
    flush_ok: bool,
    capacity: u64,
    avail_idx: u16,
    used_idx: u16,
    common: u64,
    notify: u64,
    hhdm: u64,
    desc: u64,
    avail: u64,
    used: u64,
    hdr: u64,
    data: u64,
}

const EMPTY: Device = Device {
    bound: false, tried: false, flush_ok: false, capacity: 0, avail_idx: 0, used_idx: 0,
    common: 0, notify: 0, hhdm: 0, desc: 0, avail: 0, used: 0, hdr: 0, data: 0,
};

static DEV: SpinLock<Device> = SpinLock::new(EMPTY);

/// Bind the one allow-listed function. Fails closed on zero or several.
pub fn bind() -> Result<(), &'static str> {
    if !cfg!(feature = "qemu") {
        return Err("virtio-blk is qemu only");
    }
    let mut d = DEV.lock();
    if d.tried {
        return Err("virtio-blk bind already tried");
    }
    d.tried = true;
    let (dev, func) = find_one()?;
    let id = pci_r32(0, dev, func, 0);
    if !id_allowed(id as u16, (id >> 16) as u16) {
        return Err("virtio-blk id not allow-listed");
    }
    d.hhdm = limine_req::hhdm_offset().ok_or("no higher-half map")?;
    let cmd = pci_r16(0, dev, func, 0x04);
    pci_w16(0, dev, func, 0x04, cmd | PCI_CMD_MEM | PCI_CMD_BM | PCI_CMD_INTX_OFF);
    let back = pci_r16(0, dev, func, 0x04);
    let result = if back & (PCI_CMD_MEM | PCI_CMD_BM) != PCI_CMD_MEM | PCI_CMD_BM {
        Err("virtio-blk pci command")
    } else {
        setup(&mut d, dev, func)
    };
    if result.is_err() {
        if d.common != 0 {
            mmio_w8(d.common + 0x14, STATUS_FAILED);
        }
        pci_w16(0, dev, func, 0x04, cmd & !PCI_CMD_BM);
        d.bound = false;
        d.flush_ok = false;
    }
    result
}

pub fn is_bound() -> bool {
    DEV.lock().bound
}

pub fn capacity_sectors() -> u64 {
    let d = DEV.lock();
    if d.bound { d.capacity } else { 0 }
}

/// True only when `VIRTIO_BLK_F_FLUSH` was negotiated on a writable disk.
pub fn flush_negotiated() -> bool {
    let d = DEV.lock();
    d.bound && d.flush_ok
}

fn check_len(len: usize) -> Result<u64, &'static str> {
    if len == 0 || len % SECTOR != 0 {
        return Err("virtio-blk length");
    }
    Ok((len / SECTOR) as u64)
}

pub fn read(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    let sectors = check_len(buf.len())?;
    let mut d = DEV.lock();
    d.check_range(lba, sectors)?;
    let mut at = lba;
    for chunk in buf.chunks_mut(PAGE as usize) {
        d.submit(VIRTIO_BLK_T_IN, at, chunk.len())?;
        unsafe { core::ptr::copy_nonoverlapping((d.data + d.hhdm) as *const u8, chunk.as_mut_ptr(), chunk.len()) };
        at += (chunk.len() / SECTOR) as u64;
    }
    Ok(())
}

/// Write sectors. The write guard decides here for every caller.
pub fn write(lba: u64, buf: &[u8]) -> Result<(), &'static str> {
    let sectors = check_len(buf.len())?;
    let mut d = DEV.lock();
    d.check_range(lba, sectors)?;
    if !d.flush_ok {
        return Err("virtio-blk flush not negotiated");
    }
    if !crate::write_guard::allow_write(lba, sectors) {
        return Err("virtio-blk write denied");
    }
    let mut at = lba;
    for chunk in buf.chunks(PAGE as usize) {
        unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), (d.data + d.hhdm) as *mut u8, chunk.len()) };
        d.submit(VIRTIO_BLK_T_OUT, at, chunk.len())?;
        at += (chunk.len() / SECTOR) as u64;
    }
    Ok(())
}

pub fn flush() -> Result<(), &'static str> {
    let mut d = DEV.lock();
    if !d.bound {
        return Err("virtio-blk not bound");
    }
    if !d.flush_ok {
        return Err("virtio-blk flush not negotiated");
    }
    d.submit(VIRTIO_BLK_T_FLUSH, 0, 0)
}

pub fn get_id(out: &mut [u8; 20]) -> Result<(), &'static str> {
    let mut d = DEV.lock();
    if !d.bound {
        return Err("virtio-blk not bound");
    }
    unsafe { core::ptr::write_bytes((d.data + d.hhdm) as *mut u8, 0, 20) };
    d.submit(VIRTIO_BLK_T_GET_ID, 0, 20)?;
    unsafe { core::ptr::copy_nonoverlapping((d.data + d.hhdm) as *const u8, out.as_mut_ptr(), 20) };
    Ok(())
}

/// Offer a raw opcode to the driver. Only a denied opcode is accepted
/// as input here, and the driver's own check refuses it.
pub fn probe_opcode(opcode: u32) -> Result<(), &'static str> {
    if opcode_allowed(opcode) {
        return Err("virtio-blk probe needs a denied opcode");
    }
    DEV.lock().submit(opcode, 0, 0)
}

impl Device {
    fn check_range(&self, lba: u64, sectors: u64) -> Result<(), &'static str> {
        if !self.bound {
            return Err("virtio-blk not bound");
        }
        match lba.checked_add(sectors) {
            Some(end) if end <= self.capacity => Ok(()),
            _ => Err("virtio-blk lba past capacity"),
        }
    }

    fn kill(&mut self, why: &'static str) -> Result<(), &'static str> {
        // A late completion could hit a reused buffer. Stop the device.
        mmio_w8(self.common + 0x14, 0);
        self.bound = false;
        self.flush_ok = false;
        Err(why)
    }

    fn set_desc(&self, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let p = self.desc + self.hhdm + i * 16;
        unsafe {
            core::ptr::write_volatile(p as *mut u64, addr);
            core::ptr::write_volatile((p + 8) as *mut u32, len);
            core::ptr::write_volatile((p + 12) as *mut u16, flags);
            core::ptr::write_volatile((p + 14) as *mut u16, next);
        }
    }

    fn submit(&mut self, opcode: u32, sector: u64, len: usize) -> Result<(), &'static str> {
        if !opcode_allowed(opcode) {
            return Err("virtio-blk opcode denied");
        }
        if !self.bound {
            return Err("virtio-blk not bound");
        }
        let hdr = self.hdr + self.hhdm;
        let status = (hdr + 64) as *mut u8;
        let avail = self.avail + self.hhdm;
        let used = self.used + self.hhdm;
        unsafe {
            core::ptr::write_volatile(hdr as *mut u32, opcode);
            core::ptr::write_volatile((hdr + 4) as *mut u32, 0);
            core::ptr::write_volatile((hdr + 8) as *mut u64, sector);
            core::ptr::write_volatile(status, 0xff);
            self.set_desc(0, self.hdr, 16, DESC_F_NEXT, 1);
            if opcode == VIRTIO_BLK_T_FLUSH {
                self.set_desc(1, self.hdr + 64, 1, DESC_F_WRITE, 0);
            } else {
                let w = if opcode == VIRTIO_BLK_T_OUT { 0 } else { DESC_F_WRITE };
                self.set_desc(1, self.data, len as u32, DESC_F_NEXT | w, 2);
                self.set_desc(2, self.hdr + 64, 1, DESC_F_WRITE, 0);
            }
            let slot = u64::from(self.avail_idx % QUEUE_SIZE);
            core::ptr::write_volatile((avail + 4 + slot * 2) as *mut u16, 0);
            fence(Ordering::SeqCst);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile((avail + 2) as *mut u16, self.avail_idx);
            fence(Ordering::SeqCst);
            mmio_w16(self.notify, 0);
            let last = self.used_idx;
            let idx = || core::ptr::read_volatile((used + 2) as *const u16);
            if !crate::clock::wait_until(IO_TIMEOUT_MS, || idx() != last) {
                return self.kill("virtio-blk timeout");
            }
            fence(Ordering::SeqCst);
            let id = core::ptr::read_volatile((used + 4 + u64::from(last % QUEUE_SIZE) * 8) as *const u32);
            if idx() != last.wrapping_add(1) || id != 0 {
                return self.kill("virtio-blk bad completion");
            }
            self.used_idx = last.wrapping_add(1);
            if core::ptr::read_volatile(status) != 0 {
                return Err("virtio-blk request failed");
            }
        }
        Ok(())
    }
}

fn find_one() -> Result<(u8, u8), &'static str> {
    let mut found = None;
    for dev in 0..32u8 {
        let multi = (pci_r32(0, dev, 0, 0x0c) >> 16) & 0x80 != 0;
        for func in 0..if multi { 8 } else { 1 } {
            let id = pci_r32(0, dev, func, 0);
            if id_allowed(id as u16, (id >> 16) as u16) {
                if found.is_some() {
                    return Err("more than one virtio-blk device");
                }
                found = Some((dev, func));
            }
        }
    }
    found.ok_or("no virtio-blk device")
}

fn setup(d: &mut Device, dev: u8, func: u8) -> Result<(), &'static str> {
    if pci_r16(0, dev, func, 0x06) & (1 << 4) == 0 {
        return Err("virtio-blk modern caps missing");
    }
    let mut ptr = (pci_r32(0, dev, func, 0x34) & 0xfc) as u8;
    let (mut notify, mut notify_len, mut mult, mut device) = (0u64, 0u32, 0u32, 0u64);
    let mut hops = 0;
    while ptr >= 0x40 && ptr <= 0xec && hops < 48 {
        hops += 1;
        let cap = pci_r32(0, dev, func, ptr);
        if cap & 0xff == 0x09 {
            let kind = (cap >> 24) as u8;
            let bar = (pci_r32(0, dev, func, ptr + 4) & 0xff) as u8;
            let offset = pci_r32(0, dev, func, ptr + 8);
            let length = pci_r32(0, dev, func, ptr + 12);
            match kind {
                1 if d.common == 0 && length >= 0x38 => d.common = map_bar(d.hhdm, dev, func, bar, offset, length)?,
                2 if notify == 0 && length >= 2 => {
                    notify = map_bar(d.hhdm, dev, func, bar, offset, length)?;
                    notify_len = length;
                    mult = pci_r32(0, dev, func, ptr + 16);
                }
                4 if device == 0 && length >= 8 => device = map_bar(d.hhdm, dev, func, bar, offset, length)?,
                _ => {}
            }
        }
        ptr = ((cap >> 8) & 0xfc) as u8;
    }
    if d.common == 0 || notify == 0 || device == 0 {
        return Err("virtio-blk modern caps missing");
    }
    let c = d.common;
    mmio_w8(c + 0x14, 0);
    if !crate::clock::wait_until(1000, || mmio_r8(c + 0x14) == 0) {
        return Err("virtio-blk reset timeout");
    }
    mmio_w8(c + 0x14, STATUS_ACK);
    mmio_w8(c + 0x14, STATUS_ACK | STATUS_DRIVER);
    mmio_w32(c, 0);
    let lo = mmio_r32(c + 4);
    mmio_w32(c, 1);
    let hi = mmio_r32(c + 4);
    if hi & VIRTIO_F_VERSION_1_HI == 0 {
        return Err("virtio-blk VERSION_1 missing");
    }
    d.flush_ok = lo & VIRTIO_BLK_F_FLUSH != 0 && lo & VIRTIO_BLK_F_RO == 0;
    mmio_w32(c + 8, 0);
    mmio_w32(c + 0x0c, lo & (VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_RO));
    mmio_w32(c + 8, 1);
    mmio_w32(c + 0x0c, VIRTIO_F_VERSION_1_HI);
    let st = STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK;
    mmio_w8(c + 0x14, st);
    if mmio_r8(c + 0x14) & STATUS_FEATURES_OK == 0 {
        return Err("virtio-blk FEATURES_OK rejected");
    }
    d.capacity = u64::from(mmio_r32(device)) | (u64::from(mmio_r32(device + 4)) << 32);
    if d.capacity == 0 {
        return Err("virtio-blk capacity 0");
    }
    d.desc = take_pt_frame(d.hhdm)?;
    d.avail = take_pt_frame(d.hhdm)?;
    d.used = take_pt_frame(d.hhdm)?;
    d.hdr = take_pt_frame(d.hhdm)?;
    d.data = take_pt_frame(d.hhdm)?;
    mmio_w16(c + 0x16, 0);
    if mmio_r16(c + 0x18) < QUEUE_SIZE {
        return Err("virtio-blk queue too small");
    }
    mmio_w16(c + 0x18, QUEUE_SIZE);
    mmio_w16(c + 0x1a, 0xffff);
    for (off, v) in [(0x20, d.desc), (0x28, d.avail), (0x30, d.used)] {
        mmio_w32(c + off, v as u32);
        mmio_w32(c + off + 4, (v >> 32) as u32);
    }
    let off = u64::from(mmio_r16(c + 0x1e)) * u64::from(mult);
    if off + 2 > u64::from(notify_len) {
        return Err("virtio-blk notify offset");
    }
    d.notify = notify + off;
    // No used-buffer interrupts. The driver polls.
    unsafe { core::ptr::write_volatile((d.avail + d.hhdm) as *mut u16, 1) };
    mmio_w16(c + 0x1c, 1);
    mmio_w8(c + 0x14, st | STATUS_DRIVER_OK);
    d.bound = true;
    Ok(())
}

fn map_bar(hhdm: u64, dev: u8, func: u8, bar: u8, offset: u32, length: u32) -> Result<u64, &'static str> {
    if bar > 5 || length > MAX_BAR_MAP {
        return Err("virtio-blk bar rejected");
    }
    let reg = 0x10 + bar * 4;
    let raw = pci_r32(0, dev, func, reg);
    if raw & 1 != 0 {
        return Err("virtio-blk modern bar is i/o");
    }
    let mut phys = u64::from(raw & 0xffff_fff0);
    if raw & 0x6 == 0x4 {
        if bar == 5 {
            return Err("virtio-blk bar rejected");
        }
        phys |= u64::from(pci_r32(0, dev, func, reg + 4)) << 32;
    }
    if phys == 0 || phys >= (1 << 46) {
        return Err("virtio-blk bar address");
    }
    let start = phys + u64::from(offset);
    let end = start + u64::from(length);
    let mut page = start & !(PAGE - 1);
    while page < end {
        map_mmio(hhdm, page)?;
        page += PAGE;
    }
    Ok(hhdm + start)
}

fn map_mmio(hhdm: u64, phys: u64) -> Result<(), &'static str> {
    if hhdm == 0 {
        return Err("hhdm");
    }
    let virt = hhdm.wrapping_add(phys);
    let mut table = read_cr3() & ADDR;
    for shift in [39u8, 30, 21] {
        let index = ((virt >> shift) & 0x1ff) as usize;
        let slot = entry(table, index, hhdm);
        let current = unsafe { core::ptr::read_volatile(slot) };
        let next = if current & PRESENT == 0 {
            let frame = take_pt_frame(hhdm)?;
            unsafe { core::ptr::write_volatile(slot, frame | TABLE) };
            frame
        } else if current & (1 << 7) != 0 {
            return Err("huge page in virtio-blk walk");
        } else {
            current & ADDR
        };
        table = next;
    }
    let index = ((virt >> 12) & 0x1ff) as usize;
    unsafe {
        let old = core::ptr::read_volatile(entry(table, index, hhdm));
        if old & PRESENT != 0 && old & PCD == 0 {
            return Err("virtio-blk bar overlaps ram");
        }
        core::ptr::write_volatile(entry(table, index, hhdm), (phys & ADDR) | MMIO);
        core::arch::asm!("invlpg [{addr}]", addr = in(reg) virt, options(nostack, preserves_flags));
    }
    Ok(())
}

fn take_pt_frame(hhdm: u64) -> Result<u64, &'static str> {
    let virt = heap::alloc().ok_or("out of virtio-blk page-table frames")? as u64;
    if virt < hhdm {
        return Err("virtio-blk page-table frame");
    }
    Ok(virt - hhdm)
}

fn entry(table: u64, index: usize, hhdm: u64) -> *mut u64 {
    (table.wrapping_add(hhdm) as *mut u64).wrapping_add(index)
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn pci_r32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    unsafe {
        outl(PCI_ADDR, pci_addr(bus, dev, func, offset));
        inl(PCI_DATA)
    }
}

fn pci_r16(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    unsafe {
        outl(PCI_ADDR, pci_addr(bus, dev, func, offset));
        inw(PCI_DATA + u16::from(offset & 2))
    }
}

fn pci_r8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    (pci_r32(bus, dev, func, offset) >> ((offset & 3) * 8)) as u8
}

fn pci_w16(bus: u8, dev: u8, func: u8, offset: u8, value: u16) {
    unsafe {
        outl(PCI_ADDR, pci_addr(bus, dev, func, offset));
        outw(PCI_DATA + u16::from(offset & 2), value);
    }
}

fn pci_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    (1 << 31)
        | (u32::from(bus) << 16)
        | (u32::from(dev) << 11)
        | (u32::from(func) << 8)
        | u32::from(offset & 0xfc)
}

fn mmio_r8(addr: u64) -> u8 {
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}
fn mmio_w8(addr: u64, v: u8) {
    unsafe { core::ptr::write_volatile(addr as *mut u8, v) }
}
fn mmio_r16(addr: u64) -> u16 {
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}
fn mmio_w16(addr: u64, v: u16) {
    unsafe { core::ptr::write_volatile(addr as *mut u16, v) }
}
fn mmio_r32(addr: u64) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}
fn mmio_w32(addr: u64, v: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, v) }
}
