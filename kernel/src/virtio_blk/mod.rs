// SPDX-License-Identifier: MIT OR Apache-2.0

//! QEMU virtio-blk driver. Allow-listed IDs only: `1af4:1001`, `1af4:1042`.
//!
//! Opcodes: IN, OUT, FLUSH, GET_ID. DISCARD, WRITE_ZEROES, and
//! SECURE_ERASE are denied. `VIRTIO_BLK_T_FLUSH` only if FLUSH was
//! negotiated. No AHCI, NVMe, SATA, or IDE probe.
//!
//! `kernel_main` does not call this module. `kernel/src/pci.rs` stays
//! integrator-owned and is not widened. This module reads PCI config
//! space itself and binds only the frozen pair.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering, fence};

use crate::heap;
use crate::limine_req;
use crate::x86::{inb, inl, inw, outb, outl, outw};

/// PCI vendor for virtio.
pub const VENDOR: u16 = 0x1af4;
/// Transitional virtio-blk.
pub const DEVICE_TRANSITIONAL: u16 = 0x1001;
/// Modern virtio-blk.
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
const QUEUE_MAX: u16 = 8;
const SPIN_LIMIT: u32 = 10_000_000;

const PCI_ADDR: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;
const PCI_CMD_IO: u16 = 1;
const PCI_CMD_MEM: u16 = 1 << 1;
const PCI_CMD_BM: u16 = 1 << 2;

const VIRTIO_PCI_CAP_COMMON: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY: u8 = 2;
const VIRTIO_PCI_CAP_ISR: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE: u8 = 4;

const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_FAILED: u8 = 128;

const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_F_VERSION_1_HI: u32 = 1; // bit 32

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

const BLK_S_OK: u8 = 0;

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

/// True only for the frozen allow-list pair.
pub const fn id_allowed(vendor: u16, device: u16) -> bool {
    vendor == VENDOR && (device == DEVICE_TRANSITIONAL || device == DEVICE_MODERN)
}

/// True for IN, OUT, FLUSH, and GET_ID only.
pub const fn opcode_allowed(opcode: u32) -> bool {
    matches!(
        opcode,
        VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_FLUSH | VIRTIO_BLK_T_GET_ID
    )
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut DEV: Device = Device::empty();

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

#[derive(Clone, Copy)]
enum Cfg {
    None,
    Legacy { iobase: u16, cfg_off: u16 },
    Modern {
        common: u64,
        notify: u64,
        notify_mult: u32,
        isr: u64,
        device: u64,
    },
}

struct Device {
    bound: bool,
    flush_ok: bool,
    modern: bool,
    capacity: u64,
    qsz: u16,
    last_used: u16,
    cfg: Cfg,
    desc_phys: u64,
    avail_phys: u64,
    used_phys: u64,
    hdr_phys: u64,
    data_phys: u64,
    status_phys: u64,
    id_phys: u64,
    hhdm: u64,
}

impl Device {
    const fn empty() -> Self {
        Self {
            bound: false,
            flush_ok: false,
            modern: false,
            capacity: 0,
            qsz: 0,
            last_used: 0,
            cfg: Cfg::None,
            desc_phys: 0,
            avail_phys: 0,
            used_phys: 0,
            hdr_phys: 0,
            data_phys: 0,
            status_phys: 0,
            id_phys: 0,
            hhdm: 0,
        }
    }
}

/// Bind one allow-listed function. Fail closed on any other ID.
pub fn bind(vendor: u16, device: u16) -> Result<(), &'static str> {
    if !id_allowed(vendor, device) {
        return Err("virtio-blk id not allow-listed");
    }
    let _g = lock();
    unsafe {
        if DEV.bound {
            return Ok(());
        }
    }
    let loc = find_function(vendor, device).ok_or("virtio-blk function not found")?;
    enable_pci(loc.0, loc.1, loc.2)?;
    let hhdm = limine_req::hhdm_offset().ok_or("no higher-half map")?;
    let mut dev = Device::empty();
    dev.hhdm = hhdm;
    setup_cfg(&mut dev, loc.0, loc.1, loc.2, device)?;
    negotiate(&mut dev)?;
    alloc_rings(&mut dev)?;
    setup_queue(&mut dev)?;
    driver_ok(&mut dev)?;
    unsafe {
        DEV = dev;
    }
    Ok(())
}

/// True after a successful [`bind`].
pub fn is_bound() -> bool {
    unsafe { DEV.bound }
}

/// Capacity in 512-byte sectors. Zero until bind.
pub fn capacity_sectors() -> u64 {
    unsafe { DEV.capacity }
}

/// True only when `VIRTIO_BLK_F_FLUSH` was negotiated.
pub fn flush_negotiated() -> bool {
    unsafe { DEV.flush_ok }
}

/// Read sectors. `buf` length must be a multiple of 512.
pub fn read(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    io(VIRTIO_BLK_T_IN, lba, buf)
}

/// Write sectors. Callers must pass the write guard first.
pub fn write(lba: u64, buf: &[u8]) -> Result<(), &'static str> {
    if buf.len() % SECTOR != 0 || buf.is_empty() {
        return Err("virtio-blk write length");
    }
    let _g = lock();
    let mut off = 0usize;
    let mut sector = lba;
    while off < buf.len() {
        let chunk = core::cmp::min(PAGE as usize, buf.len() - off);
        unsafe {
            if !DEV.bound {
                return Err("virtio-blk not bound");
            }
            copy_to_phys(DEV.data_phys, DEV.hhdm, &buf[off..off + chunk]);
            submit_locked(VIRTIO_BLK_T_OUT, sector, chunk)?;
        }
        off += chunk;
        sector = sector
            .checked_add((chunk / SECTOR) as u64)
            .ok_or("virtio-blk lba overflow")?;
    }
    Ok(())
}

/// Flush. `committed` is allowed only after this succeeds.
/// Fails closed when FLUSH was not negotiated (volatile cache).
pub fn flush() -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !DEV.bound {
            return Err("virtio-blk not bound");
        }
        if !DEV.flush_ok {
            return Err("virtio-blk flush not negotiated");
        }
        submit_locked(VIRTIO_BLK_T_FLUSH, 0, 0)
    }
}

/// Read the 20-byte device id into `out`.
pub fn get_id(out: &mut [u8; 20]) -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !DEV.bound {
            return Err("virtio-blk not bound");
        }
        submit_locked(VIRTIO_BLK_T_GET_ID, 0, 20)?;
        copy_from_phys(DEV.id_phys, DEV.hhdm, out);
    }
    Ok(())
}

fn io(opcode: u32, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    if !opcode_allowed(opcode) {
        return Err("virtio-blk opcode denied");
    }
    if opcode != VIRTIO_BLK_T_IN {
        return Err("virtio-blk read opcode");
    }
    if buf.len() % SECTOR != 0 || buf.is_empty() {
        return Err("virtio-blk read length");
    }
    let _g = lock();
    let mut off = 0usize;
    let mut sector = lba;
    while off < buf.len() {
        let chunk = core::cmp::min(PAGE as usize, buf.len() - off);
        unsafe {
            if !DEV.bound {
                return Err("virtio-blk not bound");
            }
            submit_locked(VIRTIO_BLK_T_IN, sector, chunk)?;
            copy_from_phys(DEV.data_phys, DEV.hhdm, &mut buf[off..off + chunk]);
        }
        off += chunk;
        sector = sector
            .checked_add((chunk / SECTOR) as u64)
            .ok_or("virtio-blk lba overflow")?;
    }
    Ok(())
}

unsafe fn submit_locked(opcode: u32, sector: u64, data_len: usize) -> Result<(), &'static str> {
    unsafe {
        if !opcode_allowed(opcode) {
            return Err("virtio-blk opcode denied");
        }
        if opcode == VIRTIO_BLK_T_IN || opcode == VIRTIO_BLK_T_OUT {
            let sectors = (data_len / SECTOR) as u64;
            let end = sector
                .checked_add(sectors)
                .ok_or("virtio-blk lba overflow")?;
            if DEV.capacity != 0 && end > DEV.capacity {
                return Err("virtio-blk lba past capacity");
            }
        }
        write_hdr(opcode, sector);
        write_status(0xff);
        let n = if opcode == VIRTIO_BLK_T_FLUSH {
            fill_flush_desc()
        } else if opcode == VIRTIO_BLK_T_GET_ID {
            fill_id_desc()
        } else {
            fill_rw_desc(opcode, data_len)
        };
        let _ = n;
        push_avail(0);
        notify();
        wait_used()?;
        if read_status() != BLK_S_OK {
            return Err("virtio-blk request failed");
        }
        Ok(())
    }
}

unsafe fn write_hdr(opcode: u32, sector: u64) {
    unsafe {
        let p = (DEV.hdr_phys + DEV.hhdm) as *mut u8;
        write_le32(p, 0, opcode);
        write_le32(p, 4, 0);
        write_le64(p, 8, sector);
    }
}

unsafe fn write_status(v: u8) {
    unsafe {
        core::ptr::write_volatile((DEV.status_phys + DEV.hhdm) as *mut u8, v);
    }
}

unsafe fn read_status() -> u8 {
    unsafe { core::ptr::read_volatile((DEV.status_phys + DEV.hhdm) as *const u8) }
}

unsafe fn fill_rw_desc(opcode: u32, data_len: usize) -> u16 {
    unsafe {
        let data_write = opcode == VIRTIO_BLK_T_IN;
        write_desc(0, DEV.hdr_phys, 16, DESC_F_NEXT, 1);
        write_desc(
            1,
            DEV.data_phys,
            data_len as u32,
            DESC_F_NEXT | if data_write { DESC_F_WRITE } else { 0 },
            2,
        );
        write_desc(2, DEV.status_phys, 1, DESC_F_WRITE, 0);
        3
    }
}

unsafe fn fill_flush_desc() -> u16 {
    unsafe {
        write_desc(0, DEV.hdr_phys, 16, DESC_F_NEXT, 1);
        write_desc(1, DEV.status_phys, 1, DESC_F_WRITE, 0);
        2
    }
}

unsafe fn fill_id_desc() -> u16 {
    unsafe {
        write_desc(0, DEV.hdr_phys, 16, DESC_F_NEXT, 1);
        write_desc(1, DEV.id_phys, 20, DESC_F_NEXT | DESC_F_WRITE, 2);
        write_desc(2, DEV.status_phys, 1, DESC_F_WRITE, 0);
        3
    }
}

unsafe fn write_desc(i: u16, addr: u64, len: u32, flags: u16, next: u16) {
    unsafe {
        let p = (DEV.desc_phys + DEV.hhdm) as *mut u8;
        let off = (i as usize) * 16;
        write_le64(p, off, addr);
        write_le32(p, off + 8, len);
        write_le16(p, off + 12, flags);
        write_le16(p, off + 14, next);
    }
}

unsafe fn push_avail(head: u16) {
    unsafe {
        let p = (DEV.avail_phys + DEV.hhdm) as *mut u8;
        let idx = read_le16(p, 2);
        let slot = 4 + ((idx % DEV.qsz) as usize) * 2;
        write_le16(p, slot, head);
        fence(Ordering::SeqCst);
        write_le16(p, 2, idx.wrapping_add(1));
        fence(Ordering::SeqCst);
    }
}

unsafe fn wait_used() -> Result<(), &'static str> {
    unsafe {
        let p = (DEV.used_phys + DEV.hhdm) as *const u8;
        let mut spins = 0u32;
        loop {
            fence(Ordering::SeqCst);
            let idx = read_le16(p, 2);
            if idx != DEV.last_used {
                DEV.last_used = idx;
                return Ok(());
            }
            spins = spins.saturating_add(1);
            if spins > SPIN_LIMIT {
                return Err("virtio-blk timeout");
            }
            core::hint::spin_loop();
        }
    }
}

unsafe fn notify() {
    unsafe {
        match DEV.cfg {
            Cfg::Legacy { iobase, .. } => {
                outw(iobase + 16, 0);
            }
            Cfg::Modern {
                common,
                notify,
                notify_mult,
                ..
            } => {
                let off = mmio_r16(common + 0x1e) as u64;
                let addr = notify + off * (notify_mult as u64);
                mmio_w16(addr, 0);
            }
            Cfg::None => {}
        }
    }
}

fn find_function(vendor: u16, device: u16) -> Option<(u8, u8, u8)> {
    for dev in 0..32u8 {
        let header = pci_r32(0, dev, 0, 0x0c);
        let multi = ((header >> 16) & 0x80) != 0;
        let funcs = if multi { 8 } else { 1 };
        for func in 0..funcs {
            let id = pci_r32(0, dev, func, 0x00);
            let v = (id & 0xffff) as u16;
            if v == 0xffff {
                continue;
            }
            let d = (id >> 16) as u16;
            if v == vendor && d == device && id_allowed(v, d) {
                return Some((0, dev, func));
            }
        }
    }
    None
}

fn enable_pci(bus: u8, dev: u8, func: u8) -> Result<(), &'static str> {
    let cmd = pci_r16(bus, dev, func, 0x04);
    pci_w16(bus, dev, func, 0x04, cmd | PCI_CMD_IO | PCI_CMD_MEM | PCI_CMD_BM);
    let back = pci_r16(bus, dev, func, 0x04);
    if back & PCI_CMD_BM == 0 {
        return Err("virtio-blk bus master off");
    }
    Ok(())
}

fn setup_cfg(
    devc: &mut Device,
    bus: u8,
    dev: u8,
    func: u8,
    device_id: u16,
) -> Result<(), &'static str> {
    if let Some(modern) = find_modern_caps(devc, bus, dev, func)? {
        devc.cfg = modern;
        devc.modern = true;
        return Ok(());
    }
    if device_id != DEVICE_TRANSITIONAL {
        return Err("virtio-blk modern caps missing");
    }
    let bar0 = pci_r32(bus, dev, func, 0x10);
    if bar0 & 1 == 0 {
        return Err("virtio-blk legacy bar is not i/o");
    }
    let iobase = (bar0 & 0xfffc) as u16;
    if iobase == 0 {
        return Err("virtio-blk legacy iobase");
    }
    let cfg_off = if has_msix(bus, dev, func) { 24 } else { 20 };
    devc.cfg = Cfg::Legacy { iobase, cfg_off };
    devc.modern = false;
    Ok(())
}

fn find_modern_caps(
    devc: &mut Device,
    bus: u8,
    dev: u8,
    func: u8,
) -> Result<Option<Cfg>, &'static str> {
    let status = pci_r16(bus, dev, func, 0x06);
    if status & (1 << 4) == 0 {
        return Ok(None);
    }
    let mut ptr = (pci_r32(bus, dev, func, 0x34) & 0xff) as u8;
    let mut common = 0u64;
    let mut notify = 0u64;
    let mut notify_mult = 0u32;
    let mut isr = 0u64;
    let mut device = 0u64;
    let mut hops = 0u8;
    while ptr >= 0x40 && hops < 48 {
        hops += 1;
        let cap = pci_r32(bus, dev, func, ptr);
        let id = (cap & 0xff) as u8;
        let next = ((cap >> 8) & 0xff) as u8;
        if id == 0x09 {
            let cfg_type = ((cap >> 24) & 0xff) as u8;
            let bar = pci_r8(bus, dev, func, ptr + 4);
            let offset = pci_r32(bus, dev, func, ptr + 8);
            let length = pci_r32(bus, dev, func, ptr + 12);
            if length == 0 {
                ptr = next;
                continue;
            }
            let base = map_bar(devc, bus, dev, func, bar, offset, length)?;
            match cfg_type {
                VIRTIO_PCI_CAP_COMMON => common = base,
                VIRTIO_PCI_CAP_NOTIFY => {
                    notify = base;
                    notify_mult = pci_r32(bus, dev, func, ptr + 16);
                }
                VIRTIO_PCI_CAP_ISR => isr = base,
                VIRTIO_PCI_CAP_DEVICE => device = base,
                _ => {}
            }
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
    }
    if common != 0 && notify != 0 && isr != 0 && device != 0 {
        Ok(Some(Cfg::Modern {
            common,
            notify,
            notify_mult,
            isr,
            device,
        }))
    } else {
        Ok(None)
    }
}

fn map_bar(
    devc: &mut Device,
    bus: u8,
    pci_dev: u8,
    func: u8,
    bar: u8,
    offset: u32,
    length: u32,
) -> Result<u64, &'static str> {
    if bar > 5 {
        return Err("virtio-blk bar index");
    }
    let bar_off = 0x10 + bar * 4;
    let raw = pci_r32(bus, pci_dev, func, bar_off);
    if raw & 1 != 0 {
        return Err("virtio-blk modern bar is i/o");
    }
    let mut phys = (raw & 0xffff_fff0) as u64;
    if raw & 0x6 == 0x4 {
        let hi = pci_r32(bus, pci_dev, func, bar_off + 4);
        phys |= (hi as u64) << 32;
    }
    if phys == 0 {
        return Err("virtio-blk bar empty");
    }
    let start = phys.wrapping_add(offset as u64);
    let end = start
        .checked_add(length as u64)
        .ok_or("virtio-blk bar length")?;
    let mut page = start & !(PAGE - 1);
    while page < end {
        map_mmio(devc.hhdm, page)?;
        page = page.wrapping_add(PAGE);
        if page < PAGE {
            break;
        }
    }
    Ok(devc.hhdm.wrapping_add(start))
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

fn negotiate(devc: &mut Device) -> Result<(), &'static str> {
    set_status(devc, 0);
    set_status(devc, STATUS_ACK);
    set_status(devc, STATUS_ACK | STATUS_DRIVER);
    let (feat_lo, feat_hi) = read_features(devc);
    let mut want_lo = 0u32;
    let mut want_hi = 0u32;
    if feat_lo & VIRTIO_BLK_F_FLUSH != 0 {
        want_lo |= VIRTIO_BLK_F_FLUSH;
        devc.flush_ok = true;
    } else {
        devc.flush_ok = false;
    }
    if devc.modern {
        if feat_hi & VIRTIO_F_VERSION_1_HI == 0 {
            set_status(devc, STATUS_FAILED);
            return Err("virtio-blk VERSION_1 missing");
        }
        want_hi |= VIRTIO_F_VERSION_1_HI;
    }
    write_features(devc, want_lo, want_hi);
    if devc.modern {
        set_status(
            devc,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK,
        );
        if get_status(devc) & STATUS_FEATURES_OK == 0 {
            set_status(devc, STATUS_FAILED);
            return Err("virtio-blk FEATURES_OK rejected");
        }
    }
    devc.capacity = read_capacity(devc);
    Ok(())
}

fn alloc_rings(devc: &mut Device) -> Result<(), &'static str> {
    devc.desc_phys = alloc_frame_phys(devc.hhdm)?;
    devc.avail_phys = alloc_frame_phys(devc.hhdm)?;
    devc.used_phys = alloc_frame_phys(devc.hhdm)?;
    devc.hdr_phys = alloc_frame_phys(devc.hhdm)?;
    devc.data_phys = alloc_frame_phys(devc.hhdm)?;
    devc.status_phys = alloc_frame_phys(devc.hhdm)?;
    devc.id_phys = alloc_frame_phys(devc.hhdm)?;
    Ok(())
}

fn alloc_frame_phys(hhdm: u64) -> Result<u64, &'static str> {
    let virt = heap::alloc().ok_or("out of virtio-blk frames")? as u64;
    if virt < hhdm {
        return Err("virtio-blk frame");
    }
    Ok(virt - hhdm)
}

fn setup_queue(devc: &mut Device) -> Result<(), &'static str> {
    match devc.cfg {
        Cfg::Legacy { iobase, .. } => {
            unsafe {
                outw(iobase + 14, 0);
            }
            let device_qsz = unsafe { inw(iobase + 12) };
            if device_qsz == 0 {
                return Err("virtio-blk queue size 0");
            }
            if device_qsz as u64 * 16 > PAGE {
                return Err("virtio-blk legacy queue too large");
            }
            let desc_bytes = 16 * device_qsz as u64;
            let avail_off = desc_bytes;
            let used_off = align_up(avail_off + 6 + 2 * device_qsz as u64, PAGE);
            let span = used_off + 6 + 8 * device_qsz as u64;
            if span > 4 * PAGE {
                return Err("virtio-blk legacy ring span");
            }
            if !legacy_rings_contiguous(devc) {
                relocate_legacy_rings(devc)?;
            }
            let base = devc.desc_phys;
            devc.avail_phys = base + avail_off;
            devc.used_phys = base + used_off;
            unsafe {
                outl(iobase + 8, (base >> 12) as u32);
            }
            devc.qsz = device_qsz;
            zero_legacy_rings(devc);
            Ok(())
        }
        Cfg::Modern { common, .. } => {
            mmio_w16(common + 0x16, 0);
            let qsz = mmio_r16(common + 0x18);
            if qsz == 0 {
                return Err("virtio-blk queue size 0");
            }
            let use_sz = core::cmp::min(qsz, QUEUE_MAX);
            mmio_w16(common + 0x18, use_sz);
            mmio_w64(common + 0x20, devc.desc_phys);
            mmio_w64(common + 0x28, devc.avail_phys);
            mmio_w64(common + 0x30, devc.used_phys);
            mmio_w16(common + 0x1c, 1);
            devc.qsz = use_sz;
            zero_rings(devc);
            Ok(())
        }
        Cfg::None => Err("virtio-blk cfg missing"),
    }
}

fn legacy_rings_contiguous(devc: &Device) -> bool {
    devc.avail_phys == devc.desc_phys + PAGE
        && devc.used_phys == devc.desc_phys + 2 * PAGE
}

fn relocate_legacy_rings(devc: &mut Device) -> Result<(), &'static str> {
    let mut frames = [0u64; 32];
    let mut n = 0usize;
    while n < frames.len() {
        frames[n] = alloc_frame_phys(devc.hhdm)?;
        n += 1;
        if n >= 4 {
            for i in 0..=n - 4 {
                if frames[i + 1] == frames[i] + PAGE
                    && frames[i + 2] == frames[i] + 2 * PAGE
                    && frames[i + 3] == frames[i] + 3 * PAGE
                {
                    devc.desc_phys = frames[i];
                    devc.avail_phys = frames[i] + PAGE;
                    devc.used_phys = frames[i] + 2 * PAGE;
                    return Ok(());
                }
            }
        }
    }
    Err("virtio-blk legacy contiguous rings")
}

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

fn zero_rings(devc: &Device) {
    unsafe {
        core::ptr::write_bytes((devc.desc_phys + devc.hhdm) as *mut u8, 0, PAGE as usize);
        core::ptr::write_bytes((devc.avail_phys + devc.hhdm) as *mut u8, 0, PAGE as usize);
        core::ptr::write_bytes((devc.used_phys + devc.hhdm) as *mut u8, 0, PAGE as usize);
    }
}

fn zero_legacy_rings(devc: &Device) {
    unsafe {
        core::ptr::write_bytes((devc.desc_phys + devc.hhdm) as *mut u8, 0, (3 * PAGE) as usize);
    }
}

fn driver_ok(devc: &mut Device) -> Result<(), &'static str> {
    let mut st = STATUS_ACK | STATUS_DRIVER | STATUS_DRIVER_OK;
    if devc.modern {
        st |= STATUS_FEATURES_OK;
    }
    set_status(devc, st);
    devc.bound = true;
    devc.last_used = 0;
    Ok(())
}

fn set_status(devc: &Device, value: u8) {
    match devc.cfg {
        Cfg::Legacy { iobase, .. } => unsafe {
            outb(iobase + 18, value);
        },
        Cfg::Modern { common, .. } => mmio_w8(common + 0x14, value),
        Cfg::None => {}
    }
}

fn get_status(devc: &Device) -> u8 {
    match devc.cfg {
        Cfg::Legacy { iobase, .. } => unsafe { inb(iobase + 18) },
        Cfg::Modern { common, .. } => mmio_r8(common + 0x14),
        Cfg::None => 0,
    }
}

fn read_features(devc: &Device) -> (u32, u32) {
    match devc.cfg {
        Cfg::Legacy { iobase, .. } => unsafe { (inl(iobase), 0) },
        Cfg::Modern { common, .. } => {
            mmio_w32(common, 0);
            let lo = mmio_r32(common + 4);
            mmio_w32(common, 1);
            let hi = mmio_r32(common + 4);
            (lo, hi)
        }
        Cfg::None => (0, 0),
    }
}

fn write_features(devc: &Device, lo: u32, hi: u32) {
    match devc.cfg {
        Cfg::Legacy { iobase, .. } => unsafe {
            outl(iobase + 4, lo);
        },
        Cfg::Modern { common, .. } => {
            mmio_w32(common + 8, 0);
            mmio_w32(common + 0x0c, lo);
            mmio_w32(common + 8, 1);
            mmio_w32(common + 0x0c, hi);
        }
        Cfg::None => {}
    }
}

fn read_capacity(devc: &Device) -> u64 {
    match devc.cfg {
        Cfg::Legacy { iobase, cfg_off } => unsafe {
            let lo = inl(iobase + cfg_off) as u64;
            let hi = inl(iobase + cfg_off + 4) as u64;
            lo | (hi << 32)
        },
        Cfg::Modern { device, .. } => mmio_r64(device),
        Cfg::None => 0,
    }
}

fn has_msix(bus: u8, dev: u8, func: u8) -> bool {
    let status = pci_r16(bus, dev, func, 0x06);
    if status & (1 << 4) == 0 {
        return false;
    }
    let mut ptr = (pci_r32(bus, dev, func, 0x34) & 0xff) as u8;
    let mut hops = 0u8;
    while ptr >= 0x40 && hops < 48 {
        hops += 1;
        let cap = pci_r32(bus, dev, func, ptr);
        if (cap & 0xff) as u8 == 0x11 {
            return true;
        }
        let next = ((cap >> 8) & 0xff) as u8;
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
    }
    false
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
fn mmio_r64(addr: u64) -> u64 {
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}
fn mmio_w64(addr: u64, v: u64) {
    unsafe { core::ptr::write_volatile(addr as *mut u64, v) }
}

unsafe fn write_le16(base: *mut u8, off: usize, v: u16) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), base.add(off), 2);
    }
}
unsafe fn write_le32(base: *mut u8, off: usize, v: u32) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), base.add(off), 4);
    }
}
unsafe fn write_le64(base: *mut u8, off: usize, v: u64) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), base.add(off), 8);
    }
}
unsafe fn read_le16(base: *const u8, off: usize) -> u16 {
    unsafe {
        let mut b = [0u8; 2];
        core::ptr::copy_nonoverlapping(base.add(off), b.as_mut_ptr(), 2);
        u16::from_le_bytes(b)
    }
}

unsafe fn copy_to_phys(phys: u64, hhdm: u64, src: &[u8]) {
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), (phys + hhdm) as *mut u8, src.len());
    }
}
unsafe fn copy_from_phys(phys: u64, hhdm: u64, dst: &mut [u8]) {
    unsafe {
        core::ptr::copy_nonoverlapping((phys + hhdm) as *const u8, dst.as_mut_ptr(), dst.len());
    }
}
