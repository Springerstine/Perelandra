// SPDX-License-Identifier: MIT OR Apache-2.0

//! Block choke point, GPT parser, and data-partition superblock.
//!
//! Each writer owns one area. A write outside it, or a raw opcode that
//! is not on the allow-list, is refused and audited.

#![allow(dead_code)]

use crate::sha512::{self, sha512};
use crate::sync::{get_digest, get_u32, get_u64};
use crate::virtio_blk;
use crate::write_guard::{self, Area, UUID_LEN, Writer};

pub const SECTOR: usize = 512;

/// GPT type 7d3c1e52-9a4b-4f60-8e21-5c0d6b7a9f13 in on-disk byte order.
pub const DATA_TYPE: [u8; 16] = [
    0x52, 0x1e, 0x3c, 0x7d, 0x4b, 0x9a, 0x60, 0x4f, 0x8e, 0x21, 0x5c, 0x0d, 0x6b, 0x7a, 0x9f, 0x13,
];
const SUPER_MAGIC: &[u8; 8] = b"PERDATA1";
const SUPER_HASH: usize = 448;
const MAX_GPT_ENTRIES: u32 = 128;

pub fn read(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    virtio_blk::read(lba, buf)
}

/// Write inside the area that `writer` owns.
pub fn write(writer: Writer, lba: u64, buf: &[u8], command_id: u64) -> Result<(), &'static str> {
    let sectors = (buf.len() / SECTOR) as u64;
    if buf.is_empty() || buf.len() % SECTOR != 0 || !write_guard::allow_writer(writer, lba, sectors) {
        deny(writer, command_id, lba);
        return Err("blk write denied");
    }
    #[cfg(feature = "qemu")]
    if writer == Writer::Files && fault::hit(fault::WRITE) {
        return Err("blk injected write fault");
    }
    virtio_blk::write(lba, buf)
}

pub fn flush(writer: Writer) -> Result<(), &'static str> {
    #[cfg(feature = "qemu")]
    if writer == Writer::Files && fault::hit(fault::FLUSH) {
        return Err("blk injected flush fault");
    }
    let _ = writer;
    virtio_blk::flush()
}

/// Refuse a raw opcode outside the allow-list and audit it.
pub fn raw_opcode(opcode: u32, command_id: u64) -> Result<(), &'static str> {
    let result = virtio_blk::probe_opcode(opcode);
    if !virtio_blk::opcode_allowed(opcode) {
        deny(Writer::Files, command_id, u64::from(opcode));
    }
    result
}

fn deny(writer: Writer, command_id: u64, detail: u64) {
    write_guard::count_denied();
    // The audit writer cannot audit its own refusal. Seal instead.
    if writer == Writer::Audit {
        write_guard::seal();
        return;
    }
    if crate::audit::append_denied_write(command_id, detail).is_err() {
        write_guard::seal();
    }
}

/// Fault injection for the files writer. QEMU build only.
#[cfg(feature = "qemu")]
pub mod fault {
    use core::sync::atomic::{AtomicU32, Ordering};

    pub const WRITE: u32 = 1;
    pub const FLUSH: u32 = 2;
    static KIND: AtomicU32 = AtomicU32::new(0);
    static LEFT: AtomicU32 = AtomicU32::new(0);

    /// Fail the `nth` next operation of `kind`, once.
    pub fn arm(kind: u32, nth: u32) {
        KIND.store(kind, Ordering::Release);
        LEFT.store(nth, Ordering::Release);
    }

    pub(super) fn hit(kind: u32) -> bool {
        if KIND.load(Ordering::Acquire) != kind {
            return false;
        }
        let left = LEFT.load(Ordering::Acquire);
        if left == 0 {
            return false;
        }
        LEFT.store(left - 1, Ordering::Release);
        left == 1
    }
}

// ---- GPT ----

#[derive(Clone, Copy)]
pub struct GptScan {
    pub matches: u32,
    pub data: Area,
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    crc
}

/// Parse the primary GPT. Every length is bounded and both CRCs must
/// match. Exactly one data partition must exist, with no overlap.
pub fn scan_gpt(
    boot_uuid: &[u8; UUID_LEN],
    capacity: u64,
    read: &mut dyn FnMut(u64, &mut [u8; SECTOR]) -> Result<(), &'static str>,
) -> Result<GptScan, &'static str> {
    let mut hdr = [0u8; SECTOR];
    read(1, &mut hdr)?;
    if &hdr[..8] != b"EFI PART" {
        return Err("gpt signature");
    }
    let size = get_u32(&hdr, 12) as usize;
    if !(92..=SECTOR).contains(&size) {
        return Err("gpt header size");
    }
    let want = get_u32(&hdr, 16);
    hdr[16..20].fill(0);
    if !crc32_update(!0, &hdr[..size]) != want {
        return Err("gpt header crc");
    }
    let first = get_u64(&hdr, 40);
    let last = get_u64(&hdr, 48);
    let table = get_u64(&hdr, 72);
    let count = get_u32(&hdr, 80);
    let entry = get_u32(&hdr, 84);
    let table_crc = get_u32(&hdr, 88);
    if get_u64(&hdr, 24) != 1 || entry != 128 || count == 0 || count > MAX_GPT_ENTRIES {
        return Err("gpt table shape");
    }
    let table_sectors = u64::from(count).div_ceil(4);
    if table < 2 || table.checked_add(table_sectors).is_none_or(|e| e > first) || first > last || last >= capacity {
        return Err("gpt bounds");
    }
    let mut parts = [Area::NONE; MAX_GPT_ENTRIES as usize];
    let mut n = 0;
    let mut matches = 0;
    let mut data = Area::NONE;
    let mut crc = !0u32;
    let mut sec = [0u8; SECTOR];
    for i in 0..count as usize {
        if i % 4 == 0 {
            read(table + (i / 4) as u64, &mut sec)?;
        }
        let e = &sec[(i % 4) * 128..(i % 4) * 128 + 128];
        crc = crc32_update(crc, e);
        if e[..16] == [0; 16] {
            continue;
        }
        let (a, b) = (get_u64(e, 32), get_u64(e, 40));
        if a < first || b > last || a > b {
            return Err("gpt partition bounds");
        }
        let area = Area { start: a, sectors: b - a + 1 };
        if parts[..n].iter().any(|p| p.overlaps(&area)) {
            return Err("gpt partitions overlap");
        }
        parts[n] = area;
        n += 1;
        if e[16..32] == boot_uuid[..] {
            matches += 1;
        }
        if e[..16] == DATA_TYPE {
            if data.sectors != 0 {
                return Err("gpt several data partitions");
            }
            data = area;
        }
    }
    if !crc != table_crc {
        return Err("gpt table crc");
    }
    if data.sectors == 0 {
        return Err("gpt no data partition");
    }
    Ok(GptScan { matches, data })
}

// ---- Superblock ----

#[derive(Clone, Copy)]
pub struct Layout {
    pub audit: Area,
    pub files: Area,
}

/// Parse the superblock. Offsets on disk are relative to the partition.
pub fn parse_super(sec: &[u8; SECTOR], part: Area) -> Result<Layout, &'static str> {
    if &sec[..8] != SUPER_MAGIC {
        return Err("superblock magic");
    }
    if !sha512::digest_eq(&sha512(&sec[..SUPER_HASH]), &get_digest(sec, SUPER_HASH)) {
        return Err("superblock hash");
    }
    if get_u32(sec, 8) != 1 || get_u32(sec, 12) != SECTOR as u32 {
        return Err("superblock version");
    }
    let body = Area { start: 1, sectors: part.sectors.saturating_sub(1) };
    let audit = Area { start: get_u64(sec, 16), sectors: get_u64(sec, 24) };
    let files = Area { start: get_u64(sec, 32), sectors: get_u64(sec, 40) };
    if !body.contains(audit.start, audit.sectors) || !body.contains(files.start, files.sectors) || audit.overlaps(&files) {
        return Err("superblock areas");
    }
    let abs = |a: Area| -> Result<Area, &'static str> {
        Ok(Area { start: part.start.checked_add(a.start).ok_or("superblock areas")?, sectors: a.sectors })
    };
    Ok(Layout { audit: abs(audit)?, files: abs(files)? })
}
