// SPDX-License-Identifier: MIT OR Apache-2.0

//! Write guard. Deny by default.
//!
//! Writes go only to the audit and files areas of the data partition on
//! the disk that holds the boot partition UUID. The GPT, the superblock,
//! and every other sector stay read-only. A zero UUID, zero or several
//! matches, a disk without flush, or a missing human approval keeps the
//! disk read-only.

#![allow(dead_code)]

use crate::approval::{Grant, Purpose};
use crate::sha512::{Digest, Sha512};
use crate::sync::SpinLock;

pub const UUID_LEN: usize = 16;

/// Boot-medium identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BootTarget {
    pub gpt_part_uuid: [u8; UUID_LEN],
    pub matches: u32,
}

/// One writable area in absolute sectors.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Area {
    pub start: u64,
    pub sectors: u64,
}

impl Area {
    pub const NONE: Area = Area { start: 0, sectors: 0 };

    pub fn end(&self) -> Option<u64> {
        self.start.checked_add(self.sectors)
    }

    pub fn contains(&self, lba: u64, len: u64) -> bool {
        match (lba.checked_add(len), self.end()) {
            (Some(end), Some(limit)) => len != 0 && self.sectors != 0 && lba >= self.start && end <= limit,
            _ => false,
        }
    }

    pub fn overlaps(&self, other: &Area) -> bool {
        match (self.end(), other.end()) {
            (Some(a), Some(b)) => self.start < b && other.start < a,
            _ => true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Writer {
    Audit,
    Files,
}

struct State {
    ready: bool,
    configured: bool,
    armed: bool,
    sealed: bool,
    target: BootTarget,
    part: Area,
    audit: Area,
    files: Area,
    denied: u64,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    ready: false,
    configured: false,
    armed: false,
    sealed: false,
    target: BootTarget { gpt_part_uuid: [0; UUID_LEN], matches: 0 },
    part: Area::NONE,
    audit: Area::NONE,
    files: Area::NONE,
    denied: 0,
});

/// Install the guard in the deny-all state. Once per boot.
pub fn init() -> Result<(), &'static str> {
    let mut s = STATE.lock();
    if s.ready {
        return Err("write guard already installed");
    }
    s.ready = true;
    Ok(())
}

/// Check an identity without changing state.
pub fn identity_ok(target: &BootTarget) -> Result<(), &'static str> {
    if target.gpt_part_uuid == [0; UUID_LEN] {
        return Err("write guard zero uuid");
    }
    match target.matches {
        0 => Err("write guard no matching disk"),
        1 => Ok(()),
        _ => Err("write guard several matching disks"),
    }
}

/// Record the target and its areas once. Writes stay denied.
pub fn configure(target: BootTarget, part: Area, audit: Area, files: Area) -> Result<(), &'static str> {
    let mut s = STATE.lock();
    if !s.ready {
        return Err("write guard not initialized");
    }
    if s.configured {
        return Err("write guard already configured");
    }
    identity_ok(&target)?;
    // Sector 0 of the partition is the superblock and is never writable.
    let body = Area { start: part.start.checked_add(1).ok_or("write guard range")?, sectors: part.sectors.saturating_sub(1) };
    if part.start < 34
        || !body.contains(audit.start, audit.sectors)
        || !body.contains(files.start, files.sectors)
        || audit.overlaps(&files)
    {
        return Err("write guard range rejected");
    }
    s.target = target;
    s.part = part;
    s.audit = audit;
    s.files = files;
    s.configured = true;
    Ok(())
}

/// Digest that the per-boot mount approval binds.
pub fn mount_digest(device_id: &[u8; 20], capacity: u64) -> Result<Digest, &'static str> {
    let s = STATE.lock();
    if !s.configured {
        return Err("write guard not configured");
    }
    let mut h = Sha512::new();
    h.field(b"perelandra.mount.v1");
    h.field(&s.target.gpt_part_uuid);
    h.field(device_id);
    h.u64(capacity);
    for a in [s.part, s.audit, s.files] {
        h.u64(a.start);
        h.u64(a.sectors);
    }
    h.u64(crate::audit::boot_id());
    Ok(h.finish())
}

/// Arm writes for this boot. Needs a consumed mount approval.
pub fn arm(grant: Grant, device_id: &[u8; 20]) -> Result<(), &'static str> {
    if !cfg!(feature = "qemu") || !crate::virtio_blk::is_bound() {
        return Err("write guard medium rejected");
    }
    if !crate::virtio_blk::flush_negotiated() {
        return Err("write guard disk has no flush");
    }
    let want = mount_digest(device_id, crate::virtio_blk::capacity_sectors())?;
    grant.check(Purpose::Mount, &want)?;
    let mut s = STATE.lock();
    if s.sealed {
        return Err("write guard sealed");
    }
    s.armed = true;
    Ok(())
}

/// Return to deny-all for the rest of the boot.
pub fn seal() {
    let mut s = STATE.lock();
    s.armed = false;
    s.sealed = true;
}

pub fn is_armed() -> bool {
    let s = STATE.lock();
    s.ready && s.armed
}

/// True only inside one writable area while armed.
pub fn allow_write(lba: u64, len: u64) -> bool {
    let s = STATE.lock();
    s.ready && s.armed && (s.audit.contains(lba, len) || s.files.contains(lba, len))
}

/// True only inside the area that `writer` owns.
pub fn allow_writer(writer: Writer, lba: u64, len: u64) -> bool {
    let s = STATE.lock();
    let area = match writer {
        Writer::Audit => s.audit,
        Writer::Files => s.files,
    };
    s.ready && s.armed && area.contains(lba, len)
}

pub fn count_denied() {
    STATE.lock().denied += 1;
}

pub fn denied_count() -> u64 {
    STATE.lock().denied
}
