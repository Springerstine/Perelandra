// SPDX-License-Identifier: MIT OR Apache-2.0

//! Append-only kernel audit log.
//!
//! Only the kernel writes. Hash chain: `h_n = SHA-256(h_{n-1} || entry_n)`.
//! Entry 0 holds the boot ID and the kernel build hash (`security.md` §7).
//! No file contents, prompt bodies, or key material.
//!
//! `kernel_main` does not call this module. Durable `audit` area flush is
//! an integrator request; this slice keeps the chain in kernel memory.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::sha256::{self, DIGEST_LEN};

/// Frozen record kinds. Unknown kinds fail closed.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    Boot = 0,
    ToolRequest = 1,
    MonitorVerdict = 2,
    Approval = 3,
    CapGrant = 4,
    CapRevoke = 5,
    RiskyResult = 6,
    KillSwitch = 7,
    DeniedWrite = 8,
    Intent = 9,
    Committed = 10,
    NotCommitted = 11,
    Canary = 12,
}

/// One hash-chained audit record. Packed little-endian for `entry_n`.
///
/// `prev_hash` is `h_{n-1}`. `entry_hash` is `h_n`. Canonical `entry_n`
/// bytes are this record with `prev_hash` and `entry_hash` zeroed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AuditRecord {
    pub seq: u64,
    pub kind: u32,
    pub flags: u32,
    pub command_id: u64,
    pub epoch: u64,
    pub digest: [u8; DIGEST_LEN],
    pub prev_hash: [u8; DIGEST_LEN],
    pub entry_hash: [u8; DIGEST_LEN],
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub cap_rights: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<AuditRecord>() == 144);

impl AuditRecord {
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            kind: 0,
            flags: 0,
            command_id: 0,
            epoch: 0,
            digest: [0; DIGEST_LEN],
            prev_hash: [0; DIGEST_LEN],
            entry_hash: [0; DIGEST_LEN],
            cap_slot: 0,
            cap_generation: 0,
            cap_rights: 0,
            reserved: 0,
        }
    }
}

/// In-memory chain capacity for month 1. A full log fails closed.
pub const LOG_CAP: usize = 256;

/// Flag: monitor or gate denied the action.
pub const FLAG_DENIED: u32 = 1;
/// Flag: action needs a human approval token.
pub const FLAG_NEED_APPROVAL: u32 = 1 << 1;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static mut LOG: [AuditRecord; LOG_CAP] = [AuditRecord::empty(); LOG_CAP];
static mut LEN: usize = 0;
static mut HEAD: [u8; DIGEST_LEN] = [0; DIGEST_LEN];
static mut BOOT_ID: u64 = 1;
static mut BUILD_HASH: [u8; DIGEST_LEN] = [0; DIGEST_LEN];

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

fn kind_ok(kind: u32) -> bool {
    kind <= AuditKind::Canary as u32
}

fn canonical_bytes(record: &AuditRecord) -> [u8; 144] {
    let mut copy = *record;
    copy.prev_hash = [0; DIGEST_LEN];
    copy.entry_hash = [0; DIGEST_LEN];
    let mut out = [0u8; 144];
    // SAFETY: `AuditRecord` is `repr(C)` and 144 bytes with no padding.
    // The copy lives for this call. Canonical form zeros the two hashes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&copy as *const AuditRecord).cast::<u8>(),
            out.as_mut_ptr(),
            144,
        );
    }
    out
}

fn boot_digest(boot_id: u64, build_hash: &[u8; DIGEST_LEN]) -> [u8; DIGEST_LEN] {
    let mut buf = [0u8; 8 + DIGEST_LEN];
    buf[..8].copy_from_slice(&boot_id.to_le_bytes());
    buf[8..].copy_from_slice(build_hash);
    let mut out = [0u8; DIGEST_LEN];
    let _ = sha256::sha256(&buf, &mut out);
    out
}

/// Record boot identity for entry 0. Call before [`init`] when known.
pub fn set_boot_identity(boot_id: u64, build_hash: [u8; DIGEST_LEN]) {
    let _guard = lock();
    unsafe {
        BOOT_ID = boot_id;
        BUILD_HASH = build_hash;
    }
}

/// Install the in-memory chain and write entry 0.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        LOG = [AuditRecord::empty(); LOG_CAP];
        LEN = 0;
        HEAD = [0; DIGEST_LEN];
        let mut entry = AuditRecord::empty();
        entry.seq = 0;
        entry.kind = AuditKind::Boot as u32;
        let boot_id = BOOT_ID;
        let build_hash = BUILD_HASH;
        entry.digest = boot_digest(boot_id, &build_hash);
        let bytes = canonical_bytes(&entry);
        let mut hash = [0u8; DIGEST_LEN];
        let prev = HEAD;
        sha256::chain(&prev, &bytes, &mut hash)?;
        entry.prev_hash = prev;
        entry.entry_hash = hash;
        LOG[0] = entry;
        LEN = 1;
        HEAD = hash;
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

fn append_locked(record: &AuditRecord) -> Result<[u8; DIGEST_LEN], &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("audit log is not installed");
    }
    if !kind_ok(record.kind) {
        return Err("audit kind rejected");
    }
    unsafe {
        if LEN >= LOG_CAP {
            return Err("audit log full");
        }
        let mut entry = *record;
        entry.seq = LEN as u64;
        entry.prev_hash = [0; DIGEST_LEN];
        entry.entry_hash = [0; DIGEST_LEN];
        let bytes = canonical_bytes(&entry);
        let mut hash = [0u8; DIGEST_LEN];
        let prev = HEAD;
        sha256::chain(&prev, &bytes, &mut hash)?;
        entry.prev_hash = prev;
        entry.entry_hash = hash;
        LOG[LEN] = entry;
        LEN += 1;
        HEAD = hash;
        Ok(hash)
    }
}

/// Append one record. Kernel writer only.
pub fn append(record: &AuditRecord) -> Result<[u8; DIGEST_LEN], &'static str> {
    let _guard = lock();
    append_locked(record)
}

/// Denied-write hook used by the write guard.
pub fn append_denied_write(command_id: u64) -> Result<[u8; DIGEST_LEN], &'static str> {
    let mut record = AuditRecord::empty();
    record.kind = AuditKind::DeniedWrite as u32;
    record.flags = FLAG_DENIED;
    record.command_id = command_id;
    append(&record)
}

/// Recompute the chain. Fail closed on the first bad entry.
pub fn verify() -> Result<(), &'static str> {
    let _guard = lock();
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("audit log is not installed");
    }
    unsafe {
        if LEN == 0 {
            return Err("audit log empty");
        }
        let mut prev = [0u8; DIGEST_LEN];
        let mut i = 0;
        while i < LEN {
            let rec = LOG[i];
            if rec.seq != i as u64 {
                return Err("audit seq mismatch");
            }
            if !kind_ok(rec.kind) {
                return Err("audit kind rejected");
            }
            if rec.prev_hash != prev {
                return Err("audit prev hash mismatch");
            }
            let bytes = canonical_bytes(&rec);
            let mut hash = [0u8; DIGEST_LEN];
            sha256::chain(&prev, &bytes, &mut hash)?;
            if !sha256::digest_eq(&hash, &rec.entry_hash) {
                return Err("audit entry hash mismatch");
            }
            prev = rec.entry_hash;
            i += 1;
        }
        if prev != HEAD {
            return Err("audit head mismatch");
        }
    }
    Ok(())
}

/// Current head hash. Zeros until the chain is live.
pub fn head() -> [u8; DIGEST_LEN] {
    let _guard = lock();
    unsafe { HEAD }
}

/// Number of records, including entry 0.
pub fn len() -> usize {
    let _guard = lock();
    unsafe { LEN }
}

/// Copy one record by sequence. Used by verify tooling.
pub fn get(seq: u64) -> Result<AuditRecord, &'static str> {
    let _guard = lock();
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("audit log is not installed");
    }
    unsafe {
        let index = seq as usize;
        if index >= LEN {
            return Err("audit seq out of range");
        }
        Ok(LOG[index])
    }
}
