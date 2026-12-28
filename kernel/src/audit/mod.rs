// SPDX-License-Identifier: MIT OR Apache-2.0

//! Append-only kernel audit log.
//!
//! Only the kernel writes. Hash chain: `h_n = SHA-256(h_{n-1} || entry_n)`.
//! Entry 0 holds the boot ID and the kernel build hash (`security.md` §7).
//! No file contents, prompt bodies, or key material.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::sha256::DIGEST_LEN;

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

/// Install the in-memory chain. Fail closed until W3-C lands.
pub fn init() -> Result<(), &'static str> {
    Err("audit not implemented")
}

/// Append one record. Kernel writer only. Fail closed until W3-C lands.
pub fn append(_record: &AuditRecord) -> Result<[u8; DIGEST_LEN], &'static str> {
    Err("audit append not implemented")
}

/// Denied-write hook used by the write guard.
pub fn append_denied_write(_command_id: u64) -> Result<[u8; DIGEST_LEN], &'static str> {
    Err("audit denied-write not implemented")
}

/// Recompute the chain. Fail closed until W3-C lands.
pub fn verify() -> Result<(), &'static str> {
    Err("audit verify not implemented")
}

/// Current head hash. Zeros until the chain is live.
pub fn head() -> [u8; DIGEST_LEN] {
    [0; DIGEST_LEN]
}
