// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability-table contract.
//!
//! A handle is a per-process slot index plus a generation. User mode never
//! sees an object pointer (security §4, T-10). Month-1 revocation is a
//! 64-bit epoch (TL ruling c). The derivation tree waits until a process
//! gets the grant right.
//!
//! Wave 0 freezes the types and lookup signatures. It does not allocate a
//! table, mint a token, or check a right.

#![allow(dead_code)]

/// Rights bits. A derived cap may keep these bits or drop them, never add.
pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_DELETE: u32 = 1 << 2;
pub const RIGHT_EXEC: u32 = 1 << 3;
pub const RIGHT_GRANT: u32 = 1 << 4;
pub const RIGHT_NET_SEND: u32 = 1 << 5;

/// Month-1 AI domain epoch. Bumped by the kill switch and by revoke-all.
pub type Epoch = u64;

/// Unforgeable handle: slot index and generation. Not a kernel pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapHandle {
    pub index: u32,
    pub generation: u32,
}

/// Object kinds the table may name. The pointer stays in the kernel slot.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapKind {
    Empty = 0,
    Memory = 1,
    Endpoint = 2,
    File = 3,
    AuditRead = 4,
    Model = 5,
}

/// One kernel slot. `object` is a kernel address; ring 3 never reads it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapSlot {
    pub generation: u32,
    pub rights: u32,
    pub kind: CapKind,
    pub object: u64,
    pub epoch: Epoch,
}

impl CapSlot {
    pub const fn empty() -> Self {
        Self {
            generation: 0,
            rights: 0,
            kind: CapKind::Empty,
            object: 0,
            epoch: 0,
        }
    }
}

/// Frozen process table size. Ring 3 is not entered in this commit.
pub const CAP_SLOTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapTable {
    pub epoch: Epoch,
    pub slots: [CapSlot; CAP_SLOTS],
}

impl CapTable {
    pub const fn empty() -> Self {
        Self {
            epoch: 0,
            slots: [CapSlot::empty(); CAP_SLOTS],
        }
    }
}

/// Resolve `handle` and require `rights`. Wave 0 always fails closed.
pub fn lookup(
    _table: &CapTable,
    _handle: CapHandle,
    _rights: u32,
) -> Result<CapSlot, &'static str> {
    Err("capability table is not installed")
}

/// Insert a slot. Wave 0 does not mint caps.
pub fn insert(
    _table: &mut CapTable,
    _kind: CapKind,
    _rights: u32,
    _object: u64,
) -> Result<CapHandle, &'static str> {
    Err("capability table is not installed")
}

/// Bump the table epoch. Existing handles fail the next lookup.
pub fn bump_epoch(_table: &mut CapTable) -> Epoch {
    0
}
