// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability table.
//!
//! A handle is a per-process slot index plus a generation. User mode never
//! sees an object pointer. Revocation is a 64-bit epoch. The derivation
//! tree waits until a process
//! gets the grant right.
//!
//! Lookup fails closed: empty slot, stale generation, old epoch, or a
//! missing right. Insert never adds a right the caller did not name.
//! `syscall::init` installs the table during boot.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

/// Rights bits. A derived cap may keep these bits or drop them, never add.
pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_DELETE: u32 = 1 << 2;
pub const RIGHT_EXEC: u32 = 1 << 3;
pub const RIGHT_GRANT: u32 = 1 << 4;
pub const RIGHT_NET_SEND: u32 = 1 << 5;

const RIGHT_ALL: u32 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_DELETE | RIGHT_EXEC | RIGHT_GRANT | RIGHT_NET_SEND;

/// AI domain epoch. Bumped by the kill switch and by revoke-all.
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

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static mut TABLE: CapTable = CapTable::empty();

struct Guard(u64);

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
        crate::sync::irq_restore(self.0);
    }
}

fn lock() -> Guard {
    let flags = crate::sync::irq_save();
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::sync::spin_wait();
    }
    Guard(flags)
}

/// Epoch of the installed table. Zero before install.
pub fn installed_epoch() -> Epoch {
    let _guard = lock();
    table_ref().epoch
}

fn table_mut() -> &'static mut CapTable {
    // SAFETY: the caller holds [`LOCK`]. The table lives for the life of
    // the kernel. The lock serializes access from every CPU.
    unsafe { &mut *(&raw mut TABLE) }
}

fn table_ref() -> &'static CapTable {
    unsafe { &*(&raw const TABLE) }
}

fn rights_ok(rights: u32) -> bool {
    rights != 0 && rights & !RIGHT_ALL == 0
}

fn kind_ok(kind: CapKind) -> bool {
    !matches!(kind, CapKind::Empty)
}

/// Install an empty table at epoch 1. Safe to call more than once.
pub fn install() {
    let _guard = lock();
    let table = table_mut();
    *table = CapTable::empty();
    table.epoch = 1;
    INSTALLED.store(true, Ordering::Release);
}

pub fn is_installed() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

/// Resolve `handle` and require `rights`. Fails closed.
pub fn lookup(table: &CapTable, handle: CapHandle, rights: u32) -> Result<CapSlot, &'static str> {
    if !rights_ok(rights) {
        return Err("capability rights rejected");
    }
    let index = handle.index as usize;
    if index >= CAP_SLOTS {
        return Err("capability index out of range");
    }
    let slot = table.slots[index];
    if slot.kind == CapKind::Empty {
        return Err("capability slot empty");
    }
    if slot.generation != handle.generation {
        return Err("capability generation stale");
    }
    if slot.epoch != table.epoch {
        return Err("capability epoch stale");
    }
    if slot.rights & rights != rights {
        return Err("capability rights missing");
    }
    Ok(slot)
}

/// Look up a handle in the installed kernel table.
pub fn lookup_installed(handle: CapHandle, rights: u32) -> Result<CapSlot, &'static str> {
    if !is_installed() {
        return Err("capability table is not installed");
    }
    let _guard = lock();
    lookup(table_ref(), handle, rights)
}

/// Insert a slot. Generation 0 is never handed out.
pub fn insert(
    table: &mut CapTable,
    kind: CapKind,
    rights: u32,
    object: u64,
) -> Result<CapHandle, &'static str> {
    if !kind_ok(kind) {
        return Err("capability kind rejected");
    }
    if !rights_ok(rights) {
        return Err("capability rights rejected");
    }
    if table.epoch == 0 {
        return Err("capability table is not installed");
    }
    for (index, slot) in table.slots.iter_mut().enumerate() {
        if slot.kind != CapKind::Empty {
            continue;
        }
        if slot.generation == u32::MAX {
            continue;
        }
        let generation = slot.generation.wrapping_add(1).max(1);
        *slot = CapSlot {
            generation,
            rights,
            kind,
            object,
            epoch: table.epoch,
        };
        return Ok(CapHandle {
            index: index as u32,
            generation,
        });
    }
    Err("capability table full")
}

/// Insert into the installed kernel table.
pub fn insert_installed(
    kind: CapKind,
    rights: u32,
    object: u64,
) -> Result<CapHandle, &'static str> {
    if !is_installed() {
        return Err("capability table is not installed");
    }
    let _guard = lock();
    insert(table_mut(), kind, rights, object)
}

/// Drop one installed slot and bump its generation so the old handle fails.
pub fn revoke_installed(handle: CapHandle) -> Result<(), &'static str> {
    if !is_installed() {
        return Err("capability table is not installed");
    }
    let _guard = lock();
    revoke(table_mut(), handle)
}

/// Drop one slot and bump its generation so the old handle fails.
pub fn revoke(table: &mut CapTable, handle: CapHandle) -> Result<(), &'static str> {
    let index = handle.index as usize;
    if index >= CAP_SLOTS {
        return Err("capability index out of range");
    }
    let slot = &mut table.slots[index];
    if slot.kind == CapKind::Empty || slot.generation != handle.generation {
        return Err("capability generation stale");
    }
    let next = slot.generation.saturating_add(1);
    *slot = CapSlot {
        generation: next,
        ..CapSlot::empty()
    };
    Ok(())
}

/// Derive a cap with the same rights or fewer. Requires [`RIGHT_GRANT`].
/// The kernel has no derivation tree; this only mints a sibling slot.
pub fn derive(
    table: &mut CapTable,
    handle: CapHandle,
    rights: u32,
) -> Result<CapHandle, &'static str> {
    let parent = lookup(table, handle, RIGHT_GRANT)?;
    if rights & !parent.rights != 0 {
        return Err("derived capability would add rights");
    }
    insert(table, parent.kind, rights, parent.object)
}

/// Bump the table epoch. Existing handles fail the next lookup.
pub fn bump_epoch(table: &mut CapTable) -> Epoch {
    table.epoch = table.epoch.wrapping_add(1);
    if table.epoch == 0 {
        table.epoch = 1;
    }
    table.epoch
}

/// Bump the installed table epoch.
pub fn bump_installed_epoch() -> Result<Epoch, &'static str> {
    if !is_installed() {
        return Err("capability table is not installed");
    }
    let _guard = lock();
    Ok(bump_epoch(table_mut()))
}

/// Host-free checks the later boot path can run. Does not enter ring 3.
pub fn self_check() -> Result<(), &'static str> {
    let mut table = CapTable::empty();
    table.epoch = 1;
    let handle = insert(
        &mut table,
        CapKind::Memory,
        RIGHT_READ | RIGHT_WRITE,
        0x1000,
    )?;
    lookup(&table, handle, RIGHT_READ)?;
    if lookup(&table, handle, RIGHT_EXEC).is_ok() {
        return Err("lookup accepted a missing right");
    }
    let stale = CapHandle {
        index: handle.index,
        generation: handle.generation.wrapping_add(1),
    };
    if lookup(&table, stale, RIGHT_READ).is_ok() {
        return Err("lookup accepted a stale generation");
    }
    bump_epoch(&mut table);
    if lookup(&table, handle, RIGHT_READ).is_ok() {
        return Err("lookup accepted a stale epoch");
    }
    Ok(())
}
