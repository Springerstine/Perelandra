// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned file store on an append-only disk log.
//!
//! Each change takes one four-sector slot: three payload sectors and one
//! commit sector. The payload is flushed before the commit sector is
//! written, and the commit sector is flushed before RAM changes. Commit
//! sectors form a SHA-512 chain.
//!
//! Every change needs a consumed approval. The store recomputes D from
//! live state, so an approval for an older state fails.

#![allow(dead_code)]

use crate::approval::{Grant, Purpose};
use crate::audit::{self, AuditKind, AuditRecord, FLAG_DENIED, FLAG_RECOVERED, reason};
use crate::blk::{self, SECTOR};
use crate::sha512::{self, DIGEST_LEN, Digest, Sha512};
use crate::sync::{SpinLock, get_digest, get_u32, get_u64, put_bytes, put_u32, put_u64};
use crate::write_guard::{Area, Writer};

pub const PATH_MAX: usize = 128;
pub const CONTENT_MAX: usize = 1024;
pub const MAX_RECORDS: usize = 64;

const PAYLOAD: usize = 3 * SECTOR;
const SLOT: u64 = 4;
const FILE_MAGIC: &[u8; 8] = b"PERFIL01";
const COMMIT_MAGIC: &[u8; 8] = b"PERCMT01";
const ZERO: Digest = [0; DIGEST_LEN];

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Put = 1,
    Delete = 2,
    Revert = 3,
}

impl Op {
    fn from(v: u32) -> Option<Op> {
        match v {
            1 => Some(Op::Put),
            2 => Some(Op::Delete),
            3 => Some(Op::Revert),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Op::Put => "write",
            Op::Delete => "delete",
            Op::Revert => "revert",
        }
    }
}

/// One requested change. `bind` ties D to the caller.
pub struct Change<'a> {
    pub op: Op,
    pub path: &'a [u8],
    pub content: &'a [u8],
    /// Version the caller saw. 0 means the path never existed.
    pub expect: u64,
    pub command_id: u64,
    pub bind: Digest,
}

/// Dry-run result. Computing it changes nothing.
#[derive(Clone, Copy)]
pub struct Preview {
    pub op: Op,
    pub digest: Digest,
    pub prior: u64,
    pub prior_present: bool,
    pub prior_len: usize,
    pub new_present: bool,
    pub new_len: usize,
}

/// Current state of one path.
#[derive(Clone, Copy)]
pub struct Stat {
    pub version: u64,
    pub present: bool,
    pub len: usize,
    pub hash: Digest,
}

#[derive(Clone, Copy)]
struct Record {
    op: Op,
    present: bool,
    prior: u64,
    /// Original change that this record reflects. Undo restores the
    /// version before it. 0 means nothing is left to undo.
    back: u64,
    command_id: u64,
    digest: Digest,
    hash: Digest,
    path_len: usize,
    len: usize,
    path: [u8; PATH_MAX],
    content: [u8; CONTENT_MAX],
}

const EMPTY: Record = Record {
    op: Op::Put, present: false, prior: 0, back: 0, command_id: 0, digest: ZERO, hash: ZERO,
    path_len: 0, len: 0, path: [0; PATH_MAX], content: [0; CONTENT_MAX],
};

impl Record {
    fn path(&self) -> &[u8] {
        &self.path[..self.path_len]
    }
    fn content(&self) -> &[u8] {
        &self.content[..self.len]
    }

    fn encode(&self, version: u64) -> [u8; PAYLOAD] {
        let mut b = [0u8; PAYLOAD];
        put_bytes(&mut b, 0, FILE_MAGIC);
        put_u32(&mut b, 8, self.op as u32);
        put_u32(&mut b, 12, self.present as u32);
        put_u32(&mut b, 16, self.path_len as u32);
        put_u32(&mut b, 20, self.len as u32);
        put_u64(&mut b, 24, version);
        put_u64(&mut b, 32, self.prior);
        put_u64(&mut b, 40, self.back);
        put_u64(&mut b, 48, self.command_id);
        put_bytes(&mut b, 56, &self.digest);
        put_bytes(&mut b, 120, &self.hash);
        put_bytes(&mut b, 184, self.path());
        put_bytes(&mut b, 312, self.content());
        b
    }

    fn decode(b: &[u8; PAYLOAD], version: u64) -> Result<Record, &'static str> {
        let bad = "store record damaged";
        let (path_len, len) = (get_u32(b, 16) as usize, get_u32(b, 20) as usize);
        if &b[..8] != FILE_MAGIC || path_len > PATH_MAX || len > CONTENT_MAX || get_u64(b, 24) != version {
            return Err(bad);
        }
        let mut r = EMPTY;
        r.op = Op::from(get_u32(b, 8)).ok_or(bad)?;
        r.present = match get_u32(b, 12) {
            0 => false,
            1 => true,
            _ => return Err(bad),
        };
        r.prior = get_u64(b, 32);
        r.back = get_u64(b, 40);
        r.command_id = get_u64(b, 48);
        r.digest = get_digest(b, 56);
        r.hash = get_digest(b, 120);
        r.path_len = path_len;
        r.len = len;
        r.path[..path_len].copy_from_slice(&b[184..184 + path_len]);
        r.content[..len].copy_from_slice(&b[312..312 + len]);
        if !path_ok(r.path()) || (!r.present && len != 0) || r.back > version || r.encode(version) != *b {
            return Err(bad);
        }
        if !sha512::digest_eq(&sha512::sha512(r.content()), &r.hash) {
            return Err("store content hash mismatch");
        }
        Ok(r)
    }
}

struct Store {
    mounted: bool,
    writable: bool,
    area: Area,
    next_slot: u64,
    count: usize,
    torn: u64,
    head: Digest,
    records: [Record; MAX_RECORDS],
}

static STORE: SpinLock<Store> = SpinLock::new(Store {
    mounted: false, writable: false, area: Area::NONE, next_slot: 0, count: 0, torn: 0, head: ZERO,
    records: [EMPTY; MAX_RECORDS],
});

/// Paths are `dir/name` in lower-case ASCII. No empty, `.` or `..` part.
pub fn path_ok(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > PATH_MAX {
        return false;
    }
    if !path.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/')) {
        return false;
    }
    path.contains(&b'/') && path.split(|&b| b == b'/').all(|p| !p.is_empty() && p != b"." && p != b"..")
}

fn commit_sector(seq: u64, slot: u64, payload: &Digest, prev: &Digest) -> [u8; SECTOR] {
    let mut b = [0u8; SECTOR];
    put_bytes(&mut b, 0, COMMIT_MAGIC);
    put_u64(&mut b, 8, seq);
    put_u64(&mut b, 16, slot);
    put_bytes(&mut b, 24, payload);
    put_bytes(&mut b, 88, prev);
    let h = sha512::sha512(&b[..152]);
    put_bytes(&mut b, 152, &h);
    b
}

/// Replay the log from disk. Writes nothing. The store stays read-only
/// until [`enable_writes`].
pub fn mount(area: Area) -> Result<(), &'static str> {
    let mut s = STORE.lock();
    s.mounted = false;
    s.writable = false;
    s.area = area;
    s.next_slot = 0;
    s.count = 0;
    s.torn = 0;
    s.head = ZERO;
    let mut payload = [0u8; PAYLOAD];
    let mut commit = [0u8; SECTOR];
    for slot in 0..area.sectors / SLOT {
        let lba = area.start + slot * SLOT;
        blk::read(lba, &mut payload)?;
        blk::read(lba + 3, &mut commit)?;
        let sealed = &commit[..8] == COMMIT_MAGIC && sha512::digest_eq(&sha512::sha512(&commit[..152]), &get_digest(&commit, 152));
        if !sealed {
            // A change that stopped before its commit. Never reuse the slot.
            if commit.iter().chain(payload.iter()).any(|&b| b != 0) {
                s.torn += 1;
                s.next_slot = slot + 1;
            }
            continue;
        }
        let seq = s.count as u64;
        if commit != commit_sector(seq, slot, &sha512::sha512(&payload), &s.head) {
            return Err("store chain mismatch");
        }
        if s.count >= MAX_RECORDS {
            return Err("store has too many records");
        }
        let r = Record::decode(&payload, seq + 1)?;
        if r.prior != s.current(r.path()) {
            return Err("store history mismatch");
        }
        let i = s.count;
        s.records[i] = r;
        s.count += 1;
        s.head = get_digest(&commit, 152);
        s.next_slot = slot + 1;
    }
    s.mounted = true;
    Ok(())
}

/// Allow changes. Needs an armed write guard and a durable audit log.
pub fn enable_writes() -> Result<(), &'static str> {
    if !crate::write_guard::is_armed() || !audit::is_durable() {
        return Err("store writes refused");
    }
    let mut s = STORE.lock();
    if !s.mounted {
        return Err("store is not mounted");
    }
    s.writable = true;
    Ok(())
}

pub fn is_writable() -> bool {
    let s = STORE.lock();
    s.mounted && s.writable && crate::write_guard::is_armed()
}

pub fn records() -> u64 {
    STORE.lock().count as u64
}

pub fn torn_slots() -> u64 {
    STORE.lock().torn
}

pub fn head() -> Digest {
    STORE.lock().head
}

impl Store {
    fn get(&self, version: u64) -> Option<&Record> {
        if version == 0 || version > self.count as u64 { None } else { Some(&self.records[version as usize - 1]) }
    }

    fn current(&self, path: &[u8]) -> u64 {
        self.records[..self.count].iter().rposition(|r| r.path() == path).map_or(0, |i| i as u64 + 1)
    }

    fn is_current(&self, i: usize) -> bool {
        self.current(self.records[i].path()) == i as u64 + 1
    }

    fn check(&self) -> Result<(), &'static str> {
        if self.mounted { Ok(()) } else { Err("store is not mounted") }
    }

    /// Build the record that `c` would append.
    fn plan(&self, c: &Change) -> Result<(Record, Preview), &'static str> {
        self.check()?;
        if !path_ok(c.path) || c.content.len() > CONTENT_MAX || c.command_id == 0 {
            return Err("store change rejected");
        }
        if c.op != Op::Put && !c.content.is_empty() {
            return Err("store change rejected");
        }
        let prior = self.current(c.path);
        if prior != c.expect {
            return Err("store version mismatch");
        }
        if self.count >= MAX_RECORDS || self.next_slot >= self.area.sectors / SLOT {
            return Err("store full");
        }
        let old = self.get(prior).unwrap_or(&EMPTY);
        let mut r = EMPTY;
        r.op = c.op;
        r.prior = prior;
        r.command_id = c.command_id;
        r.path_len = c.path.len();
        r.path[..c.path.len()].copy_from_slice(c.path);
        let next = self.count as u64 + 1;
        let (present, content, back) = match c.op {
            Op::Put => (true, c.content, next),
            Op::Delete if old.present => (false, &[][..], next),
            Op::Delete => return Err("store file absent"),
            Op::Revert => {
                let origin = self.get(old.back).ok_or("store nothing to undo")?;
                let t = self.get(origin.prior).unwrap_or(&EMPTY);
                (t.present, t.content(), t.back)
            }
        };
        r.present = present;
        r.back = back;
        r.len = content.len();
        r.content[..content.len()].copy_from_slice(content);
        r.hash = sha512::sha512(content);

        let mut h = Sha512::new();
        h.field(b"perelandra.change.v1");
        h.u64(audit::boot_id());
        h.u64(crate::cap::installed_epoch());
        h.u64(purpose_of(c.op) as u64);
        h.u64(c.op as u64);
        h.field(c.path);
        h.u64(prior);
        h.u64(old.present as u64);
        h.field(&old.hash);
        h.u64(present as u64);
        h.field(&r.hash);
        h.u64(c.command_id);
        h.field(&c.bind);
        r.digest = h.finish();
        let p = Preview {
            op: c.op, digest: r.digest, prior, prior_present: old.present, prior_len: old.len,
            new_present: present, new_len: r.len,
        };
        Ok((r, p))
    }
}

pub fn purpose_of(op: Op) -> Purpose {
    if op == Op::Revert { Purpose::Undo } else { Purpose::Agent }
}

pub fn preview(c: &Change) -> Result<Preview, &'static str> {
    STORE.lock().plan(c).map(|(_, p)| p)
}

/// Apply one approved change. `who` supplies the cap fields for audit.
/// Returns the new version and the hash of the `committed` record.
pub fn commit(grant: Grant, c: &Change, who: &AuditRecord) -> Result<(u64, Digest), &'static str> {
    let mut s = STORE.lock();
    s.check()?;
    if !s.writable || !crate::write_guard::is_armed() {
        return Err("store is read-only");
    }
    let (r, _) = s.plan(c)?;
    let purpose = purpose_of(c.op);
    grant.check(purpose, &r.digest)?;
    if grant.command_id() != c.command_id {
        return Err("grant command mismatch");
    }

    let mut a = *who;
    a.command_id = c.command_id;
    a.digest = r.digest;
    a.op = c.op as u32;
    a.size = r.len as u64;
    a.flags = 0;
    a.detail = 0;
    a.kind = AuditKind::Intent as u32;
    audit::append(&a)?;

    let slot = s.next_slot;
    let lba = s.area.start + slot * SLOT;
    let version = s.count as u64 + 1;
    let payload = r.encode(version);
    s.next_slot += 1;
    let staged = blk::write(Writer::Files, lba, &payload, c.command_id)
        .and_then(|()| blk::flush(Writer::Files))
        .and_then(|()| grant.check(purpose, &r.digest));
    if let Err(err) = staged {
        s.torn += 1;
        a.kind = AuditKind::NotCommitted as u32;
        a.flags = FLAG_DENIED;
        a.detail = reason::IO;
        audit::append(&a)?;
        return Err(err);
    }

    let seal = commit_sector(version - 1, slot, &sha512::sha512(&payload), &s.head);
    let done = blk::write(Writer::Files, lba + 3, &seal, c.command_id).and_then(|()| blk::flush(Writer::Files));
    if let Err(err) = done {
        // The outcome is unknown. The intent stays open and the next
        // boot settles it from the log.
        s.writable = false;
        return Err(err);
    }
    let i = s.count;
    s.records[i] = r;
    s.count += 1;
    s.head = get_digest(&seal, 152);
    a.kind = AuditKind::Committed as u32;
    a.detail = version;
    match audit::append(&a) {
        Ok(h) => Ok((version, h)),
        Err(err) => {
            s.writable = false;
            Err(err)
        }
    }
}

/// Settle intents that an earlier boot left open. Returns (committed, not).
pub fn recover() -> Result<(u64, u64), &'static str> {
    {
        let s = STORE.lock();
        s.check()?;
        // A commit that the audit log saw must still be in the store.
        let whole = audit::committed_all(|a| s.get(a.detail).is_some_and(|r| r.command_id == a.command_id && r.digest == a.digest));
        if !whole {
            return Err("store lost a committed record");
        }
    }
    let mut open = [AuditRecord::empty(); 8];
    let n = audit::open_intents(&mut open)?;
    let (mut yes, mut no) = (0, 0);
    for intent in &open[..n] {
        let found = {
            let s = STORE.lock();
            s.check()?;
            s.records[..s.count].iter().position(|r| r.command_id == intent.command_id && r.digest == intent.digest)
        };
        let mut a = *intent;
        a.flags = FLAG_RECOVERED;
        if let Some(i) = found {
            a.kind = AuditKind::Committed as u32;
            a.detail = i as u64 + 1;
            yes += 1;
        } else {
            a.kind = AuditKind::NotCommitted as u32;
            a.flags |= FLAG_DENIED;
            a.detail = reason::IO;
            no += 1;
        }
        audit::append(&a)?;
    }
    Ok((yes, no))
}

pub fn stat(path: &[u8]) -> Result<Stat, &'static str> {
    let s = STORE.lock();
    s.check()?;
    let version = s.current(path);
    let r = s.get(version).unwrap_or(&EMPTY);
    Ok(Stat { version, present: r.present, len: r.len, hash: r.hash })
}

pub fn read(path: &[u8], out: &mut [u8]) -> Result<(Stat, usize), &'static str> {
    let s = STORE.lock();
    s.check()?;
    let version = s.current(path);
    let r = s.get(version).filter(|r| r.present).ok_or("store file absent")?;
    if out.len() < r.len {
        return Err("store buffer too small");
    }
    out[..r.len].copy_from_slice(r.content());
    Ok((Stat { version, present: true, len: r.len, hash: r.hash }, r.len))
}

/// Visit each present file under `prefix`.
pub fn each(prefix: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Result<(), &'static str> {
    let s = STORE.lock();
    s.check()?;
    for i in 0..s.count {
        let r = &s.records[i];
        if r.present && r.path().starts_with(prefix) && s.is_current(i) {
            f(r.path(), r.content());
        }
    }
    Ok(())
}

/// Newest change that can be undone. Copies its path into `out`.
pub fn last_change(out: &mut [u8; PATH_MAX]) -> Option<(usize, u64)> {
    let s = STORE.lock();
    if !s.mounted {
        return None;
    }
    let i = (0..s.count).filter(|&i| s.records[i].back != 0 && s.is_current(i)).max_by_key(|&i| s.records[i].back)?;
    let r = &s.records[i];
    out[..r.path_len].copy_from_slice(r.path());
    Some((r.path_len, i as u64 + 1))
}
