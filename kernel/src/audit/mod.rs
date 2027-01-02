// SPDX-License-Identifier: MIT OR Apache-2.0

//! Append-only kernel audit log.
//!
//! Only the kernel writes. Hash chain: `h_n = SHA-512(h_{n-1} || entry_n)`.
//! The first record of each boot holds the boot ID and the kernel build
//! hash. Records hold ids, sizes, and digests, never file contents.
//!
//! Records stay in RAM until the human approves the mount. Then the log
//! continues the chain on disk and writes each record to its own sector.
//! A full log or a failed write fails closed.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering};

use crate::blk::{self, SECTOR};
use crate::sha512::{self, DIGEST_LEN, Digest};
use crate::sync::{SpinLock, get_digest, get_u32, get_u64, put_bytes, put_u32, put_u64};
use crate::uart::{com1_dec, com1_hex, com1_log};
use crate::write_guard::{Area, Writer};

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
    Mount = 13,
    Input = 14,
    Agent = 15,
}

const KIND_MAX: u32 = AuditKind::Agent as u32;

pub const FLAG_DENIED: u32 = 1;
pub const FLAG_NEED_APPROVAL: u32 = 1 << 1;
/// The outcome was settled from the store log after a restart.
pub const FLAG_RECOVERED: u32 = 1 << 2;

/// Reason codes stored in `detail` for denials.
pub mod reason {
    pub const BAD_CAP: u64 = 1;
    pub const UNKNOWN_TOOL: u64 = 2;
    pub const BAD_ARGS: u64 = 3;
    pub const OUT_OF_SCOPE: u64 = 4;
    pub const RATE: u64 = 5;
    pub const BUSY: u64 = 6;
    pub const HUMAN_DENY: u64 = 7;
    pub const TIMEOUT: u64 = 8;
    pub const DIGEST_MISMATCH: u64 = 9;
    pub const TOKEN_USED: u64 = 10;
    pub const VERSION: u64 = 11;
    pub const COMMAND_REUSED: u64 = 12;
    pub const READ_ONLY: u64 = 13;
    pub const KILLED: u64 = 14;
    pub const NO_AGENT: u64 = 15;
    pub const IO: u64 = 16;
    pub const FOREIGN_INPUT: u64 = 17;
    pub const STORE: u64 = 18;
    pub const HUMAN_ONLY: u64 = 19;
    pub const NO_TOKEN: u64 = 20;
}

pub const RECORD_LEN: usize = 256;
const MAGIC: &[u8; 8] = b"PERAUD01";

/// One record. Canonical `entry_n` is the 256-byte encoding with
/// `prev_hash` and `entry_hash` zeroed.
#[derive(Clone, Copy)]
pub struct AuditRecord {
    pub seq: u64,
    pub kind: u32,
    pub flags: u32,
    pub command_id: u64,
    pub epoch: u64,
    pub digest: Digest,
    pub prev_hash: Digest,
    pub entry_hash: Digest,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub cap_rights: u32,
    pub op: u32,
    pub detail: u64,
    pub size: u64,
}

impl AuditRecord {
    pub const fn empty() -> Self {
        Self {
            seq: 0, kind: 0, flags: 0, command_id: 0, epoch: 0,
            digest: [0; DIGEST_LEN], prev_hash: [0; DIGEST_LEN], entry_hash: [0; DIGEST_LEN],
            cap_slot: 0, cap_generation: 0, cap_rights: 0, op: 0, detail: 0, size: 0,
        }
    }

    pub fn new(kind: AuditKind) -> Self {
        Self { kind: kind as u32, epoch: crate::cap::installed_epoch(), ..Self::empty() }
    }

    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0u8; RECORD_LEN];
        put_u64(&mut b, 0, self.seq);
        put_u32(&mut b, 8, self.kind);
        put_u32(&mut b, 12, self.flags);
        put_u64(&mut b, 16, self.command_id);
        put_u64(&mut b, 24, self.epoch);
        put_bytes(&mut b, 32, &self.digest);
        put_bytes(&mut b, 96, &self.prev_hash);
        put_bytes(&mut b, 160, &self.entry_hash);
        put_u32(&mut b, 224, self.cap_slot);
        put_u32(&mut b, 228, self.cap_generation);
        put_u32(&mut b, 232, self.cap_rights);
        put_u32(&mut b, 236, self.op);
        put_u64(&mut b, 240, self.detail);
        put_u64(&mut b, 248, self.size);
        b
    }

    fn decode(b: &[u8]) -> Self {
        Self {
            seq: get_u64(b, 0), kind: get_u32(b, 8), flags: get_u32(b, 12),
            command_id: get_u64(b, 16), epoch: get_u64(b, 24),
            digest: get_digest(b, 32), prev_hash: get_digest(b, 96), entry_hash: get_digest(b, 160),
            cap_slot: get_u32(b, 224), cap_generation: get_u32(b, 228), cap_rights: get_u32(b, 232),
            op: get_u32(b, 236), detail: get_u64(b, 240), size: get_u64(b, 248),
        }
    }

    fn hash(&self, prev: &Digest) -> Digest {
        let mut c = *self;
        c.prev_hash = [0; DIGEST_LEN];
        c.entry_hash = [0; DIGEST_LEN];
        sha512::chain(prev, &c.encode())
    }
}

/// Records kept in RAM and on disk. A full log fails closed.
pub const LOG_CAP: usize = 2048;
/// Slots kept back so an intent always has room for its outcome.
const RESERVE: usize = 16;
const ANCHOR_EVERY: usize = 32;

struct Log {
    installed: bool,
    durable: bool,
    broken: bool,
    area: Area,
    /// Records already on disk, verified by `inspect`.
    on_disk: usize,
    disk_head: Digest,
    inspected: bool,
    len: usize,
    head: Digest,
    boot_start: usize,
    records: [AuditRecord; LOG_CAP],
}

static LOG: SpinLock<Log> = SpinLock::new(Log {
    installed: false, durable: false, broken: false, area: Area::NONE, on_disk: 0,
    disk_head: [0; DIGEST_LEN], inspected: false, len: 0, head: [0; DIGEST_LEN], boot_start: 0,
    records: [AuditRecord::empty(); LOG_CAP],
});
static BOOT_ID: AtomicU64 = AtomicU64::new(0);

pub fn boot_id() -> u64 {
    BOOT_ID.load(Ordering::Acquire)
}

/// Start the chain for this boot. Both identity fields are required.
pub fn init(boot_id: u64, build_hash: &Digest) -> Result<(), &'static str> {
    if boot_id == 0 || sha512::is_zero(build_hash) {
        return Err("audit boot identity missing");
    }
    let mut log = LOG.lock();
    if log.installed {
        return Err("audit log already installed");
    }
    BOOT_ID.store(boot_id, Ordering::Release);
    log.installed = true;
    let mut r = AuditRecord::new(AuditKind::Boot);
    r.command_id = boot_id;
    r.digest = *build_hash;
    log.push(r)?;
    Ok(())
}

fn needs_flush(kind: u32) -> bool {
    [AuditKind::Intent, AuditKind::Committed, AuditKind::NotCommitted, AuditKind::KillSwitch, AuditKind::Mount, AuditKind::Approval]
        .iter()
        .any(|k| *k as u32 == kind)
}

impl Log {
    fn limit(&self) -> usize {
        if self.durable { core::cmp::min(LOG_CAP, self.area.sectors as usize) } else { LOG_CAP }
    }

    fn write_slot(&self, i: usize) -> Result<(), &'static str> {
        let mut sec = [0u8; SECTOR];
        put_bytes(&mut sec, 0, MAGIC);
        put_bytes(&mut sec, 8, &self.records[i].encode());
        blk::write(Writer::Audit, self.area.start + i as u64, &sec, 0)
    }

    fn push(&mut self, mut r: AuditRecord) -> Result<Digest, &'static str> {
        if !self.installed {
            return Err("audit log is not installed");
        }
        if self.broken {
            return Err("audit log failed");
        }
        if r.kind > KIND_MAX {
            return Err("audit kind rejected");
        }
        let outcome = r.kind == AuditKind::Committed as u32
            || r.kind == AuditKind::NotCommitted as u32
            || r.kind == AuditKind::KillSwitch as u32
            || r.kind == AuditKind::RiskyResult as u32;
        let limit = if outcome { self.limit() } else { self.limit().saturating_sub(RESERVE) };
        if self.len >= limit {
            return Err("audit log full");
        }
        r.seq = self.len as u64;
        r.prev_hash = self.head;
        r.entry_hash = r.hash(&self.head);
        let i = self.len;
        self.records[i] = r;
        if self.durable {
            let mut res = self.write_slot(i);
            if res.is_ok() && (needs_flush(r.kind) || i % ANCHOR_EVERY == 0) {
                res = blk::flush(Writer::Audit);
            }
            if let Err(err) = res {
                self.broken = true;
                crate::write_guard::seal();
                return Err(err);
            }
        }
        self.len += 1;
        self.head = r.entry_hash;
        if self.durable && (needs_flush(r.kind) || i % ANCHOR_EVERY == 0) {
            anchor(i, &r.entry_hash);
        }
        Ok(r.entry_hash)
    }
}

fn anchor(seq: usize, hash: &Digest) {
    com1_log("perelandra: audit anchor seq ");
    com1_dec(seq as u64);
    com1_log(" head ");
    com1_hex(hash);
    com1_log("\n");
}

pub fn append(r: &AuditRecord) -> Result<Digest, &'static str> {
    LOG.lock().push(*r)
}

pub fn event(kind: AuditKind, flags: u32, command_id: u64, digest: &Digest, detail: u64) -> Result<Digest, &'static str> {
    let mut r = AuditRecord::new(kind);
    r.flags = flags;
    r.command_id = command_id;
    r.digest = *digest;
    r.detail = detail;
    append(&r)
}

pub fn append_denied_write(command_id: u64, detail: u64) -> Result<Digest, &'static str> {
    event(AuditKind::DeniedWrite, FLAG_DENIED, command_id, &[0; DIGEST_LEN], detail)
}

/// Check a chain that starts at `prev` and sequence `first`. Returns the
/// head, or the index of the first bad record.
pub fn verify_chain(records: &[AuditRecord], first: u64, prev: &Digest) -> Result<Digest, usize> {
    let mut prev = *prev;
    for (i, r) in records.iter().enumerate() {
        if r.seq != first + i as u64 || r.kind > KIND_MAX || r.prev_hash != prev {
            return Err(i);
        }
        if !sha512::digest_eq(&r.hash(&prev), &r.entry_hash) {
            return Err(i);
        }
        prev = r.entry_hash;
    }
    Ok(prev)
}

pub fn verify() -> Result<(), &'static str> {
    let log = LOG.lock();
    if !log.installed || log.len == 0 {
        return Err("audit log is not installed");
    }
    if log.records[0].kind != AuditKind::Boot as u32 {
        return Err("audit entry 0 is not boot");
    }
    let head = verify_chain(&log.records[..log.len], 0, &[0; DIGEST_LEN]).map_err(|_| "audit chain mismatch")?;
    if head != log.head {
        return Err("audit head mismatch");
    }
    Ok(())
}

fn read_slot(area: Area, i: usize) -> Result<Option<AuditRecord>, &'static str> {
    let mut sec = [0u8; SECTOR];
    blk::read(area.start + i as u64, &mut sec)?;
    if sec.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    if &sec[..8] != MAGIC || sec[8 + RECORD_LEN..].iter().any(|&b| b != 0) {
        return Err("audit disk record damaged");
    }
    Ok(Some(AuditRecord::decode(&sec[8..8 + RECORD_LEN])))
}

/// Verify the chain on disk. Writes nothing. Any damage refuses the mount.
pub fn inspect(area: Area) -> Result<usize, &'static str> {
    let cap = core::cmp::min(LOG_CAP, area.sectors as usize);
    let mut prev = [0u8; DIGEST_LEN];
    let mut n = 0;
    while n < cap {
        let Some(r) = read_slot(area, n)? else { break };
        if n == 0 && r.kind != AuditKind::Boot as u32 {
            return Err("audit entry 0 is not boot");
        }
        prev = verify_chain(core::slice::from_ref(&r), n as u64, &prev).map_err(|_| "audit disk chain mismatch")?;
        n += 1;
    }
    // Records after a gap mean that someone erased part of the chain.
    let mut buf = [0u8; 8 * SECTOR];
    let mut i = n + 1;
    while i < cap {
        let k = core::cmp::min(8, cap - i);
        blk::read(area.start + i as u64, &mut buf[..k * SECTOR])?;
        if buf[..k * SECTOR].iter().any(|&b| b != 0) {
            return Err("audit disk chain has a gap");
        }
        i += k;
    }
    let mut log = LOG.lock();
    if log.durable {
        return Err("audit log already durable");
    }
    if n + log.len + RESERVE >= cap {
        return Err("audit log full");
    }
    log.area = area;
    log.on_disk = n;
    log.disk_head = prev;
    log.inspected = true;
    Ok(n)
}

/// Continue the disk chain and write this boot's records after it.
/// Call after the write guard is armed.
pub fn attach() -> Result<(), &'static str> {
    let mut log = LOG.lock();
    if !log.inspected || log.durable || !crate::write_guard::is_armed() {
        return Err("audit attach refused");
    }
    let n = log.on_disk;
    let ram = log.len;
    log.records.copy_within(0..ram, n);
    let result = (|| {
        let mut prev = [0u8; DIGEST_LEN];
        for i in 0..n {
            let r = read_slot(log.area, i)?.ok_or("audit disk changed")?;
            prev = verify_chain(core::slice::from_ref(&r), i as u64, &prev).map_err(|_| "audit disk changed")?;
            log.records[i] = r;
        }
        if prev != log.disk_head {
            return Err("audit disk changed");
        }
        for i in n..n + ram {
            let mut r = log.records[i];
            r.seq = i as u64;
            r.prev_hash = prev;
            r.entry_hash = r.hash(&prev);
            prev = r.entry_hash;
            log.records[i] = r;
            log.write_slot(i)?;
        }
        blk::flush(Writer::Audit)?;
        Ok(prev)
    })();
    match result {
        Ok(head) => {
            log.len = n + ram;
            log.boot_start = n;
            log.head = head;
            log.durable = true;
            anchor(log.len - 1, &head);
            Ok(())
        }
        Err(err) => {
            log.broken = true;
            crate::write_guard::seal();
            Err(err)
        }
    }
}

/// Flush and print the head anchor.
pub fn sync() -> Result<(), &'static str> {
    let log = LOG.lock();
    if log.durable {
        blk::flush(Writer::Audit)?;
        anchor(log.len - 1, &log.head);
    }
    Ok(())
}

pub fn is_durable() -> bool {
    LOG.lock().durable
}

pub fn head() -> Digest {
    LOG.lock().head
}

pub fn len() -> usize {
    LOG.lock().len
}

pub fn get(seq: usize) -> Option<AuditRecord> {
    let log = LOG.lock();
    (seq < log.len).then(|| log.records[seq])
}

/// Count records of this boot that match.
pub fn count(kind: AuditKind, pred: impl Fn(&AuditRecord) -> bool) -> usize {
    let log = LOG.lock();
    log.records[log.boot_start..log.len].iter().filter(|r| r.kind == kind as u32 && pred(r)).count()
}

pub fn find(hash: &Digest) -> Option<AuditRecord> {
    let log = LOG.lock();
    log.records[..log.len].iter().rev().find(|r| &r.entry_hash == hash).copied()
}

/// True when `f` accepts every `committed` record from earlier boots.
pub fn committed_all(mut f: impl FnMut(&AuditRecord) -> bool) -> bool {
    let log = LOG.lock();
    log.records[..log.boot_start].iter().filter(|r| r.kind == AuditKind::Committed as u32).all(&mut f)
}

/// Visit intents from earlier boots that have no outcome record.
pub fn open_intents(out: &mut [AuditRecord]) -> Result<usize, &'static str> {
    let log = LOG.lock();
    let recs = &log.records[..log.boot_start];
    let mut n = 0;
    for (i, r) in recs.iter().enumerate() {
        if r.kind != AuditKind::Intent as u32 {
            continue;
        }
        let closed = recs[i + 1..]
            .iter()
            .take_while(|o| o.kind != AuditKind::Boot as u32)
            .any(|o| {
                (o.kind == AuditKind::Committed as u32 || o.kind == AuditKind::NotCommitted as u32)
                    && o.command_id == r.command_id
                    && o.digest == r.digest
            });
        // D binds the boot id, so a recovered outcome anywhere matches.
        let recovered = log.records[i + 1..log.len].iter().any(|o| {
            o.flags & FLAG_RECOVERED != 0 && o.command_id == r.command_id && o.digest == r.digest
        });
        if !closed && !recovered {
            if n == out.len() {
                return Err("too many open intents");
            }
            out[n] = *r;
            n += 1;
        }
    }
    Ok(n)
}
