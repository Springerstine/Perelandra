// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned file store for dry-run and undo.
//!
//! PLFS keeps prior versions. Undo appends a `revert` record. `committed`
//! is written only after flush. Human-only undo; never an AI tool.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::blk::{self, BlkOp};
use crate::sha256::{self, DIGEST_LEN};
use crate::write_guard;

/// Maximum path bytes (`data.md` §2).
pub const PATH_MAX: usize = 255;

const MAX_FILES: usize = 16;
const MAX_VERSIONS: usize = 64;
const MAX_FILE_BYTES: usize = 4096;
const MAX_RECORDS: usize = 64;
const SECTOR: usize = 512;

/// Dry-run result. Disk is unchanged.
#[derive(Clone, Copy)]
pub struct Preview {
    pub path_len: u16,
    pub prior_version: u64,
    pub new_size: u32,
    pub absent: bool,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecKind {
    Put = 1,
    Revert = 2,
    Commit = 3,
}

#[derive(Clone, Copy)]
struct Version {
    used: bool,
    id: u64,
    len: u32,
    digest: [u8; DIGEST_LEN],
    bytes: [u8; MAX_FILE_BYTES],
}

impl Version {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            len: 0,
            digest: [0; DIGEST_LEN],
            bytes: [0; MAX_FILE_BYTES],
        }
    }
}

#[derive(Clone, Copy)]
struct FileSlot {
    used: bool,
    path_len: u16,
    path: [u8; PATH_MAX],
    current: u64,
    pending: u64,
    version_count: u16,
}

impl FileSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            path_len: 0,
            path: [0; PATH_MAX],
            current: 0,
            pending: 0,
            version_count: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct Record {
    used: bool,
    kind: RecKind,
    command_id: u64,
    path_len: u16,
    path: [u8; PATH_MAX],
    version: u64,
    prior: u64,
}

impl Record {
    const fn empty() -> Self {
        Self {
            used: false,
            kind: RecKind::Put,
            command_id: 0,
            path_len: 0,
            path: [0; PATH_MAX],
            version: 0,
            prior: 0,
        }
    }
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut READY: bool = false;
static mut NEXT_VERSION: u64 = 1;
static mut PENDING_CMD: u64 = 0;
static mut PENDING_KIND: u8 = 0;
static mut COMMITTED: bool = true;
static mut FILES: [FileSlot; MAX_FILES] = [FileSlot::empty(); MAX_FILES];
static mut VERSIONS: [Version; MAX_VERSIONS] = [Version::empty(); MAX_VERSIONS];
static mut RECORDS: [Record; MAX_RECORDS] = [Record::empty(); MAX_RECORDS];
static mut RECORD_LEN: usize = 0;
static mut LOG_LBA: u64 = 0;
static mut LOG_NEXT: u64 = 0;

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

/// Install an empty store. Replay is read-only and starts empty until
/// the integrator mounts `PDATA`.
pub fn init() -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        READY = true;
        NEXT_VERSION = 1;
        PENDING_CMD = 0;
        PENDING_KIND = 0;
        COMMITTED = true;
        FILES = [FileSlot::empty(); MAX_FILES];
        VERSIONS = [Version::empty(); MAX_VERSIONS];
        RECORDS = [Record::empty(); MAX_RECORDS];
        RECORD_LEN = 0;
        LOG_LBA = 0;
        LOG_NEXT = 0;
    }
    Ok(())
}

/// First LBA of the append-only store log inside `PDATA`.
pub fn set_log_lba(lba: u64) -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        LOG_LBA = lba;
        LOG_NEXT = lba;
    }
    Ok(())
}

/// Dry-run preview of a write. Does not change disk.
pub fn preview(path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    preview_info(path, bytes).map(|_| ())
}

/// Dry-run details for the approval band. Does not change disk.
pub fn preview_info(path: &[u8], bytes: &[u8]) -> Result<Preview, &'static str> {
    check_path(path)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("store file too large");
    }
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        match find_file(path) {
            Some(i) => Ok(Preview {
                path_len: path.len() as u16,
                prior_version: FILES[i].current,
                new_size: bytes.len() as u32,
                absent: FILES[i].current == 0,
            }),
            None => Ok(Preview {
                path_len: path.len() as u16,
                prior_version: 0,
                new_size: bytes.len() as u32,
                absent: true,
            }),
        }
    }
}

/// Append a new version. Not committed until [`commit_after_flush`].
pub fn put(path: &[u8], bytes: &[u8]) -> Result<u64, &'static str> {
    check_path(path)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("store file too large");
    }
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        if PENDING_CMD != 0 && !COMMITTED {
            return Err("store pending commit");
        }
        require_write_armed()?;
        let file_i = match find_file(path) {
            Some(i) => i,
            None => alloc_file(path)?,
        };
        let prior = FILES[file_i].current;
        let ver_i = alloc_version()?;
        let id = NEXT_VERSION;
        NEXT_VERSION = NEXT_VERSION.saturating_add(1);
        VERSIONS[ver_i].used = true;
        VERSIONS[ver_i].id = id;
        VERSIONS[ver_i].len = bytes.len() as u32;
        VERSIONS[ver_i].bytes = [0; MAX_FILE_BYTES];
        VERSIONS[ver_i].bytes[..bytes.len()].copy_from_slice(bytes);
        hash_bytes(bytes, &mut VERSIONS[ver_i].digest);
        FILES[file_i].pending = id;
        FILES[file_i].version_count = FILES[file_i].version_count.saturating_add(1);
        let cmd = write_guard::command_id();
        append_record(RecKind::Put, cmd, path, id, prior)?;
        persist_record(RecKind::Put, cmd, path, id, prior, bytes)?;
        PENDING_CMD = if cmd == 0 { id } else { cmd };
        PENDING_KIND = RecKind::Put as u8;
        COMMITTED = false;
        Ok(id)
    }
}

/// Append a revert record. Human path only. Does not erase old versions.
pub fn revert(path: &[u8], version: u64) -> Result<(), &'static str> {
    check_path(path)?;
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        if PENDING_CMD != 0 && !COMMITTED {
            return Err("store pending commit");
        }
        require_write_armed()?;
        let file_i = find_file(path).ok_or("store path absent")?;
        if version == 0 || find_version(version).is_none() {
            return Err("store version absent");
        }
        if !file_has_version(file_i, version) {
            return Err("store version not on path");
        }
        let prior = FILES[file_i].current;
        FILES[file_i].pending = version;
        let cmd = write_guard::command_id();
        append_record(RecKind::Revert, cmd, path, version, prior)?;
        persist_record(RecKind::Revert, cmd, path, version, prior, &[])?;
        PENDING_CMD = if cmd == 0 { version } else { cmd };
        PENDING_KIND = RecKind::Revert as u8;
        COMMITTED = false;
    }
    Ok(())
}

/// Mark committed only after a successful flush.
pub fn commit_after_flush(command_id: u64) -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        if COMMITTED {
            return Err("store nothing to commit");
        }
        if PENDING_CMD != command_id {
            return Err("store command mismatch");
        }
        flush_device()?;
        apply_pending()?;
        append_record(
            RecKind::Commit,
            command_id,
            &[],
            0,
            0,
        )?;
        persist_record(RecKind::Commit, command_id, &[], 0, 0, &[])?;
        flush_device()?;
        COMMITTED = true;
        PENDING_CMD = 0;
        PENDING_KIND = 0;
    }
    Ok(())
}

/// True after the last put or revert has been committed.
pub fn is_committed() -> bool {
    unsafe { COMMITTED }
}

/// Current version id for `path`, or 0 if absent.
pub fn current_version(path: &[u8]) -> Result<u64, &'static str> {
    check_path(path)?;
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        Ok(find_file(path).map(|i| FILES[i].current).unwrap_or(0))
    }
}

/// Copy the current bytes of `path` into `out`. Returns the length.
pub fn read(path: &[u8], out: &mut [u8]) -> Result<usize, &'static str> {
    check_path(path)?;
    let _g = lock();
    unsafe {
        if !READY {
            return Err("store not initialized");
        }
        let file_i = find_file(path).ok_or("store path absent")?;
        let ver = FILES[file_i].current;
        if ver == 0 {
            return Err("store path absent");
        }
        let vi = find_version(ver).ok_or("store version absent")?;
        let len = VERSIONS[vi].len as usize;
        if out.len() < len {
            return Err("store read buffer");
        }
        out[..len].copy_from_slice(&VERSIONS[vi].bytes[..len]);
        Ok(len)
    }
}

fn require_write_armed() -> Result<(), &'static str> {
    let target = write_guard::armed_target();
    if target.matches != 1 {
        let _ = write_guard::deny_write(write_guard::command_id());
        return Err("store write denied");
    }
    Ok(())
}

fn check_path(path: &[u8]) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > PATH_MAX {
        return Err("store path length");
    }
    Ok(())
}

fn hash_bytes(bytes: &[u8], out: &mut [u8; DIGEST_LEN]) {
    if sha256::sha256(bytes, out).is_err() {
        *out = [0; DIGEST_LEN];
    }
}

unsafe fn find_file(path: &[u8]) -> Option<usize> {
    unsafe {
        for i in 0..MAX_FILES {
            if FILES[i].used
                && FILES[i].path_len as usize == path.len()
                && FILES[i].path[..path.len()] == path[..]
            {
                return Some(i);
            }
        }
        None
    }
}

unsafe fn alloc_file(path: &[u8]) -> Result<usize, &'static str> {
    unsafe {
        for i in 0..MAX_FILES {
            if !FILES[i].used {
                FILES[i] = FileSlot::empty();
                FILES[i].used = true;
                FILES[i].path_len = path.len() as u16;
                FILES[i].path[..path.len()].copy_from_slice(path);
                return Ok(i);
            }
        }
        Err("store file table full")
    }
}

unsafe fn alloc_version() -> Result<usize, &'static str> {
    unsafe {
        for i in 0..MAX_VERSIONS {
            if !VERSIONS[i].used {
                return Ok(i);
            }
        }
        Err("store version table full")
    }
}

unsafe fn find_version(id: u64) -> Option<usize> {
    unsafe {
        for i in 0..MAX_VERSIONS {
            if VERSIONS[i].used && VERSIONS[i].id == id {
                return Some(i);
            }
        }
        None
    }
}

unsafe fn file_has_version(file_i: usize, version: u64) -> bool {
    unsafe {
        for r in 0..RECORD_LEN {
            if RECORDS[r].used
                && RECORDS[r].kind == RecKind::Put
                && RECORDS[r].version == version
                && RECORDS[r].path_len == FILES[file_i].path_len
                && RECORDS[r].path[..RECORDS[r].path_len as usize]
                    == FILES[file_i].path[..FILES[file_i].path_len as usize]
            {
                return true;
            }
        }
        FILES[file_i].current == version || FILES[file_i].pending == version
    }
}

unsafe fn append_record(
    kind: RecKind,
    command_id: u64,
    path: &[u8],
    version: u64,
    prior: u64,
) -> Result<(), &'static str> {
    unsafe {
        if RECORD_LEN >= MAX_RECORDS {
            return Err("store log full");
        }
        let mut rec = Record::empty();
        rec.used = true;
        rec.kind = kind;
        rec.command_id = command_id;
        rec.path_len = path.len() as u16;
        if !path.is_empty() {
            rec.path[..path.len()].copy_from_slice(path);
        }
        rec.version = version;
        rec.prior = prior;
        RECORDS[RECORD_LEN] = rec;
        RECORD_LEN += 1;
        Ok(())
    }
}

unsafe fn apply_pending() -> Result<(), &'static str> {
    unsafe {
        for i in 0..MAX_FILES {
            if FILES[i].used && FILES[i].pending != 0 {
                FILES[i].current = FILES[i].pending;
                FILES[i].pending = 0;
            }
        }
        Ok(())
    }
}

unsafe fn persist_record(
    kind: RecKind,
    command_id: u64,
    path: &[u8],
    version: u64,
    prior: u64,
    bytes: &[u8],
) -> Result<(), &'static str> {
    unsafe {
        if LOG_LBA == 0 || !crate::virtio_blk::is_bound() {
            return Ok(());
        }
        let mut sector = [0u8; SECTOR];
        sector[0] = b'P';
        sector[1] = b'L';
        sector[2] = b'F';
        sector[3] = b'S';
        sector[4] = kind as u8;
        sector[5] = path.len() as u8;
        write_u64(&mut sector, 8, command_id);
        write_u64(&mut sector, 16, version);
        write_u64(&mut sector, 24, prior);
        write_u32(&mut sector, 32, bytes.len() as u32);
        let path_off = 36;
        if path_off + path.len() > SECTOR {
            return Err("store record path");
        }
        sector[path_off..path_off + path.len()].copy_from_slice(path);
        blk::submit(BlkOp::Write, LOG_NEXT, &mut sector)?;
        LOG_NEXT = LOG_NEXT.saturating_add(1);
        if kind == RecKind::Put && !bytes.is_empty() {
            let mut data = [0u8; MAX_FILE_BYTES];
            data[..bytes.len()].copy_from_slice(bytes);
            let sectors = (bytes.len() + SECTOR - 1) / SECTOR;
            let nbytes = sectors * SECTOR;
            blk::submit(BlkOp::Write, LOG_NEXT, &mut data[..nbytes])?;
            LOG_NEXT = LOG_NEXT.saturating_add(sectors as u64);
        }
        Ok(())
    }
}

unsafe fn flush_device() -> Result<(), &'static str> {
    if crate::virtio_blk::is_bound() {
        let mut empty = [0u8; 0];
        blk::submit(BlkOp::Flush, 0, &mut empty)?;
        if !crate::virtio_blk::flush_negotiated() {
            return Err("store volatile device");
        }
    }
    // RAM-only path: `commit_after_flush` is still required. A bound
    // device without FLUSH fails in `virtio_blk::flush`.
    Ok(())
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
