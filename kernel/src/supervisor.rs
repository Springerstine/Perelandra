// SPDX-License-Identifier: MIT OR Apache-2.0

//! Boot wiring for storage and the agent, and the human-only actions:
//! mount, undo, and restart.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering};

use crate::approval::{self, Grant, Purpose};
use crate::audit::{self, AuditKind, AuditRecord, FLAG_DENIED};
use crate::blk::{self, Layout, SECTOR};
use crate::sha512::{DIGEST_LEN, Digest};
use crate::store::{self, Change, Op};
use crate::uart::{com1_dec, com1_hex, com1_log};
use crate::write_guard::{self, BootTarget};
use crate::{broker, input, killswitch, virtio_blk};

/// Human command ids start here. The broker refuses agent ids in this range.
pub const HUMAN_COMMANDS: u64 = 1 << 62;
static NEXT: AtomicU64 = AtomicU64::new(HUMAN_COMMANDS);

pub fn next_command() -> u64 {
    NEXT.fetch_add(1, Ordering::AcqRel)
}

/// Start the audit chain, the write guard, and the agent services.
pub fn init() -> Result<(), &'static str> {
    let vectors = crate::sha512::self_test()?;
    com1_log("perelandra: sha512 vectors ");
    com1_dec(vectors);
    com1_log(" ok\n");
    let (image, _) = crate::limine_req::executable_file().ok_or("no kernel file from limine")?;
    let build = crate::sha512::sha512(image);
    let boot_id = crate::clock::random_u64().ok_or("no random source")?;
    audit::init(boot_id, &build)?;
    com1_log("perelandra: boot build ");
    com1_hex(&build);
    com1_log("\n");
    write_guard::init()?;
    if killswitch::agent_work_allowed() {
        return Err("kill switch open before init");
    }
    killswitch::init()?;
    // Before init the tripwire must block everything.
    if !crate::canary::output_blocked(b"") || crate::canary::install(b"x").is_ok() {
        return Err("canary open before init");
    }
    crate::canary::init()?;
    approval::init()?;
    match input::init() {
        Ok(()) => com1_log("perelandra: input ps2 keyboard ready\n"),
        Err(err) => {
            // Without a keyboard nothing can be approved.
            com1_log("perelandra: input unavailable ");
            com1_log(err);
            com1_log("\n");
        }
    }
    Ok(())
}

/// Find the data partition and verify both logs. Writes nothing.
pub fn probe() -> Result<(Layout, [u8; 20]), &'static str> {
    virtio_blk::bind()?;
    let (_, uuid) = crate::limine_req::executable_file().ok_or("no boot identity")?;
    let cap = virtio_blk::capacity_sectors();
    let scan = blk::scan_gpt(&uuid, cap, &mut |lba, buf| blk::read(lba, buf))?;
    let target = BootTarget { gpt_part_uuid: uuid, matches: scan.matches };
    write_guard::identity_ok(&target)?;
    let mut sec = [0u8; SECTOR];
    blk::read(scan.data.start, &mut sec)?;
    let layout = blk::parse_super(&sec, scan.data)?;
    let mut id = [0u8; 20];
    virtio_blk::get_id(&mut id)?;
    let on_disk = audit::inspect(layout.audit)?;
    store::mount(layout.files)?;
    write_guard::configure(target, scan.data, layout.audit, layout.files)?;
    com1_log("perelandra: storage probed audit ");
    com1_dec(on_disk as u64);
    com1_log(" records ");
    com1_dec(store::records());
    com1_log(" torn ");
    com1_dec(store::torn_slots());
    com1_log("\n");
    Ok((layout, id))
}

/// Open a human request and show it.
pub fn ask(purpose: Purpose, what: &str, d: &Digest) -> Result<u64, &'static str> {
    let cmd = next_command();
    approval::request(purpose, d, cmd)?;
    com1_log("perelandra: preview ");
    com1_log(what);
    com1_log("\n");
    broker::show_prompt(cmd, d);
    Ok(cmd)
}

pub fn collect(purpose: Purpose, d: &Digest, cmd: u64) -> Result<Grant, &'static str> {
    approval::wait();
    approval::consume(purpose, d, cmd)
}

pub fn ask_mount(id: &[u8; 20]) -> Result<(Digest, u64), &'static str> {
    if !virtio_blk::flush_negotiated() {
        return Err("write guard disk has no flush");
    }
    let d = write_guard::mount_digest(id, virtio_blk::capacity_sectors())?;
    Ok((d, ask(Purpose::Mount, "mount data disk read-write for this boot", &d)?))
}

pub fn finish_mount(id: &[u8; 20], d: &Digest, cmd: u64) -> Result<(u64, u64), &'static str> {
    let grant = collect(Purpose::Mount, d, cmd)?;
    write_guard::arm(grant, id)?;
    let result = (|| {
        audit::attach()?;
        audit::event(AuditKind::Mount, 0, cmd, d, 0)?;
        let settled = store::recover()?;
        store::enable_writes()?;
        Ok(settled)
    })();
    if result.is_err() {
        write_guard::seal();
    }
    result
}

pub fn read_only(err: &str) {
    write_guard::seal();
    let _ = audit::event(AuditKind::Mount, FLAG_DENIED, 0, &[0; DIGEST_LEN], 0);
    com1_log("perelandra: storage read-only ");
    com1_log(err);
    com1_log("\n");
}

fn undo_change(path: &[u8], expect: u64, command_id: u64) -> Change<'_> {
    Change { op: Op::Revert, path, content: &[], expect, command_id, bind: [0; DIGEST_LEN] }
}

pub struct Undo {
    path: [u8; store::PATH_MAX],
    len: usize,
    expect: u64,
    cmd: u64,
    digest: Digest,
}

/// Open an undo request when the human pressed `u`.
pub fn ask_undo() -> Result<Undo, &'static str> {
    input::poll();
    if !input::take_undo() {
        return Err("no undo key");
    }
    if !store::is_writable() {
        return Err("store is read-only");
    }
    let mut path = [0u8; store::PATH_MAX];
    let (len, expect) = store::last_change(&mut path).ok_or("store nothing to undo")?;
    let cmd = next_command();
    let c = undo_change(&path[..len], expect, cmd);
    let p = store::preview(&c)?;
    approval::request(Purpose::Undo, &p.digest, cmd)?;
    broker::show_preview(&c, &p);
    Ok(Undo { path, len, expect, cmd, digest: p.digest })
}

pub fn finish_undo(u: Undo) -> Result<u64, &'static str> {
    let grant = collect(Purpose::Undo, &u.digest, u.cmd)?;
    let c = undo_change(&u.path[..u.len], u.expect, u.cmd);
    store::commit(grant, &c, &AuditRecord::new(AuditKind::Intent)).map(|(v, _)| v)
}

pub fn ask_restart() -> Result<(Digest, u64), &'static str> {
    let d = killswitch::restart_digest();
    Ok((d, ask(Purpose::Restart, "restart the agent", &d)?))
}

pub fn finish_restart(d: &Digest, cmd: u64) -> Result<(), &'static str> {
    killswitch::rearm(collect(Purpose::Restart, d, cmd)?)?;
    crate::agent::spawn()
}
