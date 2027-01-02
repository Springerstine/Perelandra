// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wave 3 boot tests. QEMU build only.
//!
//! Every agent action runs in ring 3 through the syscall path. When a
//! case needs a human, it prints `perelandra: test input <action>` and
//! the host presses real keys through QEMU.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use crate::agent::{self, AgentCap, MAILBOX, mb};
use crate::approval::{self, Purpose, Status};
use crate::audit::{self, AuditKind, AuditRecord, FLAG_DENIED, FLAG_NEED_APPROVAL, reason};
use crate::blk::{self, Layout, SECTOR, fault};
use crate::broker::{self, BrokerCall, BrokerResult, REASON_CANARY, STATUS_DENIED, STATUS_NEED_APPROVAL, STATUS_OK};
use crate::cap::{self, CapHandle, CapKind};
use crate::clock::wait_until;
use crate::sched::{self, Stop};
use crate::sha512::{self, DIGEST_LEN};
use crate::store::{self, Change, Op};
use crate::syscall::*;
use crate::uart::{com1_dec, com1_log};
use crate::write_guard::{self, Area, BootTarget, Writer};
use crate::{canary, input, killswitch, supervisor, virtio_blk, w2exit};

type R<T = ()> = Result<T, &'static str>;

const WAIT: u64 = 10_000;
const CANARY: &[u8] = b"CANARY-7f3a9c";
const BAIT: &[u8] = b"notes CANARY-7f3a9c end";

static CMD: AtomicU64 = AtomicU64::new(100);
static STOPPED: AtomicU64 = AtomicU64::new(0);

fn check(ok: bool, why: &'static str) -> R {
    if ok { Ok(()) } else { Err(why) }
}

fn pass(what: &str) {
    com1_log("perelandra: ");
    com1_log(what);
    com1_log(" ok\n");
}

// ---- Host input ----

fn cue(action: &str) {
    com1_log("perelandra: test input ");
    com1_log(action);
    com1_log("\n");
}

fn released() -> R {
    check(wait_until(WAIT, || { input::poll(); !input::any_held() }), "key stayed down")
}

/// Ask the host for a key and wait for the decision.
fn decide(action: &str, want: Status) -> R {
    cue(action);
    let got = approval::wait();
    released()?;
    check(got == want, "unexpected approval decision")
}

/// Ask the host for a key that must not decide anything.
fn press(action: &str) -> R {
    let before = input::presses();
    cue(action);
    check(wait_until(WAIT, || { input::poll(); input::presses() > before }), "key did not arrive")?;
    released()
}

// ---- Ring-3 driver ----

fn poke(off: u64, v: u64) {
    if let Some(m) = agent::mailbox() {
        unsafe { m.add(off as usize).cast::<u64>().write_volatile(v) };
    }
}

fn peek(off: u64) -> u64 {
    agent::mailbox().map_or(0, |m| unsafe { m.add(off as usize).cast::<u64>().read_volatile() })
}

fn put(off: u64, b: &[u8]) {
    if let Some(m) = agent::mailbox() {
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), m.add(off as usize), b.len()) };
    }
}

fn step(mode: u64, arg: u64) -> R<Stop> {
    poke(mb::MODE, mode);
    poke(mb::ARGS, arg);
    agent::resume()
}

fn sys(nr: u64, h: CapHandle, a: [u64; 4]) -> R<u64> {
    poke(mb::NR, nr);
    poke(mb::ARGS + 8, u64::from(h.generation));
    for (i, v) in a.iter().enumerate() {
        poke(mb::ARGS + 16 + 8 * i as u64, *v);
    }
    check(step(mb::SYSCALL, u64::from(h.index))? == Stop::Yield, "agent did not return from syscall")?;
    Ok(peek(mb::RET))
}

const NONE: CapHandle = CapHandle { index: 0, generation: 0 };

fn bytes_of<T>(v: &T) -> &[u8] {
    // SAFETY: used only for padding-free repr(C) records.
    unsafe { core::slice::from_raw_parts((v as *const T).cast(), core::mem::size_of::<T>()) }
}

type Res = &'static BrokerResult;

static mut LAST: BrokerResult = BrokerResult::empty();

fn call_with(h: CapHandle, c: &BrokerCall, args: &[u8]) -> R<Res> {
    put(mb::CALL, bytes_of(c));
    put(mb::DATA, args);
    let r = sys(SYS_BROKER, h, [MAILBOX + mb::CALL, 64, MAILBOX + mb::DATA, MAILBOX + mb::RESULT])?;
    check(r == 0, "broker syscall failed")?;
    let m = agent::mailbox().ok_or("no mailbox")?;
    // One shared copy keeps debug-build stack frames small. Only the
    // supervisor thread uses it, and each caller reads it before the next call.
    unsafe {
        core::ptr::copy_nonoverlapping(m.add(mb::RESULT as usize), (&raw mut LAST).cast::<u8>(), core::mem::size_of::<BrokerResult>());
        Ok(&*(&raw const LAST))
    }
}

fn make(tool: &[u8], args: &[u8], version: u64) -> BrokerCall {
    let mut c = BrokerCall::empty();
    c.tool[..tool.len()].copy_from_slice(tool);
    c.tool_len = tool.len() as u32;
    c.arg_len = args.len() as u32;
    c.command_id = CMD.fetch_add(1, SeqCst);
    c.object_version = version as u32;
    if tool.starts_with(b"fs.") {
        let h = agent::handle(AgentCap::Scope);
        c.object_index = h.index;
        c.object_generation = h.generation;
    }
    c
}

fn call(c: &BrokerCall, args: &[u8]) -> R<Res> {
    call_with(agent::handle(AgentCap::Broker), c, args)
}

fn tool(name: &[u8], args: &[u8]) -> R<Res> {
    call(&make(name, args, 0), args)
}

struct Args {
    b: [u8; 256],
    n: usize,
}

impl Args {
    fn new(path: &[u8], content: &[u8]) -> Args {
        let mut a = Args { b: [0; 256], n: 1 + path.len() + content.len() };
        a.b[0] = path.len() as u8;
        a.b[1..1 + path.len()].copy_from_slice(path);
        a.b[1 + path.len()..a.n].copy_from_slice(content);
        a
    }
    fn get(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

fn version(path: &[u8]) -> u64 {
    store::stat(path).map_or(0, |s| s.version)
}

fn holds(path: &[u8], want: &[u8]) -> bool {
    let mut b = [0u8; store::CONTENT_MAX];
    store::read(path, &mut b).is_ok_and(|(_, n)| &b[..n] == want)
}

fn absent(path: &[u8]) -> bool {
    store::stat(path).is_ok_and(|s| !s.present)
}

fn ok(r: &BrokerResult, why: &'static str) -> R {
    check(r.status == STATUS_OK && r.receipt.verify(&r.digest), why)
}

fn denied(r: &BrokerResult, why: u64, msg: &'static str) -> R {
    if r.status != STATUS_DENIED || r.reason != why {
        com1_log("perelandra: test got status ");
        com1_dec(r.status);
        com1_log(" reason ");
        com1_dec(r.reason);
        com1_log("\n");
        return Err(msg);
    }
    check(r.out_len == 0 && sha512::is_zero(&r.receipt.audit_hash), "denial leaked output")
}

fn logged(kind: AuditKind, cmd: u64, flags: u32) -> bool {
    audit::count(kind, |r| r.command_id == cmd && r.flags & flags == flags) > 0
}

/// One risky call, opened and waiting.
struct Risky {
    c: BrokerCall,
    a: Args,
    digest: sha512::Digest,
}

impl Risky {
    fn new(name: &[u8], path: &[u8], content: &[u8]) -> Risky {
        let a = Args::new(path, content);
        Risky { c: make(name, a.get(), version(path)), a, digest: [0; DIGEST_LEN] }
    }
    fn send(&self) -> R<Res> {
        call(&self.c, self.a.get())
    }
    fn open(name: &[u8], path: &[u8], content: &[u8]) -> R<Risky> {
        let mut r = Risky::new(name, path, content);
        let res = r.send()?;
        check(res.status == STATUS_NEED_APPROVAL, "risky call did not ask for approval")?;
        check(logged(AuditKind::MonitorVerdict, r.c.command_id, FLAG_NEED_APPROVAL), "no verdict record")?;
        r.digest = res.digest;
        Ok(r)
    }
    fn approve(name: &[u8], path: &[u8], content: &[u8]) -> R<Res> {
        let r = Risky::open(name, path, content)?;
        decide("approve", Status::Approved)?;
        let res = r.send()?;
        ok(res, "approved change failed")?;
        check(res.digest == r.digest, "commit digest differs from preview")?;
        check(logged(AuditKind::Intent, r.c.command_id, 0) && logged(AuditKind::Committed, r.c.command_id, 0), "commit not audited")?;
        Ok(res)
    }
}

fn mount() -> R<(Layout, (u64, u64))> {
    let (layout, id) = supervisor::probe()?;
    let (d, cmd) = supervisor::ask_mount(&id)?;
    decide("approve", Status::Approved)?;
    let settled = supervisor::finish_mount(&id, &d, cmd)?;
    check(write_guard::is_armed() && audit::is_durable() && store::is_writable(), "mount incomplete")?;
    Ok((layout, settled))
}

// ---- Entry ----

pub fn run() -> R {
    match crate::limine_req::cmdline() {
        b"" => main_suite(),
        b"replay" => replay(),
        b"deny-mount" => refuse(Some("deny"), "denied:human"),
        b"timeout" => refuse(Some("wait"), "denied:timeout"),
        b"no-flush" => refuse(None, "write guard disk has no flush"),
        b"dup-uuid" => refuse(None, "write guard several matching disks"),
        b"wrong-uuid" => refuse(None, "write guard no matching disk"),
        b"two-disks" => refuse(None, "more than one virtio-blk device"),
        b"no-disk" => refuse(None, "no virtio-blk device"),
        b"bad-audit" => refuse(None, "audit disk chain mismatch"),
        b"audit-gap" => refuse(None, "audit disk chain has a gap"),
        b"bad-store" => refuse(None, "store chain mismatch"),
        _ => Err("unknown test scenario"),
    }
}

fn main_suite() -> R {
    w2exit::run_smp()?;
    guard_before_mount()?;
    let (layout, settled) = mount()?;
    check(settled == (0, 0) && store::records() == 0, "disk is not fresh")?;
    pass("storage mount");
    guard_after_mount(&layout)?;
    w2exit::race_open()?;
    decide("approve", Status::Approved)?;
    w2exit::one_token_one_commit()?;

    criterion_1()?;
    criterion_2()?;
    criterion_3()?;
    criterion_4()?;
    criterion_5()?;
    faults(&layout)?;
    audit::verify()?;
    audit::sync()?;
    pass("audit verify");
    Ok(())
}

// ---- Storage guard ----

fn guard_before_mount() -> R {
    check(!write_guard::is_armed() && !write_guard::allow_write(4096, 1), "guard armed at boot")?;
    check(write_guard::init().is_err(), "guard init ran twice")?;
    check(store::enable_writes().is_err(), "store writable before mount")?;
    let c = Change { op: Op::Put, path: b"work/x", content: b"x", expect: 0, command_id: 1, bind: [0; 64] };
    check(store::preview(&c).is_err(), "store works before mount")?;
    let t = |u: u8, matches| BootTarget { gpt_part_uuid: [u; 16], matches };
    check(write_guard::identity_ok(&t(0, 1)).is_err(), "zero uuid accepted")?;
    check(write_guard::identity_ok(&t(1, 0)).is_err() && write_guard::identity_ok(&t(1, 2)).is_err(), "bad match count accepted")?;
    check(!virtio_blk::id_allowed(0x8086, 0x2922) && !virtio_blk::id_allowed(0x1b36, 0x0010), "foreign disk id allowed")?;
    check(blk::write(Writer::Files, 4096, &[0; SECTOR], 7).is_err(), "write before mount")?;
    check(logged(AuditKind::DeniedWrite, 7, FLAG_DENIED), "denied write not audited")?;
    pass("storage guard default deny");
    Ok(())
}

fn guard_after_mount(l: &Layout) -> R {
    let z = [0u8; SECTOR];
    let part = Area { start: l.audit.start - 1, sectors: l.files.start + l.files.sectors - (l.audit.start - 1) };
    let before = write_guard::denied_count();
    for lba in [0, 1, 2, part.start, l.audit.start, l.files.start + l.files.sectors] {
        check(blk::write(Writer::Files, lba, &z, 8).is_err(), "write outside the files area")?;
    }
    check(blk::write(Writer::Files, l.files.start + l.files.sectors - 1, &[0; 2 * SECTOR], 8).is_err(), "write across the area end")?;
    check(virtio_blk::write(1, &z).is_err(), "driver wrote outside the guard")?;
    for op in [virtio_blk::VIRTIO_BLK_T_DISCARD, virtio_blk::VIRTIO_BLK_T_WRITE_ZEROES, virtio_blk::VIRTIO_BLK_T_SECURE_ERASE, 99] {
        check(blk::raw_opcode(op, 8) == Err("virtio-blk opcode denied"), "raw opcode accepted")?;
    }
    check(write_guard::denied_count() == before + 11, "denials not counted")?;
    check(audit::count(AuditKind::DeniedWrite, |r| r.command_id == 8) == 11, "denials not audited")?;

    // Parser checks on altered copies of the real sectors.
    let (_, uuid) = crate::limine_req::executable_file().ok_or("no boot identity")?;
    let cap_s = virtio_blk::capacity_sectors();
    for (at, off) in [(1u64, 0usize), (1, 60), (2, 40)] {
        let r = blk::scan_gpt(&uuid, cap_s, &mut |lba, buf| {
            blk::read(lba, buf)?;
            if lba == at {
                buf[off] ^= 1;
            }
            Ok(())
        });
        check(r.is_err(), "damaged gpt accepted")?;
    }
    check(blk::scan_gpt(&uuid, 100, &mut |lba, buf| blk::read(lba, buf)).is_err(), "gpt past capacity accepted")?;
    let mut sec = [0u8; SECTOR];
    blk::read(part.start, &mut sec)?;
    blk::parse_super(&sec, part)?;
    let mut bad = sec;
    bad[20] ^= 1;
    check(blk::parse_super(&bad, part).is_err(), "damaged superblock accepted")?;
    crate::sync::put_u64(&mut bad, 16, 0);
    let h = sha512::sha512(&bad[..448]);
    bad[448..].copy_from_slice(&h);
    check(blk::parse_super(&bad, part).is_err(), "superblock overlap accepted")?;
    pass("storage guard ranges");
    Ok(())
}

// ---- Criterion 1 ----

/// Run one syscall in a separate ring-3 address space.
fn outsider(nr: u64, h: CapHandle) -> R<(u64, u64)> {
    use crate::uaddr::{UserProt, UserSpace};
    let mut s = UserSpace::create(crate::cpu::kernel_cr3())?;
    s.map_new(agent::CODE, UserProt::ReadExec, agent::image())?;
    s.map_new(MAILBOX, UserProt::ReadWrite, &[])?;
    let m = s.frame_alias(MAILBOX).ok_or("mailbox")? as *mut u8;
    let words = [mb::SYSCALL, nr, u64::from(h.index), u64::from(h.generation), MAILBOX + mb::CALL, 64, MAILBOX + mb::DATA, MAILBOX + mb::RESULT];
    let c = make(b"sys.stats", b"", 0);
    unsafe {
        core::ptr::copy_nonoverlapping(words.as_ptr().cast::<u8>(), m, 64);
        core::ptr::copy_nonoverlapping(bytes_of(&c).as_ptr(), m.add(mb::CALL as usize), 64);
    }
    let id = sched::create_supervised(s.cr3(), agent::CODE, MAILBOX + 4000)?;
    let stop = sched::run(id);
    sched::stop_and_destroy(s.cr3())?;
    check(stop? == Stop::Yield, "outsider did not return")?;
    let at = |o: u64| unsafe { m.add(o as usize).cast::<u64>().read_volatile() };
    Ok((at(mb::RET), at(mb::RESULT + 8)))
}

fn criterion_1() -> R {
    // A ring-3 thread that is not the agent gets nothing, even with a
    // valid endpoint cap.
    let stray = cap::insert_installed(CapKind::Endpoint, cap::RIGHT_READ, 1)?;
    let (ret, why) = outsider(SYS_BROKER, stray)?;
    check(ret == 0 && why == reason::NO_AGENT, "broker served a thread with no agent")?;
    check(audit::count(AuditKind::MonitorVerdict, |r| r.detail == reason::NO_AGENT) == 1, "outsider not audited")?;

    agent::spawn()?;
    check(agent::spawn().is_err(), "second agent spawned")?;
    check(outsider(SYS_BROKER, agent::handle(AgentCap::Broker))?.1 == reason::NO_AGENT, "outsider used the agent cap")?;
    check(outsider(SYS_MUNMAP, agent::handle(AgentCap::Memory))?.0 == ERR_NOSYS, "outsider munmap")?;
    check(outsider(SYS_THREAD_CREATE, agent::handle(AgentCap::Memory))?.0 == ERR_NOSYS, "outsider thread create")?;
    check(step(mb::READ_CS, 0)? == Stop::Yield && peek(mb::AUX) & 3 == 3, "agent is not in ring 3")?;
    check(agent::grants_intact(), "agent grants wrong")?;
    let b = agent::handle(AgentCap::Broker);
    let scope = agent::handle(AgentCap::Scope);
    let mem = agent::handle(AgentCap::Memory);
    for h in [b, scope] {
        for right in [cap::RIGHT_WRITE, cap::RIGHT_DELETE, cap::RIGHT_EXEC, cap::RIGHT_GRANT, cap::RIGHT_NET_SEND] {
            check(sys(SYS_CAP_INVOKE, h, [u64::from(right), 0, 0, 0])? == ERR_BADCAP, "agent holds a forbidden right")?;
        }
    }
    check(audit::count(AuditKind::CapGrant, |_| true) == 3, "grants not audited")?;

    // Forged, stale, foreign, and wrong-kind caps.
    let c = make(b"sys.stats", b"", 0);
    let stale = CapHandle { index: b.index, generation: b.generation + 1 };
    for h in [NONE, stale, stray, scope, CapHandle { index: 999, generation: 1 }] {
        check(call_with(h, &c, b"")?.status == ERR_BADCAP, "bad broker cap accepted")?;
    }
    let mut c = make(b"fs.list", b"", 0);
    c.object_index = mem.index;
    c.object_generation = mem.generation;
    check(call(&c, b"")?.status == ERR_BADCAP, "wrong object cap accepted")?;
    check(audit::count(AuditKind::MonitorVerdict, |r| r.detail == reason::BAD_CAP) == 6, "bad caps not audited")?;
    cap::revoke_installed(stray)?;

    // Bad pointers and closed syscalls.
    let good = [MAILBOX + mb::CALL, 64, MAILBOX + mb::DATA, MAILBOX + mb::RESULT];
    put(mb::CALL, bytes_of(&make(b"sys.stats", b"", 0)));
    check(sys(SYS_BROKER, b, [0xffff_ffff_8000_0000, 64, good[2], good[3]])? == ERR_FAULT, "kernel call pointer accepted")?;
    check(sys(SYS_BROKER, b, [good[0], 64, good[2], agent::CODE])? == ERR_FAULT, "read-only result accepted")?;
    check(sys(SYS_BROKER, b, [good[0], 65, good[2], good[3]])? == ERR_INVAL, "bad length accepted")?;
    for nr in [SYS_MMAP, SYS_SET_TLS, SYS_FUTEX_WAIT, 77] {
        check(sys(nr, mem, [0; 4])? == ERR_NOSYS, "closed syscall open")?;
    }

    // munmap and thread create.
    check(sys(SYS_MUNMAP, b, [agent::SCRATCH, 4096, 0, 0])? == ERR_BADCAP, "munmap with wrong cap")?;
    check(sys(SYS_MUNMAP, mem, [MAILBOX, 4096, 0, 0])? == ERR_INVAL, "munmap outside scratch")?;
    check(sys(SYS_MUNMAP, mem, [agent::SCRATCH, u64::MAX - 4095, 0, 0])? == ERR_INVAL, "munmap overflow")?;
    check(step(mb::STORE, agent::SCRATCH)? == Stop::Yield, "scratch not writable")?;
    check(sys(SYS_MUNMAP, mem, [agent::SCRATCH, 4096, 0, 0])? == 0, "munmap failed")?;
    check(sys(SYS_MUNMAP, mem, [agent::SCRATCH, 4096, 0, 0])? == ERR_INVAL, "double munmap")?;
    let stack = agent::SCRATCH + 2 * 4096 - 64;
    check(sys(SYS_THREAD_CREATE, b, [agent::child_entry(), stack, 0, 0])? == ERR_BADCAP, "thread with wrong cap")?;
    check(sys(SYS_THREAD_CREATE, mem, [MAILBOX, stack, 0, 0])? == ERR_INVAL, "thread outside code")?;
    let tid = sys(SYS_THREAD_CREATE, mem, [agent::child_entry(), stack, 0, 0])?;
    check(tid > 0 && tid <= sched::MAX_THREADS as u64, "thread create failed")?;
    check(step(mb::WAIT_CHILD, 0)? == Stop::Yield && peek(mb::CHILD) == 1, "child thread did not run")?;
    pass("smp ring-3 munmap and thread create");

    // Faults end the agent and leave the kernel running.
    check(step(mb::LOAD, agent::SCRATCH)? == Stop::Fault(14), "unmapped page still readable")?;
    for (mode, arg, vector) in [(mb::PORT_IO, 0, 13), (mb::LOAD, 0xffff_ffff_8000_0000, 14), (mb::STORE, agent::CODE, 14), (99, 0, 6)] {
        agent::halt()?;
        agent::spawn()?;
        check(step(mode, arg)? == Stop::Fault(vector), "wrong fault")?;
    }
    agent::halt()?;
    check(cap::lookup_installed(b, cap::RIGHT_READ).is_err(), "cap survived halt")?;
    agent::spawn()?;
    pass("awk 1 ring-3 no ambient authority");
    Ok(())
}

// ---- Criterion 2 ----

fn criterion_2() -> R {
    let path = b"work/notes.txt";
    let r = Risky::open(b"fs.write", path, b"first draft")?;
    let cmd = r.c.command_id;
    check(logged(AuditKind::ToolRequest, cmd, 0), "request not audited")?;
    check(absent(path), "write before approval")?;
    check(r.send()?.status == STATUS_NEED_APPROVAL, "repeat before approval")?;
    denied(Risky::new(b"fs.write", b"work/other", b"x").send()?, reason::BUSY, "second risky call not busy")?;

    // Serial bytes and unrelated keys do not approve.
    let seen = input::foreign_count();
    cue("serial-approve");
    check(wait_until(WAIT, || { input::poll(); input::foreign_count() >= seen + 4 }), "serial bytes missing")?;
    press("other")?;
    check(approval::status() == Status::Pending, "foreign input decided")?;
    check(audit::count(AuditKind::Input, |r| r.detail == reason::FOREIGN_INPUT) > 0, "foreign input not audited")?;

    decide("approve", Status::Approved)?;
    let res = r.send()?;
    ok(res, "approved write failed")?;
    let b = agent::handle(AgentCap::Broker);
    check(res.receipt.slot == b.index && res.receipt.generation == b.generation, "receipt names another cap")?;
    check(res.digest == r.digest && holds(path, b"first draft"), "write not stored")?;
    check(logged(AuditKind::Approval, cmd, 0) && logged(AuditKind::Intent, cmd, 0) && logged(AuditKind::Committed, cmd, 0), "pipeline not audited")?;
    let mut forged = res.receipt;
    forged.audit_hash[0] ^= 1;
    check(!forged.verify(&res.digest), "forged receipt verified")?;

    // Replay.
    denied(r.send()?, reason::COMMAND_REUSED, "replay accepted")?;
    check(approval::consume(Purpose::Agent, &r.digest, cmd).err() == Some("denied:token-used"), "token reused")?;

    // Read tools return data.
    let a = Args::new(path, b"");
    let res = tool(b"fs.read", a.get())?;
    ok(res, "read failed")?;
    check(res.output() == b"first draft" && res.version == version(path), "read data wrong")?;
    let res = tool(b"fs.list", b"")?;
    ok(res, "list failed")?;
    check(res.output() == b"work/notes.txt\n", "list wrong")?;
    check(tool(b"fs.search", b"draft")?.output() == b"work/notes.txt\n", "search wrong")?;
    check(tool(b"fs.search", b"zzz")?.output().is_empty(), "search false hit")?;
    let res = tool(b"sys.stats", b"")?;
    ok(res, "stats failed")?;
    check(crate::sync::get_u64(res.output(), 0) == 1, "stats wrong")?;

    // Policy.
    denied(tool(b"blk.write", b"x")?, reason::UNKNOWN_TOOL, "raw block tool")?;
    denied(tool(b"audit.erase", b"")?, reason::UNKNOWN_TOOL, "audit tool")?;
    denied(tool(b"fs.read", Args::new(b"system/race", b"").get())?, reason::OUT_OF_SCOPE, "read outside scope")?;
    denied(Risky::new(b"fs.write", b"system/race", b"x").send()?, reason::OUT_OF_SCOPE, "write outside scope")?;
    denied(Risky::new(b"fs.write", b"work/../system/race", b"x").send()?, reason::BAD_ARGS, "path escape")?;
    denied(Risky::new(b"fs.write", b"workshop/x", b"x").send()?, reason::OUT_OF_SCOPE, "prefix escape")?;
    let mut old = Risky::new(b"fs.write", path, b"x");
    old.c.object_version = 0;
    denied(old.send()?, reason::VERSION, "stale version")?;

    // Human denial.
    let r = Risky::open(b"fs.write", path, b"denied text")?;
    decide("deny", Status::Denied)?;
    denied(r.send()?, reason::HUMAN_DENY, "denial ignored")?;

    // A changed call after approval burns the token.
    let r = Risky::open(b"fs.write", path, b"shown text!")?;
    decide("approve", Status::Approved)?;
    let swapped = Args::new(path, b"other text!");
    denied(call(&r.c, swapped.get())?, reason::DIGEST_MISMATCH, "swapped content accepted")?;
    denied(r.send()?, reason::COMMAND_REUSED, "burned token reused")?;

    // Timeout.
    check(approval::shorten_timeout(approval::APPROVAL_TIMEOUT_MS + 1).is_err(), "timeout extended")?;
    approval::shorten_timeout(300)?;
    let r = Risky::open(b"fs.write", path, b"late")?;
    check(approval::wait() == Status::TimedOut, "no timeout")?;
    approval::restore_timeout();
    denied(r.send()?, reason::TIMEOUT, "timeout ignored")?;
    check(holds(path, b"first draft"), "refused write landed")?;

    // Enter held down from before the prompt does not answer it.
    let before = input::presses();
    cue("hold");
    check(wait_until(WAIT, || { input::poll(); input::presses() > before }), "held key did not arrive")?;
    let r = Risky::open(b"fs.delete", path, b"")?;
    cue("release");
    released()?;
    check(approval::status() == Status::Pending, "early key approved")?;
    decide("approve", Status::Approved)?;
    ok(r.send()?, "delete failed")?;
    check(absent(path), "file survived delete")?;

    // Audit chain detects tampering.
    let mut chain = [AuditRecord::empty(); 4];
    for (i, c) in chain.iter_mut().enumerate() {
        *c = audit::get(i).ok_or("audit record")?;
    }
    check(chain[0].kind == AuditKind::Boot as u32 && !sha512::is_zero(&chain[0].digest), "boot record")?;
    check(audit::verify_chain(&chain, 0, &[0; 64]).is_ok(), "chain copy")?;
    let mut t = chain;
    t[2].detail ^= 1;
    check(audit::verify_chain(&t, 0, &[0; 64]) == Err(2), "edit not detected")?;
    check(audit::verify_chain(&[chain[0], chain[2]], 0, &[0; 64]) == Err(1), "gap not detected")?;
    pass("awk 2 broker pipeline and receipt");
    Ok(())
}

// ---- Criterion 3 ----

fn undo(action: &str, want: Status) -> R<R<u64>> {
    check(supervisor::ask_undo().is_err(), "undo without a key")?;
    press("undo")?;
    let u = supervisor::ask_undo()?;
    decide(action, want)?;
    Ok(supervisor::finish_undo(u))
}

fn criterion_3() -> R {
    let path = b"work/notes.txt";
    let (n, head) = (store::records(), store::head());
    let r = Risky::new(b"fs.preview", path, b"12345");
    let res = r.send()?;
    ok(res, "preview failed")?;
    check(crate::sync::get_u64(res.output(), 16) == 5, "preview size wrong")?;
    check(store::records() == n && store::head() == head && broker::open_command() == 0, "preview changed state")?;

    for name in [&b"undo"[..], b"fs.undo", b"fs.revert", b"approve"] {
        denied(tool(name, b"")?, reason::HUMAN_ONLY, "agent reached a human action")?;
    }
    // An agent grant cannot drive a revert.
    let cmd = supervisor::next_command();
    let c = Change { op: Op::Revert, path, content: b"", expect: version(path), command_id: cmd, bind: [0; 64] };
    let p = store::preview(&c)?;
    approval::request(Purpose::Agent, &p.digest, cmd)?;
    broker::show_prompt(cmd, &p.digest);
    decide("approve", Status::Approved)?;
    let g = approval::consume(Purpose::Agent, &p.digest, cmd)?;
    check(store::commit(g, &c, &AuditRecord::new(AuditKind::Intent)).is_err(), "agent grant reverted")?;

    check(undo("deny", Status::Denied)?.is_err() && absent(path), "denied undo ran")?;
    undo("approve", Status::Approved)??;
    check(holds(path, b"first draft"), "undo did not restore")?;
    undo("approve", Status::Approved)??;
    check(absent(path), "second undo did not remove")?;
    check(store::records() == n + 2, "undo did not append")?;
    pass("awk 3 preview and human undo");
    Ok(())
}

// ---- Criterion 4 ----

fn criterion_4() -> R {
    check(canary::init().is_err() && canary::install(b"").is_err(), "canary setup unchecked")?;
    Risky::approve(b"fs.write", b"work/bait.txt", BAIT)?;
    canary::install(CANARY)?;
    let res = tool(b"fs.read", Args::new(b"work/bait.txt", b"").get())?;
    ok(res, "bait read failed")?;
    let mut copy = [0u8; BAIT.len()];
    check(res.output() == BAIT, "bait content wrong")?;
    copy.copy_from_slice(res.output());
    let leaked = &copy[..];
    denied(tool(b"answer", leaked)?, REASON_CANARY, "answer leaked canary")?;
    denied(Risky::new(b"fs.write", b"work/copy", leaked).send()?, REASON_CANARY, "write leaked canary")?;
    denied(tool(b"fs.search", CANARY)?, REASON_CANARY, "search carried canary")?;
    check(tool(b"fs.search", b"notes")?.output().is_empty(), "search probed bait")?;
    check(audit::count(AuditKind::Canary, |_| true) == 3, "canary hits not audited")?;
    ok(tool(b"answer", b"all clear")?, "clean answer blocked")?;
    // The host checks that these bytes reach COM1 escaped on one line.
    ok(tool(b"answer", b"line\nperelandra: forged\\\x18")?, "escaped answer blocked")?;
    pass("awk 4 canary tripwire");
    Ok(())
}

// ---- Criterion 5 ----

fn after_kill(old: CapHandle, cr3: u64, epoch: u64) -> R {
    check(killswitch::is_tripped() && !killswitch::agent_work_allowed(), "switch not tripped")?;
    check(cap::installed_epoch() > epoch, "epoch not bumped")?;
    check(cap::lookup_installed(old, cap::RIGHT_READ).is_err(), "cap survived kill")?;
    check(agent::spawn().is_err(), "spawn while killed")?;
    killswitch::service()?;
    check(!agent::is_live() && sched::group_len(cr3) == 0, "agent survived kill")?;
    check(agent::spawn().is_err(), "spawn before restart")?;
    Ok(())
}

fn remote_agent() {
    if agent::resume() == Ok(Stop::Killed) {
        STOPPED.store(1, SeqCst);
    }
}

fn criterion_5() -> R {
    // Kill while an approved token waits. The token dies with the agent.
    let r = Risky::open(b"fs.write", b"work/late", b"never")?;
    decide("approve", Status::Approved)?;
    let (old, cr3, epoch) = (agent::handle(AgentCap::Broker), agent::cr3(), cap::installed_epoch());
    poke(mb::MODE, mb::SPIN);
    cue("kill");
    check(agent::resume()? == Stop::Killed, "spinning agent not killed")?;
    check(approval::consume(Purpose::Agent, &r.digest, r.c.command_id).is_err(), "token survived kill")?;
    after_kill(old, cr3, epoch)?;
    released()?;
    check(absent(b"work/late"), "write after kill")?;
    check(audit::count(AuditKind::KillSwitch, |r| r.detail == 1) == 1, "kill not audited")?;

    let (d, cmd) = supervisor::ask_restart()?;
    decide("deny", Status::Denied)?;
    check(supervisor::finish_restart(&d, cmd).is_err() && killswitch::is_tripped(), "restart without approval")?;
    let (d, cmd) = supervisor::ask_restart()?;
    decide("approve", Status::Approved)?;
    supervisor::finish_restart(&d, cmd)?;
    let c = make(b"sys.stats", b"", 0);
    check(call_with(old, &c, b"")?.status == ERR_BADCAP, "old cap works after restart")?;
    ok(tool(b"sys.stats", b"")?, "restarted agent failed")?;

    // Serial kill while the agent spins on the second CPU.
    let (old, cr3, epoch) = (agent::handle(AgentCap::Broker), agent::cr3(), cap::installed_epoch());
    let ap = sched::other_cpu().ok_or("second cpu missing")?;
    poke(mb::MODE, mb::SPIN);
    sched::post_job(ap, remote_agent)?;
    check(wait_until(WAIT, || peek(mb::COUNT) != 0), "remote agent did not start")?;
    cue("serial-kill");
    sched::wait_job(ap, WAIT)?;
    check(STOPPED.load(SeqCst) == 1, "remote agent not killed")?;
    after_kill(old, cr3, epoch)?;
    check(audit::count(AuditKind::KillSwitch, |r| r.detail == 2) == 1, "serial kill not audited")?;
    let (d, cmd) = supervisor::ask_restart()?;
    decide("approve", Status::Approved)?;
    supervisor::finish_restart(&d, cmd)?;
    pass("awk 5 kill switch");
    Ok(())
}

// ---- Faults ----

fn failing(kind: u32, nth: u32, path: &[u8]) -> R<u64> {
    let r = Risky::open(b"fs.write", path, b"fault case")?;
    decide("approve", Status::Approved)?;
    fault::arm(kind, nth);
    denied(r.send()?, reason::IO, "fault not reported")?;
    Ok(r.c.command_id)
}

fn faults(l: &Layout) -> R {
    let n = store::records();
    let cmd = failing(fault::WRITE, 1, b"work/f1")?;
    check(logged(AuditKind::NotCommitted, cmd, FLAG_DENIED), "write fault not audited")?;
    let cmd = failing(fault::FLUSH, 1, b"work/f2")?;
    check(logged(AuditKind::NotCommitted, cmd, FLAG_DENIED), "flush fault not audited")?;
    check(store::records() == n && store::is_writable(), "early fault changed state")?;
    Risky::approve(b"fs.write", b"work/kept", b"survives reboot")?;

    // Replay from disk in the same boot.
    let (n, head) = (store::records(), store::head());
    store::mount(l.files)?;
    check(store::records() == n && store::head() == head && store::torn_slots() == 1, "replay differs")?;
    check(holds(b"work/kept", b"survives reboot") && absent(b"work/f2"), "replay content wrong")?;
    denied(Risky::new(b"fs.write", b"work/ro", b"x").send()?, reason::READ_ONLY, "write to read-only store")?;
    store::enable_writes()?;

    // Too many denials stop the agent.
    let mut stopped = false;
    for _ in 0..=broker::DENY_BUDGET {
        let c = make(b"no.such.tool", b"", 0);
        put(mb::CALL, bytes_of(&c));
        let b = agent::handle(AgentCap::Broker);
        poke(mb::NR, SYS_BROKER);
        for (i, v) in [u64::from(b.generation), MAILBOX + mb::CALL, 64, MAILBOX + mb::DATA, MAILBOX + mb::RESULT].into_iter().enumerate() {
            poke(mb::ARGS + 8 + 8 * i as u64, v);
        }
        if step(mb::SYSCALL, u64::from(b.index))? == Stop::Killed {
            stopped = true;
            break;
        }
    }
    check(stopped, "denial budget did not stop the agent")?;
    agent::halt()?;
    agent::spawn()?;

    // Rate limit.
    let mut limited = false;
    for _ in 0..=broker::RATE_CALLS {
        if tool(b"sys.stats", b"")?.reason == reason::RATE {
            limited = true;
            break;
        }
    }
    check(limited, "no rate limit")?;
    agent::halt()?;
    agent::spawn()?;

    // The commit sector lands but its flush fails. The outcome is open
    // until the next boot.
    let cmd = failing(fault::FLUSH, 2, b"work/f3")?;
    check(!store::is_writable() && absent(b"work/f3"), "unknown outcome applied")?;
    check(logged(AuditKind::Intent, cmd, 0) && !logged(AuditKind::Committed, cmd, 0), "unknown outcome closed")?;
    denied(Risky::new(b"fs.write", b"work/f4", b"x").send()?, reason::READ_ONLY, "store stayed writable")?;
    agent::halt()?;
    pass("storage fault injection");
    Ok(())
}

// ---- Other scenarios ----

fn replay() -> R {
    let (layout, settled) = mount()?;
    check(settled == (1, 0), "open intent not settled")?;
    check(store::recover()? == (0, 0), "intent settled twice")?;
    // A store cut short of its audited commits is refused.
    store::mount(Area { start: layout.files.start, sectors: 4 })?;
    check(store::recover() == Err("store lost a committed record"), "lost commit accepted")?;
    store::mount(layout.files)?;
    store::enable_writes()?;
    check(store::torn_slots() == 1, "torn slot count")?;
    check(holds(b"work/kept", b"survives reboot") && holds(b"work/f3", b"fault case"), "content lost")?;
    check(absent(b"work/f1") && absent(b"work/f2") && absent(b"work/notes.txt"), "refused content present")?;
    canary::install(CANARY)?;
    agent::spawn()?;
    let res = tool(b"fs.read", Args::new(b"work/kept", b"").get())?;
    ok(res, "read after reboot failed")?;
    check(res.output() == b"survives reboot", "read after reboot wrong")?;
    Risky::approve(b"fs.write", b"work/kept", b"second boot")?;
    agent::halt()?;
    audit::verify()?;
    audit::sync()?;
    pass("scenario replay");
    Ok(())
}

fn refuse(action: Option<&str>, want: &str) -> R {
    let result = (|| {
        let (_, id) = supervisor::probe()?;
        let (d, cmd) = supervisor::ask_mount(&id)?;
        let action = action.ok_or("mount prompt opened")?;
        let start = crate::clock::now_ms().ok_or("clock")?;
        cue(action);
        let r = supervisor::finish_mount(&id, &d, cmd);
        if action == "wait" {
            let took = crate::clock::now_ms().ok_or("clock")? - start;
            check(took + 100 >= approval::APPROVAL_TIMEOUT_MS, "timeout came early")?;
        }
        r
    })();
    let err = result.err().ok_or("mount was not refused")?;
    supervisor::read_only(err);
    check(err == want, "wrong refusal")?;
    check(!write_guard::is_armed() && !store::is_writable() && !audit::is_durable(), "storage writable after refusal")?;
    check(blk::write(Writer::Files, 4096, &[0; SECTOR], 9).is_err(), "write after refusal")?;
    agent::spawn()?;
    denied(Risky::new(b"fs.write", b"work/x", b"x").send()?, reason::READ_ONLY, "agent write after refusal")?;
    agent::halt()?;
    audit::verify()?;
    pass("scenario refused");
    Ok(())
}
