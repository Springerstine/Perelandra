// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tool broker.
//!
//! Every tool call goes through the broker: cap check, then policy, then
//! for a risky action a dry-run preview and the approval gate, then the
//! action, then an audit record with a cap receipt.
//!
//! `SYS_BROKER` (10): rdi/rsi = broker cap, rdx = [`BrokerCall`],
//! r10 = 64, r8 = arguments, r9 = [`BrokerResult`].
//!
//! File tools take `path_len (u8) || path || content`. A risky call
//! returns [`STATUS_NEED_APPROVAL`]. The agent repeats the same call
//! after the human decides.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::agent::{self, AgentCap};
use crate::approval::{self, Purpose, Status};
use crate::audit::{self, AuditKind, AuditRecord, FLAG_DENIED, FLAG_NEED_APPROVAL, reason};
use crate::canary;
use crate::cap::CapHandle;
use crate::receipt::{self, CapReceipt};
use crate::sha512::{DIGEST_LEN, Digest, Sha512};
use crate::store::{self, Change, Op, Preview};
use crate::sync::SpinLock;
use crate::syscall::{ERR_BADCAP, ERR_FAULT, ERR_INVAL, copy_from_user, copy_to_user};
use crate::uart::{com1_dec, com1_hex, com1_log, com1_text};

pub const TOOL_NAME_MAX: usize = 32;
pub const ARG_MAX: usize = 1 + store::PATH_MAX + store::CONTENT_MAX;
pub const OUT_MAX: usize = store::CONTENT_MAX;

pub const STATUS_OK: u64 = 0;
pub const STATUS_NEED_APPROVAL: u64 = 1;
pub const STATUS_DENIED: u64 = 2;
pub const REASON_CANARY: u64 = 100;

/// Calls allowed per window, and denials logged per agent session.
pub const RATE_CALLS: u32 = 128;
pub const RATE_WINDOW_MS: u64 = 10_000;
pub const DENY_BUDGET: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BrokerCall {
    pub tool: [u8; TOOL_NAME_MAX],
    pub tool_len: u32,
    pub object_index: u32,
    pub object_generation: u32,
    pub object_version: u32,
    pub command_id: u64,
    pub arg_len: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BrokerResult {
    pub status: u64,
    pub reason: u64,
    pub version: u64,
    pub out_len: u64,
    pub digest: Digest,
    pub receipt: CapReceipt,
    pub out: [u8; OUT_MAX],
}

const _: () = assert!(core::mem::size_of::<BrokerCall>() == 64);
const _: () = assert!(core::mem::size_of::<BrokerResult>() == 176 + OUT_MAX);

impl BrokerCall {
    pub const fn empty() -> Self {
        Self {
            tool: [0; TOOL_NAME_MAX], tool_len: 0, object_index: 0, object_generation: 0,
            object_version: 0, command_id: 0, arg_len: 0, reserved: 0,
        }
    }
}

impl BrokerResult {
    pub const fn empty() -> Self {
        Self {
            status: STATUS_DENIED, reason: 0, version: 0, out_len: 0, digest: [0; DIGEST_LEN],
            receipt: CapReceipt::empty(), out: [0; OUT_MAX],
        }
    }

    pub fn output(&self) -> &[u8] {
        &self.out[..core::cmp::min(self.out_len as usize, OUT_MAX)]
    }

    fn push(&mut self, b: &[u8]) -> bool {
        let at = self.out_len as usize;
        if at + b.len() > OUT_MAX {
            return false;
        }
        self.out[at..at + b.len()].copy_from_slice(b);
        self.out_len += b.len() as u64;
        true
    }
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    List = 1,
    Read = 2,
    Search = 3,
    Preview = 4,
    Write = 5,
    Delete = 6,
    Stats = 7,
    Answer = 8,
}

const TOOLS: [(&[u8], Tool); 8] = [
    (b"fs.list", Tool::List),
    (b"fs.read", Tool::Read),
    (b"fs.search", Tool::Search),
    (b"fs.preview", Tool::Preview),
    (b"fs.write", Tool::Write),
    (b"fs.delete", Tool::Delete),
    (b"sys.stats", Tool::Stats),
    (b"answer", Tool::Answer),
];

/// Names that exist only for the human. Logged with their own reason.
const HUMAN_ONLY: [&[u8]; 5] = [b"undo", b"fs.undo", b"fs.revert", b"approve", b"restart"];

struct State {
    last_command: u64,
    /// Open risky call: command id and D. 0 means none.
    open: u64,
    open_digest: Digest,
    window: u64,
    calls: u32,
    denials: u32,
}

const FRESH: State = State { last_command: 0, open: 0, open_digest: [0; DIGEST_LEN], window: 0, calls: 0, denials: 0 };

static STATE: SpinLock<State> = SpinLock::new(FRESH);
static BUSY: AtomicBool = AtomicBool::new(false);

/// Forget the session. Called when an agent starts or stops.
pub fn reset() {
    approval::revoke_agent();
    approval::settle();
    *STATE.lock() = FRESH;
}

/// Command id of the open risky call, or 0.
pub fn open_command() -> u64 {
    STATE.lock().open
}

fn close() {
    let mut s = STATE.lock();
    s.open = 0;
    s.open_digest = [0; DIGEST_LEN];
}

/// Syscall entry. `rax` is 0 when a result was written.
pub fn syscall(h: CapHandle, call_ptr: u64, len: u64, args_ptr: u64, out_ptr: u64) -> u64 {
    if len != 64 {
        return ERR_INVAL;
    }
    let mut call = BrokerCall::empty();
    // SAFETY: both types are plain integers and bytes, and the buffers
    // have the given sizes.
    if unsafe { copy_from_user((&raw mut call).cast(), call_ptr, 64) }.is_err() {
        return ERR_FAULT;
    }
    let n = call.arg_len as usize;
    if n > ARG_MAX {
        return ERR_INVAL;
    }
    let mut args = [0u8; ARG_MAX];
    if n > 0 && unsafe { copy_from_user(args.as_mut_ptr(), args_ptr, n) }.is_err() {
        return ERR_FAULT;
    }
    let mut res = BrokerResult::empty();
    let size = core::mem::size_of::<BrokerResult>();
    // Prove the result buffer is writable before any action runs.
    if unsafe { copy_to_user(out_ptr, (&raw const res).cast(), size) }.is_err() {
        return ERR_FAULT;
    }
    submit(h, &call, &args[..n], &mut res);
    if unsafe { copy_to_user(out_ptr, (&raw const res).cast(), size) }.is_err() {
        return ERR_FAULT;
    }
    0
}

struct Ctx {
    rec: AuditRecord,
}

impl Ctx {
    fn log(&self, kind: AuditKind, flags: u32, detail: u64) -> Result<Digest, u64> {
        let mut r = self.rec;
        r.kind = kind as u32;
        r.flags = flags;
        r.detail = detail;
        audit::append(&r).map_err(|_| reason::IO)
    }

    fn done(&self, res: &mut BrokerResult, hash: Digest) -> Result<(), u64> {
        res.receipt = receipt::issue(self.rec.cap_slot, self.rec.cap_rights, self.rec.cap_generation, hash)
            .map_err(|_| reason::IO)?;
        res.digest = self.rec.digest;
        res.status = STATUS_OK;
        Ok(())
    }
}

fn submit(h: CapHandle, call: &BrokerCall, args: &[u8], res: &mut BrokerResult) {
    if !agent::caller_is_agent() {
        res.reason = reason::NO_AGENT;
        let _ = audit::event(AuditKind::MonitorVerdict, FLAG_DENIED, call.command_id, &[0; DIGEST_LEN], reason::NO_AGENT);
        return;
    }
    if BUSY.swap(true, Ordering::AcqRel) {
        res.reason = reason::BUSY;
        return;
    }
    let mut ctx = Ctx { rec: AuditRecord::new(AuditKind::ToolRequest) };
    ctx.rec.command_id = call.command_id;
    ctx.rec.cap_slot = h.index;
    ctx.rec.cap_generation = h.generation;
    ctx.rec.size = args.len() as u64;
    if let Err(why) = pipeline(h, call, args, &mut ctx, res) {
        *res = BrokerResult::empty();
        res.reason = why;
        res.digest = ctx.rec.digest;
        if why == ERR_BADCAP {
            res.status = ERR_BADCAP;
        }
        let code = if why == ERR_BADCAP { reason::BAD_CAP } else { why };
        if why != reason::RATE && why != reason::KILLED {
            let over = {
                let mut s = STATE.lock();
                s.denials += 1;
                s.denials > DENY_BUDGET
            };
            if over {
                // Too many denials. Stop the agent before it fills the log.
                res.reason = reason::RATE;
                agent::request_stop();
            } else {
                let kind = if why == REASON_CANARY { AuditKind::Canary } else { AuditKind::MonitorVerdict };
                let _ = ctx.log(kind, FLAG_DENIED, code);
            }
        }
    }
    BUSY.store(false, Ordering::Release);
}

fn admit(ctx: &Ctx) -> Result<(), u64> {
    let now = crate::clock::now_ms().ok_or(reason::RATE)?;
    let calls = {
        let mut s = STATE.lock();
        if now.saturating_sub(s.window) >= RATE_WINDOW_MS {
            s.window = now;
            s.calls = 0;
        }
        s.calls = s.calls.saturating_add(1);
        s.calls
    };
    if calls > RATE_CALLS {
        if calls == RATE_CALLS + 1 {
            let _ = ctx.log(AuditKind::MonitorVerdict, FLAG_DENIED, reason::RATE);
        }
        return Err(reason::RATE);
    }
    Ok(())
}

fn call_digest(h: CapHandle, call: &BrokerCall, name: &[u8], args: &[u8]) -> Digest {
    let mut d = Sha512::new();
    d.field(b"perelandra.call.v1");
    d.u64(audit::boot_id());
    d.u64(crate::cap::installed_epoch());
    d.field(name);
    for v in [h.index, h.generation, call.object_index, call.object_generation, call.object_version] {
        d.u64(u64::from(v));
    }
    d.u64(call.command_id);
    d.field(args);
    d.finish()
}

fn split(args: &[u8]) -> Result<(&[u8], &[u8]), u64> {
    let (&n, rest) = args.split_first().ok_or(reason::BAD_ARGS)?;
    let n = n as usize;
    if n == 0 || n > store::PATH_MAX || n > rest.len() {
        return Err(reason::BAD_ARGS);
    }
    Ok(rest.split_at(n))
}

fn in_scope(path: &[u8]) -> Result<(), u64> {
    if !store::path_ok(path) {
        return Err(reason::BAD_ARGS);
    }
    if !path.starts_with(agent::SCOPE) {
        return Err(reason::OUT_OF_SCOPE);
    }
    Ok(())
}

fn store_reason(err: &str) -> u64 {
    match err {
        "store version mismatch" => reason::VERSION,
        "store is read-only" => reason::READ_ONLY,
        "denied:digest-mismatch" => reason::DIGEST_MISMATCH,
        "store change rejected" => reason::BAD_ARGS,
        e if e.starts_with("blk") || e.starts_with("virtio") || e.starts_with("audit") => reason::IO,
        _ => reason::STORE,
    }
}

fn pipeline(h: CapHandle, call: &BrokerCall, args: &[u8], ctx: &mut Ctx, res: &mut BrokerResult) -> Result<(), u64> {
    if !crate::killswitch::agent_work_allowed() {
        return Err(reason::KILLED);
    }
    admit(ctx)?;

    // 1. Cap check.
    let slot = agent::check_cap(h, AgentCap::Broker).map_err(|_| ERR_BADCAP)?;
    if !agent::grants_intact() {
        return Err(ERR_BADCAP);
    }
    ctx.rec.cap_rights = slot.rights;

    // 2. Policy.
    let n = call.tool_len as usize;
    if n == 0 || n > TOOL_NAME_MAX || call.reserved != 0 || call.tool[n..].iter().any(|&b| b != 0) {
        return Err(reason::BAD_ARGS);
    }
    let name = &call.tool[..n];
    let bind = call_digest(h, call, name, args);
    ctx.rec.digest = bind;
    let tool = TOOLS.iter().find(|(t, _)| *t == name).map(|(_, t)| *t);
    ctx.rec.op = tool.map_or(0, |t| t as u32);
    ctx.log(AuditKind::ToolRequest, 0, 0)?;
    let Some(tool) = tool else {
        return Err(if HUMAN_ONLY.contains(&name) { reason::HUMAN_ONLY } else { reason::UNKNOWN_TOOL });
    };
    let object = CapHandle { index: call.object_index, generation: call.object_generation };
    let uses_files = !matches!(tool, Tool::Stats | Tool::Answer);
    if uses_files {
        agent::check_cap(object, AgentCap::Scope).map_err(|_| ERR_BADCAP)?;
    } else if object.index != 0 || object.generation != 0 || call.object_version != 0 {
        return Err(reason::BAD_ARGS);
    }

    let (mut open, open_digest, last) = {
        let s = STATE.lock();
        (s.open, s.open_digest, s.last_command)
    };
    if open != 0 && call.command_id != open && matches!(tool, Tool::Write | Tool::Delete)
        && !matches!(approval::status(), Status::Pending | Status::Approved)
    {
        // The earlier request ended without approval and was abandoned.
        close();
        open = 0;
    }
    let again = open != 0 && call.command_id == open;
    if !again {
        if call.command_id == 0 || call.command_id <= last || call.command_id >= crate::supervisor::HUMAN_COMMANDS {
            return Err(reason::COMMAND_REUSED);
        }
        STATE.lock().last_command = call.command_id;
    }
    let outcome = run_tool(tool, call, args, bind, again, ctx, res);
    if again && outcome.is_err() && STATE.lock().open != 0 {
        // A changed or refused repeat burns the token.
        approval::cancel();
        approval::settle();
        let _ = approval::consume(Purpose::Agent, &open_digest, open);
        close();
    }
    outcome
}

fn run_tool(tool: Tool, call: &BrokerCall, args: &[u8], bind: Digest, again: bool, ctx: &mut Ctx, res: &mut BrokerResult) -> Result<(), u64> {
    // No tool carries a canary out of the agent.
    if canary::output_blocked(args) {
        return Err(REASON_CANARY);
    }
    let risky = matches!(tool, Tool::Write | Tool::Delete);
    if again && !risky {
        return Err(reason::DIGEST_MISMATCH);
    }
    match tool {
        Tool::Answer => {
            if args.is_empty() {
                return Err(reason::BAD_ARGS);
            }
            let hash = ctx.log(AuditKind::MonitorVerdict, 0, 0)?;
            ctx.done(res, hash)?;
            com1_log("perelandra: agent answer ");
            com1_text(args);
            com1_log("\n");
            return Ok(());
        }
        Tool::Stats => {
            if !args.is_empty() {
                return Err(reason::BAD_ARGS);
            }
            let mut files = 0u64;
            let _ = store::each(agent::SCOPE, |_, _| files += 1);
            res.push(&files.to_le_bytes());
            res.push(&(store::is_writable() as u64).to_le_bytes());
        }
        Tool::List => {
            if !args.is_empty() {
                return Err(reason::BAD_ARGS);
            }
            list(res, None)?;
        }
        Tool::Search => {
            if args.is_empty() {
                return Err(reason::BAD_ARGS);
            }
            list(res, Some(args))?;
        }
        Tool::Read => {
            let (path, rest) = split(args)?;
            in_scope(path)?;
            if !rest.is_empty() {
                return Err(reason::BAD_ARGS);
            }
            let (st, n) = store::read(path, &mut res.out).map_err(store_reason)?;
            res.version = st.version;
            res.out_len = n as u64;
        }
        Tool::Preview | Tool::Write | Tool::Delete => {
            let (path, content) = split(args)?;
            in_scope(path)?;
            let op = if tool == Tool::Delete { Op::Delete } else { Op::Put };
            let change = Change { op, path, content, expect: u64::from(call.object_version), command_id: call.command_id, bind };
            if risky {
                return run_risky(&change, again, ctx, res);
            }
            let p = store::preview(&change).map_err(store_reason)?;
            res.version = p.prior;
            for v in [p.prior_present as u64, p.prior_len as u64, p.new_len as u64] {
                res.push(&v.to_le_bytes());
            }
        }
    }
    // File content may flow into the agent. Listings may not leak a canary.
    if tool != Tool::Read && canary::output_blocked(res.output()) {
        return Err(REASON_CANARY);
    }
    let hash = ctx.log(AuditKind::MonitorVerdict, 0, 0)?;
    ctx.done(res, hash)
}

fn list(res: &mut BrokerResult, needle: Option<&[u8]>) -> Result<(), u64> {
    let mut full = false;
    store::each(agent::SCOPE, |path, content| {
        if let Some(n) = needle {
            // Search never reports on a file that holds a canary, so
            // partial probes reveal nothing.
            if canary::output_blocked(content) || !content.windows(n.len()).any(|w| w == n) {
                return;
            }
        }
        if res.out_len as usize + path.len() + 1 > OUT_MAX {
            full = true;
            return;
        }
        res.push(path);
        res.push(b"\n");
    })
    .map_err(store_reason)?;
    if full { Err(reason::STORE) } else { Ok(()) }
}

fn run_risky(c: &Change, again: bool, ctx: &mut Ctx, res: &mut BrokerResult) -> Result<(), u64> {
    if !store::is_writable() {
        return Err(reason::READ_ONLY);
    }
    if !again && STATE.lock().open != 0 {
        return Err(reason::BUSY);
    }
    let p = store::preview(c).map_err(store_reason)?;
    ctx.rec.digest = p.digest;

    if !again {
        ctx.log(AuditKind::MonitorVerdict, FLAG_NEED_APPROVAL, 0)?;
        approval::request(Purpose::Agent, &p.digest, c.command_id).map_err(|_| reason::BUSY)?;
        {
            let mut s = STATE.lock();
            s.open = c.command_id;
            s.open_digest = p.digest;
        }
        show_preview(c, &p);
        res.status = STATUS_NEED_APPROVAL;
        res.digest = p.digest;
        res.version = p.prior;
        return Ok(());
    }
    if approval::status() == Status::Pending {
        if STATE.lock().open_digest != p.digest {
            return Err(reason::DIGEST_MISMATCH);
        }
        res.status = STATUS_NEED_APPROVAL;
        res.digest = p.digest;
        res.version = p.prior;
        return Ok(());
    }
    close();
    let grant = approval::consume(Purpose::Agent, &p.digest, c.command_id).map_err(approval::reason_of)?;
    let (version, hash) = store::commit(grant, c, &ctx.rec).map_err(store_reason)?;
    res.version = version;
    ctx.done(res, hash)
}

/// Show the dry-run preview to the human on COM1.
pub fn show_preview(c: &Change, p: &Preview) {
    com1_log("perelandra: preview ");
    com1_log(p.op.name());
    com1_log(" path ");
    com1_text(c.path);
    com1_log(" from ");
    side(p.prior_present, p.prior_len);
    com1_log(" to ");
    side(p.new_present, p.new_len);
    if !c.content.is_empty() {
        com1_log(" content ");
        com1_text(c.content);
    }
    com1_log("\n");
    show_prompt(c.command_id, &p.digest);
}

fn side(present: bool, len: usize) {
    if present {
        com1_dec(len as u64);
        com1_log("B");
    } else {
        com1_log("absent");
    }
}

pub fn show_prompt(command_id: u64, d: &Digest) {
    com1_log("perelandra: approval ");
    com1_dec(command_id);
    com1_log(" digest ");
    com1_hex(d);
    com1_log(" keys enter=approve esc=deny\n");
}
