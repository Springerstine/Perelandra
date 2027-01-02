// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tool-broker syscall ABI.
//!
//! Every tool call goes through the broker: cap check, then policy, then
//! for a risky action the approval gate, then the action, then an audit
//! record with a cap receipt.
//!
//! Frozen syscall (integrator wires `kernel/src/syscall/mod.rs`):
//! - `rax` = [`SYS_BROKER`] (10)
//! - `rdi` = cap slot index
//! - `rsi` = cap generation
//! - `rdx` = user pointer to [`BrokerCall`]
//! - `r10` = byte length of that record
//! Handle packing matches `SYS_CAP_INVOKE`. The broker endpoint cap needs
//! send-request rights. There is no ambient path.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::audit::{self, AuditKind, AuditRecord, FLAG_DENIED, FLAG_NEED_APPROVAL};
use crate::cap::{self, CapHandle, CapKind, RIGHT_READ};
use crate::receipt::{self, CapReceipt};
use crate::sha256::{self, DIGEST_LEN};
use crate::syscall::{ERR_BADCAP, ERR_INVAL};

/// Next unused syscall number after `SYS_CLOCK_GETTIME` (9).
pub const SYS_BROKER: u64 = 10;

/// Maximum tool-name bytes.
pub const TOOL_NAME_MAX: usize = 32;

/// Maximum argument bytes copied in from ring 3.
pub const ARG_MAX: usize = 16384;

/// Broker status: action frozen and waiting for a keyboard approval.
pub const STATUS_NEED_APPROVAL: u64 = 1;
/// Broker status: policy, approval, canary, or kill switch denied the call.
pub const STATUS_DENIED: u64 = 2;

/// One frozen tool call. Handles, never paths.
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

/// Result written back to the caller, including the cap receipt.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BrokerResult {
    pub status: u64,
    pub digest: [u8; DIGEST_LEN],
    pub receipt: CapReceipt,
}

const _: () = assert!(core::mem::size_of::<BrokerCall>() == 64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolClass {
    Read,
    Risky,
    Answer,
}

fn deny_result(status: u64, digest: [u8; DIGEST_LEN]) -> BrokerResult {
    BrokerResult {
        status,
        digest,
        receipt: CapReceipt::empty(),
    }
}

fn tool_name(call: &BrokerCall) -> Result<&[u8], &'static str> {
    let len = call.tool_len as usize;
    if len == 0 || len > TOOL_NAME_MAX {
        return Err("tool name length rejected");
    }
    Ok(&call.tool[..len])
}

fn name_eq(name: &[u8], expect: &[u8]) -> bool {
    name == expect
}

fn classify(name: &[u8]) -> Option<ToolClass> {
    if name_eq(name, b"fs.list")
        || name_eq(name, b"fs.read")
        || name_eq(name, b"fs.search")
        || name_eq(name, b"proc.list")
        || name_eq(name, b"sys.stats")
        || name_eq(name, b"mem.search")
    {
        Some(ToolClass::Read)
    } else if name_eq(name, b"fs.write")
        || name_eq(name, b"fs.delete")
        || name_eq(name, b"fs.move")
        || name_eq(name, b"proc.spawn")
        || name_eq(name, b"mem.propose")
    {
        Some(ToolClass::Risky)
    } else if name_eq(name, b"answer") {
        Some(ToolClass::Answer)
    } else {
        None
    }
}

fn needs_object(name: &[u8]) -> bool {
    !(name_eq(name, b"proc.list")
        || name_eq(name, b"sys.stats")
        || name_eq(name, b"answer")
        || name_eq(name, b"mem.search")
        || name_eq(name, b"mem.propose"))
}

/// Canonical action bytes: tool, handles, version, command, args.
pub fn canonical_digest(call: &BrokerCall, args: &[u8], out: &mut [u8; DIGEST_LEN]) -> Result<(), &'static str> {
    let name = tool_name(call)?;
    if args.len() > ARG_MAX || call.arg_len as usize != args.len() {
        return Err("broker args rejected");
    }
    let mut hasher = sha256::Sha256::new();
    hasher.update(name);
    hasher.update(&call.object_index.to_le_bytes());
    hasher.update(&call.object_generation.to_le_bytes());
    hasher.update(&call.object_version.to_le_bytes());
    hasher.update(&call.command_id.to_le_bytes());
    hasher.update(&call.arg_len.to_le_bytes());
    hasher.update(args);
    hasher.finish(out);
    Ok(())
}

fn check_broker_cap(broker: CapHandle) -> Result<cap::CapSlot, u64> {
    match cap::lookup_installed(broker, RIGHT_READ) {
        Ok(slot) if slot.kind == CapKind::Endpoint => Ok(slot),
        _ => Err(ERR_BADCAP),
    }
}

fn check_object_cap(call: &BrokerCall, name: &[u8]) -> Result<cap::CapSlot, u64> {
    if !needs_object(name) {
        return Ok(cap::CapSlot {
            generation: call.object_generation,
            rights: RIGHT_READ,
            kind: CapKind::File,
            object: 0,
            epoch: 0,
        });
    }
    let handle = CapHandle {
        index: call.object_index,
        generation: call.object_generation,
    };
    match cap::lookup_installed(handle, RIGHT_READ) {
        Ok(slot) => {
            if crate::agent::is_live() && !crate::agent::holds(handle) {
                return Err(ERR_BADCAP);
            }
            Ok(slot)
        }
        Err(_) => Err(ERR_BADCAP),
    }
}

fn audit_simple(
    kind: AuditKind,
    flags: u32,
    call: &BrokerCall,
    digest: [u8; DIGEST_LEN],
    slot: u32,
    generation: u32,
    rights: u32,
) -> Result<[u8; DIGEST_LEN], &'static str> {
    let mut record = AuditRecord::empty();
    record.kind = kind as u32;
    record.flags = flags;
    record.command_id = call.command_id;
    record.digest = digest;
    record.cap_slot = slot;
    record.cap_generation = generation;
    record.cap_rights = rights;
    audit::append(&record)
}

fn finish_ok(
    broker: CapHandle,
    slot: cap::CapSlot,
    call: &BrokerCall,
    digest: [u8; DIGEST_LEN],
    kind: AuditKind,
) -> BrokerResult {
    let hash = match audit_simple(
        kind,
        0,
        call,
        digest,
        broker.index,
        broker.generation,
        slot.rights,
    ) {
        Ok(hash) => hash,
        Err(_) => return deny_result(ERR_INVAL, digest),
    };
    match receipt::issue(broker.index, slot.rights, broker.generation, hash) {
        Ok(receipt) => BrokerResult {
            status: 0,
            digest,
            receipt,
        },
        Err(_) => deny_result(ERR_INVAL, digest),
    }
}

/// Install the AWK core modules. `kernel_main` does not call this.
pub fn init() -> Result<(), &'static str> {
    audit::init()?;
    crate::approval::init()?;
    crate::input::init()?;
    crate::killswitch::init()?;
    crate::canary::init()?;
    crate::agent::init()?;
    Ok(())
}

/// Submit one tool call. Fail closed on any check.
pub fn submit(broker: CapHandle, call: &BrokerCall, args: &[u8]) -> BrokerResult {
    let mut digest = [0u8; DIGEST_LEN];
    if !crate::killswitch::agent_work_allowed() {
        let _ = audit_simple(AuditKind::KillSwitch, FLAG_DENIED, call, digest, broker.index, broker.generation, 0);
        return deny_result(STATUS_DENIED, digest);
    }
    if crate::agent::ambient_authority() {
        return deny_result(ERR_BADCAP, digest);
    }
    let slot = match check_broker_cap(broker) {
        Ok(slot) => slot,
        Err(status) => return deny_result(status, digest),
    };
    if crate::agent::is_live() {
        match crate::agent::broker_handle() {
            Ok(live) if live == broker => {}
            _ => return deny_result(ERR_BADCAP, digest),
        }
    }
    if canonical_digest(call, args, &mut digest).is_err() {
        return deny_result(ERR_INVAL, digest);
    }
    let name = match tool_name(call) {
        Ok(name) => name,
        Err(_) => return deny_result(ERR_INVAL, digest),
    };
    let _ = audit_simple(
        AuditKind::ToolRequest,
        0,
        call,
        digest,
        broker.index,
        broker.generation,
        slot.rights,
    );
    let Some(class) = classify(name) else {
        let _ = audit_simple(
            AuditKind::MonitorVerdict,
            FLAG_DENIED,
            call,
            digest,
            broker.index,
            broker.generation,
            slot.rights,
        );
        return deny_result(STATUS_DENIED, digest);
    };
    if name_eq(name, b"erase")
        || name_eq(name, b"fs.erase")
        || name_eq(name, b"blk.write")
        || name_eq(name, b"undo")
        || name_eq(name, b"approve")
    {
        let _ = audit_simple(
            AuditKind::MonitorVerdict,
            FLAG_DENIED,
            call,
            digest,
            broker.index,
            broker.generation,
            slot.rights,
        );
        return deny_result(STATUS_DENIED, digest);
    }
    let object = match check_object_cap(call, name) {
        Ok(object) => object,
        Err(status) => {
            let _ = audit_simple(
                AuditKind::MonitorVerdict,
                FLAG_DENIED,
                call,
                digest,
                broker.index,
                broker.generation,
                slot.rights,
            );
            return deny_result(status, digest);
        }
    };
    let _ = object;

    if class == ToolClass::Answer {
        if crate::canary::check_output(args).is_err() {
            let _ = audit_simple(
                AuditKind::Canary,
                FLAG_DENIED,
                call,
                digest,
                broker.index,
                broker.generation,
                slot.rights,
            );
            return deny_result(STATUS_DENIED, digest);
        }
    }

    if class == ToolClass::Risky {
        if preview(call, args).is_err() {
            let _ = audit_simple(
                AuditKind::MonitorVerdict,
                FLAG_DENIED,
                call,
                digest,
                broker.index,
                broker.generation,
                slot.rights,
            );
            return deny_result(STATUS_DENIED, digest);
        }
        let _ = audit_simple(
            AuditKind::MonitorVerdict,
            FLAG_NEED_APPROVAL,
            call,
            digest,
            broker.index,
            broker.generation,
            slot.rights,
        );
        if !crate::approval::is_approved(digest, call.command_id) {
            let _ = crate::input::arm_pending(digest, call.command_id);
            return deny_result(STATUS_NEED_APPROVAL, digest);
        }
        if crate::approval::consume(digest, call.command_id).is_err() {
            let _ = audit_simple(
                AuditKind::Approval,
                FLAG_DENIED,
                call,
                digest,
                broker.index,
                broker.generation,
                slot.rights,
            );
            return deny_result(STATUS_DENIED, digest);
        }
        let _ = audit_simple(
            AuditKind::Intent,
            0,
            call,
            digest,
            broker.index,
            broker.generation,
            slot.rights,
        );
        // Store `put` / `revert` stay with W3-B. This slice never claims a
        // write committed. Integrator wires the store action after flush.
        let _ = audit_simple(
            AuditKind::NotCommitted,
            FLAG_DENIED,
            call,
            digest,
            broker.index,
            broker.generation,
            slot.rights,
        );
        return deny_result(STATUS_DENIED, digest);
    }

    let _ = audit_simple(
        AuditKind::MonitorVerdict,
        0,
        call,
        digest,
        broker.index,
        broker.generation,
        slot.rights,
    );
    finish_ok(broker, slot, call, digest, AuditKind::RiskyResult)
}

/// Dry-run preview of a frozen risky action. Read-only store hook.
pub fn preview(call: &BrokerCall, args: &[u8]) -> Result<(), &'static str> {
    if !crate::killswitch::agent_work_allowed() {
        return Err("kill switch tripped");
    }
    let name = tool_name(call)?;
    let Some(class) = classify(name) else {
        return Err("tool rejected");
    };
    if class != ToolClass::Risky {
        return Err("preview is only for a risky action");
    }
    if args.len() > ARG_MAX || call.arg_len as usize != args.len() {
        return Err("broker args rejected");
    }
    let mut path = [0u8; 8];
    path[..4].copy_from_slice(&call.object_index.to_le_bytes());
    path[4..].copy_from_slice(&call.object_generation.to_le_bytes());
    crate::store::preview(&path, args)
}
