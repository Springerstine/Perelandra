// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 agent process with no ambient authority.
//!
//! The agent holds only the caps it was granted. It has no write, delete,
//! exec, net, approve, or audit-write cap. Tool calls go through the
//! broker endpoint (`security.md` §4).
//!
//! `kernel_main` does not call this module. Mapping the agent image and
//! entering ring 3 stay integrator requests.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::audit::{self, AuditKind, AuditRecord};
use crate::cap::{
    self, CapHandle, CapKind, RIGHT_DELETE, RIGHT_EXEC, RIGHT_GRANT, RIGHT_NET_SEND, RIGHT_READ,
    RIGHT_WRITE,
};
use crate::sched::{self, ThreadId};
use crate::uaddr::{UserSpace, USER_STACK_TOP};

/// Month-1 agent cap set names. Granting any other cap fails closed.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentCap {
    ModelRead = 1,
    ScopeDirRead = 2,
    BrokerSend = 3,
    OwnMemory = 4,
    GraphReadPropose = 5,
}

/// User instruction pointer reserved for the agent image.
pub const AGENT_USER_RIP: u64 = 0x0000_0000_0040_0000;

const FORBIDDEN_RIGHTS: u32 = RIGHT_WRITE | RIGHT_DELETE | RIGHT_EXEC | RIGHT_GRANT | RIGHT_NET_SEND;
const GRANT_COUNT: usize = 5;

static LIVE: AtomicBool = AtomicBool::new(false);
static HALTED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static mut SPACE: UserSpace = UserSpace::empty();
static mut THREAD: ThreadId = ThreadId::NONE;
static mut GRANTS: [CapHandle; GRANT_COUNT] = [CapHandle {
    index: 0,
    generation: 0,
}; GRANT_COUNT];
static mut GRANT_RIGHTS: [u32; GRANT_COUNT] = [0; GRANT_COUNT];
static mut BROKER: CapHandle = CapHandle {
    index: 0,
    generation: 0,
};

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

fn kernel_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {value}, cr3", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn log_grant(handle: CapHandle, rights: u32) {
    let mut record = AuditRecord::empty();
    record.kind = AuditKind::CapGrant as u32;
    record.cap_slot = handle.index;
    record.cap_generation = handle.generation;
    record.cap_rights = rights;
    let _ = audit::append(&record);
}

fn grant(kind: CapKind, rights: u32, object: u64) -> Result<CapHandle, &'static str> {
    if rights & FORBIDDEN_RIGHTS != 0 && kind != CapKind::Memory {
        return Err("agent grant would add ambient rights");
    }
    if kind != CapKind::Memory && rights != RIGHT_READ {
        return Err("agent grant rights rejected");
    }
    let handle = cap::insert_installed(kind, rights, object)?;
    log_grant(handle, rights);
    Ok(handle)
}

/// Reset agent state. Does not spawn.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        if LIVE.load(Ordering::Acquire) {
            return Err("agent already live");
        }
        SPACE = UserSpace::empty();
        THREAD = ThreadId::NONE;
        GRANTS = [CapHandle {
            index: 0,
            generation: 0,
        }; GRANT_COUNT];
        GRANT_RIGHTS = [0; GRANT_COUNT];
        BROKER = CapHandle {
            index: 0,
            generation: 0,
        };
    }
    HALTED.store(false, Ordering::Release);
    Ok(())
}

/// Spawn the agent process with the month-1 cap set and no ambient rights.
pub fn spawn() -> Result<CapHandle, &'static str> {
    if !crate::killswitch::agent_work_allowed() {
        return Err("kill switch tripped");
    }
    if HALTED.load(Ordering::Acquire) {
        return Err("agent halted");
    }
    if LIVE.load(Ordering::Acquire) {
        return Err("agent already live");
    }
    if !cap::is_installed() {
        return Err("capability table is not installed");
    }
    if !sched::is_ready() {
        return Err("scheduler is not installed");
    }

    let cr3 = kernel_cr3();
    let mut space = UserSpace::create(cr3)?;
    let stack_top = space.map_stack()?;
    let user_rsp = if stack_top != 0 {
        stack_top
    } else {
        USER_STACK_TOP
    };
    let user_cr3 = space.cr3();

    let model = grant(CapKind::Model, RIGHT_READ, 1)?;
    let scope = match grant(CapKind::File, RIGHT_READ, 2) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = cap::revoke_installed(model);
            return Err(err);
        }
    };
    let broker = match grant(CapKind::Endpoint, RIGHT_READ, 3) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = cap::revoke_installed(model);
            let _ = cap::revoke_installed(scope);
            return Err(err);
        }
    };
    let memory = match grant(CapKind::Memory, RIGHT_READ | RIGHT_WRITE, 4) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = cap::revoke_installed(model);
            let _ = cap::revoke_installed(scope);
            let _ = cap::revoke_installed(broker);
            return Err(err);
        }
    };
    let graph = match grant(CapKind::File, RIGHT_READ, 5) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = cap::revoke_installed(model);
            let _ = cap::revoke_installed(scope);
            let _ = cap::revoke_installed(broker);
            let _ = cap::revoke_installed(memory);
            return Err(err);
        }
    };

    let thread = match sched::create(user_cr3, AGENT_USER_RIP, user_rsp) {
        Ok(id) => id,
        Err(err) => {
            let _ = cap::revoke_installed(model);
            let _ = cap::revoke_installed(scope);
            let _ = cap::revoke_installed(broker);
            let _ = cap::revoke_installed(memory);
            let _ = cap::revoke_installed(graph);
            return Err(err);
        }
    };

    let _guard = lock();
    unsafe {
        SPACE = space;
        THREAD = thread;
        GRANTS = [model, scope, broker, memory, graph];
        GRANT_RIGHTS = [
            RIGHT_READ,
            RIGHT_READ,
            RIGHT_READ,
            RIGHT_READ | RIGHT_WRITE,
            RIGHT_READ,
        ];
        BROKER = broker;
    }
    LIVE.store(true, Ordering::Release);
    HALTED.store(false, Ordering::Release);
    Ok(broker)
}

/// Broker endpoint granted to the live agent.
pub fn broker_handle() -> Result<CapHandle, &'static str> {
    if !LIVE.load(Ordering::Acquire) {
        return Err("agent is not live");
    }
    let _guard = lock();
    unsafe { Ok(BROKER) }
}

/// True when `handle` is one of the agent's granted caps.
pub fn holds(handle: CapHandle) -> bool {
    if !LIVE.load(Ordering::Acquire) {
        return false;
    }
    let _guard = lock();
    unsafe {
        let mut i = 0;
        while i < GRANT_COUNT {
            if GRANTS[i] == handle {
                return true;
            }
            i += 1;
        }
    }
    false
}

/// True when the live agent holds ambient authority.
pub fn ambient_authority() -> bool {
    if !LIVE.load(Ordering::Acquire) {
        return false;
    }
    let _guard = lock();
    unsafe {
        let mut i = 0;
        while i < GRANT_COUNT {
            let handle = GRANTS[i];
            match cap::lookup_installed(handle, RIGHT_READ) {
                Ok(slot) => {
                    if i != 3 && slot.rights & FORBIDDEN_RIGHTS != 0 {
                        return true;
                    }
                    if i == 3 && slot.rights & (RIGHT_DELETE | RIGHT_EXEC | RIGHT_GRANT | RIGHT_NET_SEND) != 0
                    {
                        return true;
                    }
                    if slot.rights != GRANT_RIGHTS[i] {
                        return true;
                    }
                }
                Err(_) => return true,
            }
            i += 1;
        }
        match cap::lookup_installed(BROKER, RIGHT_READ) {
            Ok(slot) if slot.kind == CapKind::Endpoint => false,
            _ => true,
        }
    }
}

/// Stop every agent thread. Called by the kill switch.
pub fn halt() -> Result<(), &'static str> {
    if !LIVE.load(Ordering::Acquire) && !HALTED.load(Ordering::Acquire) {
        HALTED.store(true, Ordering::Release);
        return Ok(());
    }
    HALTED.store(true, Ordering::Release);
    let thread = {
        let _guard = lock();
        unsafe { THREAD }
    };
    if !thread.is_none() {
        let _ = sched::destroy(thread);
    }
    let grants = {
        let _guard = lock();
        unsafe { GRANTS }
    };
    let mut i = 0;
    while i < GRANT_COUNT {
        if grants[i].generation != 0 {
            let _ = cap::revoke_installed(grants[i]);
        }
        i += 1;
    }
    LIVE.store(false, Ordering::Release);
    let _guard = lock();
    unsafe {
        THREAD = ThreadId::NONE;
        GRANTS = [CapHandle {
            index: 0,
            generation: 0,
        }; GRANT_COUNT];
        BROKER = CapHandle {
            index: 0,
            generation: 0,
        };
        SPACE = UserSpace::empty();
    }
    Ok(())
}

/// True while the agent process is live and not halted.
pub fn is_live() -> bool {
    LIVE.load(Ordering::Acquire) && !HALTED.load(Ordering::Acquire)
}
