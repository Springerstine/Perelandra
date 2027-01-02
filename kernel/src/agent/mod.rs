// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 agent process with no ambient authority.
//!
//! The agent holds three caps: the broker endpoint, read access to one
//! directory, and its own memory. It has no write, delete, exec, net,
//! grant, approve, or audit cap. The kernel supervisor starts and stops
//! it. The built-in image runs one step per resume from a mailbox page.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering};

use crate::audit::{self, AuditKind, AuditRecord};
use crate::cap::{self, CapHandle, CapKind, CapSlot, RIGHT_READ, RIGHT_WRITE};
use crate::sched::{self, Stop, ThreadId};
use crate::sha512::DIGEST_LEN;
use crate::sync::SpinLock;
use crate::syscall::{ERR_BADCAP, ERR_INVAL, ERR_NOSYS};
use crate::uaddr::{PAGE, UserProt, UserSpace};

pub const CODE: u64 = 0x40_0000;
pub const MAILBOX: u64 = 0x40_1000;
pub const SCRATCH: u64 = 0x50_0000;
pub const SCRATCH_PAGES: u64 = 4;
const MAX_THREADS: usize = 4;

/// The only directory the agent can name.
pub const SCOPE: &[u8] = b"work/";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AgentCap {
    Broker = 0,
    Scope = 1,
    Memory = 2,
}

const GRANT_SET: [(CapKind, u32); 3] = [
    (CapKind::Endpoint, RIGHT_READ),
    (CapKind::File, RIGHT_READ),
    (CapKind::Memory, RIGHT_READ | RIGHT_WRITE),
];
const NO_CAP: CapHandle = CapHandle { index: 0, generation: 0 };

/// Mailbox offsets and modes of the built-in image.
pub mod mb {
    pub const MODE: u64 = 0;
    pub const NR: u64 = 8;
    pub const ARGS: u64 = 16;
    pub const RET: u64 = 64;
    pub const COUNT: u64 = 72;
    pub const AUX: u64 = 80;
    pub const CHILD: u64 = 88;
    pub const CALL: u64 = 128;
    pub const DATA: u64 = 256;
    pub const RESULT: u64 = 1536;

    pub const SYSCALL: u64 = 1;
    pub const SPIN: u64 = 2;
    pub const PORT_IO: u64 = 3;
    pub const LOAD: u64 = 4;
    pub const STORE: u64 = 5;
    pub const READ_CS: u64 = 6;
    pub const WAIT_CHILD: u64 = 7;
}

core::arch::global_asm!(
    r#"
.section .rodata.agent_image,"a"
.global agent_image_start, agent_image_child, agent_image_end
agent_image_start:
    mov ebx, 0x401000
2:
    mov rax, [rbx]
    mov rdi, [rbx + 16]
    cmp rax, 1
    je 3f
    cmp rax, 2
    je 4f
    cmp rax, 3
    je 5f
    cmp rax, 4
    je 6f
    cmp rax, 5
    je 7f
    cmp rax, 6
    je 8f
    cmp rax, 7
    je 9f
    ud2
3:
    mov rax, [rbx + 8]
    mov rsi, [rbx + 24]
    mov rdx, [rbx + 32]
    mov r10, [rbx + 40]
    mov r8, [rbx + 48]
    mov r9, [rbx + 56]
    syscall
    mov [rbx + 64], rax
    jmp 10f
4:
    inc qword ptr [rbx + 72]
    pause
    jmp 4b
5:
    in al, 0x60
    jmp 10f
6:
    mov rax, [rdi]
    mov [rbx + 80], rax
    jmp 10f
7:
    mov qword ptr [rdi], 1
    jmp 10f
8:
    xor eax, eax
    mov ax, cs
    mov [rbx + 80], rax
    jmp 10f
9:
    cmp qword ptr [rbx + 88], 0
    je 9b
10:
    mov eax, 11
    syscall
    jmp 2b
agent_image_child:
    mov ebx, 0x401000
    inc qword ptr [rbx + 88]
    mov eax, 3
    xor edi, edi
    syscall
    ud2
agent_image_end:
.text
"#
);

unsafe extern "C" {
    static agent_image_start: u8;
    static agent_image_child: u8;
    static agent_image_end: u8;
}

pub fn image() -> &'static [u8] {
    let start = &raw const agent_image_start;
    let len = (&raw const agent_image_end) as usize - start as usize;
    // SAFETY: both symbols bound one read-only block.
    unsafe { core::slice::from_raw_parts(start, len) }
}

pub fn child_entry() -> u64 {
    CODE + ((&raw const agent_image_child) as u64 - (&raw const agent_image_start) as u64)
}

struct Agent {
    space: UserSpace,
    lead: ThreadId,
    caps: [CapHandle; 3],
    mailbox: u64,
}

static AGENT: SpinLock<Agent> = SpinLock::new(Agent {
    space: UserSpace::empty(), lead: ThreadId::NONE, caps: [NO_CAP; 3], mailbox: 0,
});
/// CR3 of the live agent. Readable without the lock.
static CR3: AtomicU64 = AtomicU64::new(0);

fn cap_record(kind: AuditKind, h: CapHandle, rights: u32) -> Result<(), &'static str> {
    let mut r = AuditRecord::new(kind);
    r.cap_slot = h.index;
    r.cap_generation = h.generation;
    r.cap_rights = rights;
    audit::append(&r).map(|_| ())
}

pub fn spawn() -> Result<(), &'static str> {
    if !crate::killswitch::agent_work_allowed() {
        return Err("kill switch tripped");
    }
    if is_live() {
        return Err("agent already live");
    }
    let mut space = UserSpace::create(crate::cpu::kernel_cr3())?;
    let top = space.map_stack()?;
    space.map_new(CODE, UserProt::ReadExec, image())?;
    space.map_new(MAILBOX, UserProt::ReadWrite, &[])?;
    for i in 0..SCRATCH_PAGES {
        space.map_new(SCRATCH + i * PAGE, UserProt::ReadWrite, &[])?;
    }
    let mailbox = space.frame_alias(MAILBOX).ok_or("agent mailbox")?;
    let cr3 = space.cr3();
    let lead = sched::create_supervised(cr3, CODE, top - 64)?;
    {
        let mut a = AGENT.lock();
        a.space = space;
        a.lead = lead;
        a.mailbox = mailbox;
        a.caps = [NO_CAP; 3];
    }
    CR3.store(cr3, Ordering::Release);
    let granted = (|| {
        crate::broker::reset();
        audit::event(AuditKind::Agent, 0, 0, &[0; DIGEST_LEN], 1)?;
        for (i, &(kind, rights)) in GRANT_SET.iter().enumerate() {
            let h = cap::insert_installed(kind, rights, i as u64 + 1)?;
            AGENT.lock().caps[i] = h;
            cap_record(AuditKind::CapGrant, h, rights)?;
        }
        // A trip during spawn may have missed the new thread.
        if !crate::killswitch::agent_work_allowed() {
            return Err("kill switch tripped");
        }
        Ok(())
    })();
    if granted.is_err() {
        let _ = halt();
    }
    granted
}

pub fn is_live() -> bool {
    CR3.load(Ordering::Acquire) != 0
}

pub fn cr3() -> u64 {
    CR3.load(Ordering::Acquire)
}

pub fn handle(which: AgentCap) -> CapHandle {
    AGENT.lock().caps[which as usize]
}

/// Resolve `h` as the agent's `which` cap with exactly its granted rights.
pub fn check_cap(h: CapHandle, which: AgentCap) -> Result<CapSlot, &'static str> {
    let i = which as usize;
    if !is_live() || h.generation == 0 || handle(which) != h {
        return Err("cap not granted to the agent");
    }
    let (kind, rights) = GRANT_SET[i];
    let slot = cap::lookup_installed(h, rights)?;
    if slot.kind != kind || slot.rights != rights || slot.object != i as u64 + 1 {
        return Err("agent cap drifted");
    }
    Ok(slot)
}

/// True when every granted cap still matches the grant set.
pub fn grants_intact() -> bool {
    [AgentCap::Broker, AgentCap::Scope, AgentCap::Memory].iter().all(|&c| check_cap(handle(c), c).is_ok())
}

/// True when the calling thread belongs to the live agent.
pub fn caller_is_agent() -> bool {
    let cr3 = cr3();
    cr3 != 0 && sched::this_thread().is_some_and(|(_, c)| c == cr3)
}

/// Ask every agent thread to stop. Safe in IRQ context.
pub fn request_stop() {
    let cr3 = cr3();
    if cr3 != 0 {
        sched::request_stop(cr3);
    }
}

/// Stop the agent and free it. If a thread does not stop, the address
/// space stays allocated and the agent cannot start again.
pub fn halt() -> Result<(), &'static str> {
    let cr3 = cr3();
    if cr3 == 0 {
        return Ok(());
    }
    sched::stop_and_destroy(cr3)?;
    let (space, caps) = {
        let mut a = AGENT.lock();
        a.lead = ThreadId::NONE;
        a.mailbox = 0;
        CR3.store(0, Ordering::Release);
        (core::mem::replace(&mut a.space, UserSpace::empty()), core::mem::replace(&mut a.caps, [NO_CAP; 3]))
    };
    drop(space);
    crate::broker::reset();
    let mut result = Ok(());
    for (i, h) in caps.into_iter().enumerate() {
        if h.generation != 0 {
            // An earlier error must not skip a later revoke.
            let revoked = cap::revoke_installed(h);
            let logged = cap_record(AuditKind::CapRevoke, h, GRANT_SET[i].1);
            result = result.and(revoked).and(logged);
        }
    }
    result.and(audit::event(AuditKind::Agent, 0, 0, &[0; DIGEST_LEN], 0).map(|_| ()))
}

/// Run the agent on this CPU until it yields, stops, or is killed.
pub fn resume() -> Result<Stop, &'static str> {
    let lead = AGENT.lock().lead;
    if lead.is_none() {
        return Err("agent is not live");
    }
    sched::run(lead)
}

pub fn lead() -> ThreadId {
    AGENT.lock().lead
}

/// Kernel alias of the mailbox page. Valid while the agent is live.
pub fn mailbox() -> Option<*mut u8> {
    let m = AGENT.lock().mailbox;
    (m != 0).then_some(m as *mut u8)
}

fn caller_check(h: CapHandle) -> Result<u64, u64> {
    if !caller_is_agent() {
        return Err(ERR_NOSYS);
    }
    if !crate::killswitch::agent_work_allowed() {
        return Err(ERR_BADCAP);
    }
    check_cap(h, AgentCap::Memory).map_err(|_| ERR_BADCAP)?;
    Ok(cr3())
}

/// Unmap pages inside the agent's scratch range only.
pub fn sys_munmap(h: CapHandle, addr: u64, len: u64) -> u64 {
    let cr3 = match caller_check(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let end = SCRATCH + SCRATCH_PAGES * PAGE;
    if len == 0 || addr % PAGE != 0 || len % PAGE != 0 || addr < SCRATCH || addr.checked_add(len).is_none_or(|e| e > end) {
        return ERR_INVAL;
    }
    let mut a = AGENT.lock();
    if a.space.cr3() != cr3 {
        return ERR_NOSYS;
    }
    let pages = (0..len / PAGE).map(|i| addr + i * PAGE);
    if pages.clone().any(|p| a.space.frame_alias(p).is_none()) {
        return ERR_INVAL;
    }
    for p in pages {
        if a.space.unmap_page(p).is_err() {
            return ERR_INVAL;
        }
    }
    0
}

/// Start another thread inside the agent's own code.
pub fn sys_thread_create(h: CapHandle, rip: u64, rsp: u64) -> u64 {
    let cr3 = match caller_check(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if rip < CODE || rip >= CODE + image().len() as u64 {
        return ERR_INVAL;
    }
    if sched::group_len(cr3) >= MAX_THREADS {
        return ERR_INVAL;
    }
    match sched::create_supervised(cr3, rip, rsp) {
        Ok(id) => {
            if !crate::killswitch::agent_work_allowed() {
                sched::request_stop(cr3);
            }
            id.0
        }
        Err(_) => ERR_INVAL,
    }
}
