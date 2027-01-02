// SPDX-License-Identifier: MIT OR Apache-2.0

//! Approval gate. Deny by default. One approval per risky action.
//!
//! The gate holds one request at a time. Only the input router, a child
//! of this module, can turn a request into a token, and only after the
//! PS/2 driver reads a key. A token is single use and bound to D, the
//! command id, the purpose, and the epoch. `consume` returns a [`Grant`]
//! that no other module can build.

#![allow(dead_code)]

#[path = "../input/mod.rs"]
pub mod input;

use crate::audit::{self, AuditKind, FLAG_DENIED, FLAG_NEED_APPROVAL, reason};
use crate::clock;
use crate::sha512::{self, DIGEST_LEN, Digest};
use crate::sync::SpinLock;

/// Timeout in milliseconds. Expiry is a denial.
pub const APPROVAL_TIMEOUT_MS: u64 = 30_000;

/// What an approval authorizes.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A risky tool call from the agent.
    Agent = 1,
    /// Per-boot read-write mount.
    Mount = 2,
    /// Human undo.
    Undo = 3,
    /// Human restart after the kill switch.
    Restart = 4,
}

/// One-time token. Never leaves this module.
#[derive(Clone, Copy)]
struct ApprovalToken {
    digest: Digest,
    nonce: u64,
    expiry: u64,
    command_id: u64,
    epoch: u64,
    purpose: Purpose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Idle,
    Pending,
    Approved,
    Denied,
    TimedOut,
    Used,
    Revoked,
}

/// Proof that one token was consumed. Not `Clone`.
pub struct Grant {
    digest: Digest,
    command_id: u64,
    epoch: u64,
    purpose: Purpose,
}

impl Grant {
    pub fn check(&self, purpose: Purpose, digest: &Digest) -> Result<(), &'static str> {
        if self.purpose != purpose {
            return Err("grant purpose mismatch");
        }
        if !sha512::digest_eq(&self.digest, digest) {
            return Err("denied:digest-mismatch");
        }
        if purpose == Purpose::Agent && (self.epoch != crate::cap::installed_epoch() || !crate::killswitch::agent_work_allowed()) {
            return Err("grant epoch stale");
        }
        Ok(())
    }

    pub fn command_id(&self) -> u64 {
        self.command_id
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }
}

struct Gate {
    installed: bool,
    status: Status,
    token: ApprovalToken,
    window: u64,
    /// Set by the IRQ path. `settle` writes the audit record.
    unlogged: bool,
}

const NO_TOKEN: ApprovalToken = ApprovalToken {
    digest: [0; DIGEST_LEN], nonce: 0, expiry: 0, command_id: 0, epoch: 0, purpose: Purpose::Agent,
};

static GATE: SpinLock<Gate> = SpinLock::new(Gate {
    installed: false,
    status: Status::Idle,
    token: NO_TOKEN,
    window: APPROVAL_TIMEOUT_MS,
    unlogged: false,
});

pub fn init() -> Result<(), &'static str> {
    if clock::now_ms().is_none() {
        return Err("approval gate needs a clock");
    }
    let mut g = GATE.lock();
    if g.installed {
        return Err("approval gate already installed");
    }
    g.installed = true;
    Ok(())
}

/// Shorten the timeout. A longer or zero window is refused.
pub fn shorten_timeout(ms: u64) -> Result<(), &'static str> {
    if ms == 0 || ms > APPROVAL_TIMEOUT_MS {
        return Err("approval timeout out of range");
    }
    GATE.lock().window = ms;
    Ok(())
}

#[cfg(feature = "qemu")]
pub fn restore_timeout() {
    GATE.lock().window = APPROVAL_TIMEOUT_MS;
}

fn allowed(purpose: Purpose) -> bool {
    match purpose {
        Purpose::Agent => crate::killswitch::agent_work_allowed(),
        Purpose::Restart => crate::killswitch::is_tripped(),
        Purpose::Mount | Purpose::Undo => true,
    }
}

impl Gate {
    fn expire(&mut self) {
        if matches!(self.status, Status::Pending | Status::Approved)
            && clock::now_ms().is_none_or(|now| now >= self.token.expiry)
        {
            self.status = Status::TimedOut;
            self.unlogged = true;
        }
    }
}

/// Open a request. Fails while another request is open.
pub fn request(purpose: Purpose, digest: &Digest, command_id: u64) -> Result<(), &'static str> {
    // The preview goes to COM1 only. With no way to show it, refuse.
    if !cfg!(feature = "qemu") {
        return Err("no approval display");
    }
    if sha512::is_zero(digest) || command_id == 0 {
        return Err("approval request incomplete");
    }
    if !allowed(purpose) {
        return Err("approval refused by kill switch");
    }
    if !input::keyboard_ready() {
        return Err("no keyboard");
    }
    let nonce = clock::random_u64().ok_or("no random source")?;
    // Keys typed before the prompt never answer it.
    input::flush_typeahead();
    settle();
    {
        let g = GATE.lock();
        if !g.installed {
            return Err("approval gate is not installed");
        }
        if matches!(g.status, Status::Pending | Status::Approved) {
            return Err("approval busy");
        }
    }
    audit::event(AuditKind::Approval, FLAG_NEED_APPROVAL, command_id, digest, purpose as u64)?;
    let mut g = GATE.lock();
    if matches!(g.status, Status::Pending | Status::Approved) {
        return Err("approval busy");
    }
    if !allowed(purpose) {
        return Err("approval refused by kill switch");
    }
    let now = clock::now_ms().ok_or("approval gate needs a clock")?;
    g.token = ApprovalToken {
        digest: *digest,
        nonce,
        expiry: now + g.window,
        command_id,
        epoch: crate::cap::installed_epoch(),
        purpose,
    };
    g.status = Status::Pending;
    g.unlogged = false;
    Ok(())
}

/// Called by the input router for a real key press.
fn decide(approve: bool) -> bool {
    let mut g = GATE.lock();
    g.expire();
    if g.status != Status::Pending {
        return false;
    }
    let ok = approve && allowed(g.token.purpose) && g.token.epoch == crate::cap::installed_epoch();
    g.status = if ok { Status::Approved } else { Status::Denied };
    if ok {
        // The token gets one more window for the commit.
        g.token.expiry = clock::now_ms().unwrap_or(0) + g.window;
    }
    g.unlogged = true;
    true
}

/// Write the audit record for a decision. If an approval cannot be
/// logged, the token is revoked. Not for IRQ context.
pub fn settle() {
    let (status, t) = {
        let mut g = GATE.lock();
        g.expire();
        if !g.unlogged {
            return;
        }
        g.unlogged = false;
        (g.status, g.token)
    };
    let (flags, why) = match status {
        Status::Approved => (0, 0),
        Status::TimedOut => (FLAG_DENIED, reason::TIMEOUT),
        Status::Revoked => (FLAG_DENIED, reason::KILLED),
        _ => (FLAG_DENIED, reason::HUMAN_DENY),
    };
    if audit::event(AuditKind::Approval, flags, t.command_id, &t.digest, why).is_err() {
        let mut g = GATE.lock();
        if g.token.nonce == t.nonce && g.status == Status::Approved {
            g.status = Status::Revoked;
        }
    }
}

pub fn status() -> Status {
    settle();
    GATE.lock().status
}

/// Milliseconds left on the open request.
pub fn remaining_ms() -> u64 {
    let g = GATE.lock();
    g.token.expiry.saturating_sub(clock::now_ms().unwrap_or(u64::MAX))
}

/// Wait for the human. Timeout is a denial.
pub fn wait() -> Status {
    loop {
        input::poll();
        let s = status();
        if s != Status::Pending {
            return s;
        }
        crate::sync::spin_wait();
    }
}

/// Consume the token once. A mismatch burns it.
pub fn consume(purpose: Purpose, digest: &Digest, command_id: u64) -> Result<Grant, &'static str> {
    settle();
    let outcome = {
        let mut g = GATE.lock();
        g.expire();
        let t = g.token;
        if !g.installed {
            Err(("approval gate is not installed", reason::NO_TOKEN))
        } else if t.command_id != command_id || t.purpose != purpose || g.status == Status::Idle {
            Err(("denied:no-token", reason::NO_TOKEN))
        } else {
            match g.status {
                Status::Approved => {
                    g.status = Status::Used;
                    if g.unlogged {
                        // Decided after `settle`. Fail closed.
                        g.unlogged = false;
                        Err(("denied:no-token", reason::NO_TOKEN))
                    } else if !sha512::digest_eq(&t.digest, digest) {
                        Err(("denied:digest-mismatch", reason::DIGEST_MISMATCH))
                    } else if !allowed(purpose) || (purpose == Purpose::Agent && t.epoch != crate::cap::installed_epoch()) {
                        Err(("denied:killed", reason::KILLED))
                    } else {
                        Ok(Grant { digest: t.digest, command_id, epoch: t.epoch, purpose })
                    }
                }
                Status::Used => Err(("denied:token-used", reason::TOKEN_USED)),
                Status::TimedOut => Err(("denied:timeout", reason::TIMEOUT)),
                Status::Denied => Err(("denied:human", reason::HUMAN_DENY)),
                Status::Revoked => Err(("denied:killed", reason::KILLED)),
                _ => Err(("denied:no-token", reason::NO_TOKEN)),
            }
        }
    };
    outcome.map_err(|(msg, why)| {
        let _ = audit::event(AuditKind::Approval, FLAG_DENIED, command_id, digest, why);
        msg
    })
}

pub fn reason_of(err: &str) -> u64 {
    match err {
        "denied:digest-mismatch" => reason::DIGEST_MISMATCH,
        "denied:token-used" => reason::TOKEN_USED,
        "denied:timeout" => reason::TIMEOUT,
        "denied:human" => reason::HUMAN_DENY,
        "denied:killed" => reason::KILLED,
        _ => reason::NO_TOKEN,
    }
}

/// Drop the open request. Safe in IRQ context.
pub fn cancel() {
    let mut g = GATE.lock();
    if matches!(g.status, Status::Pending | Status::Approved) {
        g.status = Status::Revoked;
        g.unlogged = true;
    }
}

/// Drop an open agent request. Safe in IRQ context.
pub fn revoke_agent() {
    let mut g = GATE.lock();
    if g.token.purpose == Purpose::Agent && matches!(g.status, Status::Pending | Status::Approved) {
        g.status = Status::Revoked;
        g.unlogged = true;
    }
}
