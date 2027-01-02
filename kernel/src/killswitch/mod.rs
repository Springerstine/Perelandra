// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kill switch.
//!
//! [`trip`] runs in IRQ context. It latches the switch, bumps the cap
//! epoch, revokes agent approvals, and asks the scheduler to stop every
//! agent thread. [`service`] then frees the agent, writes the audit
//! record, and draws the banner. Restart needs a human approval.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::approval::{Grant, Purpose};
use crate::audit::{self, AuditKind};
use crate::sha512::{DIGEST_LEN, Digest, Sha512};

#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Source {
    Keyboard = 1,
    Serial = 2,
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
static TRIPPED: AtomicBool = AtomicBool::new(false);
static SERVICED: AtomicBool = AtomicBool::new(false);
static SOURCE: AtomicU64 = AtomicU64::new(0);
static TRIPS: AtomicU64 = AtomicU64::new(0);

pub fn init() -> Result<(), &'static str> {
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return Err("kill switch already installed");
    }
    Ok(())
}

/// Stop agent work now. Safe in IRQ context.
pub fn trip(source: Source) {
    if TRIPPED.swap(true, Ordering::AcqRel) {
        return;
    }
    SOURCE.store(source as u64, Ordering::Release);
    TRIPS.fetch_add(1, Ordering::AcqRel);
    SERVICED.store(false, Ordering::Release);
    let _ = crate::cap::bump_installed_epoch();
    crate::approval::revoke_agent();
    crate::agent::request_stop();
}

pub fn is_tripped() -> bool {
    TRIPPED.load(Ordering::Acquire)
}

/// False before init and after a trip.
pub fn agent_work_allowed() -> bool {
    INSTALLED.load(Ordering::Acquire) && !is_tripped()
}

/// Finish a trip. Call from the supervisor, outside any agent thread.
pub fn service() -> Result<(), &'static str> {
    if !is_tripped() || SERVICED.load(Ordering::Acquire) {
        return Ok(());
    }
    let halted = crate::agent::halt();
    crate::broker::reset();
    crate::approval::settle();
    let zero = [0; DIGEST_LEN];
    let logged = audit::event(AuditKind::KillSwitch, 0, 0, &zero, SOURCE.load(Ordering::Acquire))
        .and(audit::event(AuditKind::CapRevoke, 0, 0, &zero, crate::cap::installed_epoch()));
    let shown = crate::band::draw_killed();
    crate::uart::com1_log("perelandra: killswitch tripped\n");
    halted?;
    logged?;
    shown?;
    SERVICED.store(true, Ordering::Release);
    Ok(())
}

/// Digest that a restart approval binds.
pub fn restart_digest() -> Digest {
    let mut h = Sha512::new();
    h.field(b"perelandra.restart.v1");
    h.u64(audit::boot_id());
    h.u64(crate::cap::installed_epoch());
    h.u64(TRIPS.load(Ordering::Acquire));
    h.finish()
}

/// Clear the switch after a human approval. Revoked caps stay revoked.
pub fn rearm(grant: Grant) -> Result<(), &'static str> {
    if !is_tripped() || !SERVICED.load(Ordering::Acquire) {
        return Err("kill switch not ready to rearm");
    }
    let d = restart_digest();
    grant.check(Purpose::Restart, &d)?;
    audit::event(AuditKind::KillSwitch, 0, grant.command_id(), &d, 0)?;
    crate::band::draw()?;
    TRIPPED.store(false, Ordering::Release);
    Ok(())
}
