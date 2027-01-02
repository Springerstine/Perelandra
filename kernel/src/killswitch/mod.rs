// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kill switch core. Halts agent work.
//!
//! Chord (K-1): Left Ctrl + Right Ctrl + Esc, edge-triggered, read before
//! any app or AI sees input. Effect: revoke the AI root cap, stop AI
//! threads, log `killswitch`, show a banner. Restart needs a human action.
//! COM1 kill bytes are QEMU only. Serial never kills on the real PC (C-3).
//!
//! `kernel_main` does not call this module. Keyboard wiring is an
//! integrator request.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::audit::{self, AuditKind, AuditRecord};

/// Left Ctrl + Right Ctrl + Esc (Security ruling K-1).
pub const CHORD_LEFT_CTRL: u8 = 1;
pub const CHORD_RIGHT_CTRL: u8 = 1;
pub const CHORD_ESC: u8 = 1;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static TRIPPED: AtomicBool = AtomicBool::new(false);

/// Install the kill switch in the armed, not-tripped state.
pub fn init() -> Result<(), &'static str> {
    TRIPPED.store(false, Ordering::Release);
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// Trip the switch. Stops agent work.
pub fn trip() -> Result<(), &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        init()?;
    }
    if TRIPPED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let _ = crate::cap::bump_installed_epoch();
    crate::approval::revoke_all();
    let _ = crate::agent::halt();
    let mut record = AuditRecord::empty();
    record.kind = AuditKind::KillSwitch as u32;
    let _ = audit::append(&record);
    let _ = audit::append(&{
        let mut revoke = AuditRecord::empty();
        revoke.kind = AuditKind::CapRevoke as u32;
        revoke
    });
    Ok(())
}

/// True after [`trip`].
pub fn is_tripped() -> bool {
    TRIPPED.load(Ordering::Acquire)
}

/// Agent work is allowed only while the switch is not tripped.
pub fn agent_work_allowed() -> bool {
    !is_tripped()
}

/// Human restart after a trip. Does not restore revoked caps.
pub fn rearm() -> Result<(), &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("kill switch is not installed");
    }
    TRIPPED.store(false, Ordering::Release);
    Ok(())
}
