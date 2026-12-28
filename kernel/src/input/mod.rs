// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kernel input router.
//!
//! Approval tokens are issued only from real keyboard input. Shell text,
//! agent output, and serial input never mint a token (`security.md` §5,
//! T-04, C-3).
//!
//! Key codes are USB HID boot-protocol usage IDs. The integrator feeds
//! keyboard reports here before any app or AI sees them.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::sha256::DIGEST_LEN;

/// HID usage: Enter. Approve key on the kernel path.
pub const KEY_ENTER: u32 = 0x28;
/// HID usage: Escape.
pub const KEY_ESC: u32 = 0x29;
/// HID usage: Left Control.
pub const KEY_LEFT_CTRL: u32 = 0xe0;
/// HID usage: Right Control.
pub const KEY_RIGHT_CTRL: u32 = 0xe4;

/// Where a key event claims to come from.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    Keyboard = 1,
    Shell = 2,
    Agent = 3,
    Serial = 4,
}

/// One key event delivered to the router.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyEvent {
    pub source: KeySource,
    pub code: u32,
    pub pressed: u32,
}

/// Approve / deny / kill as seen by the router.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterAction {
    None = 0,
    Approve = 1,
    Deny = 2,
    Kill = 3,
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static mut LEFT_CTRL: bool = false;
static mut RIGHT_CTRL: bool = false;
static mut ESC: bool = false;
static mut CHORD_ARMED: bool = true;
static mut PENDING: bool = false;
static mut PENDING_DIGEST: [u8; DIGEST_LEN] = [0; DIGEST_LEN];
static mut PENDING_COMMAND: u64 = 0;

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

/// Install the router. Fail closed until this returns.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        LEFT_CTRL = false;
        RIGHT_CTRL = false;
        ESC = false;
        CHORD_ARMED = true;
        PENDING = false;
        PENDING_DIGEST = [0; DIGEST_LEN];
        PENDING_COMMAND = 0;
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// Arm the next keyboard approve/deny against a frozen action digest.
pub fn arm_pending(digest: [u8; DIGEST_LEN], command_id: u64) -> Result<(), &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("input router is not installed");
    }
    if crate::killswitch::is_tripped() {
        return Err("kill switch tripped");
    }
    let _guard = lock();
    unsafe {
        PENDING = true;
        PENDING_DIGEST = digest;
        PENDING_COMMAND = command_id;
    }
    Ok(())
}

/// Drop a pending approval prompt.
pub fn clear_pending() {
    let _guard = lock();
    unsafe {
        PENDING = false;
        PENDING_DIGEST = [0; DIGEST_LEN];
        PENDING_COMMAND = 0;
    }
}

fn chord_down() -> bool {
    unsafe { LEFT_CTRL && RIGHT_CTRL && ESC }
}

/// Handle one key. Non-keyboard sources never approve.
pub fn on_key(event: KeyEvent) -> RouterAction {
    if !INSTALLED.load(Ordering::Acquire) {
        return RouterAction::None;
    }
    if !may_mint(event.source) {
        return RouterAction::None;
    }
    let pressed = event.pressed != 0;
    let _guard = lock();
    unsafe {
        match event.code {
            KEY_LEFT_CTRL => LEFT_CTRL = pressed,
            KEY_RIGHT_CTRL => RIGHT_CTRL = pressed,
            KEY_ESC => ESC = pressed,
            _ => {}
        }
        if !LEFT_CTRL || !RIGHT_CTRL || !ESC {
            CHORD_ARMED = true;
        }
        if CHORD_ARMED && chord_down() && pressed {
            CHORD_ARMED = false;
            PENDING = false;
            drop(_guard);
            let _ = crate::killswitch::trip();
            return RouterAction::Kill;
        }
        if !pressed {
            return RouterAction::None;
        }
        if event.code == KEY_ENTER && PENDING {
            let digest = PENDING_DIGEST;
            let command_id = PENDING_COMMAND;
            PENDING = false;
            drop(_guard);
            crate::approval::arm_keyboard_mint();
            return match crate::approval::mint(digest, command_id, 0) {
                Ok(_) => {
                    let mut record = crate::audit::AuditRecord::empty();
                    record.kind = crate::audit::AuditKind::Approval as u32;
                    record.command_id = command_id;
                    record.digest = digest;
                    let _ = crate::audit::append(&record);
                    RouterAction::Approve
                }
                Err(_) => RouterAction::None,
            };
        }
        if event.code == KEY_ESC && PENDING && !(LEFT_CTRL && RIGHT_CTRL) {
            let digest = PENDING_DIGEST;
            let command_id = PENDING_COMMAND;
            PENDING = false;
            drop(_guard);
            let mut record = crate::audit::AuditRecord::empty();
            record.kind = crate::audit::AuditKind::Approval as u32;
            record.flags = crate::audit::FLAG_DENIED;
            record.command_id = command_id;
            record.digest = digest;
            let _ = crate::audit::append(&record);
            return RouterAction::Deny;
        }
    }
    RouterAction::None
}

/// True only for [`KeySource::Keyboard`].
pub const fn may_mint(source: KeySource) -> bool {
    matches!(source, KeySource::Keyboard)
}
