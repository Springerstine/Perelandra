// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kernel input router.
//!
//! The only source of key events is the PS/2 driver, a private child of
//! this module. No function accepts a key from a caller. The router sees
//! each key before any agent work runs, and no key reaches the agent.
//!
//! Enter approves. Esc denies. Left Ctrl + Right Ctrl + Esc trips the
//! kill switch. `u` asks for undo, which then needs its own approval.

#![allow(dead_code)]

#[path = "ps2.rs"]
mod ps2;

use crate::audit::{self, AuditKind, FLAG_DENIED, reason};
use crate::sha512::DIGEST_LEN;
use crate::sync::SpinLock;

const SC_ESC: u8 = 0x01;
const SC_U: u8 = 0x16;
const SC_ENTER: u8 = 0x1c;
const SC_CTRL: u8 = 0x1d;

const LCTRL: u8 = 1;
const RCTRL: u8 = 2;
const ESC: u8 = 4;
const ENTER: u8 = 8;
const UNDO: u8 = 16;
const CHORD: u8 = LCTRL | RCTRL | ESC;

/// Bytes read per poll, so a flood cannot hold the CPU.
const BURST: usize = 32;
/// Audit records for foreign input per boot.
const FOREIGN_LOG_MAX: u64 = 8;

#[cfg(feature = "qemu")]
const SERIAL_KILL: &[u8] = b"\x18KILL\x18";

struct Router {
    ready: bool,
    tried: bool,
    held: u8,
    extended: bool,
    skip: u8,
    undo: bool,
    /// Key presses seen. Tests use it to know that a key arrived.
    presses: u64,
    serial_at: usize,
    foreign: u64,
    foreign_logged: u64,
}

static ROUTER: SpinLock<Router> = SpinLock::new(Router {
    ready: false, tried: false, held: 0, extended: false, skip: 0, undo: false,
    presses: 0, serial_at: 0, foreign: 0, foreign_logged: 0,
});

pub fn init() -> Result<(), &'static str> {
    let mut r = ROUTER.lock();
    if r.tried {
        return Err("input router already installed");
    }
    r.tried = true;
    ps2::init()?;
    r.ready = true;
    Ok(())
}

pub fn keyboard_ready() -> bool {
    ROUTER.lock().ready
}

pub fn presses() -> u64 {
    ROUTER.lock().presses
}

pub fn any_held() -> bool {
    ROUTER.lock().held != 0
}

pub fn foreign_count() -> u64 {
    ROUTER.lock().foreign
}

enum Action {
    None,
    Approve,
    Deny,
    Kill,
}

impl Router {
    fn decode(&mut self, code: u8) -> Action {
        if self.skip > 0 {
            self.skip -= 1;
            return Action::None;
        }
        match code {
            0xe0 => {
                self.extended = true;
                return Action::None;
            }
            0xe1 => {
                // Pause sends a five-byte tail with a false Ctrl code.
                self.skip = 5;
                return Action::None;
            }
            _ => {}
        }
        let ext = core::mem::replace(&mut self.extended, false);
        let key = match (ext, code & 0x7f) {
            (false, SC_CTRL) => LCTRL,
            (true, SC_CTRL) => RCTRL,
            (false, SC_ESC) => ESC,
            (false, SC_ENTER) => ENTER,
            (false, SC_U) => UNDO,
            _ => 0,
        };
        if code & 0x80 != 0 {
            self.held &= !key;
            return Action::None;
        }
        // Auto-repeat of a held key is not a new press.
        if self.held & key != 0 {
            return Action::None;
        }
        self.held |= key;
        self.presses += 1;
        if self.held & CHORD == CHORD {
            self.undo = false;
            return Action::Kill;
        }
        if self.held & (LCTRL | RCTRL) != 0 {
            return Action::None;
        }
        match key {
            ENTER => Action::Approve,
            ESC => Action::Deny,
            UNDO => {
                self.undo = true;
                Action::None
            }
            _ => Action::None,
        }
    }

    #[cfg(feature = "qemu")]
    fn serial(&mut self) {
        for _ in 0..BURST {
            let Some(b) = crate::uart::com1_rx() else { break };
            if b == SERIAL_KILL[self.serial_at] {
                self.serial_at += 1;
                if self.serial_at == SERIAL_KILL.len() {
                    self.serial_at = 0;
                    self.undo = false;
                    crate::killswitch::trip(crate::killswitch::Source::Serial);
                }
                continue;
            }
            self.foreign += self.serial_at as u64;
            if b == SERIAL_KILL[0] {
                self.serial_at = 1;
            } else {
                self.serial_at = 0;
                self.foreign += 1;
            }
        }
    }

    fn drain(&mut self, decide: bool) {
        if !self.ready {
            return;
        }
        for _ in 0..BURST {
            let Some(code) = ps2::read() else { break };
            match self.decode(code) {
                Action::Kill => crate::killswitch::trip(crate::killswitch::Source::Keyboard),
                Action::Approve if decide => {
                    super::decide(true);
                }
                Action::Deny if decide => {
                    super::decide(false);
                }
                _ => {}
            }
        }
        #[cfg(feature = "qemu")]
        self.serial();
    }
}

/// Read pending input. Safe in IRQ context.
pub fn poll_irq() {
    ROUTER.lock().drain(true);
}

/// Read pending input and write the deferred audit records.
pub fn poll() {
    let log = {
        let mut r = ROUTER.lock();
        r.drain(true);
        if r.foreign > r.foreign_logged {
            let first = r.foreign_logged;
            r.foreign_logged = r.foreign;
            first < FOREIGN_LOG_MAX
        } else {
            false
        }
    };
    if log {
        let _ = audit::event(AuditKind::Input, FLAG_DENIED, 0, &[0; DIGEST_LEN], reason::FOREIGN_INPUT);
    }
    super::settle();
}

/// Consume keys typed before a prompt. The kill chord still works.
pub(super) fn flush_typeahead() {
    let mut r = ROUTER.lock();
    r.drain(false);
    r.undo = false;
}

/// True once after the human pressed `u`.
pub fn take_undo() -> bool {
    core::mem::replace(&mut ROUTER.lock().undo, false)
}
