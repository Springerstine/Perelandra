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

/// Left Ctrl + Right Ctrl + Esc (Security ruling K-1).
pub const CHORD_LEFT_CTRL: u8 = 1;
pub const CHORD_RIGHT_CTRL: u8 = 1;
pub const CHORD_ESC: u8 = 1;

/// Install the kill switch in the armed, not-tripped state.
pub fn init() -> Result<(), &'static str> {
    Err("killswitch not implemented")
}

/// Trip the switch. Stops agent work. Fail closed until W3-C lands.
pub fn trip() -> Result<(), &'static str> {
    Err("killswitch not implemented")
}

/// True after [`trip`].
pub fn is_tripped() -> bool {
    false
}

/// Agent work is allowed only while the switch is not tripped.
pub fn agent_work_allowed() -> bool {
    !is_tripped()
}
