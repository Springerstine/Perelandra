// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kernel input router.
//!
//! Approval tokens are issued only from real keyboard input. Shell text,
//! agent output, and serial input never mint a token (`security.md` §5,
//! T-04, C-3).
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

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

/// Install the router. Fail closed until W3-C lands.
pub fn init() -> Result<(), &'static str> {
    Err("input router not implemented")
}

/// Handle one key. Non-keyboard sources never approve.
pub fn on_key(_event: KeyEvent) -> RouterAction {
    RouterAction::None
}

/// True only for [`KeySource::Keyboard`].
pub const fn may_mint(source: KeySource) -> bool {
    matches!(source, KeySource::Keyboard)
}
