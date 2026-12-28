// SPDX-License-Identifier: MIT OR Apache-2.0

//! Write guard. Deny by default. Writes only to the approved boot-medium
//! target inside `PDATA`. Denied writes go to the audit hook.
//!
//! Zero UUID, two matches, or a non-USB disk = read-only.
//!
//! `kernel_main` does not call this module. Limine `gpt_part_uuid` wiring
//! is an integrator request; this stub takes the identity as arguments.

#![allow(dead_code)]

/// GPT partition UUID length.
pub const UUID_LEN: usize = 16;

/// Boot-medium identity used by the guard.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootTarget {
    pub gpt_part_uuid: [u8; UUID_LEN],
    pub usb: u32,
    pub matches: u32,
}

/// Install the guard in the deny-all state.
pub fn init() -> Result<(), &'static str> {
    Err("write guard not implemented")
}

/// Arm writes to one approved boot target. Deny remains the default.
pub fn arm(_target: BootTarget) -> Result<(), &'static str> {
    Err("write guard arm not implemented")
}

/// True only for an approved boot-medium `PDATA` write.
pub fn allow_write(_target: BootTarget, _lba: u64, _len: u64) -> bool {
    false
}

/// Record a denied write through the audit hook.
pub fn deny_write(command_id: u64) -> Result<(), &'static str> {
    crate::audit::append_denied_write(command_id).map(|_| ())
}
