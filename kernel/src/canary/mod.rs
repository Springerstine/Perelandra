// SPDX-License-Identifier: MIT OR Apache-2.0

//! Injection tripwire. A canary string in a file blocks agent output that
//! contains that string.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

/// Maximum canary length in bytes. Longer installs fail closed.
pub const CANARY_MAX: usize = 64;

/// Maximum installed canaries for month 1.
pub const CANARY_SLOTS: usize = 8;

/// Install one canary. Fail closed until W3-C lands.
pub fn install(_canary: &[u8]) -> Result<(), &'static str> {
    Err("canary not implemented")
}

/// True when `output` contains any installed canary.
pub fn output_blocked(_output: &[u8]) -> bool {
    false
}

/// Check output and fail closed on a hit. Until W3-C lands, deny.
pub fn check_output(_output: &[u8]) -> Result<(), &'static str> {
    Err("canary check not implemented")
}
