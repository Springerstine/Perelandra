// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned file store for dry-run and undo.
//!
//! PLFS keeps prior versions. Undo appends a `revert` record. `committed`
//! is written only after flush. Human-only undo; never an AI tool.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

/// Maximum path bytes (`data.md` §2).
pub const PATH_MAX: usize = 255;

/// Dry-run preview of a write. Does not change disk.
pub fn preview(_path: &[u8], _bytes: &[u8]) -> Result<(), &'static str> {
    Err("store preview not implemented")
}

/// Append a new version. Fail closed until W3-B lands.
pub fn put(_path: &[u8], _bytes: &[u8]) -> Result<u64, &'static str> {
    Err("store put not implemented")
}

/// Append a revert record. Human path only.
pub fn revert(_path: &[u8], _version: u64) -> Result<(), &'static str> {
    Err("store revert not implemented")
}

/// Mark committed only after a successful flush.
pub fn commit_after_flush(_command_id: u64) -> Result<(), &'static str> {
    Err("store commit not implemented")
}
