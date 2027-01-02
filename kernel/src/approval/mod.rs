// SPDX-License-Identifier: MIT OR Apache-2.0

//! Approval gate. Deny by default. One approval per risky action.
//!
//! Token `{D, nonce, expiry, command ID}` lives in kernel memory only
//! (`security.md` §5). D = SHA-256(canonical action record).
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::sha256::DIGEST_LEN;

/// One-time approval token. Never copied to ring 3.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApprovalToken {
    pub digest: [u8; DIGEST_LEN],
    pub nonce: u64,
    pub expiry: u64,
    pub command_id: u64,
    pub used: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<ApprovalToken>() == 64);

impl ApprovalToken {
    pub const fn empty() -> Self {
        Self {
            digest: [0; DIGEST_LEN],
            nonce: 0,
            expiry: 0,
            command_id: 0,
            used: 0,
            reserved: 0,
        }
    }
}

/// Timeout target from `security.md` §5. Deny on expiry.
pub const APPROVAL_TIMEOUT_SECS: u64 = 30;

/// Gate starts closed.
pub fn init() -> Result<(), &'static str> {
    Err("approval not implemented")
}

/// Mint a token. Only the kernel input router may call this.
pub fn mint(
    _digest: [u8; DIGEST_LEN],
    _command_id: u64,
    _expiry: u64,
) -> Result<ApprovalToken, &'static str> {
    Err("approval mint not implemented")
}

/// Consume a matching unused token. Any mismatch denies.
pub fn consume(
    _digest: [u8; DIGEST_LEN],
    _command_id: u64,
) -> Result<(), &'static str> {
    Err("approval consume not implemented")
}

/// Deny by default.
pub fn is_approved(_digest: [u8; DIGEST_LEN], _command_id: u64) -> bool {
    false
}
