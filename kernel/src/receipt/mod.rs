// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability receipt linked to an audit record hash.
//!
//! Fields: cap slot, rights, generation, audit record hash.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::sha256::DIGEST_LEN;

/// Receipt issued after a broker action. Ring 3 may read it; it is not a cap.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapReceipt {
    pub slot: u32,
    pub rights: u32,
    pub generation: u32,
    pub reserved: u32,
    pub audit_hash: [u8; DIGEST_LEN],
}

const _: () = assert!(core::mem::size_of::<CapReceipt>() == 48);

impl CapReceipt {
    pub const fn empty() -> Self {
        Self {
            slot: 0,
            rights: 0,
            generation: 0,
            reserved: 0,
            audit_hash: [0; DIGEST_LEN],
        }
    }
}

/// Build a receipt for a completed action. Fail closed until W3-C lands.
pub fn issue(
    _slot: u32,
    _rights: u32,
    _generation: u32,
    _audit_hash: [u8; DIGEST_LEN],
) -> Result<CapReceipt, &'static str> {
    Err("receipt not implemented")
}
