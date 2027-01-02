// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability receipt linked to an audit record hash.

#![allow(dead_code)]

use crate::sha512::{self, DIGEST_LEN, Digest};

/// Receipt for a completed action. Ring 3 may read it. It is not a cap.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapReceipt {
    pub slot: u32,
    pub rights: u32,
    pub generation: u32,
    pub reserved: u32,
    pub audit_hash: Digest,
}

const _: () = assert!(core::mem::size_of::<CapReceipt>() == 80);

impl CapReceipt {
    pub const fn empty() -> Self {
        Self { slot: 0, rights: 0, generation: 0, reserved: 0, audit_hash: [0; DIGEST_LEN] }
    }

    /// True when the audit log holds the record this receipt names, for
    /// the same cap and digest.
    pub fn verify(&self, digest: &Digest) -> bool {
        crate::audit::find(&self.audit_hash).is_some_and(|r| {
            r.cap_slot == self.slot
                && r.cap_rights == self.rights
                && r.cap_generation == self.generation
                && r.flags & crate::audit::FLAG_DENIED == 0
                && sha512::digest_eq(&r.digest, digest)
        })
    }
}

pub fn issue(slot: u32, rights: u32, generation: u32, audit_hash: Digest) -> Result<CapReceipt, &'static str> {
    if generation == 0 {
        return Err("receipt generation rejected");
    }
    if rights == 0 {
        return Err("receipt rights rejected");
    }
    if sha512::is_zero(&audit_hash) {
        return Err("receipt audit hash missing");
    }
    Ok(CapReceipt { slot, rights, generation, reserved: 0, audit_hash })
}
