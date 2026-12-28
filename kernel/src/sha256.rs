// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA-256 for the audit hash chain and approval digest D.
//!
//! Plan papers already pick SHA-256 (`security.md` §5 and §7, `data.md` §5).
//! This is not a KEM, signature, or AEAD. W3-C fills the body.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

/// SHA-256 digest length in bytes.
pub const DIGEST_LEN: usize = 32;

/// Hash `data` into `out`. Fail closed until W3-C lands.
pub fn sha256(_data: &[u8], _out: &mut [u8; DIGEST_LEN]) -> Result<(), &'static str> {
    Err("sha256 not implemented")
}

/// `h_n = SHA-256(h_{n-1} || entry_n)` (`security.md` §7).
pub fn chain(
    _prev: &[u8; DIGEST_LEN],
    _entry: &[u8],
    _out: &mut [u8; DIGEST_LEN],
) -> Result<(), &'static str> {
    Err("sha256 chain not implemented")
}
