// SPDX-License-Identifier: MIT OR Apache-2.0

//! Approval gate. Deny by default. One approval per risky action.
//!
//! Token `{D, nonce, expiry, command ID}` lives in kernel memory only
//! (`security.md` §5). D = SHA-256(canonical action record).
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sha256::{self, DIGEST_LEN};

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

/// Month-1 token slots. A full table fails closed.
pub const TOKEN_SLOTS: usize = 8;

/// Conservative TSC ticks treated as one second until a clock is wired.
const TSC_PER_SEC: u64 = 2_000_000_000;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static KEYBOARD_GATE: AtomicBool = AtomicBool::new(false);
static NONCE: AtomicU64 = AtomicU64::new(1);
static mut TOKENS: [ApprovalToken; TOKEN_SLOTS] = [ApprovalToken::empty(); TOKEN_SLOTS];
static mut LIVE: [bool; TOKEN_SLOTS] = [false; TOKEN_SLOTS];

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn now_ticks() -> u64 {
    rdtsc()
}

fn default_expiry() -> u64 {
    now_ticks().wrapping_add(APPROVAL_TIMEOUT_SECS.wrapping_mul(TSC_PER_SEC))
}

fn expired(token: &ApprovalToken) -> bool {
    token.expiry != 0 && now_ticks() > token.expiry
}

/// Open a one-shot mint window. Only the keyboard router may call this.
pub fn arm_keyboard_mint() {
    KEYBOARD_GATE.store(true, Ordering::Release);
}

fn take_keyboard_gate() -> bool {
    KEYBOARD_GATE.swap(false, Ordering::AcqRel)
}

/// Gate starts closed.
pub fn init() -> Result<(), &'static str> {
    let _guard = lock();
    unsafe {
        TOKENS = [ApprovalToken::empty(); TOKEN_SLOTS];
        LIVE = [false; TOKEN_SLOTS];
    }
    KEYBOARD_GATE.store(false, Ordering::Release);
    NONCE.store(1, Ordering::Release);
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// Mint a token. Only the kernel input router may call this.
pub fn mint(
    digest: [u8; DIGEST_LEN],
    command_id: u64,
    expiry: u64,
) -> Result<ApprovalToken, &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("approval gate is not installed");
    }
    if !take_keyboard_gate() {
        return Err("approval mint requires keyboard input");
    }
    if crate::killswitch::is_tripped() {
        return Err("kill switch tripped");
    }
    let mut zero = true;
    let mut i = 0;
    while i < DIGEST_LEN {
        if digest[i] != 0 {
            zero = false;
            break;
        }
        i += 1;
    }
    if zero {
        return Err("approval digest missing");
    }
    let expiry = if expiry == 0 { default_expiry() } else { expiry };
    let nonce = NONCE.fetch_add(1, Ordering::AcqRel);
    let token = ApprovalToken {
        digest,
        nonce,
        expiry,
        command_id,
        used: 0,
        reserved: 0,
    };
    let _guard = lock();
    unsafe {
        let mut slot = TOKEN_SLOTS;
        let mut i = 0;
        while i < TOKEN_SLOTS {
            let token = TOKENS[i];
            if !LIVE[i] || token.used != 0 || expired(&token) {
                slot = i;
                break;
            }
            i += 1;
        }
        if slot == TOKEN_SLOTS {
            return Err("approval table full");
        }
        TOKENS[slot] = token;
        LIVE[slot] = true;
    }
    Ok(token)
}

fn find_match(digest: &[u8; DIGEST_LEN], command_id: u64) -> Option<usize> {
    unsafe {
        let mut i = 0;
        while i < TOKEN_SLOTS {
            let token = TOKENS[i];
            if LIVE[i]
                && token.used == 0
                && token.command_id == command_id
                && sha256::digest_eq(&token.digest, digest)
            {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

/// Consume a matching unused token. Any mismatch denies.
pub fn consume(digest: [u8; DIGEST_LEN], command_id: u64) -> Result<(), &'static str> {
    if !INSTALLED.load(Ordering::Acquire) {
        return Err("approval gate is not installed");
    }
    if crate::killswitch::is_tripped() {
        return Err("kill switch tripped");
    }
    let _guard = lock();
    let Some(slot) = find_match(&digest, command_id) else {
        return Err("approval token missing");
    };
    unsafe {
        let token = TOKENS[slot];
        if expired(&token) {
            TOKENS[slot].used = 1;
            LIVE[slot] = false;
            return Err("approval token expired");
        }
        TOKENS[slot].used = 1;
        LIVE[slot] = false;
    }
    Ok(())
}

/// Deny by default. True only for a live unused matching token.
pub fn is_approved(digest: [u8; DIGEST_LEN], command_id: u64) -> bool {
    if !INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    if crate::killswitch::is_tripped() {
        return false;
    }
    let _guard = lock();
    let Some(slot) = find_match(&digest, command_id) else {
        return false;
    };
    let token = unsafe { TOKENS[slot] };
    !expired(&token)
}

/// Drop every live token. Used by the kill switch.
pub fn revoke_all() {
    let _guard = lock();
    unsafe {
        TOKENS = [ApprovalToken::empty(); TOKEN_SLOTS];
        LIVE = [false; TOKEN_SLOTS];
    }
    KEYBOARD_GATE.store(false, Ordering::Release);
}
