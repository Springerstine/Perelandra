// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tool-broker syscall ABI.
//!
//! Every tool call goes through the broker: cap check, then policy, then
//! for a risky action the approval gate, then the action, then an audit
//! record with a cap receipt.
//!
//! Frozen syscall (integrator wires `kernel/src/syscall/mod.rs`):
//! - `rax` = [`SYS_BROKER`] (10)
//! - `rdi` = cap slot index
//! - `rsi` = cap generation
//! - `rdx` = user pointer to [`BrokerCall`]
//! - `r10` = byte length of that record
//! Handle packing matches `SYS_CAP_INVOKE`. The broker endpoint cap needs
//! send-request rights. There is no ambient path.
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::cap::CapHandle;
use crate::receipt::CapReceipt;
use crate::sha256::DIGEST_LEN;

/// Next unused syscall number after `SYS_CLOCK_GETTIME` (9).
pub const SYS_BROKER: u64 = 10;

/// Maximum tool-name bytes.
pub const TOOL_NAME_MAX: usize = 32;

/// Maximum argument bytes copied in from ring 3.
pub const ARG_MAX: usize = 16384;

/// One frozen tool call. Handles, never paths.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BrokerCall {
    pub tool: [u8; TOOL_NAME_MAX],
    pub tool_len: u32,
    pub object_index: u32,
    pub object_generation: u32,
    pub object_version: u32,
    pub command_id: u64,
    pub arg_len: u32,
    pub reserved: u32,
}

/// Result written back to the caller, including the cap receipt.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BrokerResult {
    pub status: u64,
    pub digest: [u8; DIGEST_LEN],
    pub receipt: CapReceipt,
}

/// Submit one tool call. Fail closed until W3-C lands.
pub fn submit(_broker: CapHandle, _call: &BrokerCall, _args: &[u8]) -> BrokerResult {
    BrokerResult {
        status: crate::syscall::ERR_NOSYS,
        digest: [0; DIGEST_LEN],
        receipt: CapReceipt::empty(),
    }
}

/// Dry-run preview of a frozen risky action. Fail closed until W3-C lands.
pub fn preview(_call: &BrokerCall, _args: &[u8]) -> Result<(), &'static str> {
    Err("broker preview not implemented")
}
