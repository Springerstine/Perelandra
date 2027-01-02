// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 agent process with no ambient authority.
//!
//! The agent holds only the caps it was granted. It has no write, delete,
//! exec, net, approve, or audit-write cap. Tool calls go through the
//! broker endpoint (`security.md` §4).
//!
//! `kernel_main` does not call this module.

#![allow(dead_code)]

use crate::cap::CapHandle;

/// Month-1 agent cap set names. Granting any other cap fails closed.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentCap {
    ModelRead = 1,
    ScopeDirRead = 2,
    BrokerSend = 3,
    OwnMemory = 4,
    GraphReadPropose = 5,
}

/// Spawn the agent process. Fail closed until W3-C lands.
pub fn spawn() -> Result<CapHandle, &'static str> {
    Err("agent spawn not implemented")
}

/// True when the live agent holds no ambient authority.
pub fn ambient_authority() -> bool {
    false
}

/// Stop every agent thread. Called by the kill switch.
pub fn halt() -> Result<(), &'static str> {
    Err("agent halt not implemented")
}
