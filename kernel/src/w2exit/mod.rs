// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wave 2 exit tests. W3-A fills the bodies.
//!
//! Required cases:
//! - TLB shootdown across 2 CPUs
//! - R-3: two CPUs, one token, one commit
//! - R-L7: NMI `swapgs` in user and kernel code
//!
//! `kernel_main` does not call this module. Wiring is an integrator request.

#![allow(dead_code)]

/// Run the three W2 exit tests. Fail closed until W3-A lands.
pub fn run() -> Result<(), &'static str> {
    Err("w2exit not implemented")
}

/// TLB shootdown across two CPUs. Fail closed until W3-A lands.
pub fn tlb_shootdown_two_cpus() -> Result<(), &'static str> {
    Err("w2exit tlb shootdown not implemented")
}

/// R-3: two CPUs present one token; exactly one commit.
pub fn r3_one_token_one_commit() -> Result<(), &'static str> {
    Err("w2exit r-3 not implemented")
}

/// R-L7: NMI `swapgs` on user and kernel paths.
pub fn rl7_nmi_swapgs() -> Result<(), &'static str> {
    Err("w2exit r-l7 not implemented")
}
