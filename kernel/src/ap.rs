// SPDX-License-Identifier: MIT OR Apache-2.0

//! P9-1 application-processor bring-up contract.
//!
//! Limine parks each AP. The BSP still release-stores `goto_address` in
//! `mp`. This module freezes the order an AP must follow after that jump.
//! Wave 0 does not start that path. `mp::start` is unchanged.
//!
//! Required order, before the AP may print or take an interrupt:
//! 1. Switch onto this CPU's guarded kernel stack.
//! 2. Load the kernel CR3 (`cpu::PerCpu::cr3`).
//! 3. Load this CPU's GDT, TSS (IST stacks), and IDT.
//! 4. Set CR4.OSXSAVE and XCR0 bits 0–2.
//! 5. Arm the LAPIC timer.
//! 6. Report on COM1 under the all-output lock (`uart` DA-PER9-2).
//!
//! DA-PER9-1 is step 2 through step 5: the AP currently prints on the
//! bootloader CR3 and tables. Closing that finding is P9-1 work, not this
//! commit.
//!
//! DA-PER9-2 is step 6: the COM1 lock must cover every output byte of the
//! record, not only `com1_cpu_report`. Closing that finding is P9-1 work.

#![allow(dead_code)]

use crate::cpu::{self, PerCpu};
use crate::limine_req::MpCpu;

/// Prepare `cpu` and leave it halted. Wave 0 does not release any AP.
pub fn bring_up(_cpu: &MpCpu) -> Result<PerCpu, &'static str> {
    Err("p9-1 ap bring-up is not installed")
}

/// True only after [`bring_up`] has loaded CR3, tables, XCR0, and the timer.
pub fn ready(_index: usize) -> bool {
    let _ = cpu::MAX_CPUS;
    false
}
