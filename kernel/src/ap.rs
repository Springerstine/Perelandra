// SPDX-License-Identifier: MIT OR Apache-2.0

//! P9-1 application-processor bring-up.
//!
//! Limine parks each AP. The BSP still release-stores `goto_address` in
//! `mp`. After that jump the AP follows this order before it may print or
//! take an interrupt:
//! 1. Switch onto this CPU's guarded kernel stack.
//! 2. Load the kernel CR3 (`cpu::PerCpu::cr3`).
//! 3. Load this CPU's GDT, TSS (IST stacks), and IDT.
//! 4. Set CR4.OSXSAVE and XCR0 bits 0–2.
//! 5. Run the shared FPU/XSAVE init and program syscall MSRs.
//! 6. Arm the LAPIC timer.
//! 7. Report on COM1 under the all-output lock (`uart` DA-PER9-2).
//!
//! DA-PER9-1 is step 2 through step 5: the AP loads the kernel CR3 and its
//! own tables before COM1 or interrupts.
//!
//! DA-PER9-2 is step 6: the COM1 lock covers every output byte of the
//! record.

use crate::cpu::{self, PerCpu};
use crate::limine_req::MpCpu;
use crate::uart;

/// Prepare `cpu` and return its live record. The caller reports on COM1.
pub fn bring_up(cpu: &MpCpu) -> Result<PerCpu, &'static str> {
    let index = cpu.index as usize;
    if cpu.bsp {
        return Err("ap bring-up on bsp");
    }
    let slot = cpu::get(index).ok_or("ap slot")?;
    if slot.lapic_id != cpu.lapic_id {
        return Err("ap lapic id");
    }
    if slot.kernel_stack_top == 0 || slot.cr3 == 0 {
        return Err("ap stack or cr3");
    }
    check_stack(slot.kernel_stack_top)?;
    cpu::load_cr3(index)?;
    cpu::load_tables(index)?;
    cpu::enable_xcr0(index)?;
    crate::xsave::init_cpu()?;
    crate::syscall::install_cpu(index, slot.kernel_stack_top)?;
    cpu::arm_lapic_timer(index)?;
    cpu::mark_ready(index);
    cpu::get(index).ok_or("ap slot")
}

/// True only after [`bring_up`] has loaded CR3, tables, XCR0, and the timer.
pub fn ready(index: usize) -> bool {
    cpu::ready(index)
}

fn check_stack(top: u64) -> Result<(), &'static str> {
    let rsp: u64;
    unsafe {
        core::arch::asm!(
            "mov {rsp}, rsp",
            rsp = out(reg) rsp,
            options(nomem, nostack, preserves_flags),
        );
    }
    let bottom = top.wrapping_sub(cpu::KERNEL_STACK_BYTES);
    if rsp <= bottom || rsp > top {
        return Err("ap rsp is not on the kernel stack");
    }
    Ok(())
}

/// Report this CPU on COM1. `uart` holds the lock across the whole record.
pub fn report(cpu: &PerCpu) {
    uart::com1_cpu_report(cpu.index, cpu.lapic_id, cpu.bsp);
}
