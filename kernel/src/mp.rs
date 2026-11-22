// SPDX-License-Identifier: MIT OR Apache-2.0

//! Limine multiprocessor handoff.
//!
//! The bootloader parks every application processor. The BSP release-stores
//! an entry point into `goto_address`. Each CPU prints one COM1 line and the
//! application processors halt. There is no scheduler and no PCI scan.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::limine_req::{self, MpCpu};
use crate::uart::{self, com1_dec, com1_log};

static ARRIVED: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(
    r#"
.section .text
.global ap_entry
ap_entry:
    and rsp, -16
    call ap_main
    ud2
"#
);

unsafe extern "C" {
    fn ap_entry(info: *mut u8);
}

/// Limine jumps here with the `limine_mp_info` pointer in `rdi`.
#[unsafe(no_mangle)]
extern "C" fn ap_main(info: *mut u8) -> ! {
    let lapic = unsafe { core::ptr::read_volatile(info.add(4) as *const u32) };
    let index = unsafe { core::ptr::read_volatile(info.add(24) as *const u64) };
    uart::com1_cpu_report(index, lapic, false);
    ARRIVED.fetch_add(1, Ordering::Release);
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

pub fn start() -> Result<(), &'static str> {
    let mut cpus = [EMPTY; 8];
    let count = limine_req::copy_mp(&mut cpus)?;
    if count != 2 {
        return Err("mp cpu count");
    }
    let mut bsp = 0u32;
    for cpu in &cpus[..count] {
        if cpu.bsp {
            bsp += 1;
        }
    }
    if bsp != 1 {
        return Err("mp bsp");
    }

    com1_log("perelandra: mp cpus ");
    com1_dec(count as u64);
    com1_log("\n");

    for cpu in &cpus[..count] {
        if cpu.bsp {
            uart::com1_cpu_report(cpu.index, cpu.lapic_id, true);
            continue;
        }
        // `extra_argument` is the index. Publish it before `goto_address`.
        unsafe {
            core::ptr::write_volatile(cpu.goto_address.add(1), cpu.index);
            AtomicU64::from_ptr(cpu.goto_address)
                .store(ap_entry as *const () as u64, Ordering::Release);
        }
    }

    let aps = count as u32 - 1;
    let mut spins = 0u32;
    while ARRIVED.load(Ordering::Acquire) < aps {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins == 0 {
            return Err("mp cpu did not start");
        }
    }
    Ok(())
}

const EMPTY: MpCpu = MpCpu {
    index: 0,
    lapic_id: 0,
    bsp: false,
    goto_address: core::ptr::null_mut(),
};
