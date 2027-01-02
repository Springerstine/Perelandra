// SPDX-License-Identifier: MIT OR Apache-2.0

//! Limine multiprocessor handoff.
//!
//! The bootloader parks every application processor. The BSP builds per-CPU
//! tables, then release-stores an entry point into `goto_address`. Each AP
//! switches onto its kernel stack, loads CR3, GDT, TSS, IDT, XCR0, and the
//! LAPIC timer, then prints one COM1 line and enters the idle loop in `sched`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::ap;
use crate::cpu::{self, MAX_CPUS};
use crate::limine_req::{self, MpCpu};
use crate::uart::{self, com1_dec, com1_log};

static ARRIVED: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(
    r#"
.section .text
.global ap_entry
ap_entry:
    mov rsi, rdi
    mov rax, [rdi + 24]
    cmp rax, {max_cpus}
    jae 2f
    lea rcx, [rip + AP_STACK_TOP]
    mov rsp, [rcx + rax * 8]
    test rsp, rsp
    jz 2f
    and rsp, -16
    mov rdi, rsi
    call ap_main
    ud2
2:
    hlt
    jmp 2b
"#,
    max_cpus = const MAX_CPUS,
);

unsafe extern "C" {
    fn ap_entry(info: *mut u8);
    static AP_STACK_TOP: [AtomicU64; MAX_CPUS];
}

/// Limine jumps here with the `limine_mp_info` pointer in `rdi`.
/// `ap_entry` has already switched onto this CPU's kernel stack.
#[unsafe(no_mangle)]
extern "C" fn ap_main(info: *mut u8) -> ! {
    let lapic = unsafe { core::ptr::read_volatile(info.add(4) as *const u32) };
    let index = unsafe { core::ptr::read_volatile(info.add(24) as *const u64) };
    let cpu = MpCpu {
        index,
        lapic_id: lapic,
        bsp: false,
        goto_address: core::ptr::null_mut(),
    };
    match ap::bring_up(&cpu) {
        Ok(slot) => {
            ap::report(&slot);
            ARRIVED.fetch_add(1, Ordering::Release);
            crate::sched::ap_idle(index as usize);
        }
        Err(_) => {
            FAILED.fetch_add(1, Ordering::Release);
        }
    }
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

    cpu::prepare(&cpus[..count])?;

    com1_log("perelandra: mp cpus ");
    com1_dec(count as u64);
    com1_log("\n");

    for cpu in &cpus[..count] {
        if cpu.bsp {
            cpu::bring_up_bsp(cpu.index as usize)?;
            uart::com1_cpu_report(cpu.index, cpu.lapic_id, true);
            continue;
        }
        let index = cpu.index as usize;
        if index >= MAX_CPUS {
            return Err("cpu index");
        }
        let top = unsafe { AP_STACK_TOP[index].load(Ordering::Acquire) };
        if top == 0 {
            return Err("ap stack");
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
    while ARRIVED.load(Ordering::Acquire) + FAILED.load(Ordering::Acquire) < aps {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins == 0 {
            return Err("mp cpu did not start");
        }
    }
    if FAILED.load(Ordering::Acquire) != 0 {
        return Err("ap bring-up");
    }
    for cpu in &cpus[..count] {
        if !cpu.bsp && !ap::ready(cpu.index as usize) {
            return Err("ap not ready");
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
