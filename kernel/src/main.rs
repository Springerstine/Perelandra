// SPDX-License-Identifier: MIT OR Apache-2.0

//! Boot through Limine, log on COM1, mark COM2, and draw the kernel band.

#![no_std]
#![no_main]

mod agent;
mod ap;
mod approval;
mod audit;
#[cfg(feature = "qemu")]
mod awktest;
mod avx;
mod band;
mod blk;
mod broker;
mod canary;
mod cap;
mod clock;
mod cpu;
mod gdt;
mod heap;
mod idt;
use approval::input;
mod killswitch;
mod limine_req;
mod mp;
mod paging;
mod pci;
mod receipt;
mod sched;
mod sha512;
mod store;
mod supervisor;
mod sync;
mod syscall;
mod uaccess;
mod uaddr;
mod uart;
mod utest;
mod virtio_blk;
#[cfg(feature = "qemu")]
mod w2exit;
mod write_guard;
mod x86;
mod xsave;

use core::panic::PanicInfo;

const KERNEL_STACK_BYTES: u64 = 64 * 1024;

unsafe extern "C" {
    static kernel_guard_kernel: [u8; 0];
    static kernel_stack_kernel: [u8; 0];
    static kernel_stack_top: [u8; 0];
}

/// Guest write for a finished run. QEMU exits with `(0x10 << 1) | 1` = 33.
/// 33 means the run ended. The host grader decides whether it passed.
const EXIT_OK: u32 = 0x10;
/// Guest failure, also written by the panic handler. QEMU exits with
/// `(0x11 << 1) | 1` = 35.
const EXIT_FAIL: u32 = 0x11;

/// Limine enters here on its own stack. Leave that stack before any Rust
/// frame is built, and run the kernel on the guarded 64 KiB stack.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "xor rbp, rbp",
        "lea rsp, [{top}]",
        "call {main}",
        "ud2",
        top = sym kernel_stack_top,
        main = sym kernel_main,
    );
}

extern "C" fn kernel_main() -> ! {
    if !x86::cli_and_if_clear() {
        uart::init();
        uart::com1_log("perelandra: if set at entry\n");
        x86::debug_exit(EXIT_FAIL);
    }
    x86::mask_pic();
    uart::init();
    uart::com1_log("perelandra: hello from COM1\n");
    uart::com1_log("perelandra: COM1 0x3F8 COM2 0x2F8\n");
    uart::com1_log("perelandra: if clear pic masked\n");
    if let Err(err) = log_stack_switch() {
        uart::com1_log("perelandra: stack ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    uart::com2_raw(b"perelandra: COM2 ready\r\n");

    if let Err(err) = gdt::init() {
        uart::com1_log("perelandra: gdt ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    if let Err(err) = idt::init() {
        uart::com1_log("perelandra: idt ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = paging::init() {
        uart::com1_log("perelandra: memory ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    // Install the capability table and the early user GDT slots.
    // Each CPU later reloads a 7-entry GDT and programs syscall MSRs.
    // Ring 3 stays closed until a user address space exists.
    if let Err(err) = syscall::init() {
        uart::com1_log("perelandra: syscall ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    #[cfg(feature = "qemu")]
    if let Err(err) = idt::overflow_df_test() {
        uart::com1_log("perelandra: stack ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = avx::init() {
        uart::com1_log("perelandra: avx2 ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = xsave::init() {
        uart::com1_log("perelandra: xsave ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = mp::start() {
        uart::com1_log("perelandra: mp ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    // Shootdown waits need a deadline before the first thread exists.
    if let Err(err) = clock::init() {
        uart::com1_log("perelandra: clock ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = sched::init() {
        uart::com1_log("perelandra: sched ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    if let Err(err) = idt::install_sched_gates() {
        uart::com1_log("perelandra: idt ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }
    if let Err(err) = uaccess::init() {
        uart::com1_log("perelandra: uaccess ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = pci::apply() {
        uart::com1_log("perelandra: pci ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = limine_req::log_response_revisions() {
        uart::com1_log("perelandra: limine ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = band::draw() {
        uart::com1_log("perelandra: band ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = wave2_boot() {
        uart::com1_log("perelandra: wave2 ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if let Err(err) = wave3_boot() {
        uart::com1_log("perelandra: wave3 ");
        uart::com1_log(err);
        uart::com1_log("\n");
        x86::debug_exit(EXIT_FAIL);
    }

    if limine_req::base_revision_supported() {
        uart::com1_log("perelandra: limine base revision 6\n");
        x86::debug_exit(EXIT_OK);
    }
    uart::com1_log("perelandra: limine base revision not acknowledged\n");
    x86::debug_exit(EXIT_FAIL);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart::init();
    uart::com1_log("perelandra: panic\n");
    x86::debug_exit(EXIT_FAIL);
}

/// Storage and agent services. The QEMU build then runs the boot tests.
fn wave3_boot() -> Result<(), &'static str> {
    supervisor::init()?;
    #[cfg(feature = "qemu")]
    awktest::run()?;
    Ok(())
}

/// Skylake boot path: AVX2/XSAVE across a scheduler restore, then ring-3 utest.
fn wave2_boot() -> Result<(), &'static str> {
    // The other CPUs must answer shootdowns before the first thread.
    sched::start_aps()?;
    avx_thread_switch()?;
    utest::run()?;
    uart::com1_log("perelandra: ring-3 SYS_CAP_INVOKE ok\n");
    uart::com1_log("perelandra: B-5 ring-3 out #GP caught\n");
    uart::com1_log("perelandra: #PF bad-pointer recovery ERR_FAULT\n");
    Ok(())
}

fn irq_save() -> u64 {
    let flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            "cli",
            flags = out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

fn irq_restore(flags: u64) {
    if flags & (1 << 9) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

fn avx_thread_switch() -> Result<(), &'static str> {
    let flags = irq_save();
    let result = avx_thread_switch_inner();
    irq_restore(flags);
    result
}

fn avx_thread_switch_inner() -> Result<(), &'static str> {
    let mut pattern_a = [0u8; 32];
    let mut pattern_b = [0u8; 32];
    let mut seen = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        pattern_a[i] = 0xa5 ^ (i as u8);
        pattern_b[i] = 0x5a ^ (i as u8);
        i += 1;
    }
    let kernel_cr3 = read_cr3();
    let first = sched::create(kernel_cr3, utest::TEST_USER_RIP, utest::TEST_USER_RSP)?;
    let second = match sched::create(kernel_cr3, utest::TEST_USER_RIP, utest::TEST_USER_RSP) {
        Ok(id) => id,
        Err(err) => {
            let _ = sched::destroy(first);
            return Err(err);
        }
    };
    write_ymm0(&pattern_a);
    if let Err(err) = sched::save_xsave(first) {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err(err);
    }
    write_ymm0(&pattern_b);
    if let Err(err) = sched::save_xsave(second) {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err(err);
    }
    let zero = [0u8; 32];
    write_ymm0(&zero);
    if let Err(err) = sched::restore_xsave(first) {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err(err);
    }
    read_ymm0(&mut seen);
    if seen != pattern_a {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err("avx2 xsave lost across thread switch");
    }
    write_ymm0(&zero);
    if let Err(err) = sched::restore_xsave(second) {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err(err);
    }
    read_ymm0(&mut seen);
    if seen != pattern_b {
        let _ = sched::destroy(first);
        let _ = sched::destroy(second);
        return Err("avx2 xsave lost across second thread");
    }
    sched::destroy(first)?;
    sched::destroy(second)?;
    uart::com1_log("perelandra: avx2 xsave thread switch ok\n");
    Ok(())
}

fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        core::arch::asm!(
            "mov {cr3}, cr3",
            cr3 = out(reg) cr3,
            options(nomem, nostack, preserves_flags),
        );
    }
    cr3 & 0x000f_ffff_ffff_f000
}

fn write_ymm0(bytes: &[u8; 32]) {
    unsafe {
        core::arch::asm!(
            "vmovdqu ymm0, [{ptr}]",
            ptr = in(reg) bytes.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

fn read_ymm0(bytes: &mut [u8; 32]) {
    unsafe {
        core::arch::asm!(
            "vmovdqu [{ptr}], ymm0",
            ptr = in(reg) bytes.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

fn log_stack_switch() -> Result<(), &'static str> {
    let rsp: u64;
    unsafe {
        core::arch::asm!(
            "mov {rsp}, rsp",
            rsp = out(reg) rsp,
            options(nomem, nostack, preserves_flags),
        );
    }
    let guard = &raw const kernel_guard_kernel as u64;
    let bottom = &raw const kernel_stack_kernel as u64;
    let top = &raw const kernel_stack_top as u64;
    uart::com1_log("perelandra: stack switch rsp ");
    uart::com1_hex_u64(rsp);
    uart::com1_log(" guard ");
    uart::com1_hex_u64(guard);
    uart::com1_log(" top ");
    uart::com1_hex_u64(top);
    uart::com1_log("\n");
    if bottom != guard.wrapping_add(4096)
        || top.wrapping_sub(bottom) < KERNEL_STACK_BYTES
        || rsp <= bottom
        || rsp > top
    {
        return Err("rsp is not on the kernel stack");
    }
    Ok(())
}
