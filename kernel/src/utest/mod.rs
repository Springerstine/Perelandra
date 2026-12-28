// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 boot self-test payloads and harness.
//!
//! Three required cases:
//! - [`PAYLOAD_OK`]: valid `SYS_CAP_INVOKE` round-trip, then `SYS_THREAD_EXIT`
//!   so the harness can resume in the kernel.
//! - [`PAYLOAD_PORT_IO`]: B-5. Ring-3 `out` with IOPL 0 and no IOPB raises
//!   #GP. The IDT must report it through [`on_user_fault`] and resume here.
//! - [`PAYLOAD_BAD_PTR`]: `SYS_CLOCK_GETTIME` with an unmapped user pointer.
//!   Dispatch must copy through [`crate::uaccess`] so #PF recovery returns
//!   [`crate::syscall::ERR_FAULT`].
//!
//! `kernel_main` calls [`run`] after the scheduler AVX probe. IDT and
//! syscall dispatch already resume this harness on a ring-3 fault or
//! `SYS_THREAD_EXIT`.

#![allow(dead_code)]

use crate::cap::{self, CapHandle, CapKind, RIGHT_READ};
use crate::syscall::{self, UserThread, ERR_FAULT};
use crate::uaccess;
use crate::uaddr::{self, UserProt, UserSpace};
use crate::uart::{com1_dec, com1_log};

/// Valid `SYS_CAP_INVOKE` using the handle words on the data page, store
/// the result, then `SYS_THREAD_EXIT`:
///   mov eax, 1
///   mov edi, [0x401000]
///   mov esi, [0x401004]
///   mov edx, [0x401008]
///   syscall
///   mov [0x40100c], eax
///   mov eax, 3
///   xor edi, edi
///   syscall
///   ud2
pub const PAYLOAD_OK: [u8; 46] = [
    0xb8, 0x01, 0x00, 0x00, 0x00, 0x8b, 0x3c, 0x25, 0x00, 0x10, 0x40, 0x00, 0x8b, 0x34, 0x25, 0x04,
    0x10, 0x40, 0x00, 0x8b, 0x14, 0x25, 0x08, 0x10, 0x40, 0x00, 0x0f, 0x05, 0x89, 0x04, 0x25, 0x0c,
    0x10, 0x40, 0x00, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05, 0x0f, 0x0b,
];

/// B-5 ring-3 port I/O:
///   mov dx, 0x80          66 ba 80 00
///   out dx, al            ee
///   ud2                   0f 0b
pub const PAYLOAD_PORT_IO: [u8; 7] = [0x66, 0xba, 0x80, 0x00, 0xee, 0x0f, 0x0b];

/// `clock_gettime(CLOCK_MONOTONIC, BAD_USER_PTR)`, store rax, exit:
///   mov eax, 9
///   mov edi, 1
///   mov rsi, 0x600000
///   syscall
///   mov [0x40100c], eax
///   mov eax, 3
///   xor edi, edi
///   syscall
///   ud2
pub const PAYLOAD_BAD_PTR: [u8; 37] = [
    0xb8, 0x09, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0x48, 0xc7, 0xc6, 0x00, 0x00, 0x60,
    0x00, 0x0f, 0x05, 0x89, 0x04, 0x25, 0x0c, 0x10, 0x40, 0x00, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x31,
    0xff, 0x0f, 0x05, 0x0f, 0x0b,
];

/// Non-canonical load:
///   mov rax, 0x0000_8000_0000_0000
///   mov rax, [rax]
///   ud2
pub const PAYLOAD_BAD_LOAD: [u8; 16] = [
    0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, // movabs
    0x48, 0x8b, 0x00, // mov rax, [rax]
    0x0f, 0x0b, // ud2
    0x90,
];

/// Write to the payload page itself. The page is mapped ReadExec, so the
/// store must #PF under W^X:
///   lea rax, [rip]        48 8d 05 00 00 00 00
///   mov byte [rax], 0     c6 00 00
///   ud2                   0f 0b
pub const PAYLOAD_WX: [u8; 13] = [
    0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc6, 0x00, 0x00, 0x0f, 0x0b, 0x90,
];

/// User RIP the runner uses. Page-aligned, inside the user half.
pub const TEST_USER_RIP: u64 = 0x0000_0000_0040_0000;

/// User data page that holds the cap handle and the last syscall result.
pub const TEST_USER_DATA: u64 = 0x0000_0000_0040_1000;

/// Unmapped canonical user address used by [`PAYLOAD_BAD_PTR`].
pub const BAD_USER_PTR: u64 = 0x0000_0000_0060_0000;

/// User stack top the later runner uses. Below [`crate::uaddr::USER_STACK_TOP`].
pub const TEST_USER_RSP: u64 = 0x0000_0000_0080_0000;

const DATA_INDEX: usize = 0;
const DATA_GENERATION: usize = 4;
const DATA_RIGHTS: usize = 8;
const DATA_RESULT: usize = 12;
/// Non-zero so a skipped store cannot look like `SYS_CAP_INVOKE` success.
const DATA_SENTINEL: u32 = 0xa5a5_5a5a;
const PAGE: usize = 4096;
const KERNEL_STACK_BYTES: usize = 16 * 1024;

/// Result of one boot self-test. `kernel_main` does not consume this.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestResult {
    NotRun = 0,
    Pass = 1,
    Fail = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    None = 0,
    Ok = 1,
    PortIo = 2,
    BadPtr = 3,
}

#[repr(C)]
struct HarnessJmp {
    rbx: u64,
    rbp: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rsp: u64,
    rip: u64,
}

#[repr(align(4096))]
struct KernelStack([u8; KERNEL_STACK_BYTES]);

static mut LAST: TestResult = TestResult::NotRun;
static mut CASE: Case = Case::None;
static mut RUNNING: bool = false;
static mut USER_FAULT: u8 = 0;
static mut JMP: HarnessJmp = HarnessJmp {
    rbx: 0,
    rbp: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rsp: 0,
    rip: 0,
};
static mut KSTACK: KernelStack = KernelStack([0; KERNEL_STACK_BYTES]);
static mut DATA_HHDM: u64 = 0;
static mut KERNEL_CR3: u64 = 0;
static mut TEST_CAP: CapHandle = CapHandle {
    index: 0,
    generation: 0,
};

core::arch::global_asm!(
    r#"
.section .text
.global utest_setjmp
.global utest_longjmp
.global utest_resume_entry
# rdi = HarnessJmp*. Returns 0 on save, 1 after longjmp.
utest_setjmp:
    mov [rdi + 0], rbx
    mov [rdi + 8], rbp
    mov [rdi + 16], r12
    mov [rdi + 24], r13
    mov [rdi + 32], r14
    mov [rdi + 40], r15
    lea rax, [rsp + 8]
    mov [rdi + 48], rax
    mov rax, [rsp]
    mov [rdi + 56], rax
    xor eax, eax
    ret
utest_longjmp:
    mov rbx, [rdi + 0]
    mov rbp, [rdi + 8]
    mov r12, [rdi + 16]
    mov r13, [rdi + 24]
    mov r14, [rdi + 32]
    mov r15, [rdi + 40]
    mov rsp, [rdi + 48]
    mov rax, 1
    jmp [rdi + 56]
# IDT iretq target after a ring-3 fault or a completed user exit.
utest_resume_entry:
    lea rdi, [rip + {jmp}]
    jmp utest_longjmp
"#,
    jmp = sym JMP,
);

unsafe extern "C" {
    fn utest_setjmp(buf: *mut HarnessJmp) -> u64;
    fn utest_longjmp(buf: *mut HarnessJmp) -> !;
    fn utest_resume_entry();
}

fn kernel_stack_top() -> u64 {
    unsafe { (&raw const KSTACK.0 as u64).wrapping_add(KERNEL_STACK_BYTES as u64) }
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

/// True while a ring-3 case is inside [`enter_user`].
pub fn running() -> bool {
    unsafe { RUNNING }
}

/// Kernel RIP the IDT or `SYS_THREAD_EXIT` path must resume.
pub fn resume_rip() -> u64 {
    utest_resume_entry as *const () as u64
}

/// Kernel RSP for that resume. Zero when no case is live.
pub fn resume_rsp() -> u64 {
    unsafe { JMP.rsp }
}

/// Record a ring-3 fault. Returns true when the live case expected it.
///
/// B-5 (`PAYLOAD_PORT_IO`) expects vector 13. Any other live-case fault
/// is a failure. The IDT must then iretq to [`resume_rip`] on
/// [`resume_rsp`] with kernel CS/SS, without panicking.
pub fn on_user_fault(vector: u8, _rip: u64) -> bool {
    if !running() {
        return false;
    }
    unsafe {
        USER_FAULT = vector;
        match CASE {
            Case::PortIo if vector == uaccess::VECTOR_GP => true,
            _ => {
                LAST = TestResult::Fail;
                true
            }
        }
    }
}

/// Resume the harness after `SYS_THREAD_EXIT` or a handled user fault.
///
/// Syscall dispatch must call this instead of `sysretq` when [`running`]
/// is true and the user asked to exit. Does not return.
pub fn on_thread_exit() -> ! {
    unsafe {
        RUNNING = false;
        utest_longjmp(&raw mut JMP);
    }
}

fn record(result: TestResult) {
    unsafe {
        LAST = result;
    }
}

fn probe_copies() -> Result<(), &'static str> {
    uaccess::init()?;
    let mut buf = [0u8; 8];
    let noncanon = unsafe { uaccess::copy_from_user(buf.as_mut_ptr(), 0x0000_8000_0000_0000, 8) };
    if noncanon != Err(ERR_FAULT) {
        return Err("non-canonical copy did not return ERR_FAULT");
    }
    let unmapped = unsafe { uaccess::copy_from_user(buf.as_mut_ptr(), BAD_USER_PTR, 8) };
    if unmapped != Err(ERR_FAULT) {
        return Err("unmapped copy did not return ERR_FAULT");
    }
    let to_unmapped = unsafe { uaccess::copy_to_user(BAD_USER_PTR, buf.as_ptr(), 8) };
    if to_unmapped != Err(ERR_FAULT) {
        return Err("unmapped copy-out did not return ERR_FAULT");
    }
    Ok(())
}

fn alloc_page() -> Result<(u64, *mut u8), &'static str> {
    let virt = crate::heap::alloc().ok_or("utest frame alloc failed")? as u64;
    let hhdm = crate::limine_req::hhdm_offset().ok_or("no higher-half map")?;
    if virt < hhdm {
        return Err("utest frame below hhdm");
    }
    Ok((virt - hhdm, virt as *mut u8))
}

fn write_payload(dst: *mut u8, payload: &[u8]) {
    unsafe {
        core::ptr::write_bytes(dst, 0, PAGE);
        core::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len());
    }
}

fn write_handle(handle: CapHandle) {
    unsafe {
        let data = DATA_HHDM as *mut u8;
        core::ptr::write_bytes(data, 0, PAGE);
        (data.add(DATA_INDEX) as *mut u32).write(handle.index);
        (data.add(DATA_GENERATION) as *mut u32).write(handle.generation);
        (data.add(DATA_RIGHTS) as *mut u32).write(RIGHT_READ);
        (data.add(DATA_RESULT) as *mut u32).write(DATA_SENTINEL);
    }
}

fn fill_result_sentinel() {
    unsafe {
        (DATA_HHDM as *mut u8)
            .add(DATA_RESULT)
            .cast::<u32>()
            .write(DATA_SENTINEL);
    }
}

fn drop_test_cap() {
    let handle = unsafe { TEST_CAP };
    if handle.generation != 0 {
        let _ = cap::revoke_installed(handle);
        unsafe {
            TEST_CAP = CapHandle {
                index: 0,
                generation: 0,
            };
        }
    }
}

fn read_result() -> u32 {
    unsafe { (DATA_HHDM as *const u8).add(DATA_RESULT).cast::<u32>().read() }
}

fn enter_case(space: &UserSpace, user_rsp: u64, case: Case) -> Result<(), &'static str> {
    unsafe {
        CASE = case;
        USER_FAULT = 0;
        RUNNING = true;
    }
    let thread = UserThread {
        tid: 1,
        cr3: space.cr3(),
        kernel_stack_top: kernel_stack_top(),
        user_rsp,
        user_rip: TEST_USER_RIP,
        tls_base: 0,
        cap: CapHandle {
            index: 0,
            generation: 0,
        },
    };
    let jumped = unsafe { utest_setjmp(&raw mut JMP) };
    if jumped == 0 {
        syscall::enter_user(&thread)?;
    }
    unsafe {
        RUNNING = false;
        CASE = Case::None;
    }
    let _ = uaddr::switch_kernel_cr3(unsafe { KERNEL_CR3 });
    Ok(())
}

fn run_ring3() -> Result<(), &'static str> {
    if !syscall::is_ready() {
        return Err("syscall core is not ready");
    }
    let kernel_cr3 = read_cr3();
    unsafe {
        KERNEL_CR3 = kernel_cr3;
    }
    let mut space = UserSpace::create(kernel_cr3)?;
    let (code_phys, code_hhdm) = alloc_page()?;
    let (data_phys, data_hhdm) = alloc_page()?;
    unsafe {
        DATA_HHDM = data_hhdm as u64;
    }
    space.map_page(TEST_USER_RIP, code_phys, UserProt::ReadExec)?;
    space.map_page(TEST_USER_DATA, data_phys, UserProt::ReadWrite)?;
    let stack_top = space.map_stack()?;
    let user_rsp = if stack_top != 0 {
        stack_top
    } else {
        TEST_USER_RSP
    };

    let handle = cap::insert_installed(CapKind::Memory, RIGHT_READ, TEST_USER_DATA)
        .map_err(|_| "utest cap insert failed")?;
    unsafe {
        TEST_CAP = handle;
    }
    write_handle(handle);

    write_payload(code_hhdm, &PAYLOAD_OK);
    fill_result_sentinel();
    enter_case(&space, user_rsp, Case::Ok)?;
    if read_result() == DATA_SENTINEL {
        return Err("SYS_CAP_INVOKE left the result sentinel");
    }
    if read_result() as u64 != 0 {
        return Err("SYS_CAP_INVOKE did not return 0");
    }
    if unsafe { USER_FAULT } != 0 {
        return Err("SYS_CAP_INVOKE raised a user fault");
    }
    com1_log("perelandra: utest cap invoke ok\n");

    write_payload(code_hhdm, &PAYLOAD_PORT_IO);
    enter_case(&space, user_rsp, Case::PortIo)?;
    if unsafe { USER_FAULT } != uaccess::VECTOR_GP {
        return Err("ring-3 out did not raise #GP");
    }
    com1_log("perelandra: utest b-5 gp ");
    com1_dec(uaccess::VECTOR_GP as u64);
    com1_log("\n");

    write_payload(code_hhdm, &PAYLOAD_BAD_PTR);
    fill_result_sentinel();
    enter_case(&space, user_rsp, Case::BadPtr)?;
    // The payload stores `eax`, so the recorded result is the low 32 bits
    // of `ERR_FAULT` (`0xffff_fffd`), not the sign-extended `u64`.
    if read_result() == DATA_SENTINEL {
        return Err("bad user pointer left the result sentinel");
    }
    if read_result() != ERR_FAULT as u32 {
        return Err("bad user pointer did not return ERR_FAULT");
    }
    if unsafe { USER_FAULT } != 0 {
        return Err("bad user pointer raised a user fault");
    }
    com1_log("perelandra: utest bad ptr fault\n");
    Ok(())
}

/// Run the copy-recovery probes and the three ring-3 boot self-tests.
pub fn run() -> Result<(), &'static str> {
    record(TestResult::NotRun);
    if let Err(err) = probe_copies() {
        record(TestResult::Fail);
        return Err(err);
    }
    match run_ring3() {
        Ok(()) => {
            drop_test_cap();
            record(TestResult::Pass);
            Ok(())
        }
        Err(err) => {
            drop_test_cap();
            record(TestResult::Fail);
            unsafe {
                RUNNING = false;
                CASE = Case::None;
            }
            let saved = unsafe { KERNEL_CR3 };
            if saved != 0 {
                let _ = uaddr::switch_kernel_cr3(saved);
            }
            Err(err)
        }
    }
}

/// True after [`run`] has recorded a pass.
pub fn passed() -> bool {
    last_result() == TestResult::Pass
}

/// Last recorded result.
pub fn last_result() -> TestResult {
    unsafe { LAST }
}

/// Keep the ring-3 harness entry points in the release image.
#[used]
static KEEP_RUN: fn() -> Result<(), &'static str> = run;
#[used]
static KEEP_OK: [u8; 46] = PAYLOAD_OK;
#[used]
static KEEP_PORT: [u8; 7] = PAYLOAD_PORT_IO;
#[used]
static KEEP_BAD: [u8; 37] = PAYLOAD_BAD_PTR;
#[used]
static KEEP_FAULT: fn(u8, u64) -> bool = on_user_fault;
#[used]
static KEEP_EXIT: fn() -> ! = on_thread_exit;
#[used]
static KEEP_RESUME: unsafe extern "C" fn() = utest_resume_entry;
