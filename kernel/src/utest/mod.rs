// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ring-3 boot self-test payloads.
//!
//! These byte strings are the frozen user images a later Wave 2 slice
//! maps and enters. This commit does not map them, switch CR3, or enter
//! ring 3. `kernel_main` does not call this module.
//!
//! Payloads:
//! - [`PAYLOAD_OK`]: `syscall` with a bad number, then a spin. Expect
//!   [`crate::syscall::ERR_NOSYS`] once dispatch is live.
//! - [`PAYLOAD_PORT_IO`]: `out dx, al`. B-5: ring-3 `out` must fault.
//! - [`PAYLOAD_BAD_LOAD`]: load from a non-canonical address. Expect
//!   #PF/#GP recovered as [`crate::syscall::ERR_FAULT`] on a kernel copy,
//!   or a user fault if the load runs in ring 3.
//! - [`PAYLOAD_WX`]: store through an executable user page. W^X must
//!   fault.

#![allow(dead_code)]

/// Unknown syscall 0, then spin:
///   xor eax, eax          31 c0
///   syscall               0f 05
///   jmp $                 eb fe
pub const PAYLOAD_OK: [u8; 7] = [0x31, 0xc0, 0x0f, 0x05, 0xeb, 0xfe, 0x90];

/// B-5 ring-3 port I/O:
///   mov dx, 0x80          66 ba 80 00
///   out dx, al            ee
///   ud2                   0f 0b
pub const PAYLOAD_PORT_IO: [u8; 7] = [0x66, 0xba, 0x80, 0x00, 0xee, 0x0f, 0x0b];

/// Non-canonical load:
///   mov rax, 0x0000_8000_0000_0000
///   mov rax, [rax]
///   ud2
/// Encoded as a fixed stub the later mapper copies into a user page.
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

/// User RIP the later runner uses. Page-aligned, inside the user half.
pub const TEST_USER_RIP: u64 = 0x0000_0000_0040_0000;

/// User stack top the later runner uses. Below [`crate::uaddr::USER_STACK_TOP`].
pub const TEST_USER_RSP: u64 = 0x0000_0000_0080_0000;

/// Result of one boot self-test. `kernel_main` does not consume this.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestResult {
    NotRun = 0,
    Pass = 1,
    Fail = 2,
}

/// Run the ring-3 boot self-tests.
///
/// Stub: returns `Err` and does not enter ring 3.
pub fn run() -> Result<(), &'static str> {
    Err("ring-3 boot self-test is not implemented")
}

/// True after [`run`] has recorded a pass. Always false in this commit.
pub fn passed() -> bool {
    false
}

/// Last recorded result.
pub fn last_result() -> TestResult {
    TestResult::NotRun
}

/// Keep the Wave 2 entry points in the release image. `kernel_main` does
/// not call them.
#[used]
static KEEP_RUN: fn() -> Result<(), &'static str> = run;
#[used]
static KEEP_OK: [u8; 7] = PAYLOAD_OK;
#[used]
static KEEP_PORT: [u8; 7] = PAYLOAD_PORT_IO;
