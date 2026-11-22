// SPDX-License-Identifier: MIT OR Apache-2.0

//! Limine boot-protocol markers for the pinned bootloader.
//!
//! Limine 12.11.1 supports base revision 6, which is the current protocol
//! revision (0 through 5 are deprecated). The bootloader zeroes the third
//! word of the tag when it honours that revision.

/// Newest base revision implemented by Limine 12.11.1.
pub const BASE_REVISION: u64 = 6;

#[used]
#[unsafe(link_section = ".limine_requests_start_marker")]
static START_MARKER: [u64; 4] = [
    0xf6b8f4b39de7d1ae,
    0xfab91a6940fcb9cf,
    0x785c6ed015d3e316,
    0x181e920a7852b9d9,
];

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION_TAG: [u64; 3] = [0xf9562b2d5c95a6c8, 0x6a7b384944536bdc, BASE_REVISION];

#[used]
#[unsafe(link_section = ".limine_requests_end_marker")]
static END_MARKER: [u64; 2] = [0xadc0e0531bb10d03, 0x9572709f31764c62];

/// True when the bootloader accepted [`BASE_REVISION`].
pub fn base_revision_supported() -> bool {
    // Volatile: the bootloader writes this word before entry, and LLVM must
    // not fold it back to the link-time value.
    let word = unsafe {
        let base = &raw const BASE_REVISION_TAG as *const u64;
        core::ptr::read_volatile(base.add(2))
    };
    // Keep the markers in the object file. The linker script KEEP()s them.
    core::hint::black_box((&raw const START_MARKER, &raw const END_MARKER));
    word == 0
}
