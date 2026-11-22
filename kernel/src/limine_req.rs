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
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest {
    id: [
        0xc7b1dd30df4c8b88,
        0x0a82e883a194f07b,
        0x9d5827dcd881dd75,
        0xa3148604f6fab11b,
    ],
    revision: 0,
    response: 0,
};

#[used]
#[unsafe(link_section = ".limine_requests_end_marker")]
static END_MARKER: [u64; 2] = [0xadc0e0531bb10d03, 0x9572709f31764c62];

#[repr(C, align(8))]
struct FramebufferRequest {
    id: [u64; 4],
    revision: u64,
    response: u64,
}

#[repr(C)]
struct FramebufferResponse {
    revision: u64,
    count: u64,
    framebuffers: u64,
}

/// First Limine framebuffer, with pointers already in the higher-half map.
#[repr(C)]
pub struct Framebuffer {
    pub address: u64,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub unused: [u8; 7],
    pub edid_size: u64,
    pub edid: u64,
    pub mode_count: u64,
    pub modes: u64,
    pub upright_rotation: u64,
}

const _: () = assert!(core::mem::size_of::<FramebufferResponse>() == 24);
const _: () = assert!(core::mem::size_of::<Framebuffer>() == 88);
const _: () = assert!(core::mem::offset_of!(Framebuffer, bpp) == 32);
const _: () = assert!(core::mem::offset_of!(Framebuffer, edid_size) == 48);
const _: () = assert!(core::mem::offset_of!(Framebuffer, upright_rotation) == 80);

/// The bootloader's framebuffer, if it supplied one.
pub fn framebuffer() -> Option<Framebuffer> {
    // SAFETY: Limine writes `response` before entry. The response, the
    // pointer list, and the descriptor live in the higher-half direct map
    // for the rest of this boot.
    unsafe {
        let response_addr = core::ptr::read_volatile(&raw const FRAMEBUFFER_REQUEST.response);
        if response_addr == 0 {
            return None;
        }
        let response = core::ptr::read_volatile(response_addr as *const FramebufferResponse);
        if response.count == 0 || response.framebuffers == 0 {
            return None;
        }
        let fb_addr = core::ptr::read_volatile(response.framebuffers as *const u64);
        if fb_addr == 0 {
            return None;
        }
        Some(core::ptr::read_volatile(fb_addr as *const Framebuffer))
    }
}

/// True when the bootloader accepted [`BASE_REVISION`].
pub fn base_revision_supported() -> bool {
    // Volatile: the bootloader writes this word before entry, and LLVM must
    // not fold it back to the link-time value.
    let word = unsafe {
        let base = &raw const BASE_REVISION_TAG as *const u64;
        core::ptr::read_volatile(base.add(2))
    };
    // Keep the markers in the object file. The linker script KEEP()s them.
    core::hint::black_box((
        &raw const START_MARKER,
        &raw const END_MARKER,
        &raw const FRAMEBUFFER_REQUEST,
    ));
    word == 0
}
