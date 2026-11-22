// SPDX-License-Identifier: MIT OR Apache-2.0

//! Limine boot-protocol markers for the pinned bootloader.
//!
//! Limine 12.11.1 supports base revision 6, which is the current protocol
//! revision (0 through 5 are deprecated). The bootloader zeroes the third
//! word of the tag when it honours that revision.
//!
//! Requests the bootloader writes are `BootCell` (`UnsafeCell`) values, not
//! plain immutable statics. A bootloader store to an immutable static would
//! be undefined behaviour. Each cell is read only through volatile raw pointers.

/// Newest base revision implemented by Limine 12.11.1.
pub const BASE_REVISION: u64 = 6;

/// Memory Limine writes before `_start`.
///
/// `UnsafeCell` is what makes that store defined. `Sync` is sound because the
/// write happens-before `_start` and, after that, only the BSP volatile-reads
/// the cell. Nothing writes it again.
#[repr(transparent)]
struct BootCell<T>(core::cell::UnsafeCell<T>);

// SAFETY: the bootloader is the only writer, and that write happens-before
// `_start`. The BSP is the only reader afterwards, and it uses volatile raw
// pointers, so there is no aliasing reference and no data race.
unsafe impl<T: Send> Sync for BootCell<T> {}

impl<T> BootCell<T> {
    const fn new(value: T) -> Self {
        Self(core::cell::UnsafeCell::new(value))
    }

    fn as_ptr(&self) -> *mut T {
        self.0.get()
    }
}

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
static BASE_REVISION_TAG: BootCell<[u64; 3]> =
    BootCell::new([0xf9562b2d5c95a6c8, 0x6a7b384944536bdc, BASE_REVISION]);

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: BootCell<FramebufferRequest> = BootCell::new(FramebufferRequest {
    id: [
        0xc7b1dd30df4c8b88,
        0x0a82e883a194f07b,
        0x9d5827dcd881dd75,
        0xa3148604f6fab11b,
    ],
    revision: 0,
    response: 0,
});

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM_REQUEST: BootCell<Request> = BootCell::new(Request {
    id: [
        0xc7b1dd30df4c8b88,
        0x0a82e883a194f07b,
        0x48dcf1cb8ad2b852,
        0x63984e959a98244b,
    ],
    revision: 0,
    response: 0,
});

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP_REQUEST: BootCell<Request> = BootCell::new(Request {
    id: [
        0xc7b1dd30df4c8b88,
        0x0a82e883a194f07b,
        0x67cf3d9d378a806f,
        0xe304acdfc50c3c62,
    ],
    revision: 0,
    response: 0,
});

#[used]
#[unsafe(link_section = ".limine_requests_end_marker")]
static END_MARKER: [u64; 2] = [0xadc0e0531bb10d03, 0x9572709f31764c62];

#[repr(C, align(8))]
struct Request {
    id: [u64; 4],
    revision: u64,
    response: u64,
}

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

const _: () = assert!(core::mem::size_of::<BootCell<Request>>() == core::mem::size_of::<Request>());
const _: () = assert!(core::mem::align_of::<BootCell<Request>>() == 8);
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
        let req = FRAMEBUFFER_REQUEST.as_ptr();
        let response_addr = core::ptr::read_volatile(&raw const (*req).response);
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

#[repr(C)]
struct HhdmResponse {
    _revision: u64,
    offset: u64,
}

#[repr(C)]
struct MemmapResponse {
    _revision: u64,
    count: u64,
    entries: u64,
}

#[repr(C)]
struct MemmapEntry {
    base: u64,
    length: u64,
    kind: u64,
}

/// Higher-half direct-map offset, if Limine supplied one.
pub fn hhdm_offset() -> Option<u64> {
    // SAFETY: Limine writes the response before entry and maps it for this boot.
    unsafe {
        let req = HHDM_REQUEST.as_ptr();
        let response = core::ptr::read_volatile(&raw const (*req).response);
        if response == 0 {
            return None;
        }
        Some(core::ptr::read_volatile(response as *const HhdmResponse).offset)
    }
}

/// Copy the firmware memory map. `kind` is the Limine entry type.
pub fn copy_memmap(out: &mut [MemRegion]) -> Result<usize, &'static str> {
    // SAFETY: the entry array is in bootloader memory, read before we replace CR3.
    unsafe {
        let req = MEMMAP_REQUEST.as_ptr();
        let response = core::ptr::read_volatile(&raw const (*req).response);
        if response == 0 {
            return Err("no memory map");
        }
        let map = core::ptr::read_volatile(response as *const MemmapResponse);
        if map.count == 0 || map.entries == 0 {
            return Err("empty memory map");
        }
        if map.count as usize > out.len() {
            return Err("memory map is too long");
        }
        for i in 0..map.count as usize {
            let ptr = core::ptr::read_volatile((map.entries as *const u64).add(i));
            if ptr == 0 {
                return Err("memory map hole");
            }
            let entry = core::ptr::read_volatile(ptr as *const MemmapEntry);
            out[i] = MemRegion {
                base: entry.base,
                length: entry.length,
                kind: entry.kind,
            };
        }
        Ok(map.count as usize)
    }
}

#[derive(Clone, Copy)]
pub struct MemRegion {
    pub base: u64,
    pub length: u64,
    pub kind: u64,
}

/// True when the bootloader accepted [`BASE_REVISION`].
pub fn base_revision_supported() -> bool {
    // Volatile: the bootloader writes this word before entry, and LLVM must
    // not fold it back to the link-time value.
    let word = unsafe {
        let base = BASE_REVISION_TAG.as_ptr() as *const u64;
        core::ptr::read_volatile(base.add(2))
    };
    // Keep the markers in the object file. The linker script KEEP()s them.
    core::hint::black_box((
        &raw const START_MARKER,
        &raw const END_MARKER,
        &raw const FRAMEBUFFER_REQUEST,
        &raw const HHDM_REQUEST,
        &raw const MEMMAP_REQUEST,
    ));
    word == 0
}
