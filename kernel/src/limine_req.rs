// SPDX-License-Identifier: MIT OR Apache-2.0

//! Limine boot-protocol markers for the pinned bootloader.
//!
//! Limine 12.11.1 supports base revision 6, which is the current protocol
//! revision (0 through 5 are deprecated). The bootloader zeroes the third
//! word of the tag when it honours that revision.
//!
//! Requests the bootloader writes are one `BootCell` (`UnsafeCell`) type, not
//! plain immutable statics. A bootloader store to an immutable static would
//! be undefined behaviour. Each cell is read only through volatile raw
//! pointers. Markers the bootloader only reads stay ordinary statics.
//! Response revisions are read before any field that a later revision adds.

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
#[unsafe(link_section = ".limine_requests")]
static MP_REQUEST: BootCell<MpRequest> = BootCell::new(MpRequest {
    id: [
        0xc7b1dd30df4c8b88,
        0x0a82e883a194f07b,
        0x95a67b819a1b857e,
        0xa0b61b723b6a73e0,
    ],
    revision: 0,
    response: 0,
    flags: 0,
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
struct MpRequest {
    id: [u64; 4],
    revision: u64,
    response: u64,
    flags: u64,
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
const _: () = assert!(core::mem::offset_of!(MpInfo, goto_address) == 16);
const _: () = assert!(core::mem::size_of::<FramebufferResponse>() == 24);
const _: () = assert!(core::mem::size_of::<Framebuffer>() == 88);
const _: () = assert!(core::mem::offset_of!(Framebuffer, bpp) == 32);
const _: () = assert!(core::mem::offset_of!(Framebuffer, edid_size) == 48);
const _: () = assert!(core::mem::offset_of!(Framebuffer, edid) == 56);
const _: () = assert!(core::mem::offset_of!(Framebuffer, mode_count) == 64);
const _: () = assert!(core::mem::offset_of!(Framebuffer, modes) == 72);
const _: () = assert!(core::mem::offset_of!(Framebuffer, upright_rotation) == 80);

/// Bytes of `Framebuffer` defined at response revisions 0, 1, and 2.
const FB_REV0_LEN: usize = 64;
const FB_REV1_LEN: usize = 80;
const FB_REV2_LEN: usize = 88;

/// The bootloader's framebuffer, if it supplied one.
///
/// The copy stops at the last field the response revision defines. Revision
/// 0 ends at the EDID pointer, revision 1 adds the mode list, and revision 2
/// adds `upright_rotation`. A later revision still begins with that prefix,
/// so bytes past revision 2 are left unread.
pub fn framebuffer() -> Result<Framebuffer, &'static str> {
    // SAFETY: Limine writes `response` before entry. The response, the
    // pointer list, and the descriptor live in the higher-half direct map
    // for the rest of this boot. The request static is a BootCell, so this
    // volatile read is not a read of an immutable static.
    unsafe {
        let response = read_fb_response()?;
        if response.count == 0 || response.framebuffers == 0 {
            return Err("no framebuffer");
        }
        let fb_addr = core::ptr::read_volatile(response.framebuffers as *const u64);
        if fb_addr == 0 {
            return Err("no framebuffer");
        }
        let nbytes = match response.revision {
            0 => FB_REV0_LEN,
            1 => FB_REV1_LEN,
            _ => FB_REV2_LEN,
        };
        let mut fb = core::mem::zeroed::<Framebuffer>();
        core::ptr::copy_nonoverlapping(fb_addr as *const u8, (&raw mut fb).cast::<u8>(), nbytes);
        Ok(fb)
    }
}

/// Log the framebuffer, HHDM, and memory-map response revisions.
pub fn log_response_revisions() -> Result<(), &'static str> {
    let fb = unsafe { read_fb_response()?.revision };
    let hhdm = unsafe { read_hhdm_response()?.revision };
    let memmap = unsafe { read_memmap_response()?.revision };
    crate::uart::com1_log("perelandra: limine framebuffer revision ");
    crate::uart::com1_dec(fb);
    crate::uart::com1_log(" hhdm ");
    crate::uart::com1_dec(hhdm);
    crate::uart::com1_log(" memmap ");
    crate::uart::com1_dec(memmap);
    crate::uart::com1_log("\n");
    Ok(())
}

unsafe fn read_fb_response() -> Result<FramebufferResponse, &'static str> {
    unsafe {
        let req = FRAMEBUFFER_REQUEST.as_ptr();
        let response_addr = core::ptr::read_volatile(&raw const (*req).response);
        if response_addr == 0 {
            return Err("no framebuffer");
        }
        Ok(core::ptr::read_volatile(
            response_addr as *const FramebufferResponse,
        ))
    }
}

#[repr(C)]
struct HhdmResponse {
    revision: u64,
    offset: u64,
}

#[repr(C)]
struct MemmapResponse {
    revision: u64,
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
    unsafe { read_hhdm_response().ok().map(|response| response.offset) }
}

unsafe fn read_hhdm_response() -> Result<HhdmResponse, &'static str> {
    unsafe {
        let req = HHDM_REQUEST.as_ptr();
        let response = core::ptr::read_volatile(&raw const (*req).response);
        if response == 0 {
            return Err("no higher-half map");
        }
        Ok(core::ptr::read_volatile(response as *const HhdmResponse))
    }
}

/// Copy the firmware memory map. `kind` is the Limine entry type.
pub fn copy_memmap(out: &mut [MemRegion]) -> Result<usize, &'static str> {
    // SAFETY: the entry array is in bootloader memory, read before we replace CR3.
    unsafe {
        let map = read_memmap_response()?;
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
        &raw const MP_REQUEST,
    ));
    word == 0
}

unsafe fn read_memmap_response() -> Result<MemmapResponse, &'static str> {
    unsafe {
        let req = MEMMAP_REQUEST.as_ptr();
        let response = core::ptr::read_volatile(&raw const (*req).response);
        if response == 0 {
            return Err("no memory map");
        }
        Ok(core::ptr::read_volatile(response as *const MemmapResponse))
    }
}

/// First address of a frame that is fully inside a region that starts at `base`.
///
/// A start that is not page aligned rounds up. Rounding down would claim
/// bytes that belong to the previous region.
pub fn page_round_up(base: u64) -> Option<u64> {
    const PAGE: u64 = 4096;
    base.checked_add(PAGE - 1).map(|sum| sum & !(PAGE - 1))
}

#[repr(C)]
struct MpResponse {
    revision: u64,
    flags: u32,
    bsp_lapic_id: u32,
    cpu_count: u64,
    cpus: u64,
}

#[repr(C)]
struct MpInfo {
    _processor_id: u32,
    lapic_id: u32,
    _reserved: u64,
    goto_address: u64,
    _extra_argument: u64,
}

/// One Limine CPU record. `goto_address` is the field the BSP release-stores.
pub struct MpCpu {
    pub index: u64,
    pub lapic_id: u32,
    pub bsp: bool,
    pub goto_address: *mut u64,
}

/// Copy the MP table. `flags` on the request is 0, so x2APIC stays off.
pub fn copy_mp(out: &mut [MpCpu]) -> Result<usize, &'static str> {
    unsafe {
        let req = MP_REQUEST.as_ptr();
        let response_addr = core::ptr::read_volatile(&raw const (*req).response);
        if response_addr == 0 {
            return Err("no mp");
        }
        let response = core::ptr::read_volatile(response_addr as *const MpResponse);
        if response.cpu_count == 0 || response.cpus == 0 {
            return Err("empty mp");
        }
        if response.cpu_count as usize > out.len() {
            return Err("mp cpu count");
        }
        for i in 0..response.cpu_count as usize {
            let info = core::ptr::read_volatile((response.cpus as *const u64).add(i));
            if info == 0 {
                return Err("mp cpu hole");
            }
            let cpu = core::ptr::read_volatile(info as *const MpInfo);
            out[i] = MpCpu {
                index: i as u64,
                lapic_id: cpu.lapic_id,
                bsp: cpu.lapic_id == response.bsp_lapic_id,
                goto_address: (info as *mut u8).add(16) as *mut u64,
            };
        }
        Ok(response.cpu_count as usize)
    }
}

const fn request(a: u64, b: u64) -> BootCell<Request> {
    BootCell::new(Request { id: [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b, a, b], revision: 0, response: 0 })
}

#[used]
#[unsafe(link_section = ".limine_requests")]
static EXEC_FILE_REQUEST: BootCell<Request> = request(0xad97e90e83f1ed67, 0x31eb5d1c5ff23b69);

#[used]
#[unsafe(link_section = ".limine_requests")]
static CMDLINE_REQUEST: BootCell<Request> = request(0x4b161536e598651e, 0xb390ad4a2f1f303a);

/// Second word of a `{revision, pointer}` response.
fn response_ptr(req: &BootCell<Request>) -> Option<u64> {
    // SAFETY: Limine writes the response before entry and maps it for this boot.
    unsafe {
        let resp = core::ptr::read_volatile(&raw const (*req.as_ptr()).response);
        if resp == 0 {
            return None;
        }
        let ptr = core::ptr::read_volatile((resp + 8) as *const u64);
        (ptr != 0).then_some(ptr)
    }
}

/// Bytes of the kernel file and the GPT UUID of the partition it came
/// from, in on-disk byte order.
pub fn executable_file() -> Option<(&'static [u8], [u8; 16])> {
    let f = response_ptr(&EXEC_FILE_REQUEST)?;
    // SAFETY: `f` is a `limine_file`. Bootloader memory is never reused.
    unsafe {
        let addr = core::ptr::read_volatile((f + 8) as *const u64);
        let size = core::ptr::read_volatile((f + 16) as *const u64);
        let uuid = core::ptr::read_volatile((f + 80) as *const [u8; 16]);
        if addr == 0 || size == 0 || size > 64 << 20 {
            return None;
        }
        Some((core::slice::from_raw_parts(addr as *const u8, size as usize), uuid))
    }
}

/// Kernel command line. Empty when absent.
#[allow(dead_code)]
pub fn cmdline() -> &'static [u8] {
    let Some(p) = response_ptr(&CMDLINE_REQUEST) else { return &[] };
    let p = p as *const u8;
    let mut n = 0;
    // SAFETY: Limine supplies a NUL-terminated string.
    unsafe {
        while n < 64 && *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}
