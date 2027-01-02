// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kernel-owned status band on the Limine framebuffer.
//!
//! One line, drawn by the kernel. There is no approval UI here.

use crate::limine_req::Framebuffer;
use crate::uart::{com1_dec, com1_hex_u32, com1_log};

pub const TEXT: &str = "perelandra kernel band";
/// Shown after the kill switch trips.
pub const KILLED_TEXT: &str = "perelandra agent stopped";

const MARGIN: u64 = 8;
const SCALE: u64 = 2;
const BAND_HEIGHT: u64 = MARGIN + 8 * SCALE + MARGIN;

const BG_R: u8 = 0x0b;
const BG_G: u8 = 0x1f;
const BG_B: u8 = 0x3a;
const FG_R: u8 = 0xf4;
const FG_G: u8 = 0xf7;
const FG_B: u8 = 0xfb;

pub fn draw() -> Result<(), &'static str> {
    draw_text(TEXT)
}

pub fn draw_killed() -> Result<(), &'static str> {
    draw_text(KILLED_TEXT)
}

fn draw_text(text: &str) -> Result<(), &'static str> {
    let fb = crate::limine_req::framebuffer()?;
    if fb.bpp != 32 {
        return Err("framebuffer bpp is not 32");
    }
    if fb.width < 8 || fb.height < BAND_HEIGHT {
        return Err("framebuffer is too small");
    }
    if fb.pitch < fb.width.saturating_mul(4) {
        return Err("framebuffer pitch is too small");
    }
    if fb.pitch % 4 != 0 {
        return Err("framebuffer pitch is not a multiple of 4");
    }
    if fb.address == 0 || fb.address % 4 != 0 {
        return Err("framebuffer address is not 4-byte aligned");
    }
    for (size, shift) in [
        (fb.red_mask_size, fb.red_mask_shift),
        (fb.green_mask_size, fb.green_mask_shift),
        (fb.blue_mask_size, fb.blue_mask_shift),
    ] {
        if !(1..=8).contains(&size) || shift > 24 {
            return Err("framebuffer masks are unusable");
        }
    }

    let bg = pack(&fb, BG_R, BG_G, BG_B);
    let fg = pack(&fb, FG_R, FG_G, FG_B);
    fill_band(&fb, bg);
    paint_text(&fb, fg, text);

    let pixel = read_pixel(&fb, 1, 1).ok_or("band pixel read out of range")?;
    // First ink of 'p': glyph row 2, column 1, scaled by 2, plus the margin.
    let glyph = read_pixel(&fb, MARGIN + SCALE, MARGIN + 2 * SCALE)
        .ok_or("band glyph read out of range")?;
    if pixel != bg || glyph != fg {
        com1_log("perelandra: band pixel ");
        com1_hex_u32(pixel);
        com1_log(" glyph ");
        com1_hex_u32(glyph);
        com1_log(" mismatch\n");
        return Err("band pixel mismatch");
    }

    com1_log("perelandra: kernel band \"");
    com1_log(text);
    com1_log("\" ");
    com1_dec(fb.width);
    com1_log("x");
    com1_dec(fb.height);
    com1_log("\nperelandra: band pixel ");
    com1_hex_u32(pixel);
    com1_log(" glyph ");
    com1_hex_u32(glyph);
    com1_log(" ok\n");

    Ok(())
}

fn fill_band(fb: &Framebuffer, color: u32) {
    for y in 0..BAND_HEIGHT {
        for x in 0..fb.width {
            put_pixel(fb, x, y, color);
        }
    }
}

fn paint_text(fb: &Framebuffer, color: u32, text: &str) {
    let mut x = MARGIN;
    for byte in text.bytes() {
        let glyph = glyph(byte);
        for row in 0..8u64 {
            let bits = glyph[row as usize];
            for col in 0..8u64 {
                if bits & (0x80 >> col) == 0 {
                    continue;
                }
                let px = x + col * SCALE;
                let py = MARGIN + row * SCALE;
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        put_pixel(fb, px + dx, py + dy, color);
                    }
                }
            }
        }
        x += 8 * SCALE;
        if x + 8 * SCALE >= fb.width {
            break;
        }
    }
}

fn put_pixel(fb: &Framebuffer, x: u64, y: u64, color: u32) {
    let Some(addr) = pixel_addr(fb, x, y) else {
        return;
    };
    // SAFETY: `pixel_addr` returns a 4-byte-aligned address inside the
    // framebuffer rectangle (`height` rows of `pitch` bytes).
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, color);
    }
}

fn read_pixel(fb: &Framebuffer, x: u64, y: u64) -> Option<u32> {
    let addr = pixel_addr(fb, x, y)?;
    // SAFETY: same rectangle and alignment as `put_pixel`.
    unsafe { Some(core::ptr::read_volatile(addr as *const u32)) }
}

/// 4-byte-aligned address of the pixel at `(x, y)`, inside the framebuffer.
fn pixel_addr(fb: &Framebuffer, x: u64, y: u64) -> Option<u64> {
    if fb.pitch % 4 != 0 || fb.address == 0 || fb.address % 4 != 0 {
        return None;
    }
    if x >= fb.width || y >= fb.height {
        return None;
    }
    let offset = y.checked_mul(fb.pitch)?.checked_add(x.checked_mul(4)?)?;
    let end = offset.checked_add(4)?;
    let span = fb.height.checked_mul(fb.pitch)?;
    if end > span {
        return None;
    }
    let addr = fb.address.checked_add(offset)?;
    if addr % 4 != 0 {
        return None;
    }
    Some(addr)
}

fn pack(fb: &Framebuffer, red: u8, green: u8, blue: u8) -> u32 {
    channel(red, fb.red_mask_size, fb.red_mask_shift)
        | channel(green, fb.green_mask_size, fb.green_mask_shift)
        | channel(blue, fb.blue_mask_size, fb.blue_mask_shift)
}

fn channel(value: u8, size: u8, shift: u8) -> u32 {
    let shifted = if size >= 8 {
        value as u32
    } else {
        (value as u32) >> (8 - size)
    };
    (shifted & ((1u32 << size) - 1)) << shift
}

fn glyph(byte: u8) -> [u8; 8] {
    match byte {
        b'a' => [0x00, 0x00, 0x3c, 0x06, 0x3e, 0x66, 0x3e, 0x00],
        b'b' => [0x60, 0x60, 0x7c, 0x66, 0x66, 0x66, 0x7c, 0x00],
        b'd' => [0x06, 0x06, 0x3e, 0x66, 0x66, 0x66, 0x3e, 0x00],
        b'e' => [0x00, 0x00, 0x3c, 0x66, 0x7e, 0x60, 0x3c, 0x00],
        b'g' => [0x00, 0x00, 0x3e, 0x66, 0x66, 0x3e, 0x06, 0x3c],
        b'k' => [0x60, 0x60, 0x6c, 0x78, 0x6c, 0x66, 0x66, 0x00],
        b'l' => [0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x1c, 0x00],
        b'n' => [0x00, 0x00, 0x7c, 0x66, 0x66, 0x66, 0x66, 0x00],
        b'o' => [0x00, 0x00, 0x3c, 0x66, 0x66, 0x66, 0x3c, 0x00],
        b'p' => [0x00, 0x00, 0x7c, 0x66, 0x7c, 0x60, 0x60, 0x00],
        b'r' => [0x00, 0x00, 0x6c, 0x76, 0x60, 0x60, 0x60, 0x00],
        b's' => [0x00, 0x00, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x00],
        b't' => [0x30, 0x30, 0x7c, 0x30, 0x30, 0x30, 0x1c, 0x00],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    }
}
