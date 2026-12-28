// SPDX-License-Identifier: MIT OR Apache-2.0

//! Write guard. Deny by default. Writes only to the approved boot-medium
//! target inside `PDATA`. Denied writes go to the audit hook.
//!
//! Zero UUID, two matches, or a non-USB disk = read-only, except a QEMU
//! virtio-blk bind (`feature = "qemu"`), which is the Wave 3 storage path.
//!
//! `kernel_main` does not call this module. Limine `gpt_part_uuid` wiring
//! is an integrator request; this module takes the identity as arguments.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

/// GPT partition UUID length.
pub const UUID_LEN: usize = 16;

/// Boot-medium identity used by the guard.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootTarget {
    pub gpt_part_uuid: [u8; UUID_LEN],
    pub usb: u32,
    pub matches: u32,
}

impl BootTarget {
    pub const fn zero() -> Self {
        Self {
            gpt_part_uuid: [0; UUID_LEN],
            usb: 0,
            matches: 0,
        }
    }

    fn uuid_zero(&self) -> bool {
        let mut i = 0;
        while i < UUID_LEN {
            if self.gpt_part_uuid[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    fn same(&self, other: &BootTarget) -> bool {
        self.usb == other.usb
            && self.matches == other.matches
            && self.gpt_part_uuid == other.gpt_part_uuid
    }
}

static LOCK: AtomicBool = AtomicBool::new(false);
static mut READY: bool = false;
static mut ARMED: bool = false;
static mut TARGET: BootTarget = BootTarget::zero();
static mut PDATA_START: u64 = 0;
static mut PDATA_SECTORS: u64 = 0;
static mut COMMAND_ID: u64 = 0;

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

/// Install the guard in the deny-all state.
pub fn init() -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        READY = true;
        ARMED = false;
        TARGET = BootTarget::zero();
        PDATA_START = 0;
        PDATA_SECTORS = 0;
        COMMAND_ID = 0;
    }
    Ok(())
}

/// Record the `PDATA` LBA range. Writes stay denied until [`arm`].
pub fn set_pdata_range(start_lba: u64, sectors: u64) -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !READY {
            return Err("write guard not initialized");
        }
        if sectors == 0 {
            PDATA_START = 0;
            PDATA_SECTORS = 0;
            ARMED = false;
            return Err("pdata range empty");
        }
        PDATA_START = start_lba;
        PDATA_SECTORS = sectors;
    }
    Ok(())
}

/// Command id used when a denied write is audited.
pub fn set_command_id(command_id: u64) {
    let _g = lock();
    unsafe {
        COMMAND_ID = command_id;
    }
}

/// Current command id for the audit hook.
pub fn command_id() -> u64 {
    unsafe { COMMAND_ID }
}

/// Armed boot target, or zeros when deny-all.
pub fn armed_target() -> BootTarget {
    unsafe {
        if ARMED {
            TARGET
        } else {
            BootTarget::zero()
        }
    }
}

/// Arm writes to one approved boot target. Deny remains the default.
pub fn arm(target: BootTarget) -> Result<(), &'static str> {
    let _g = lock();
    unsafe {
        if !READY {
            return Err("write guard not initialized");
        }
        ARMED = false;
        TARGET = BootTarget::zero();
        if !identity_ok(&target) {
            return Err("write guard identity rejected");
        }
        if PDATA_SECTORS == 0 {
            return Err("write guard pdata unset");
        }
        TARGET = target;
        ARMED = true;
    }
    Ok(())
}

/// Drop the armed target. Writes return to deny-all.
pub fn disarm() {
    let _g = lock();
    unsafe {
        ARMED = false;
        TARGET = BootTarget::zero();
    }
}

/// True only for an approved boot-medium `PDATA` write.
pub fn allow_write(target: BootTarget, lba: u64, len: u64) -> bool {
    let _g = lock();
    unsafe {
        if !READY || !ARMED {
            return false;
        }
        let armed = TARGET;
        if !identity_ok(&target) || !armed.same(&target) {
            return false;
        }
        range_inside_pdata(lba, len)
    }
}

/// Record a denied write through the audit hook.
pub fn deny_write(command_id: u64) -> Result<(), &'static str> {
    let _ = crate::audit::append_denied_write(command_id);
    Ok(())
}

fn identity_ok(target: &BootTarget) -> bool {
    if target.uuid_zero() || target.matches != 1 {
        return false;
    }
    if target.usb != 0 {
        return true;
    }
    qemu_virtio_medium()
}

fn qemu_virtio_medium() -> bool {
    #[cfg(feature = "qemu")]
    {
        crate::virtio_blk::is_bound()
    }
    #[cfg(not(feature = "qemu"))]
    {
        false
    }
}

fn range_inside_pdata(lba: u64, len: u64) -> bool {
    unsafe {
        if PDATA_SECTORS == 0 || len == 0 {
            return false;
        }
        let end = match lba.checked_add(len) {
            Some(v) => v,
            None => return false,
        };
        let pdata_end = match PDATA_START.checked_add(PDATA_SECTORS) {
            Some(v) => v,
            None => return false,
        };
        lba >= PDATA_START && end <= pdata_end
    }
}
