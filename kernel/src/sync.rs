// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spinlock for kernel state.
//!
//! The holder runs with interrupts off. A waiter answers any pending TLB
//! shootdown, so a CPU that spins with interrupts off cannot deadlock a
//! shootdown.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

pub struct SpinLock<T> {
    held: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `held` gives one CPU at a time access to `value`.
unsafe impl<T: Send> Sync for SpinLock<T> {}

pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    flags: u64,
}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            held: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let flags = irq_save();
        while self
            .held
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_wait();
        }
        Guard { lock: self, flags }
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.held.store(false, Ordering::Release);
        irq_restore(self.flags);
    }
}

/// One turn of a busy wait. Answers a pending shootdown.
pub fn spin_wait() {
    crate::sched::poll_shootdown();
    core::hint::spin_loop();
}

pub fn irq_save() -> u64 {
    let flags: u64;
    unsafe {
        core::arch::asm!("pushfq", "pop {flags}", "cli", flags = out(reg) flags);
    }
    flags
}

pub fn irq_restore(flags: u64) {
    if flags & (1 << 9) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nostack));
        }
    }
}

pub fn get_u32(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(b)
}

pub fn get_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

pub fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn get_digest(buf: &[u8], off: usize) -> crate::sha512::Digest {
    let mut d = [0u8; crate::sha512::DIGEST_LEN];
    d.copy_from_slice(&buf[off..off + crate::sha512::DIGEST_LEN]);
    d
}

pub fn put_bytes(buf: &mut [u8], off: usize, v: &[u8]) {
    buf[off..off + v.len()].copy_from_slice(v);
}
