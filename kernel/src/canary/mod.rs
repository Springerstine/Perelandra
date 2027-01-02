// SPDX-License-Identifier: MIT OR Apache-2.0

//! Injection tripwire. A canary string planted in a file blocks any
//! agent output that contains it. Before init every output is blocked.

#![allow(dead_code)]

use crate::sync::SpinLock;

pub const CANARY_MAX: usize = 64;
pub const CANARY_SLOTS: usize = 8;

struct Table {
    ready: bool,
    count: usize,
    bytes: [[u8; CANARY_MAX]; CANARY_SLOTS],
    lens: [usize; CANARY_SLOTS],
}

static TABLE: SpinLock<Table> = SpinLock::new(Table {
    ready: false, count: 0, bytes: [[0; CANARY_MAX]; CANARY_SLOTS], lens: [0; CANARY_SLOTS],
});

/// Install an empty table once. A second call cannot clear canaries.
pub fn init() -> Result<(), &'static str> {
    let mut t = TABLE.lock();
    if t.ready {
        return Err("canary table already installed");
    }
    t.ready = true;
    Ok(())
}

pub fn install(canary: &[u8]) -> Result<(), &'static str> {
    if canary.is_empty() || canary.len() > CANARY_MAX {
        return Err("canary length rejected");
    }
    let mut t = TABLE.lock();
    if !t.ready {
        return Err("canary table is not installed");
    }
    let n = t.count;
    if (0..n).any(|i| &t.bytes[i][..t.lens[i]] == canary) {
        return Ok(());
    }
    if n >= CANARY_SLOTS {
        return Err("canary table full");
    }
    t.bytes[n][..canary.len()].copy_from_slice(canary);
    t.lens[n] = canary.len();
    t.count += 1;
    Ok(())
}

pub fn output_blocked(output: &[u8]) -> bool {
    let t = TABLE.lock();
    !t.ready || (0..t.count).any(|i| output.windows(t.lens[i]).any(|w| w == &t.bytes[i][..t.lens[i]]))
}

pub fn check_output(output: &[u8]) -> Result<(), &'static str> {
    if output_blocked(output) { Err("canary tripwire blocked output") } else { Ok(()) }
}
