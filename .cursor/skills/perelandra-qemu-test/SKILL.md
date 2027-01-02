---
name: perelandra-qemu-test
description: Use when you build or boot Perelandra on QEMU. Check the pinned Rust, QEMU, and OVMF versions, run the serial checks, run the positive and negative boot tests, and verify the internal-drive write guard.
---

# Perelandra QEMU test

Use this skill for each pull request that can change boot, the kernel, or the runner.

## Pins

- `rust-toolchain.toml` pins Rust. `rustc --version` must match it.
- `boot/limine.lock` and `boot/ovmf.lock` pin Limine and OVMF. `scripts/run.sh` enforces these pins.
- [README.md](../../../README.md) records the verified QEMU version. `scripts/run.sh` does not enforce it.
- Record `rustc --version` and `qemu-system-x86_64 --version`. Report each mismatch.

## Local commands

Run the commands in [CONTRIBUTING.md](../../../CONTRIBUTING.md). Use only the boot commands that `scripts/run.sh` supports.

`PERELANDRA_CPU=SandyBridge ./scripts/run.sh` is an optional negative AVX2 boot. A pass ends with `ok: AVX2 refused (SandyBridge), runner fail`.

`PERELANDRA_SCENARIO=<name> ./scripts/run.sh` runs one storage or approval scenario. [docs/agent-without-keys.md](../../../docs/agent-without-keys.md) lists them. Run the default boot first.

## Serial output

`scripts/run.sh` runs the COM1, COM2, `check-log`, and `w3host.py verify` checks itself. Read its last line.

- `build/com1.log` holds escaped COM1 output.
- `build/com2.log` holds raw COM2 bytes. Print it with `python3 scripts/serial_text.py print build/com2.log 1048576`.
- Each boot overwrites both logs and `build/data.img`.
- QEMU exit 33 means `ended`. The COM1 checks decide the result. Exit 35 means `fail`.
- Any other status, including the timeout (90 seconds by default), is an error. `scripts/w3host.py drive` returns 124 on timeout and 125 when the input script or QMP fails.

## M1 Max host

The M1 Max is an arm64 host. It can run the x86-64 guest only with QEMU TCG emulation.

- Use `PERELANDRA_CPU=Skylake-Client ./scripts/run.sh` for the positive boot. In an arm64 Linux VM with `/dev/kvm`, the default command tries KVM and fails.
- Provide every tool that `scripts/run.sh` requires, including GNU `timeout`, `sha256sum`, `sfdisk`, and `mkfs.fat`. `.cursor/install-tools.sh` needs apt.
- Set `OVMF` to a copy of the exact file that `boot/ovmf.lock` pins.
- If the host cannot meet these conditions, run the boot tests on an x86-64 Linux host.
- A worker never auto-stops while it is busy. Do not add an idle stop that can end an active run.

## Internal-drive write guard

P10-1 allows only virtio-blk `1af4:1001` and `1af4:1042` for block devices. Do not probe AHCI, NVMe, SATA, or IDE. Do not add a driver for those devices.

`kernel/src/pci.rs` holds the allow-list. It also allows qemu-xhci and QEMU display devices. Do not change it in a config-only task.

`scripts/run.sh` boots a USB disk. It also attaches a virtio-blk data disk, a SATA decoy, and an NVMe decoy. The q35 machine has a built-in ICH9 AHCI controller (`8086:2922`). A positive boot requires its command register to be cleared.

To verify the guard:

1. Confirm that the only virtio IDs in `kernel/src/pci.rs` are `1af4:1001` and `1af4:1042`.
2. Confirm that the tree has no AHCI, NVMe, SATA, or IDE probe or driver.
3. Run a positive boot. Confirm that COM1 shows `id 0x00008086:0x00002922` with `io 0 mem 0 bm 0 cleared`.
4. Confirm that the run prints `ok: SATA and NVMe decoy disks unchanged (SHA-512)`.
5. If a change adds a disk path, fail closed unless that path stays inside the P10-1 allow-list.

## Report

Follow `local-test-and-handoff`.
