---
name: perelandra-qemu-test
description: Use when you build or boot Perelandra on QEMU. Check the pinned Rust, QEMU, and OVMF versions, run the serial checks, run the positive and negative boot tests, and verify the internal-drive write guard.
---

# Perelandra QEMU test

## When to use

- Use this skill before you open or update a pull request that can change boot, the kernel, or the runner.
- Use it when you must prove that the guest boots, that COM1 and COM2 match the expected lines, or that the write guard still holds.

## Pins

Read [CONTRIBUTING.md](../../../CONTRIBUTING.md) and [README.md](../../../README.md) before you run a check.

The tree pins these versions:

- Rust `1.100.0` in `rust-toolchain.toml`. `rustc --version` must show `rustc 1.100.0`.
- Target `x86_64-unknown-none`.
- QEMU `8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)`. The README pin for the `qemu-system-x86_64` binary is sha256 `8a35ccba41582fc6c38b9df85fc9e35fa1d42f414d2d7d8090ee9b2f5e7c0854`.
- OVMF Ubuntu `ovmf 2024.02-2ubuntu0.10`, file `/usr/share/ovmf/OVMF.fd`. `boot/ovmf.lock` pins sha256 `7104ea759145e347d036a48045c38a7c24fb8885b314a9366f61e5b682429186`.
- Limine `12.11.1`. `boot/limine.lock` holds the tarball and `BOOTX64.EFI` hashes.

Record the installed `rustc --version` and `qemu-system-x86_64 --version`. If a pin does not match, report the mismatch. Do not hide it.

`scripts/run.sh` needs these host tools: `cargo`, `curl`, `sha256sum`, `tar`, `sfdisk`, `mkfs.fat`, `mcopy`, `mmd`, `python3`, `qemu-system-x86_64`, and `timeout`.

## Local commands

Run these commands from the repository root.

Check the runner map:

```sh
python3 scripts/runner.py --test
```

A pass prints `ok: runner map`.

Build and boot on QEMU:

```sh
./scripts/run.sh
```

Force the TCG Skylake-Client CPU:

```sh
PERELANDRA_CPU=Skylake-Client ./scripts/run.sh
```

A pass ends with `ok: COM1 checks passed, runner ended (QEMU 33, grader decided)`.

Run the negative AVX2 boot:

```sh
PERELANDRA_CPU=qemu64 ./scripts/run.sh
```

A pass ends with `ok: AVX2 refused (qemu64), runner fail`. The guest must refuse AVX2. QEMU must exit 35.

`PERELANDRA_CPU=SandyBridge` is also a negative AVX2 boot in `scripts/run.sh`. A pass ends with `ok: AVX2 refused (SandyBridge), runner fail`.

Do not invent other boot commands. Do not weaken a check in `scripts/run.sh` or `scripts/runner.py`.

## Serial output

COM1 is the guest log. COM2 is the QEMU-only 16550. `scripts/run.sh` writes `build/com1.log` and `build/com2.log`.

On a positive boot, confirm these results:

- COM1 has `perelandra: hello from COM1`.
- COM1 has the GDT, IDT, paging, heap, AVX2, SMP, PCI, and kernel-band lines that `scripts/run.sh` checks.
- COM2 has `perelandra: COM2 ready`.
- `python3 scripts/runner.py check-log build/com1.log Skylake-Client` passes after a Skylake or default positive boot.
- QEMU exits 33. `scripts/runner.py` maps 33 to `ended`.

On a `qemu64` negative boot, confirm these results:

- COM1 has `perelandra: avx2 xsave is not available`.
- `python3 scripts/runner.py check-log build/com1.log qemu64` passes.
- QEMU exits 35. `scripts/runner.py` maps 35 to `fail`.

Any other QEMU status, including the 90-second timeout, is an error. An error is not a pass.

## Internal-drive write guard

P10-1 allows only virtio-blk `1af4:1001` and `1af4:1042`. Do not probe AHCI, NVMe, SATA, or IDE. Do not add a driver for those devices.

The current allow-list is in `kernel/src/pci.rs`. Read that file. Do not change it in a config-only task.

The default QEMU command in `scripts/run.sh` boots a USB disk with `qemu-xhci` and `usb-storage`. It does not attach virtio-blk, AHCI, NVMe, SATA, or IDE.

On a positive boot, `scripts/run.sh` requires a cleared AHCI PCI command read-back for ICH9 `8086:2922`. It also requires `perelandra: pci readback ok cleared` with a count of at least 1.

To verify the guard:

1. Read `kernel/src/pci.rs` and confirm that the only virtio-blk IDs are `1af4:1001` and `1af4:1042`.
2. Confirm that the tree has no AHCI, NVMe, SATA, or IDE probe or driver.
3. Run `./scripts/run.sh` and confirm that the AHCI command register is cleared.
4. If a change adds a disk path, fail closed unless that path stays inside the P10-1 allow-list.

## Report

Put the tested commit SHA, each command, and each result in the pull request report. If a check cannot run, say why.
