# Perelandra

Perelandra is an AI-native x86-64 operating system written in Rust. This tree boots a `no_std` kernel with Limine on QEMU q35 + OVMF. The BSP loads its own GDT, IDT, and TSS, then its own 4-level page tables and a frame heap. The kernel then starts a second CPU and runs a scheduler and a ring-3 test. The QEMU build also mounts a virtio data disk and tests a ring-3 agent that acts only through a broker and a human approval gate. [docs/agent-without-keys.md](docs/agent-without-keys.md) describes that design. COM1 (`0x3F8`) is the log, COM2 (`0x2F8`) is the QEMU-only 16550 a host bridge may use later, and the kernel draws one status line on the Limine framebuffer.

The code is dual-licensed under MIT OR Apache-2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The bootloader is [Limine](https://github.com/Limine-Bootloader/Limine) 12.11.1 (BSD-2-Clause). `scripts/run.sh` downloads that binary release and checks its hash. The kernel links no third-party crates.

## Pins

| Piece | Pin |
|---|---|
| Rust | `1.100.0` in `rust-toolchain.toml` (stable, 2026-11-12). `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| Target | `x86_64-unknown-none` |
| Limine | 12.11.1, boot-protocol base revision 6. Hashes in `boot/limine.lock` |
| QEMU | verified with `8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)`, sha256 `8a35ccba41582fc6c38b9df85fc9e35fa1d42f414d2d7d8090ee9b2f5e7c0854`. Informational only. `scripts/run.sh` does not enforce it. |
| OVMF | verified with Ubuntu `ovmf 2024.02-2ubuntu0.10`, `/usr/share/ovmf/OVMF.fd`, sha256 `7104ea759145e347d036a48045c38a7c24fb8885b314a9366f61e5b682429186` |

## Build and run

[CONTRIBUTING.md](CONTRIBUTING.md) lists the host tools and the test commands.

```sh
./scripts/run.sh
```

That command:

1. Checks the Limine 12.11.1 tarball and `BOOTX64.EFI` against `boot/limine.lock`.
2. Builds the QEMU kernel: `cargo build --release --locked --target x86_64-unknown-none -p kernel --features qemu`.
3. Writes a 64 MiB GPT disk with one EFI System Partition and the kernel on it. `scripts/w3host.py` writes a 4 MiB virtio data disk and two decoy disks.
4. Copies `/usr/share/ovmf/OVMF.fd` (or `OVMF=`) into the 0700 run directory, checks that copy against `boot/ovmf.lock`, and boots the copy.
5. Boots QEMU. With `/dev/kvm` openable, the script's argv is:

```text
qemu-system-x86_64 -machine q35 -smp 2 -bios "$RUNDIR/OVMF.fd" \
  -drive if=none,id=boot,format=raw,file=build/perelandra.img \
  -device qemu-xhci,id=xhci \
  -device usb-storage,bus=xhci.0,drive=boot,bootindex=0 \
  -nic none -display none -no-reboot -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -chardev socket,id=com2,path="$RUNDIR/com2.sock",server=on,wait=off \
  -serial stdio -serial chardev:com2 \
  -qmp unix:"$RUNDIR/qmp.sock",server=on,wait=off \
  -drive if=none,id=sata,format=raw,file=build/sata.img \
  -device ide-hd,drive=sata,bus=ide.0 \
  -drive if=none,id=nvme,format=raw,file=build/nvme.img \
  -device nvme,drive=nvme,serial=decoy0 \
  -drive if=none,id=data,format=raw,file=build/data.img \
  -device virtio-blk-pci,drive=data,disable-legacy=on,serial=perelandra0 \
  -m 4G -cpu host -enable-kvm
```

`$RUNDIR` is a fresh directory, mode 0700, created with `umask 077` under `$XDG_RUNTIME_DIR` or `$HOME`. The OVMF image QEMU boots is `$RUNDIR/OVMF.fd`, and its sha256 is `7104ea759145e347d036a48045c38a7c24fb8885b314a9366f61e5b682429186`. COM2 is the socket in that directory. No process speaks a host-bridge protocol on it.

`scripts/w3host.py drive` runs QEMU. When a boot test prints `perelandra: test input <action>`, the driver presses keys through QMP or writes to COM1. It follows a fixed script for each scenario. After the boot, `scripts/w3host.py verify` checks the markers and the disks.

Firmware boot uses a USB disk (`qemu-xhci` and `usb-storage`) so this OVMF build, which has no virtio-blk driver, can read the ESP. The guest has no NIC.

COM1 (ISA 0x3F8) and COM2 (ISA 0x2F8) are programmed only with `--features qemu`, and so is the write to port `0xF4`. That feature is the QEMU build. The virtio-blk driver, the approval prompts, and the Wave 3 boot tests also need it. `kernel_main` runs `cli`, checks that IF is clear, and masks both 8259 controllers.

The guest escapes COM1. The runner escapes COM1 and COM2 before the host terminal: printable ASCII passes through, `\` becomes `\\`, and any other byte becomes `\xHH`. A newline stays a newline. `build/com1.log` and `build/com2.log` each stop at 1 MiB. `build/com2.log` holds raw bytes. A passing run prints:

```text
perelandra: hello from COM1
perelandra: COM1 0x3F8 COM2 0x2F8
perelandra: if clear pic masked
perelandra: stack switch rsp <rsp> guard <guard> top <top>
perelandra: gdt limit 39 cs 0x00000008 tr 0x00000018 tss limit 103 iopb 104 iopl 0
perelandra: idt limit 4095
perelandra: idt breakpoint handled 2
perelandra: paging pg 1 pae 1 nx 1 wp 1 pge 1 wx ok cr3 <phys> guard <virt>
perelandra: smep <n> smap <n>
perelandra: w+x rejected
perelandra: stack guards kernel <virt> df <virt> nmi <virt> mc <virt>
perelandra: heap <virt> zero 0x00000000 write 0xc0ffee11 read 0xc0ffee11 free <virt> write 0x11eef00c read 0x11eef00c ok
perelandra: stack overflow df 1
perelandra: avx2 xsave 1 avx 1 avx2 1 osxsave 1 xcr0 0x00000007
perelandra: xsave area <size> osfxsr 1 osxmmexcpt 1 mp 1 em 0 ts 0 fcw 0x0000037f mxcsr 0x00001f80
perelandra: xsave save restore ok
perelandra: mp cpus 2
perelandra: cpu 0 lapic 0x........ bsp
perelandra: cpu 1 lapic 0x........
perelandra: pci dev <n> func <n> id 0x........:0x........ cmd 0x........ io 0 mem 0 bm 0 cleared
perelandra: pci dev <n> func <n> id 0x........:0x........ cmd 0x........ io <n> mem <n> bm <n> allow
perelandra: pci readback ok cleared <n>
perelandra: limine framebuffer revision <n> hhdm <n> memmap <n>
perelandra: kernel band "perelandra kernel band" <width>x<height>
perelandra: band pixel 0x........ glyph 0x........ ok
perelandra: avx2 xsave thread switch ok
perelandra: utest cap invoke ok
perelandra: utest b-5 gp 13
perelandra: utest bad ptr fault
perelandra: ring-3 SYS_CAP_INVOKE ok
perelandra: B-5 ring-3 out #GP caught
perelandra: #PF bad-pointer recovery ERR_FAULT
perelandra: sha512 vectors 8 ok
perelandra: boot build <sha512>
perelandra: input ps2 keyboard ready
perelandra: w2exit tlb shootdown two cpus ok
perelandra: smp shootdown during lock wait ok
perelandra: smp shootdown timeout quarantine ok
perelandra: smp stack rollback ok
perelandra: smp clean xsave template ok
perelandra: smp cross-cpu thread stop ok
perelandra: w2exit nmi swapgs ok
perelandra: storage guard default deny ok
perelandra: storage probed audit 0 records 0 torn 0
perelandra: preview mount data disk read-write for this boot
perelandra: approval <id> digest <sha512> keys enter=approve esc=deny
perelandra: test input approve
perelandra: audit anchor seq <n> head <sha512>
perelandra: storage mount ok
perelandra: storage guard ranges ok
perelandra: w2exit one token one commit
perelandra: smp ring-3 munmap and thread create ok
perelandra: awk 1 ring-3 no ambient authority ok
perelandra: awk 2 broker pipeline and receipt ok
perelandra: awk 3 preview and human undo ok
perelandra: agent answer all clear
perelandra: awk 4 canary tripwire ok
perelandra: kernel band "perelandra agent stopped" <width>x<height>
perelandra: killswitch tripped
perelandra: awk 5 kill switch ok
perelandra: storage fault injection ok
perelandra: audit verify ok
perelandra: limine base revision 6
```

The list above leaves out most preview, approval, input, anchor, and band lines. `MARKERS` in `scripts/w3host.py` is the full checked list for Wave 3.

The kernel writes only `perelandra: COM2 ready` to COM2. Firmware output can come before it. The kernel paints that same band text on the framebuffer. With `--features qemu`, a finished guest writes `0x10` to port `0xF4` and QEMU exits 33 (`(0x10 << 1) | 1`). A failure or a panic writes `0x11` and QEMU exits 35. `scripts/runner.py` maps 33 to "ended" (the COM1 checks are the grader) and 35 to failure. Any other status, including the timeout (90 seconds by default, or `PERELANDRA_TIMEOUT` in whole seconds), is an error and is not a pass. The driver returns 124 on timeout and 125 on a driver error. `boot/limine.conf` sets `serial: yes` and `editor_enabled: no`.

Without KVM the script uses `-accel tcg -cpu Skylake-Client` with the bits this TCG build rejects turned off (`pcid`, `x2apic`, `tsc-deadline`, `hle`, `invpcid`, `rtm`, `xsavec`), and `-m 512M`. A boot with `-cpu qemu64,+xsave,+avx,+avx2` did not finish. Where it stops, and the cause, are unknown. `-cpu host` already exposes AVX2. `PERELANDRA_CPU=qemu64` and `PERELANDRA_CPU=SandyBridge` are negative boots: the guest refuses AVX2 and QEMU exits 35.

## Layout

```text
kernel/          no_std kernel crate
boot/limine.conf Limine menu (serial on, editor off)
boot/limine.lock pinned bootloader URL and hashes
boot/ovmf.lock   pinned OVMF sha256
scripts/run.sh   fetch, build, image, QEMU
scripts/runner.py  isa-debug-exit map (33 ended, 35 fail, else error) and COM1 marker checks
scripts/serial_text.py  host escape for COM1 and COM2
scripts/w3host.py  data disks, QEMU key driver, and disk verifier
docs/agent-without-keys.md  agent, approval, audit, and storage design
```

The only disk driver is virtio-blk in the QEMU build. This tree has no host bridge, network stack, or model file.
