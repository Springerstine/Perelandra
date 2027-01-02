#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the kernel, pack a USB disk image, and boot it on QEMU q35 + OVMF.
# COM1 is stdout. COM2 is a UNIX-socket 16550 with no host bridge on the other end.
# PERELANDRA_CPU selects the guest CPU. Empty keeps KVM host, or Skylake-Client
# on TCG. qemu64 and SandyBridge are negative AVX2 boots: the guest must
# refuse and QEMU must exit 35.
# PERELANDRA_SCENARIO selects a Wave 3 scenario. See scripts/w3host.py.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

lock="$root/boot/limine.lock"
build="$root/build"
timeout_s="${PERELANDRA_TIMEOUT:-90}"
# Escaped host logs stop at 1 MiB of guest text.
log_cap=$((1024 * 1024))

pin() {
    sed -n "s/^$1=//p" "$lock" | head -n 1
}

need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "missing host tool: $1" >&2
        exit 1
    fi
}

for tool in cargo curl sha256sum tar sfdisk mkfs.fat mcopy mmd python3 qemu-system-x86_64 timeout; do
    need "$tool"
done

echo "rustc: $(rustc --version)"

profile="${PERELANDRA_PROFILE:-release}"
case "$profile" in
    release | debug) ;;
    *)
        echo "PERELANDRA_PROFILE must be release or debug" >&2
        exit 1
        ;;
esac
echo "profile: ${profile}"

scenario="${PERELANDRA_SCENARIO:-main}"
case "$scenario" in
    main | replay | deny-mount | timeout | no-flush | dup-uuid | wrong-uuid | two-disks | no-disk | bad-audit | audit-gap | bad-store) ;;
    *)
        echo "unknown PERELANDRA_SCENARIO: ${scenario}" >&2
        exit 1
        ;;
esac
echo "scenario: ${scenario}"

version=$(pin version)
url=$(pin url)
sum=$(pin sha256)
efi_name=$(pin efi)
efi_sum=$(pin efi_sha256)
case "$url" in
    https://*) ;;
    *)
        echo "Limine URL is not https: ${url}" >&2
        exit 1
        ;;
esac

mkdir -p "$build/limine"
tarball="$build/limine/limine-binary.tar.xz"
if [[ ! -f "$tarball" ]] || ! echo "${sum}  ${tarball}" | sha256sum -c - >/dev/null 2>&1; then
    echo "fetching Limine ${version}"
    curl --proto '=https' --tlsv1.2 --proto-redir '=https' -fsSL -o "${tarball}.partial" "$url"
    mv "${tarball}.partial" "$tarball"
fi
echo "${sum}  ${tarball}" | sha256sum -c -

tar -xJf "$tarball" -C "$build/limine" "limine-binary/${efi_name}"
efi="$build/limine/limine-binary/${efi_name}"
echo "${efi_sum}  ${efi}" | sha256sum -c -

if [[ "$profile" == "release" ]]; then
    cargo build --release --locked --target x86_64-unknown-none -p kernel --features qemu
else
    cargo build --locked --target x86_64-unknown-none -p kernel --features qemu
fi
kernel="$root/target/x86_64-unknown-none/${profile}/kernel"
if [[ ! -f "$kernel" ]]; then
    echo "kernel ELF missing: $kernel" >&2
    exit 1
fi

# GPT disk with one EFI System Partition. The whole-disk FAT image is written
# at LBA 2048. OVMF reads it as a USB stick (qemu-xhci). Ubuntu's OVMF 2024.02
# has no virtio-blk driver, so firmware cannot boot an if=virtio disk.
img="$build/perelandra.img"
esp="$build/esp.img"
rm -f "$img" "$esp"
truncate -s 64M "$img"
# Leave the backup GPT header at the end of the disk. Omitting size lets
# sfdisk stop at the last usable sector.
sfdisk "$img" <<EOF >/dev/null
label: gpt
unit: sectors
start=2048, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=6E0B5D1C-4F2A-4C8E-9B37-A1D2C3E4F506, name=ESP
EOF
part_sectors=$(sfdisk -J "$img" | python3 -c 'import json,sys; print(json.load(sys.stdin)["partitiontable"]["partitions"][0]["size"])')
truncate -s $((part_sectors * 512)) "$esp"
mkfs.fat -F 32 -n PERELANDRA "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/boot
mcopy -i "$esp" "$efi" ::/EFI/BOOT/BOOTX64.EFI
conf="$build/limine.conf"
cp "$root/boot/limine.conf" "$conf"
if [[ "$scenario" != "main" ]]; then
    echo "    cmdline: ${scenario}" >>"$conf"
fi
mcopy -i "$esp" "$conf" ::/EFI/BOOT/limine.conf
mcopy -i "$esp" "$conf" ::/boot/limine.conf
mcopy -i "$esp" "$kernel" ::/boot/kernel
dd if="$esp" of="$img" bs=512 seek=2048 conv=notrunc status=none
# The data disk carries the same partition UUID as the boot ESP. The SATA
# and NVMe decoys carry it too and must stay unchanged.
python3 "$root/scripts/w3host.py" prepare "$scenario" "$build" "$img"

ovmf="${OVMF:-}"
if [[ -z "$ovmf" ]]; then
    for candidate in \
        /usr/share/ovmf/OVMF.fd \
        /usr/share/OVMF/OVMF.fd \
        /usr/share/qemu/OVMF.fd
    do
        if [[ -f "$candidate" ]]; then
            ovmf=$candidate
            break
        fi
    done
fi
if [[ -z "$ovmf" || ! -f "$ovmf" ]]; then
    echo "OVMF.fd not found; set OVMF=/path/to/OVMF.fd" >&2
    exit 1
fi
ovmf_sum=$(sed -n 's/^sha256=//p' "$root/boot/ovmf.lock" | head -n 1)
if [[ -z "$ovmf_sum" ]]; then
    echo "boot/ovmf.lock has no sha256" >&2
    exit 1
fi

# COM2 socket for the later QEMU-only host bridge. Nothing speaks the
# bridge protocol. The directory is per-run, mode 0700, and not under /tmp.
umask 077
rundir=$(mktemp -d "${XDG_RUNTIME_DIR:-$HOME}/perelandra.XXXXXX")
chmod 0700 "$rundir"
cleanup() {
    if [[ -n "${reader:-}" ]]; then
        kill "$reader" 2>/dev/null || true
    fi
    rm -rf "$rundir"
}
# The trap is armed before the copy is hashed, so a bad hash still deletes it.
trap cleanup EXIT
ovmf_copy="$rundir/OVMF.fd"
cp -- "$ovmf" "$ovmf_copy"
echo "${ovmf_sum}  ${ovmf_copy}" | sha256sum -c -
echo "ovmf copy: ${ovmf_copy}"
com2_log="$build/com2.log"
: >"$com2_log"
python3 - "$rundir/com2.sock" "$com2_log" "$log_cap" <<'PY' &
import socket, sys, time
path, out, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
deadline = time.time() + 30
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
while True:
    try:
        sock.connect(path)
        break
    except OSError:
        if time.time() > deadline:
            sys.exit(1)
        time.sleep(0.02)
written = 0
with open(out, "wb") as fh:
    while True:
        data = sock.recv(4096)
        if not data:
            break
        if written >= cap:
            continue
        room = cap - written
        chunk = data[:room]
        fh.write(chunk)
        fh.flush()
        written += len(chunk)
PY
reader=$!

qemu=(
    qemu-system-x86_64
    -machine q35
    -smp 2
    -bios "$ovmf_copy"
    -drive if=none,id=boot,format=raw,file="$img"
    -device qemu-xhci,id=xhci
    -device usb-storage,bus=xhci.0,drive=boot,bootindex=0
    -nic none
    -display none
    -no-reboot
    -no-shutdown
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
    -chardev socket,id=com2,path="$rundir/com2.sock",server=on,wait=off
    -serial stdio
    -serial chardev:com2
    -qmp unix:"$rundir/qmp.sock",server=on,wait=off
    -drive if=none,id=sata,format=raw,file="$build/sata.img"
    -device ide-hd,drive=sata,bus=ide.0
    -drive if=none,id=nvme,format=raw,file="$build/nvme.img"
    -device nvme,drive=nvme,serial=decoy0
)
blk="virtio-blk-pci,drive=data,disable-legacy=on,serial=perelandra0"
case "$scenario" in
    no-disk) ;;
    no-flush)
        qemu+=(-drive if=none,id=data,format=raw,file="$build/data.img" -device "$blk,write-cache=off,config-wce=off")
        ;;
    two-disks)
        qemu+=(-drive if=none,id=data,format=raw,file="$build/data.img" -device "$blk"
            -drive if=none,id=data2,format=raw,file="$build/data2.img" -device virtio-blk-pci,drive=data2)
        ;;
    replay)
        # The transitional ID 1af4:1001 also works through the modern caps.
        qemu+=(-drive if=none,id=data,format=raw,file="$build/data.img" -device virtio-blk-pci,drive=data,disable-legacy=off)
        ;;
    *)
        qemu+=(-drive if=none,id=data,format=raw,file="$build/data.img" -device "$blk")
        ;;
esac
cpu_case="${PERELANDRA_CPU:-}"
avx_refuse=""
case "$cpu_case" in
    "")
        if [[ -r /dev/kvm && -w /dev/kvm ]]; then
            qemu+=(-m 4G -cpu host -enable-kvm)
            echo "accel: kvm (-m 4G -cpu host)"
        else
            qemu+=(-m 512M -cpu Skylake-Client,pcid=off,x2apic=off,tsc-deadline=off,hle=off,invpcid=off,rtm=off,xsavec=off -accel tcg)
            echo "accel: tcg (-m 512M -cpu Skylake-Client with TCG-unsupported bits off; /dev/kvm is not usable)"
        fi
        ;;
    Skylake-Client)
        qemu+=(-m 512M -cpu Skylake-Client,pcid=off,x2apic=off,tsc-deadline=off,hle=off,invpcid=off,rtm=off,xsavec=off -accel tcg)
        echo "accel: tcg (-m 512M -cpu Skylake-Client with TCG-unsupported bits off)"
        ;;
    qemu64)
        qemu+=(-m 512M -cpu qemu64 -accel tcg)
        echo "accel: tcg (-m 512M -cpu qemu64; negative AVX2 run)"
        avx_refuse='^perelandra: avx2 xsave is not available(\\x0d)?$'
        ;;
    SandyBridge)
        qemu+=(-m 512M -cpu SandyBridge -accel tcg)
        echo "accel: tcg (-m 512M -cpu SandyBridge; negative AVX2 run)"
        avx_refuse='^perelandra: avx2 avx2 is not available(\\x0d)?$'
        ;;
    *)
        echo "PERELANDRA_CPU must be empty, Skylake-Client, qemu64, or SandyBridge" >&2
        exit 1
        ;;
esac

log="$build/com1.log"
: >"$log"
echo "qemu: ${qemu[*]}"
set +e
# The driver escapes COM1 with serial_text.py and enforces the timeout.
python3 -u "$root/scripts/w3host.py" drive "$scenario" "$rundir/qmp.sock" "$timeout_s" "$log_cap" -- "${qemu[@]}" \
    | tee "$log"
pipe_status=("${PIPESTATUS[@]}")
set -e
qemu_status=${pipe_status[0]}
if [[ "${pipe_status[1]}" -ne 0 ]]; then
    echo "COM1 log write failed: ${pipe_status[1]}" >&2
    exit 1
fi
runner_class=$(python3 "$root/scripts/runner.py" classify "$qemu_status")
echo "runner: ${qemu_status} ${runner_class}"
if [[ "$runner_class" == "error" ]]; then
    echo "runner error (timeout, crash, or unexpected exit), not a pass" >&2
    exit 2
fi

wait "$reader" || true
echo "qemu exit: ${qemu_status}"
echo "---- COM2 (escaped) ----"
python3 -u "$root/scripts/serial_text.py" print "$com2_log" "$log_cap"
if ! grep -F "perelandra: hello from COM1" "$log" >/dev/null; then
    echo "COM1 log has no hello line" >&2
    exit 1
fi
if ! grep -F "tss limit 103 iopb 104 iopl 0" "$log" >/dev/null; then
    echo "COM1 log has no GDT/TSS line" >&2
    exit 1
fi
# Anchor the count. A fixed-string search for "handled 2" also matches
# "handled 20". The host escape writes CR as the four characters \x0d.
if ! grep -E '^perelandra: idt breakpoint handled 2(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no two-breakpoint line" >&2
    exit 1
fi
if ! grep -F "perelandra: paging pg 1 pae 1 nx 1" "$log" | grep -F "wp 1" | grep -F "pge 1" | grep -F "wx ok" >/dev/null; then
    echo "COM1 log has no paging line" >&2
    exit 1
fi
if ! grep -F "perelandra: w+x rejected" "$log" >/dev/null; then
    echo "COM1 log has no W+X rejection" >&2
    exit 1
fi
if ! grep -F "perelandra: stack switch rsp " "$log" >/dev/null; then
    echo "COM1 log has no kernel stack switch" >&2
    exit 1
fi
if ! grep -F "perelandra: stack guards kernel " "$log" >/dev/null; then
    echo "COM1 log has no stack guard line" >&2
    exit 1
fi
if ! grep -F "read 0xc0ffee11" "$log" | grep -F "read 0x11eef00c ok" >/dev/null; then
    echo "COM1 log has no heap round trip" >&2
    exit 1
fi
if ! grep -F "zero 0x00000000" "$log" >/dev/null; then
    echo "COM1 log has no zeroed alloc" >&2
    exit 1
fi
if ! grep -E '^perelandra: stack overflow df 1(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no stack overflow double fault" >&2
    exit 1
fi
if [[ -n "$avx_refuse" ]]; then
    if [[ "$runner_class" != "fail" ]]; then
        echo "expected runner fail (QEMU 35), got ${qemu_status} ${runner_class}" >&2
        exit 1
    fi
    if ! grep -E "$avx_refuse" "$log" >/dev/null; then
        echo "COM1 log has no expected AVX2 refusal" >&2
        exit 1
    fi
    if [[ "$cpu_case" == "qemu64" ]]; then
        if ! python3 "$root/scripts/runner.py" check-log "$log" qemu64; then
            echo "COM1 log failed runner.py check-log" >&2
            exit 1
        fi
    fi
    echo "ok: AVX2 refused (${cpu_case}), runner fail"
    exit 0
fi
if ! grep -E '^perelandra: avx2 xsave 1 avx 1 avx2 1 osxsave 1 xcr0 0x00000007(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no AVX2 line" >&2
    exit 1
fi
if ! grep -E '^perelandra: xsave area 0x[0-9a-f]{8} osfxsr 1 osxmmexcpt 1 mp 1 em 0 ts 0 fcw 0x0000037f mxcsr 0x00001f80(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no XSAVE setup line" >&2
    exit 1
fi
if ! grep -E '^perelandra: xsave save restore ok(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no XSAVE save/restore line" >&2
    exit 1
fi
if ! grep -E '^perelandra: mp cpus 2(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no two-CPU count" >&2
    exit 1
fi
if ! grep -E '^perelandra: cpu 0 lapic 0x[0-9a-f]{8}( bsp)?(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no cpu 0 line" >&2
    exit 1
fi
if ! grep -E '^perelandra: cpu 1 lapic 0x[0-9a-f]{8}( bsp)?(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no cpu 1 line" >&2
    exit 1
fi
if ! grep -E '^perelandra: cpu [01] lapic 0x[0-9a-f]{8} bsp(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no bootstrap CPU line" >&2
    exit 1
fi
# DA-PER10-1: the AHCI function is ICH9 8086:2922. Match a full COM1 line
# so a later substring cannot stand in for the command-register read-back.
if ! grep -E '^perelandra: pci dev [0-9]+ func [0-9]+ id 0x00008086:0x00002922 cmd 0x[0-9a-f]{8} io 0 mem 0 bm 0 cleared(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no cleared AHCI PCI command read-back" >&2
    exit 1
fi
if ! grep -E '^perelandra: pci dev [0-9]+ func [0-9]+ id 0x[0-9a-f]{8}:0x[0-9a-f]{8} cmd 0x[0-9a-f]{8} io 0 mem 0 bm 0 cleared(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no cleared PCI command read-back" >&2
    exit 1
fi
if ! grep -E '^perelandra: pci readback ok cleared [1-9][0-9]*(\\x0d)?$' "$log" >/dev/null; then
    echo "COM1 log has no PCI read-back line" >&2
    exit 1
fi
if ! grep -F "perelandra: limine framebuffer revision " "$log" >/dev/null; then
    echo "COM1 log has no framebuffer revision" >&2
    exit 1
fi
if ! grep -F "perelandra: kernel band" "$log" >/dev/null; then
    echo "COM1 log has no kernel band line" >&2
    exit 1
fi
if ! grep -F "band pixel" "$log" | grep -F " glyph " | grep -F " ok" >/dev/null; then
    echo "COM1 log has no band pixel read-back" >&2
    exit 1
fi
if ! grep -F "perelandra: COM2 ready" "$com2_log" >/dev/null; then
    echo "COM2 log has no ready line" >&2
    exit 1
fi
if [[ "$runner_class" != "ended" ]]; then
    echo "runner: guest failed (${qemu_status} ${runner_class})" >&2
    exit 1
fi
check_cpu="${cpu_case:-Skylake-Client}"
if [[ "$check_cpu" == "SandyBridge" ]]; then
    check_cpu="Skylake-Client"
fi
if ! python3 "$root/scripts/runner.py" check-log "$log" "$check_cpu"; then
    echo "COM1 log failed runner.py check-log" >&2
    exit 1
fi
if ! python3 "$root/scripts/w3host.py" verify "$scenario" "$build" "$log" "$kernel"; then
    echo "Wave 3 checks failed" >&2
    exit 1
fi
echo "ok: COM1 checks passed, runner ended (QEMU 33, grader decided)"
