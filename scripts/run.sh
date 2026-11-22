#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the kernel, pack a USB disk image, and boot it on QEMU q35 + OVMF.
# COM1 is stdout. COM2 is a UNIX-socket 16550 with no host bridge on the other end.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

lock="$root/boot/limine.lock"
build="$root/build"
timeout_s="${PERELANDRA_TIMEOUT:-90}"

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

version=$(pin version)
url=$(pin url)
sum=$(pin sha256)
efi_name=$(pin efi)
efi_sum=$(pin efi_sha256)

mkdir -p "$build/limine"
tarball="$build/limine/limine-binary.tar.xz"
if [[ ! -f "$tarball" ]] || ! echo "${sum}  ${tarball}" | sha256sum -c - >/dev/null 2>&1; then
    echo "fetching Limine ${version}"
    curl -fsSL -o "${tarball}.partial" "$url"
    mv "${tarball}.partial" "$tarball"
fi
echo "${sum}  ${tarball}" | sha256sum -c -

tar -xJf "$tarball" -C "$build/limine" "limine-binary/${efi_name}"
efi="$build/limine/limine-binary/${efi_name}"
echo "${efi_sum}  ${efi}" | sha256sum -c -

if [[ "$profile" == "release" ]]; then
    cargo build --release --locked --target x86_64-unknown-none
else
    cargo build --locked --target x86_64-unknown-none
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
start=2048, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=ESP
EOF
part_sectors=$(sfdisk -J "$img" | python3 -c 'import json,sys; print(json.load(sys.stdin)["partitiontable"]["partitions"][0]["size"])')
truncate -s $((part_sectors * 512)) "$esp"
mkfs.fat -F 32 -n PERELANDRA "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/boot
mcopy -i "$esp" "$efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$root/boot/limine.conf" ::/EFI/BOOT/limine.conf
mcopy -i "$esp" "$root/boot/limine.conf" ::/boot/limine.conf
mcopy -i "$esp" "$kernel" ::/boot/kernel
dd if="$esp" of="$img" bs=512 seek=2048 conv=notrunc status=none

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

# COM2 socket for the later QEMU-only host bridge. Nothing speaks the
# bridge protocol. The directory is per-run, mode 0700, and not under /tmp.
umask 077
rundir=$(mktemp -d "${XDG_RUNTIME_DIR:-$HOME}/perelandra.XXXXXX")
chmod 0700 "$rundir"
# Boot the copy in this directory, not the system path. The hash is of the
# copy. The pin is the Ubuntu OVMF image named in README.md.
ovmf_copy="$rundir/OVMF.fd"
ovmf_pin=7104ea759145e347d036a48045c38a7c24fb8885b314a9366f61e5b682429186
cp -- "$ovmf" "$ovmf_copy"
echo "${ovmf_pin}  ${ovmf_copy}" | sha256sum -c -
echo "ovmf copy: ${ovmf_copy}"
com2_log="$build/com2.log"
: >"$com2_log"
python3 - "$rundir/com2.sock" "$com2_log" <<'PY' &
import socket, sys, time
path, out = sys.argv[1], sys.argv[2]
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
with open(out, "wb") as fh:
    while True:
        data = sock.recv(4096)
        if not data:
            break
        fh.write(data)
PY
reader=$!
cleanup() {
    kill "$reader" 2>/dev/null || true
    rm -rf "$rundir"
}
trap cleanup EXIT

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
)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    qemu+=(-m 4G -cpu host -enable-kvm)
    echo "accel: kvm (-m 4G -cpu host)"
else
    qemu+=(-m 512M -cpu qemu64 -accel tcg)
    echo "accel: tcg (-m 512M -cpu qemu64; /dev/kvm is not usable)"
fi

log="$build/com1.log"
: >"$log"
echo "qemu: ${qemu[*]}"
set +e
timeout --foreground "$timeout_s" "${qemu[@]}" 2>&1 | tee "$log"
qemu_status=${PIPESTATUS[0]}
set -e

wait "$reader" || true
echo "qemu exit: ${qemu_status}"
echo "---- COM2 ----"
cat "$com2_log"
if ! grep -F "perelandra: hello from COM1" "$log" >/dev/null; then
    echo "COM1 log has no hello line" >&2
    exit 1
fi
if ! grep -F "tss limit 103 iopb 104 iopl 0" "$log" >/dev/null; then
    echo "COM1 log has no GDT/TSS line" >&2
    exit 1
fi
if ! grep -F "perelandra: idt breakpoint handled 2" "$log" >/dev/null; then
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
if ! grep -F "perelandra: stack overflow df 1" "$log" >/dev/null; then
    echo "COM1 log has no stack overflow double fault" >&2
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
if [[ "$qemu_status" -ne 33 ]]; then
    echo "expected QEMU exit 33 (guest wrote 0x10), got ${qemu_status}" >&2
    exit 1
fi
echo "ok: COM1 hello, two breakpoints, paging, stack guard, kernel band, COM2 ready, QEMU exit 33"
