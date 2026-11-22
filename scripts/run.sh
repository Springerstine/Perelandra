#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the day-1 kernel, pack a USB disk image, and boot it on QEMU q35 + OVMF.
# COM1 is the only serial port and is the process's stdout.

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

cargo build --release --locked --target x86_64-unknown-none
kernel="$root/target/x86_64-unknown-none/release/kernel"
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

qemu=(
    qemu-system-x86_64
    -machine q35
    -smp 2
    -bios "$ovmf"
    -drive if=none,id=boot,format=raw,file="$img"
    -device qemu-xhci,id=xhci
    -device usb-storage,bus=xhci.0,drive=boot,bootindex=0
    -nic none
    -display none
    -no-reboot
    -no-shutdown
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
    -serial stdio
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

echo "qemu exit: ${qemu_status}"
if ! grep -F "perelandra: hello from COM1" "$log" >/dev/null; then
    echo "COM1 log has no hello line" >&2
    exit 1
fi
if [[ "$qemu_status" -ne 33 ]]; then
    echo "expected QEMU exit 33 (guest wrote 0x10), got ${qemu_status}" >&2
    exit 1
fi
echo "ok: COM1 hello and QEMU exit 33"
