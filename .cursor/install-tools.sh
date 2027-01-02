#!/usr/bin/env bash
# Install the Perelandra host tools: Rust 1.100.0, QEMU, OVMF, and the
# disk-image tools that scripts/run.sh requires.
# Do not download BranchLore. Keep that install deferred until a signed
# post-quantum BranchLore bundle lands.
set -euo pipefail

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

if [[ "$(id -u)" -eq 0 ]]; then
    SUDO=()
elif need_cmd sudo; then
    SUDO=(sudo)
else
    echo "need root or sudo to install system packages" >&2
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive
"${SUDO[@]}" apt-get update
"${SUDO[@]}" apt-get install -y --no-install-recommends \
    qemu-system-x86 \
    ovmf \
    fdisk \
    dosfstools \
    mtools \
    curl \
    python3 \
    xz-utils \
    ca-certificates \
    coreutils \
    util-linux

if ! need_cmd rustup; then
    echo "rustup is not installed. This script does not fetch rustup." >&2
    exit 1
fi

rustup toolchain install 1.100.0 --profile minimal --component rustfmt --target x86_64-unknown-none

if [[ -f rust-toolchain.toml ]]; then
    rustc_ver=$(rustc --version)
else
    rustc_ver=$(rustup run 1.100.0 rustc --version)
fi
echo "$rustc_ver"
case "$rustc_ver" in
    "rustc 1.100.0 "*) ;;
    *)
        echo "rustc is not 1.100.0: $rustc_ver" >&2
        exit 1
        ;;
esac

for tool in qemu-system-x86_64 python3 curl sha256sum tar sfdisk mkfs.fat mcopy mmd timeout; do
    if ! need_cmd "$tool"; then
        echo "missing host tool after install: $tool" >&2
        exit 1
    fi
done

ovmf=""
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
if [[ -z "$ovmf" ]]; then
    echo "OVMF.fd not found after install" >&2
    exit 1
fi

echo "ok: install-tools"
echo "qemu: $(qemu-system-x86_64 --version | head -n 1)"
echo "ovmf: $ovmf"
