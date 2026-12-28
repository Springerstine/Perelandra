# Contributing

Read [README.md](README.md) before you change code. This file gives the local setup, the check commands, and the pull request rules.

## Local setup

Install these host tools:

- `rustup`
- `qemu-system-x86_64`
- OVMF
- `sfdisk`
- `mkfs.fat`
- `mtools` (`mmd`, `mcopy`)
- `curl`
- `python3`

The tree pins Rust `1.100.0` in `rust-toolchain.toml`. The kernel target is `x86_64-unknown-none`.

Check the toolchain:

```sh
rustc --version
```

The output must show `rustc 1.100.0`.

## Verification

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

See [README.md](README.md) for host pins, QEMU arguments, and the COM1 log.

## Pull requests

- Keep each pull request small and focused.
- Change one slice at a time.
- Do not put secrets, tokens, or private keys in the tree.
- Do not force-push.
- Do not rewrite history on a pushed branch.
- Do not use rebase to update a pushed branch.

Name the change in the pull request title. Put the test commands and their output in the pull request body.

## Future network and crypto code

This tree has no network stack.

Any future network or crypto code must use post-quantum hybrid protection:

- hybrid TLS 1.3 with `X25519MLKEM768`
- hybrid ML-DSA signatures
- AES-256-GCM or ChaCha20-Poly1305 for bulk encryption

Do not add classical-only TLS, RSA, or unauthenticated encryption.

## Licensing

Contributions are dual-licensed under Apache-2.0 OR MIT.

The license texts are:

- [LICENSE-APACHE](LICENSE-APACHE)
- [LICENSE-MIT](LICENSE-MIT)

By submitting a contribution, you agree that others may use it under those two licenses.
