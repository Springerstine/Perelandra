# Contributing

Read [README.md](README.md) before you change code. This file gives the local setup, the check commands, and the pull request rules. Agents must also follow [AGENTS.md](AGENTS.md).

## Local setup

Install these host tools:

- `rustup`
- `qemu-system-x86_64`
- OVMF (the file that `boot/ovmf.lock` pins)
- `sfdisk`
- `mkfs.fat`
- `mtools` (`mmd`, `mcopy`)
- `curl`
- `python3`
- `sha256sum`, `tar`, and `timeout`

On Ubuntu, `bash .cursor/install-tools.sh` installs the system packages and the Rust toolchain. It needs `rustup`.

`rust-toolchain.toml` pins Rust `1.100.0`. The kernel target is `x86_64-unknown-none`. `rustc --version` must show `rustc 1.100.0`.

## Verification

Run these commands locally from the repository root. This repository does not use GitHub Actions.

| Command | Pass output |
|---|---|
| `python3 scripts/runner.py --test` | `ok: runner map` and exit 0 |
| `python3 scripts/w3host.py --test` | `ok: w3host self-test` and exit 0 |
| `./scripts/run.sh` | `ok: COM1 checks passed, runner ended (QEMU 33, grader decided)` |
| `PERELANDRA_CPU=Skylake-Client ./scripts/run.sh` | `ok: COM1 checks passed, runner ended (QEMU 33, grader decided)` |
| `PERELANDRA_CPU=qemu64 ./scripts/run.sh` | `ok: AVX2 refused (qemu64), runner fail` |

The `Skylake-Client` command forces TCG. The `qemu64` command is a negative boot. The guest must refuse AVX2 and QEMU must exit 35.

For a change to storage, approval, or input, also run each scenario after the default boot:

```sh
for s in replay deny-mount timeout no-flush dup-uuid wrong-uuid two-disks no-disk bad-audit audit-gap bad-store; do
    PERELANDRA_SCENARIO=$s ./scripts/run.sh || { echo "failed: $s"; break; }
done
```

Each scenario passes with the same last line as the default boot. [docs/agent-without-keys.md](docs/agent-without-keys.md) describes the scenarios. The `timeout` scenario waits 30 seconds. If you change the order of inputs in `kernel/src/awktest.rs`, update `SCRIPTS` in `scripts/w3host.py`.

Never weaken a test to make wrong behaviour pass. A test or grader fix must:

- name the measurement bug
- apply to every compared arm
- keep gold answers unchanged
- sit in its own commit
- be disclosed in the pull request

## Pull requests

- Give each pull request one focus.
- Change one slice at a time. Merge each pull request before the next slice starts.
- Do not put secrets in files or logs. Never put a secret in a graph, a BranchLore map, or agent memory.
- Read secrets from environment variables or the OS keychain. Store signing and encryption keys only in the OS keychain.
- Never force-push. Never rewrite history on a pushed branch.
- Do not use rebase to update a pushed branch.
- Do not use Copilot review or VS Code AI review.

Name the change in the pull request title. Put the tested commit SHA, the test commands, and their output in the pull request body.

## Future network and crypto code

This tree has no network stack. Any future network or crypto code must use:

- TLS 1.3 with `X25519MLKEM768` key exchange
- Ed25519 + ML-DSA-65 signatures
- AES-256-GCM or ChaCha20-Poly1305 for symmetric encryption, or AES-256-GCM-SIV where the design chose it
- SHA-512, SHA-384, or SHA-3 for hashes

Do not add classical-only TLS, RSA, or unauthenticated encryption. Flag any third-party fallback to classical crypto.

The audit chain, approval digests, and store hashes use SHA-512. Future model pins must also use a locally computed SHA-512. See [docs/agent-without-keys.md](docs/agent-without-keys.md).

`boot/limine.lock` and `boot/ovmf.lock` still pin SHA-256. Keep those checks until a change replaces them.

## Licensing

Contributions are dual-licensed under Apache-2.0 OR MIT. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).

By submitting a contribution, you agree that others may use it under those two licenses.
