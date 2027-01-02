---
name: pq-security-check
description: Use when you add or change encryption, TLS, key exchange, signing, hashes, secrets, downloads of binaries, or dependencies that use crypto. Checks the post-quantum rule and fails closed.
---

# Post-quantum security check

Use this skill when a change touches crypto, hashes, secrets, or a download.

## Required algorithms

- Key exchange uses `X25519MLKEM768` with TLS 1.3.
- Signing uses Ed25519 + ML-DSA-65. Both signatures must verify.
- Symmetric encryption uses AES-256-GCM or ChaCha20-Poly1305. AES-256-GCM-SIV is allowed where the design chose it.
- Hashes use SHA-512, SHA-384, or SHA-3. Do not add a pin that uses SHA-256 alone.

## Known exceptions

These exceptions exist today. Report them when a change touches them. Do not extend them.

- `boot/limine.lock` and `boot/ovmf.lock` pin SHA-256. `scripts/run.sh` checks those pins. Keep the checks in place.
- `scripts/run.sh` fetches Limine with `curl --tlsv1.2` and does not require `X25519MLKEM768`.
- `.cursor/install-tools.sh` uses apt and rustup. It does not require `X25519MLKEM768` or a SHA-512 pin.

## Steps

1. Find each key exchange, signature, cipher, and hash that the change touches.
2. Check that each one uses a required algorithm.
3. Check that a failed negotiation in our code stops the connection. Our code must not fall back to classical crypto.
4. If a third-party service falls back to classical crypto, flag it to the owner in the report. Name the service and the negotiated group.
5. Check each new downloaded binary or archive against a pinned hash. Also check the Ed25519 + ML-DSA-65 signature when the approved fetch path provides one.
6. Search the diff for secrets. Do not print a secret that you find.

## Rules

- Never put a secret in a file, a log, or a report.
- Read secrets from environment variables or the OS keychain.
- When a check fails or cannot run, fail closed and report it.
- Do not claim that a transport is post-quantum unless you verified the negotiated group.
- Report a security bug in private, as [SECURITY.md](../../../SECURITY.md) describes.
