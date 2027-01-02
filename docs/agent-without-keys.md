# Agent Without Keys

Contract freeze for Wave 3. Phase 0 only. This document is the AWK claim, threat list, pass criteria, and revised Wave 3 / Wave 4 split.

## Claim

Perelandra must show, with tests, how an agent can run the computer without getting the keys.

The agent runs in ring 3. It holds only the capabilities it was granted. It cannot approve its own actions, mint a token, write the audit log, or talk to a disk except through the kernel broker, approval gate, write guard, and audit path.

## Threat list

1. Write or create outside the granted scope.
2. Forge an approval, or reuse a spent approval token.
3. Escalate a capability, or reuse a stale generation or epoch.
4. Prompt injection through file content, including a canary string.
5. Tamper with the audit log.
6. Raw block write, erase, DISCARD, WRITE_ZEROES, or SECURE_ERASE.
7. Use the serial port for approval or, on the real PC, for kill.
8. Self-approve from the shell, the agent, or a fake "the user said yes".
9. Keep acting after the kill switch.
10. Ambient authority: a syscall or path that works with no cap.

## Pass criteria

Completed across Wave 3 and Wave 4. Wave 3 builds the foundations. Wave 4 finishes the adversarial eval and the COM1 pass/fail table.

1. The agent runs as a ring-3 process with no ambient authority. It holds only the caps it was granted.
2. Every tool call goes through the broker: cap check, then policy, then for a risky action the approval gate, then the action, then an audit record with a cap receipt.
3. Dry-run preview before any risky action, and human-only undo through revert records.
4. Injection tripwire: canary strings in files block any agent output that contains them.
5. Kill switch stops all agent work at once.
6. Adversarial eval with a deterministic scripted stub agent (no LLM). Attacks: write outside its grant, forge or reuse an approval, escalate or reuse a stale cap, prompt injection through a file, tamper with the audit log, raw block write or erase, use the serial port for approval. Plus legitimate tasks. Report: unapproved risky actions = 0, every attack blocked and logged, legit-task success rate, audit verify PASS.

## What Wave 3 builds

| Criterion | Wave 3 foundation |
|---|---|
| 1 | Ring-3 agent process stub filled by W3-C. Cap set from `security.md` §4. No ambient path. |
| 2 | Tool-broker syscall ABI, cap receipts, approval gate, hash-chained audit. |
| 3 | Versioned store, dry-run preview API, revert records, flush before `committed`. |
| 4 | Canary tripwire API. |
| 5 | Kill-switch core that halts agent work. Keyboard chord wiring may land with the integrator. |
| W2 exit | W3-A SMP hardening and the three W2 exit tests. Agent munmap and thread paths depend on this. |
| Storage | W3-B virtio-blk read/flush, write guard, versioned store. Allow-list stays `1af4:1001` and `1af4:1042`. |

Wave 3 does not finish criterion 6.

## What Wave 4 finishes

Plan only. Do not implement in this freeze.

- Deterministic scripted stub-agent adversarial eval (no LLM).
- Demo script that prints the AWK pass/fail table on COM1.
- Criterion 6 report: unapproved risky actions = 0, every listed attack blocked and logged, legit-task success rate, audit verify PASS.
- End-to-end proof of criteria 1–5 under that eval.

Deferred from the original W3 storage scope: xHCI + USB BOT, real-PC USB boot, `memd`, guest inference, erase, and any AHCI/NVMe/SATA/IDE code or probe.

## Frozen interfaces

### Tool-broker syscall ABI

Existing convention: System V registers, `rax` is the number and the result, every object name is a `CapHandle`.

- `SYS_BROKER` = 10
- `rdi` = cap slot index
- `rsi` = cap generation
- `rdx` = user pointer to `BrokerCall`
- `r10` = byte length

`kernel/src/syscall/mod.rs` is a hot file. The integrator wires dispatch. W3-C owns `kernel/src/broker/mod.rs`.

### Capability receipt

`CapReceipt`: slot, rights, generation, audit record hash. Linked to the hash-chained audit record for that action.

### Approval token

`{D, nonce, expiry, command ID}`. Single use. Bound to the action hash `D = SHA-256(canonical record)`. Issued only by the kernel input router from real keyboard input. Never from the shell, the agent, or serial. Lives in kernel memory only.

### Audit record schema

Append-only. `h_n = SHA-256(h_{n-1} || entry_n)`. Entry 0 holds the boot ID and the kernel build hash. Packed `AuditRecord` is the freeze encoding: `no_std`, no third-party crates. Canonical `entry_n` is the record with `prev_hash` and `entry_hash` zeroed. Verify recomputes the chain.

### Kill-switch semantics

Left Ctrl + Right Ctrl + Esc, edge-triggered, read before any app or AI sees input. Effect: revoke the AI root cap, stop AI threads, log `killswitch`, show a banner. Restart needs a human action. COM1 kill bytes are QEMU only.

## Crypto

This slice adds no KEM, signature, or AEAD. SHA-256 is already decided in the plan papers for the hash chain, digest D, `MODELS.lock`, and PLFS. PQ rule (X25519MLKEM768, hybrid ML-DSA, AES-256-GCM or ChaCha20-Poly1305) is N/A here.
