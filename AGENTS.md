# Agent rules

These rules apply to every agent that works in this repository.
If a repository rule is stricter, follow the stricter rule.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for the build, the test, and the crypto rules.
The skills are in `.cursor/skills/`.

## Model and effort

- Use Grok 5 (`grok-5-beta`) only.
- Use medium effort by default. Use high only when the task really needs it. Use max only when high struggles.
- Max needs the 576k context.
- Do not use VS Code AI or GitHub Copilot quota.
- Do not use GitHub Actions, Copilot review, or VS Code AI review.
- Do not add workflow files under `.github/workflows/`.

## Context

- Keep `AGENTS.md`, the skills, and BranchLore maps byte-stable. Change them only when a rule or a fact changes.
- Put volatile notes in task files. Do not put them in skills.
- Try to keep each prompt under 256k tokens.

## Grok 5 facts

- Effort levels are low, medium, high, and max. The default is medium. Sources: Cursor model catalog, llmsranked.com/news/grok-5-launch.
- Context is 256k or 576k. The long-prompt surcharge starts at 256k tokens. Cached input costs $0.20 per million tokens. Artificial Analysis counted about 60% fewer output tokens per task than Grok 4.7. Source: aitoolspolice.com/frontier-models/grok-5.
- Grok 5 is stronger than Grok 4.7 at terminal and agentic coding. It scored 67.7% against 25.3% on Terminal-Bench 4.1 and 67.5% against 48.6% on CodeBench 4.1. It persists on long tasks. Sources: forum.cursor.com/t/introducing-grok-5-beta/181640, llmsranked.
- Artificial Analysis scores 57 at medium and 60 at both high and max. For coding, high was as good as or better than max. When it did not know a fact, it invented a wrong answer 6.1% of the time at max and 10.5% at high. Sources: llmsranked, aitoolspolice.
- Grok 5 can still give a confident wrong answer when it lacks a fact. Verify before you report done. Cite sources. Say what you did not verify.

## Navigation

- If the host has BranchLore set up, use the newest installed version for repository context. Use `branchlore-navigation`.
- If BranchLore is not available, read only the files that the task needs.
- BranchLore download is deferred. Do not add a BranchLore fetch path until a signed post-quantum BranchLore bundle lands.

## Verification

- Run the local tests only. Do not use or wait for GitHub CI. Use `local-test-and-handoff`.
- Never weaken a test to make wrong behaviour pass. Never delete a test.
- A test or grader fix must name the measurement bug and apply to every compared arm. It must keep gold answers unchanged and sit in its own commit. Disclose it in the pull request.
- Do not relax review or tests because the model is stronger.
- Local runs may use the owner's M1 Max through `m1-workers`, within the limits in `perelandra-qemu-test`. A worker never auto-stops while it is busy.

## Security and post-quantum rule

Use `pq-security-check` for the full check.

- Our servers and clients accept only TLS 1.3 with `X25519MLKEM768`. They have no classical fallback.
- Sign with Ed25519 + ML-DSA-65.
- Use AES-256-GCM or ChaCha20-Poly1305 for symmetric encryption. AES-256-GCM-SIV is allowed where the design chose it.
- Use SHA-512, SHA-384, or SHA-3 for hashes. The existing SHA-256 pins in `boot/limine.lock` and `boot/ovmf.lock` are a known exception.
- If a third-party service falls back to classical crypto, flag it to the owner. Do not hide it.
- Never put a secret in a file or a log. Never put a secret in a graph, a BranchLore map, or agent memory.
- Read secrets from environment variables or the OS keychain. Store signing and encryption keys only in the OS keychain.
- When a security check fails or cannot run, fail closed.

## Storage

- This repository is public. Keep Perelandra code and docs here.
- Put all other material that must persist in a private Springerstine GitHub repository.

## Pull requests

Use `pr-review-and-merge`.

- Work on one pull request for each slice. A larger slice is acceptable.
- Wait until each pull request merges before the next slice starts.
- Never stack new work on an unmerged pull request.
- Never force-push. Never rewrite pushed history.
- Do not delete a branch without the owner's OK.

## Writing

- Write in ASD-STE100 Simplified Technical English.
- Use short sentences and the active voice.

## Perelandra

This repository is a learning project. At each phase, use `perelandra-phase-learning` to explain the design.

P10-1 is the internal-drive write guard. The PCI allow-list may keep virtio-blk `1af4:1001` and `1af4:1042`. Do not probe AHCI, NVMe, SATA, or IDE. Do not add a driver for those devices.

## UI/UX

Before any UI, UX, visual, or user-facing text work (screens, CLI output, errors, logs, docs, MCP output), load ux-laws, ui-deslop, unslop, and perelandra-ui-ux. ux-laws, ui-deslop, and unslop are controlled copies of the Dev Team shared library; do not edit them here.
