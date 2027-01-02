---
name: perelandra-phase-learning
description: Use at each Perelandra phase or pull request summary. Explain what you built, why that design beat the alternatives, and the concrete tradeoffs so Zachary Springer can learn the architecture and explain it.
---

# Perelandra phase learning

Write a short "Why this design" section in each pull request body and phase summary. Cover these parts.

## What you built

- Name the phase or the slice.
- Name the files and the guest behaviour that changed.

## Alternatives rejected

- Name the design that you chose and each alternative that you rejected.
- Give the reason that the chosen design beat each alternative.
- Tie the reason to a Perelandra constraint, such as USB boot, the COM1 log, the PCI allow-list, or the P10-1 write guard.

## Tradeoffs

- Name the cost of the chosen design.
- Name the limit that remains and the follow-on work.
- Do not hide a weaker check, a missing test, or an unverified pin.

## Rules

- Write for a reader who will explain the architecture without this chat.
- Do not claim a result that the local tests did not show. Report the tests as `local-test-and-handoff` describes.
- Do not put secrets, private plan papers, or private graph-memory rules in the summary.
