---
name: perelandra-phase-learning
description: Use at each Perelandra phase or pull request summary. Explain what you built, why that design beat the alternatives, and the concrete tradeoffs so Zachary Springer can learn the architecture and explain it.
---

# Perelandra phase learning

## When to use

- Use this skill when you finish a phase.
- Use it when you write a pull request summary or a handoff.
- Use it when Zachary Springer must learn the architecture and explain it later.

## Required summary

Write a short summary in ASD-STE100. Cover these three parts.

### What you built

- Name the phase or the slice.
- Name the files and the guest behaviour that changed.
- Name the local commands that prove the result.
- Put the tested commit SHA in the summary.

### Why this design beat the alternatives

- Name the design that you chose.
- Name each alternative that you rejected.
- Give the reason that the chosen design beat each alternative.
- Tie the reason to a Perelandra constraint, such as USB boot, the COM1 log, the PCI allow-list, or the P10-1 write guard.

### Tradeoffs

- Name the cost of the chosen design.
- Name the limit that remains after this phase.
- Name the follow-on work that this phase does not do.
- Do not hide a weaker check, a missing test, or an unverified pin.

## Rules

- Write for a reader who will explain the architecture without this chat.
- Use short sentences and the active voice.
- Do not claim a result that the local tests did not show.
- Do not put secrets, private plan papers, or private graph-memory rules in the summary.
