---
name: branchlore-navigation
description: Use when you need to find code, symbols, or context in a repository and BranchLore (repomem) is available. Use BranchLore before grep loops or read loops.
---

# BranchLore navigation

This repository does not install BranchLore. Use this skill only when the host already has it.

## Steps

1. Find the installed BranchLore. Run `repomem --version` or check the MCP tool list. Use the newest installed version.
2. Check index health. If the index is missing, stale, or busy, say so. Then use direct reads.
3. Ask BranchLore for the task context first. Use the compact result.
4. Expand only the handles that the task needs.
5. Read a small file directly when a direct read is cheaper than a BranchLore call.

## Rules

- Keep BranchLore state outside the repository.
- Reuse the same BranchLore map without changes while it stays valid. Identical context costs less from the cache.
- Never put a secret in a graph, a BranchLore map, or agent memory.
- Do not index files that can hold secrets, such as `.env` files.
- Cite paths and handles in a report. Do not paste large results.
- If BranchLore is not available, use direct reads.
- Do not download or update BranchLore. Do not add a fetch path until a signed post-quantum BranchLore bundle lands.
