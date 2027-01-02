---
name: local-test-and-handoff
description: Use before you open or update a pull request, and when you hand work back. Run the repository's local checks and report exact commands and results.
---

# Local test and handoff

## Local checks

1. Record the installed `rustc` and QEMU versions. If BranchLore is installed, record its version and index health.
2. Run the commands in [CONTRIBUTING.md](../../../CONTRIBUTING.md). Use `perelandra-qemu-test` for the boot checks.
3. Run the checks on the final head commit.
4. Use local tests only. Do not use GitHub Actions or wait for GitHub CI.

## Test integrity

- Never weaken a test to make wrong behaviour pass.
- Never delete a test. Never skip a failing test without a report.
- If a test fails, fix the code or report the failure.
- Fix a test or a grader only for a measurement bug. The fix must:
  - name the measurement bug
  - apply to every compared arm
  - keep gold answers unchanged
  - sit in its own commit
  - be disclosed in the pull request report
- Do not reduce testing because the model is stronger.

## Report

Put these items in the pull request report:

- The tested commit SHA.
- Each command, exactly as you ran it.
- The result of each command: pass, fail, or not run. Give the reason for a fail or a skipped check.
- Each test or grader fix, with its commit SHA and the measurement bug.
- The source of each fact that the tests do not show.
- What you did not verify.

## Rules

- Verify the result before you report that the work is done.
- If a check fails, do not claim that the work is done.
- Do not put secrets in the report.
