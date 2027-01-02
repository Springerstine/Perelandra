---
name: pr-review-and-merge
description: Use when you start, update, review, or merge a pull request. Covers one-PR-at-a-time discipline, review routing, exact-head reviews, and repository merge rules.
---

# Pull request review and merge

## Start

1. Check for open pull requests in the repository.
2. Wait until the earlier pull request merges before you start the next slice.
3. Start from the current `main`. Never stack work on an unmerged pull request.
4. Open one pull request for each slice. A larger slice is acceptable if it keeps one focus.

## History

- Never force-push. Never rewrite pushed history. Do not rebase a pushed branch.
- Update a pushed branch with a merge commit.
- Before each push to an existing remote branch, run `git merge-base --is-ancestor $(git rev-parse origin/<branch>) HEAD`. Stop if it fails.
- Do not delete a branch without the owner's OK.

## Review routing

- Send changes that touch auth, logins, network exposure, secrets, or untrusted input and parsing to Dev Security.
- Send changes to an interface, a module boundary, or an ADR to Dev Architect.
- A docs-only pull request goes to Dev Security alone. An ADR or architecture document goes to Dev Architect.
- Dev Tech Lead checks small, low-risk pull requests.
- Do not use Copilot review or VS Code AI review.
- Do not reduce review because the model is stronger or the slice is larger.
- Batch fixes into one commit per review round. Put each test or grader fix in its own commit.

## Exact head

- A review is valid only for the exact head SHA that it reviewed.
- If the head changes after a review, ask for a new review of the changed lines.

## Merge rules

- Merge only after the required reviews pass on the exact head SHA.
- Do not use or wait for GitHub CI as a merge gate.
