# Security

This file tells you how to report a security bug in Perelandra.

## Report a vulnerability

Report a security bug in private. Use GitHub Security Advisories:

https://github.com/Springerstine/perelandra/security/advisories/new

Do not open a public GitHub issue for a security bug. Do not post exploit details in a public pull request or discussion.

## Supported versions

| Version | Support |
|---|---|
| `main` | Supported. This branch is active pre-1.0 development. |
| Other branches | Not supported. |

Fixes land on `main`. There is no stable 1.0 release.

## Scope

This policy covers security bugs in:

- the x86_64 kernel
- the Limine boot path
- paging, SMEP, and SMAP
- SMP bring-up
- FPU and XSAVE state handling
- syscall and ring-3 isolation
- the capability table
- the PCI allow-list

A bug is in scope when it lets untrusted code break those controls, leak kernel state, or run with extra privilege.

This tree has no network stack. A future network bug is in scope when that code lands.

## What to include in a report

Include:

- a short title
- the affected commit or `main` SHA
- the affected area from the list above
- steps to reproduce the bug
- the expected result and the actual result
- the impact, such as a privilege gain or a data leak
- logs, QEMU output, or a small proof of concept if you have them
- your name or handle if you want credit

Do not include secrets, private keys, or personal data.

## Acknowledgement and triage

We acknowledge a complete report. We then triage it.

Typical steps:

1. We confirm that we received the report.
2. We check if the report is in scope.
3. We reproduce the bug when we can.
4. We assign a severity.
5. We prepare a fix on a private advisory when needed.
6. We publish the advisory after a fix is available, or after we decide that the report is not a security bug.

We do not promise a fixed calendar time. Pre-1.0 work can delay a fix.

If the report is not a security bug, we tell you. You can then open a public issue.

Keep the report private until we publish an advisory or we ask you to disclose.
