---
name: perelandra-ui-ux
description: "Use when you design, change, or review any user-facing surface of Perelandra (kernel framebuffer status band, boot menu, host run scripts, serial logs, docs)."
---
Load ux-laws, ui-deslop, and unslop first. This skill adds project rules and never weakens them.

The shared skills target web pages. Mark web-only checks as not applicable. `scripts/run.sh` uses `-display none`, so it makes no PNG. Report a missing PNG check as not verified.

## Surfaces
- Kernel display: one status line on the Limine framebuffer (`kernel/src/band.rs`).
- Boot menu: Limine, configured by `boot/limine.conf`.
- Host commands: `./scripts/run.sh`, `scripts/runner.py`, and `scripts/w3host.py`. Options are `OVMF`, `PERELANDRA_CPU`, `PERELANDRA_PROFILE`, `PERELANDRA_SCENARIO`, and `PERELANDRA_TIMEOUT`.
- Approval prompts: COM1 text in the QEMU build. The PS/2 keys are Enter, Esc, `u`, and Left Ctrl + Right Ctrl + Esc.
- Logs: COM1 serial output, `build/com1.log`, and `build/com2.log`.
- Docs: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `AGENTS.md`, `docs/agent-without-keys.md`, and the skills.

## Users
- Kernel developers and contributors who build the OS and run QEMU tests.
- The project owner, who learns the architecture from phase summaries.

## Visual identity or output style
- The status band spans the framebuffer width. Its text is `perelandra kernel band`. After the kill switch trips, its text is `perelandra agent stopped`.
- Background is RGB `0x0b`, `0x1f`, `0x3a`. Text is RGB `0xf4`, `0xf7`, `0xfb`.
- Text uses 8 by 8 bitmap glyphs at scale 2, with an 8-pixel margin.
- `glyph()` defines only the letters a, b, d, e, g, k, l, n, o, p, r, s, and t. Every other byte draws a blank glyph.
- Kernel logs start with `perelandra: `, then the subsystem or event, then `key value` pairs.

## Key components and patterns
- The kernel draws the band, reads pixels back, and writes the same text to COM1.
- Band errors name the failed condition, for example `framebuffer is too small`.
- COM1 holds a lock for each record until the newline.
- `com1_text` prints agent text on one line and escapes every byte that is not printable ASCII.
- Host output escapes every byte except printable ASCII and newline. `build/com2.log` stores raw bytes.
- Each serial log file stops at 1 MiB.
- `scripts/runner.py` log checks return 0 for present markers, 1 for missing markers, and 2 for a bad CPU or an unreadable file.

## Tone
- Write in ASD-STE100. Give exact commands, pinned versions, and expected output.
- State unknown causes as unknown.

## Do
- Start new kernel log lines with `perelandra: `.
- Keep a COM1 copy of the framebuffer text.
- Add the missing glyphs before you change the framebuffer text. Check that the text fits the band width.
- Keep the pixel read-back check. It samples the first ink of `p`, so update it when the drawing changes.
- When a feature changes a checked log marker, update the README and the log checks in the same pull request. For a measurement bug, follow `local-test-and-handoff`.
- Describe a finished run from both its exit status and its COM1 checks.
- Keep future designs separate from what the current kernel contains.

## Don't
- Don't present the status band as an approval UI. `kernel/src/band.rs` says there is no approval UI there.
- Don't report QEMU exit 33 alone as a pass.
- Don't disable the serial escaping to print raw guest bytes.
- Don't enable the Limine menu editor. It is off so a keypress cannot change the kernel target.
- Don't describe a host bridge, USB disk driver, network stack, or model as present. This tree has none. The only disk driver is virtio-blk in the QEMU build.

## TBD
Confirm these items with the owner before you design them:
- Brand colors and fonts beyond the status band.
- Accessibility requirements for end users.
- The design of a future user shell, desktop, or approval interface.
