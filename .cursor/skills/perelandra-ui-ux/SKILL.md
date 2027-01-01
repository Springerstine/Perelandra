---
name: perelandra-ui-ux
description: "Use when you design, change, or review any user-facing surface of Perelandra (kernel framebuffer status band, boot menu, host run scripts, serial logs, docs)."
---
Load ux-laws and ui-deslop first. This skill adds project rules and never weakens them.

## Surfaces
- Kernel display: one status line on the Limine framebuffer.
- Boot menu: Limine, configured by `boot/limine.conf`.
- Host commands: `./scripts/run.sh` builds and boots QEMU. `scripts/runner.py` checks logs and exit status.
- Logs: COM1 serial output, and `build/com1.log` and `build/com2.log`.
- Docs: `README.md`, `CONTRIBUTING.md`, and skills in `.cursor/skills/`.

## Users
- Kernel developers and contributors who build the OS and run QEMU tests.
- The project owner learns the architecture from phase summaries and later explains it.

## Visual identity or output style
- The status band spans the framebuffer width. Its current text is `perelandra kernel band`.
- Background: RGB `0x0b`, `0x1f`, `0x3a`. Text: RGB `0xf4`, `0xf7`, `0xfb`.
- Text uses bitmap glyphs of 8 by 8 pixels, drawn at scale 2, with an 8-pixel margin.
- `glyph()` defines only the space and the letters a, b, d, e, k, l, n, p, and r. Other bytes draw a blank glyph.
- Kernel logs start with `perelandra: `, then the subsystem or event, then `key=value` fields where needed.
- Brand colors and fonts beyond this status band: TBD: confirm with Zachary.

## Key components and patterns
- The kernel draws the band and reads pixels back. The same band text goes to COM1.
- Band errors name the failed condition, for example `framebuffer is too small` or `band pixel mismatch`.
- COM1 records stay together under a lock until the newline.
- Serial output escapes every byte except printable ASCII and newline. A backslash becomes `\\`, and other bytes become `\xHH`.
- Each serial log file stops at 1 MiB.
- QEMU exit 33 means the run ended. The COM1 checks decide the result. Exit 35 means failure or panic.
- Any other QEMU status, including the timeout, is an error and not a pass.
- `scripts/runner.py` log checks return 0 when the markers are present. They return 1 for missing markers, and 2 for a bad CPU or an unreadable file.
- Host options use environment variables such as `OVMF` and `PERELANDRA_CPU`. The negative test `PERELANDRA_CPU=qemu64` must end in a refusal.

## Tone
- Write in ASD-STE100. Use short sentences and the active voice.
- Be literal and technical. Give exact commands, pinned versions, and expected output.
- State unknown causes as unknown, as the README does for the failed `qemu64` boot with AVX2.

## Accessibility
- Keep the serial copy of the framebuffer text, so a person can read the same text in the COM1 log.
- Keep terminal output escaped before it reaches the host terminal.
- Accessibility requirements for end users and future interfaces: TBD: confirm with Zachary.

## Do
- Start new kernel log lines with `perelandra: `. Name the subsystem and the error or values.
- Add the missing glyphs before you change the framebuffer text. Check that the text fits the band width.
- Keep the pixel read-back check, and update it when the drawing changes.
- Update the README and the log checks together when a checked log marker changes.
- Describe a finished run from both its exit status and its COM1 checks.
- In phase summaries, explain what you built, why the design beat the alternatives, and the tradeoffs.
- Keep future designs separate from what the current kernel contains.

## Don't
- Don't present the status band as an approval UI. `kernel/src/band.rs` says there is no approval UI there.
- Don't report QEMU exit 33 alone as a pass.
- Don't disable the serial escaping to print raw guest bytes.
- Don't enable the Limine menu editor. It is off so a keypress cannot change the kernel target.
- Don't describe a host bridge, disk driver, network stack, or model as present. The README says this tree has none.
- Don't claim a result that local tests did not show.

## TBD
- Brand colors and fonts beyond this status band: TBD: confirm with Zachary.
- Accessibility requirements for end users and future interfaces: TBD: confirm with Zachary.
- Design of a future user shell, desktop, or approval interface: TBD: confirm with Zachary.

## Evidence
Springerstine/Perelandra at commit `903f5fe`:
- `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `boot/limine.conf`
- `kernel/src/band.rs`, `kernel/src/main.rs`, `kernel/src/uart.rs`
- `scripts/runner.py`, `.cursor/skills/perelandra-phase-learning/SKILL.md`
