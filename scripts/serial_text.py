#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Escape guest serial bytes before they reach a host terminal.

Printable ASCII (0x20-0x7e) except backslash passes through. A newline stays
a newline. A backslash is doubled. Every other byte becomes a \\xHH escape.
Output stops at the given cap so a guest cannot fill the host log.
"""

import sys


def escape(data: bytes) -> bytes:
    out = bytearray()
    for byte in data:
        if byte == 0x0A or (0x20 <= byte <= 0x7E and byte != 0x5C):
            out.append(byte)
        elif byte == 0x5C:
            out.extend(b"\\\\")
        else:
            out.extend(b"\\x%02x" % byte)
    return bytes(out)


def capped(text: bytes, cap: int) -> tuple[bytes, bool]:
    if len(text) > cap:
        return text[:cap], True
    return text, False


def filter_stdin(cap: int) -> None:
    written = 0
    hit = False
    while True:
        block = sys.stdin.buffer.read(4096)
        if not block:
            break
        if hit:
            continue
        text = escape(block)
        room = cap - written
        if len(text) > room:
            sys.stdout.buffer.write(text[:room])
            hit = True
            sys.stdout.buffer.write(b"\nperelandra: host log capped\n")
            sys.stdout.buffer.flush()
            continue
        sys.stdout.buffer.write(text)
        written += len(text)
        sys.stdout.buffer.flush()


def print_file(path: str, cap: int) -> None:
    with open(path, "rb") as fh:
        raw = fh.read(cap + 1)
    raw_hit = len(raw) > cap
    if raw_hit:
        raw = raw[:cap]
    text, text_hit = capped(escape(raw), cap)
    sys.stdout.buffer.write(text)
    if raw_hit or text_hit:
        sys.stdout.buffer.write(b"\nperelandra: host log capped\n")
    elif not text.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def main() -> int:
    if len(sys.argv) < 3:
        print(
            "usage: serial_text.py filter CAP | serial_text.py print FILE CAP",
            file=sys.stderr,
        )
        return 2
    mode = sys.argv[1]
    try:
        if mode == "filter":
            cap = int(sys.argv[2], 10)
        elif mode == "print":
            if len(sys.argv) != 4:
                raise ValueError("print needs FILE and CAP")
            cap = int(sys.argv[3], 10)
        else:
            print("unknown mode", file=sys.stderr)
            return 2
    except ValueError as err:
        print(err, file=sys.stderr)
        return 2
    if cap < 1:
        print("cap must be >= 1", file=sys.stderr)
        return 2
    if mode == "filter":
        filter_stdin(cap)
        return 0
    print_file(sys.argv[2], cap)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
