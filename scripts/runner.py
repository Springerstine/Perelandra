#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Map QEMU isa-debug-exit status for one Perelandra run.

A guest write of v exits with (v << 1) | 1. 33 means the run ended and the
grader decides. 35 means failure. A panic writes 0x11, which is 35. Any other
status, including a timeout, is an error and is not a pass.
"""

from __future__ import annotations

import sys

ENDED = 33
FAIL = 35


def qemu_exit(guest_write: int) -> int:
    return ((guest_write << 1) | 1) & 0xFFFFFFFF


def classify(status: int) -> str:
    if status == ENDED:
        return "ended"
    if status == FAIL:
        return "fail"
    return "error"


def self_test() -> int:
    checks = (
        (qemu_exit(0x10) == ENDED, "guest 0x10 -> qemu 33"),
        (qemu_exit(0x11) == FAIL, "guest 0x11 -> qemu 35"),
        (classify(ENDED) == "ended", "33 ended"),
        (classify(FAIL) == "fail", "35 fail"),
        (classify(0) == "error", "0 error"),
        (classify(1) == "error", "1 error"),
        (classify(124) == "error", "timeout 124 error"),
    )
    failed = False
    for ok, label in checks:
        if ok:
            print(f"ok: {label}")
        else:
            print(f"not ok: {label}", file=sys.stderr)
            failed = True
    if failed:
        return 1
    print("ok: runner map")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--test":
        return self_test()
    if len(sys.argv) == 3 and sys.argv[1] == "classify":
        try:
            status = int(sys.argv[2], 10)
        except ValueError:
            print("status must be an integer", file=sys.stderr)
            return 2
        print(classify(status))
        return 0
    print("usage: runner.py --test | runner.py classify STATUS", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
