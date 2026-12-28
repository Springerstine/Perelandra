#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Map QEMU isa-debug-exit status for one Perelandra run.

A guest write of v exits with (v << 1) | 1. 33 means the run ended and the
grader decides. 35 means failure. A panic writes 0x11, which is 35. Any other
status, including a timeout, is an error and is not a pass.
"""

from __future__ import annotations

import os
import sys
import tempfile

ENDED = 33
FAIL = 35

# Wave 2 COM1 markers. `run.sh` is the boot gate; these strings are the
# extra Skylake requirements and the qemu64 refusal already required there.
SKYLAKE_MARKERS = (
    "perelandra: ring-3 SYS_CAP_INVOKE ok",
    "perelandra: B-5 ring-3 out #GP caught",
    "perelandra: #PF bad-pointer recovery ERR_FAULT",
    "perelandra: avx2 xsave thread switch ok",
    "perelandra: mp cpus 2",
)
QEMU64_MARKERS = ("perelandra: avx2 xsave is not available",)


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
    return check_log_self_test()


def check_log_self_test() -> int:
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        sky = os.path.join(tmp, "skylake.log")
        qemu = os.path.join(tmp, "qemu64.log")
        missing = os.path.join(tmp, "missing.log")
        with open(sky, "w", encoding="utf-8") as fh:
            fh.write("\n".join(SKYLAKE_MARKERS) + "\n")
        with open(qemu, "w", encoding="utf-8") as fh:
            fh.write(QEMU64_MARKERS[0] + "\n")
        with open(missing, "w", encoding="utf-8") as fh:
            fh.write("perelandra: hello from COM1\n")
        quiet = open(os.devnull, "w", encoding="utf-8")
        stdout = sys.stdout
        stderr = sys.stderr
        try:
            sys.stdout = quiet
            sys.stderr = quiet
            checks = (
                (check_log(sky, "Skylake-Client") == 0, "check-log skylake markers"),
                (check_log(qemu, "qemu64") == 0, "check-log qemu64 markers"),
                (check_log(missing, "Skylake-Client") == 1, "check-log missing skylake"),
                (check_log(missing, "qemu64") == 1, "check-log missing qemu64"),
                (check_log(sky, "SandyBridge") == 2, "check-log bad cpu"),
                (
                    check_log(os.path.join(tmp, "absent.log"), "qemu64") == 2,
                    "check-log missing file",
                ),
            )
        finally:
            sys.stdout = stdout
            sys.stderr = stderr
            quiet.close()
        for ok, label in checks:
            if ok:
                print(f"ok: {label}")
            else:
                print(f"not ok: {label}", file=sys.stderr)
                failed = True
    return 1 if failed else 0


def check_log(path: str, cpu: str) -> int:
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as err:
        print(f"cannot read {path}: {err}", file=sys.stderr)
        return 2
    if cpu == "Skylake-Client":
        markers = SKYLAKE_MARKERS
    elif cpu == "qemu64":
        markers = QEMU64_MARKERS
    else:
        print("cpu must be Skylake-Client or qemu64", file=sys.stderr)
        return 2
    missing = [marker for marker in markers if marker not in text]
    if missing:
        for marker in missing:
            print(f"missing: {marker}", file=sys.stderr)
        return 1
    print(f"ok: {cpu} COM1 markers")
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
    if len(sys.argv) == 4 and sys.argv[1] == "check-log":
        return check_log(sys.argv[2], sys.argv[3])
    print(
        "usage: runner.py --test | runner.py classify STATUS | runner.py check-log PATH CPU",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
