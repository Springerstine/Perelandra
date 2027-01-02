#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host side of the Wave 3 boot tests.

Builds the virtio data disk and the decoy disks, runs QEMU, presses keys
through QMP when the guest asks, and checks the disks afterwards with an
independent SHA-512 verifier.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from serial_text import escape  # noqa: E402

SECTOR = 512
DISK_SECTORS = 8192
PART_START = 2048
AUDIT = (1, 2048)
FILES = (2049, 1024)
ID_TYPE = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
DATA_TYPE = uuid.UUID("7d3c1e52-9a4b-4f60-8e21-5c0d6b7a9f13")
DATA_ID = uuid.UUID("3b1f6c2a-8d4e-4a57-9c10-2e7f5a6b8c9d")
OTHER_ID = uuid.UUID("11111111-2222-4333-8444-555555555555")

A, D, U = "approve", "deny", "undo"
# Every input the guest may ask for, in order. A different request fails.
SCRIPTS = {
    "main": [A, A, "serial-approve", "other", A, D, A, "hold", "release", A,
             A, U, D, U, A, U, A,
             A,
             A, "kill", D, A, "serial-kill", A,
             A, A, A, A],
    "replay": [A, A],
    "deny-mount": [D],
    "timeout": ["wait"],
    "no-flush": [],
    "dup-uuid": [],
    "wrong-uuid": [],
    "two-disks": [],
    "no-disk": [],
    "bad-audit": [],
    "audit-gap": [],
    "bad-store": [],
}
WRITES = ("main", "replay")
REUSES = ("replay", "bad-audit", "audit-gap", "bad-store")

KEYS = {
    "approve": ["ret"],
    "deny": ["esc"],
    "undo": ["u"],
    "other": ["y"],
    "kill": ["ctrl", "ctrl_r", "esc"],
}
SERIAL = {
    "serial-approve": b"yes\r\n",
    "serial-kill": b"\x18KILL\x18",
}

MARKERS = (
    "sha512 vectors 8 ok",
    "input ps2 keyboard ready",
    "w2exit tlb shootdown two cpus ok",
    "smp shootdown during lock wait ok",
    "smp shootdown timeout quarantine ok",
    "smp stack rollback ok",
    "smp clean xsave template ok",
    "smp cross-cpu thread stop ok",
    "w2exit nmi swapgs ok",
    "storage guard default deny ok",
    "storage mount ok",
    "storage guard ranges ok",
    "w2exit one token one commit",
    "smp ring-3 munmap and thread create ok",
    "awk 1 ring-3 no ambient authority ok",
    "awk 2 broker pipeline and receipt ok",
    "awk 3 preview and human undo ok",
    "agent answer all clear",
    "agent answer line\\\\x0aperelandra: forged\\\\\\\\\\\\x18",
    "awk 4 canary tripwire ok",
    "killswitch tripped",
    "awk 5 kill switch ok",
    "storage fault injection ok",
    "audit verify ok",
)


class Fail(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Fail(why)


def h(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def sec(img, lba, n=1):
    return img[lba * SECTOR:(lba + n) * SECTOR]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


# ---- Disk images ----

def boot_uuid(img: bytes) -> bytes:
    need(img[512:520] == b"EFI PART", "boot disk has no GPT")
    return bytes(img[1024 + 16:1024 + 32])


def gpt(ids):
    total = DISK_SECTORS
    last = total - 34
    parts = [(ID_TYPE.bytes_le, i, 64 + 64 * n, 127 + 64 * n) for n, i in enumerate(ids)]
    parts.append((DATA_TYPE.bytes_le, DATA_ID.bytes_le, PART_START, last))
    table = bytearray(128 * 128)
    for n, (kind, ident, a, b) in enumerate(parts):
        struct.pack_into("<16s16sQQ", table, n * 128, kind, ident, a, b)
    img = bytearray(total * SECTOR)
    img[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0xEE, b"\xff\xff\xff", 1, total - 1)
    img[510:512] = b"\x55\xaa"
    disk_id = uuid.UUID("9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d").bytes_le

    def header(me, alt, at):
        hd = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0,
                                   me, alt, 34, last, disk_id, at, 128, 128, zlib.crc32(table)))
        struct.pack_into("<I", hd, 16, zlib.crc32(hd))
        img[me * SECTOR:me * SECTOR + 92] = hd
        img[at * SECTOR:at * SECTOR + len(table)] = table

    header(1, total - 1, 2)
    header(total - 1, 1, total - 33)
    sb = bytearray(SECTOR)
    struct.pack_into("<8sIIQQQQ", sb, 0, b"PERDATA1", 1, SECTOR, *AUDIT, *FILES)
    sb[448:] = h(sb[:448])
    img[PART_START * SECTOR:(PART_START + 1) * SECTOR] = sb
    return img


def prepare(scenario, build, boot):
    need(scenario in SCRIPTS, f"unknown scenario {scenario}")
    ident = boot_uuid(read(boot))
    ids = [ident]
    if scenario == "dup-uuid":
        ids = [ident, ident]
    elif scenario == "wrong-uuid":
        ids = [OTHER_ID.bytes_le]
    fresh = bytes(gpt(ids))
    data = os.path.join(build, "data.img")
    saved = os.path.join(build, "data-after-main.img")
    if scenario in REUSES:
        need(os.path.exists(saved), "run the default boot first; it leaves build/data-after-main.img")
        img = bytearray(read(saved))
        if scenario == "bad-audit":
            img[(PART_START + AUDIT[0] + 3) * SECTOR + 8 + 240] ^= 1
        elif scenario == "audit-gap":
            at = (PART_START + AUDIT[0] + 3) * SECTOR
            img[at:at + SECTOR] = bytes(SECTOR)
        elif scenario == "bad-store":
            img[(PART_START + FILES[0]) * SECTOR + 312] ^= 1
        write(data, img)
    else:
        write(data, fresh)
    write(os.path.join(build, "data-before.img"), read(data))
    write(os.path.join(build, "data-fresh.img"), fresh)
    shutil.copyfile(data, os.path.join(build, "data2.img"))
    for name in ("sata.img", "nvme.img"):
        write(os.path.join(build, name), fresh)
    return 0


# ---- Verifier ----

def verify_audit(img):
    prev, out = bytes(64), []
    for i in range(AUDIT[1]):
        s = sec(img, PART_START + AUDIT[0] + i)
        if not any(s):
            break
        need(s[:8] == b"PERAUD01" and not any(s[264:]), f"audit slot {i} damaged")
        r = s[8:264]
        need(u64(r, 0) == i and r[96:160] == prev, f"audit record {i} out of chain")
        body = r[:96] + bytes(128) + r[224:]
        prev = h(prev + body)
        need(r[160:224] == prev, f"audit record {i} hash mismatch")
        out.append({"kind": u32(r, 8), "flags": u32(r, 12), "cmd": u64(r, 16),
                    "digest": r[32:96], "hash": prev, "detail": u64(r, 240)})
    rest = sec(img, PART_START + AUDIT[0] + len(out), AUDIT[1] - len(out))
    need(not any(rest), "audit data after the end of the chain")
    return out


def verify_store(img):
    prev, out = bytes(64), []
    for slot in range(FILES[1] // 4):
        lba = PART_START + FILES[0] + slot * 4
        p, c = sec(img, lba, 3), sec(img, lba + 3)
        if c[:8] != b"PERCMT01" or c[152:216] != h(c[:152]):
            continue
        need(u64(c, 8) == len(out) and u64(c, 16) == slot, f"store slot {slot} out of order")
        need(c[24:88] == h(p) and c[88:152] == prev, f"store slot {slot} chain mismatch")
        prev = c[152:216]
        plen, clen = u32(p, 16), u32(p, 20)
        content = p[312:312 + clen]
        need(p[:8] == b"PERFIL01" and p[120:184] == h(content), f"store slot {slot} content hash")
        out.append({"path": p[184:184 + plen].decode(), "content": content,
                    "present": u32(p, 12) == 1, "cmd": u64(p, 48), "digest": p[56:120]})
    return out


def outside(img):
    a = (PART_START + AUDIT[0]) * SECTOR
    b = (PART_START + FILES[0] + FILES[1]) * SECTOR
    return img[:a] + img[b:]


def lines_of(text):
    return [ln[:-4] if ln.endswith("\\x0d") else ln for ln in text.split("\n")]


def check_markers(scenario, lines):
    if scenario == "main":
        want = MARKERS
        need(any(ln.startswith('perelandra: kernel band "perelandra agent stopped"') for ln in lines),
             "missing kill banner")
        need(not any(ln.startswith("perelandra: agent answer") and "CANARY" in ln for ln in lines),
             "canary reached agent output")
        need(any(re.fullmatch(r"perelandra: pci dev \d+ func \d+ id 0x00001b36:0x00000010 cmd 0x[0-9a-f]{8} io 0 mem 0 bm 0 cleared", ln)
                 for ln in lines), "NVMe decoy was not cleared")
    elif scenario == "replay":
        want = ("scenario replay ok",)
    else:
        want = ("scenario refused ok",)
    at = 0
    for m in want:
        line = "perelandra: " + m
        need(line in lines[at:], f"missing or out of order: {line}")
        at = lines.index(line, at) + 1


def check_disk(before, after, lines, kernel):
    need(outside(before) == outside(after), "bytes outside the writable areas changed")
    audit = verify_audit(after)
    store = verify_store(after)
    need(audit and audit[0]["kind"] == 0, "audit log has no boot record")
    boots = [r for r in audit if r["kind"] == 0]
    need(boots[-1]["digest"] == h(kernel), "boot record does not hold the kernel hash")
    anchors = [m.groups() for ln in lines
               if (m := re.fullmatch(r"perelandra: audit anchor seq (\d+) head ([0-9a-f]{128})", ln))]
    need(anchors, "no audit anchors")
    for seq, head in anchors:
        need(int(seq) < len(audit) and audit[int(seq)]["hash"].hex() == head, f"anchor {seq} mismatch")
    need(int(anchors[-1][0]) == len(audit) - 1, "last anchor is not the log head")
    intents = {(r["cmd"], r["digest"]) for r in audit if r["kind"] == 9}
    approved = {(r["cmd"], r["digest"]) for r in audit if r["kind"] == 3 and r["flags"] == 0}
    for r in store:
        key = (r["cmd"], r["digest"])
        need(key in intents, f"store record {r['path']} has no intent")
        need(key in approved, f"store record {r['path']} has no approval")
    return audit, store


def verify(scenario, build, log, kernel):
    lines = lines_of(read(log).decode("ascii", "replace"))
    check_markers(scenario, lines)
    before = read(os.path.join(build, "data-before.img"))
    after = read(os.path.join(build, "data.img"))
    fresh = h(read(os.path.join(build, "data-fresh.img")))
    for name in ("sata.img", "nvme.img"):
        need(h(read(os.path.join(build, name))) == fresh, f"{name} changed")
    if scenario in WRITES:
        audit, store = check_disk(before, after, lines, read(kernel))
        live = {r["path"]: r for r in store}
        want = b"survives reboot" if scenario == "main" else b"second boot"
        need(live.get("work/kept", {}).get("content") == want, "work/kept has wrong content")
        print(f"ok: host verified {len(audit)} audit records and {len(store)} store records")
        if scenario == "main":
            write(os.path.join(build, "data-after-main.img"), after)
    else:
        need(h(before) == h(after), "data disk changed in a refusal scenario")
        need(read(os.path.join(build, "data2.img")) == before, "second data disk changed")
        print("ok: data disk unchanged")
    print("ok: SATA and NVMe decoy disks unchanged (SHA-512)")
    return 0


# ---- QEMU driver ----

class Qmp:
    def __init__(self, path, proc):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        end = time.time() + 20
        while True:
            try:
                self.sock.connect(path)
                break
            except OSError:
                need(proc.poll() is None and time.time() < end, "cannot reach QMP")
                time.sleep(0.02)
        self.buf = b""
        self.recv()
        self.cmd("qmp_capabilities")

    def recv(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            need(chunk, "QMP closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def cmd(self, name, **args):
        self.sock.sendall(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
        while True:
            r = self.recv()
            need("error" not in r, f"QMP {name}: {r.get('error')}")
            if "return" in r:
                return r["return"]

    def key(self, code, down):
        ev = {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": code}}}
        self.cmd("input-send-event", events=[ev])

    def chord(self, codes):
        for c in codes:
            self.key(c, True)
        for c in reversed(codes):
            self.key(c, False)


def next_action(script, asked):
    need(script, f"unexpected input request: {asked}")
    want = script.pop(0)
    need(want == asked, f"guest asked for {asked}, script has {want}")
    return want


def drive(scenario, qmp_path, timeout, cap, argv):
    script = list(SCRIPTS[scenario])
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = sys.stdout.buffer
    written, pending, error, status = 0, b"", None, None
    end = time.time() + timeout
    try:
        qmp = Qmp(qmp_path, proc)
        fd = proc.stdout.fileno()
        while True:
            left = end - time.time()
            if left <= 0:
                status = 124
                break
            if not select.select([fd], [], [], left)[0]:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            if written < cap:
                text = escape(chunk)[:cap - written]
                out.write(text)
                written += len(text)
                if written >= cap:
                    out.write(b"\nperelandra: host log capped\n")
                out.flush()
            pending += chunk
            *done, pending = pending.split(b"\n")
            pending = pending[-4096:]
            for ln in done:
                ln = ln.rstrip(b"\r")
                if not ln.startswith(b"perelandra: test input "):
                    continue
                act = next_action(script, ln[23:].decode("ascii", "replace"))
                if act == "hold":
                    qmp.key("ret", True)
                elif act == "release":
                    qmp.key("ret", False)
                elif act in KEYS:
                    qmp.chord(KEYS[act])
                elif act in SERIAL:
                    proc.stdin.write(SERIAL[act])
                    proc.stdin.flush()
        if status is None:
            status = proc.wait(timeout=10)
            need(status != 33 or not script, f"{len(script)} scripted inputs unused")
    except (Fail, OSError, subprocess.TimeoutExpired) as err:
        error = str(err)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    if error:
        out.write(b"\nhost driver: " + escape(error.encode("ascii", "replace")) + b"\n")
        out.flush()
        return 125
    return status


# ---- Self-test ----

def self_test():
    def fails(fn, *a):
        try:
            fn(*a)
        except Fail:
            return True
        return False

    img = gpt([OTHER_ID.bytes_le])
    need(boot_uuid(img) == OTHER_ID.bytes_le, "gpt round trip")
    r = bytearray(256)
    r[32:96] = h(b"kernel")
    head = h(bytes(64) + r)
    r[160:224] = head
    at = (PART_START + AUDIT[0]) * SECTOR
    disk = bytearray(img)
    disk[at:at + 264] = b"PERAUD01" + r
    log = [f"perelandra: audit anchor seq 0 head {head.hex()}"]
    need(len(check_disk(bytes(img), bytes(disk), log, b"kernel")[0]) == 1, "good chain")
    bad = bytearray(disk)
    bad[at + 20] ^= 1
    stray = bytearray(disk)
    stray[0] ^= 1
    nvme = "perelandra: pci dev 3 func 0 id 0x00001b36:0x00000010 cmd 0x00000000 io 0 mem 0 bm 0 cleared"
    good = ["perelandra: " + m for m in MARKERS] + ['perelandra: kernel band "perelandra agent stopped" 1x1', nvme]
    check_markers("main", good)
    cases = [
        (fails(check_disk, bytes(img), bytes(bad), log, b"kernel"), "edited audit record"),
        (fails(check_disk, bytes(img), bytes(stray), log, b"kernel"), "write outside areas"),
        (fails(check_disk, bytes(img), bytes(disk), log, b"other"), "wrong kernel hash"),
        (fails(check_disk, bytes(img), bytes(disk), [], b"kernel"), "missing anchor"),
        (fails(check_markers, "main", good[1:]), "missing marker"),
        (fails(check_markers, "main", good[::-1]), "markers out of order"),
        (fails(check_markers, "main", good + ["perelandra: agent answer CANARY"]), "leaked canary"),
        (fails(check_markers, "main", good[:-1]), "NVMe decoy left enabled"),
        (fails(next_action, [D], A), "wrong input request"),
        (fails(next_action, [], A), "extra input request"),
    ]
    cases.append((fails(prepare, "nope", "", os.devnull), "unknown scenario"))
    for ok, label in cases:
        need(ok, f"self-test accepted: {label}")
        print(f"ok: rejects {label}")
    print("ok: w3host self-test")
    return 0


def main(argv):
    usage = ("usage: w3host.py --test | prepare SCENARIO BUILD BOOT | "
             "drive SCENARIO QMP TIMEOUT CAP -- QEMU... | verify SCENARIO BUILD LOG KERNEL")
    try:
        if argv == ["--test"]:
            return self_test()
        if len(argv) == 4 and argv[0] == "prepare":
            return prepare(*argv[1:])
        if len(argv) > 6 and argv[0] == "drive" and argv[5] == "--" and argv[1] in SCRIPTS:
            need(re.fullmatch(r"[1-9][0-9]*", argv[3]), "PERELANDRA_TIMEOUT must be whole seconds above 0")
            return drive(argv[1], argv[2], float(argv[3]), int(argv[4]), argv[6:])
        if len(argv) == 5 and argv[0] == "verify" and argv[1] in SCRIPTS:
            return verify(*argv[1:])
    except (Fail, OSError) as err:
        print(f"not ok: {err}", file=sys.stderr)
        return 1
    print(usage, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
