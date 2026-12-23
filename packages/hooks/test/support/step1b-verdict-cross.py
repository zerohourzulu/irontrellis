"""Offline v2 verdict check. Pass the compiled step1b-verdict-reference.c executable.
MR-539 addenda 17 and 19 M6: the line names its formatter (verdictKind), the digest covers
{"verdictKind":...,"reply":...}, and only the canonical spelling of the reply is a line.
The C reader prints no kind, so the kind is checked through the bound digest it prints."""
from itertools import product
from pathlib import Path
from hashlib import sha256
from subprocess import run
import json
import sys

if not __debug__:
    raise RuntimeError("Assertions must be enabled")
exe = str(Path(sys.argv[1]).resolve())
here = Path(__file__).resolve().parent
exchange = "0123456789abcdef" * 2

# MR-582 addendum 3 (Coordinator): a NAMED SKIP for rc.4. A skip is not a pass: nothing below ran and no PASS line is printed.
# The condition is the reason itself: the C reader this executable is built from (contrib/guard-verdict.h, through
# step1b-digest.h) has no verdictKind. The day the header reads the typed line, the skip ends by itself and every check runs.
SKIP_REASON = "C reader is out of rc.4 (MR-541); contrib/guard-verdict.h still reads the pre-addendum-17 line; MR-582 addendum 3"
if b"verdictKind" not in (here.parent.parent / "contrib" / "guard-verdict.h").read_bytes():
    print("SKIP: C complete-line verdict cross (step1b-verdict-cross.py), 0 checks run. Reason: " + SKIP_REASON)
    raise SystemExit(0)
totals = {"accepted": 0, "rejected": 0}


def load(name, count):
    rows = json.loads((here / ("step1b-" + name + "-vectors.json")).read_bytes())
    assert count == len(rows) == len({r["label"] for r in rows})
    return rows


def compact(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


KINDS = ("replyTool", "replyError")


def other(kind):
    return KINDS[1 - KINDS.index(kind)]


def bound(kind, raw):
    return sha256(b'{"verdictKind":"' + kind.encode() + b'","reply":' + raw + b'}').hexdigest()


def line(raw, kind, writes, digest, identifier=exchange):
    return (b'{"v":2,"kind":"verdict","id":"' + identifier.encode() + b'","verdictKind":"' + kind.encode() + b'","reply":' + raw
            + b',"writes":' + compact(writes) + b',"sha256":"' + digest.encode() + b'"}\n')


def check(label, data, expected, identifier=exchange, *, no_digest=False):
    args = [exe, identifier] + (["--no-digest"] if no_digest else [])
    r = run(args, input=data, capture_output=True, timeout=5)
    assert not r.stderr, label
    if expected is None:
        assert (r.returncode, r.stdout) == (1, b""), label
        totals["rejected"] += 1
        return
    first, sep, body = r.stdout.partition(b"\n")
    out, err = bytes.fromhex(expected["stdoutHex"]), bytes.fromhex(expected["stderrHex"])
    header = f'{int(expected["writes"])} {expected["exitCode"]} {len(out)} {len(err)} {expected["sha256"]}'
    assert r.returncode == 0 and sep and first.decode() == header and body == out + err, label
    totals["accepted"] += 1


def fields(reply, writes, digest):
    return dict(stdoutHex=reply["stdout"].encode().hex(), stderrHex=reply["stderr"].encode().hex(),
                exitCode=reply["exitCode"], writes=writes, sha256=digest)


# Complete lines and fixed forms come from the same files as the Node checks.
lines = load("verdict", 34)
for row in lines:
    check(row["label"], bytes.fromhex(row["lineHex"]), row["decoded"], row["id"])
assert [r["decoded"]["verdictKind"] for r in lines if r["decoded"] is not None] == ["replyTool"] * 3 + ["replyError"]


def both_kinds(label, raw, reply, flag, kind, digest):
    """One accepted line, and the same line with each kind defect: all refused."""
    check(label, line(raw, kind, flag, digest), fields(reply, flag, digest))
    check(label + " kind changed under the digest", line(raw, other(kind), flag, digest), None)
    check(label + " digest bound to the other kind", line(raw, kind, flag, bound(other(kind), raw)), None)
    check(label + " digest of the reply alone", line(raw, kind, flag, sha256(raw).hexdigest()), None)
    old = (b'{"v":2,"kind":"verdict","id":"' + exchange.encode() + b'","reply":' + raw
           + b',"writes":' + compact(flag) + b',"sha256":"' + sha256(raw).hexdigest().encode() + b'"}\n')
    check(label + " line before addendum 17", old, None)


for row in load("compact", 6):
    raw = compact(row["reply"])
    kind = row["verdictKind"]
    # The kind is the formatter of the form: the tool form is replyTool, the blocking form replyError.
    assert kind == {"tool": "replyTool", "blocking": "replyError"}[row["form"]], row["label"]
    assert bound(kind, raw) == row["sha256"], row["label"]
    for flag in (True, False):
        both_kinds(row["label"], raw, row["reply"], flag, kind, row["sha256"])
for row in load("reply", 9):
    raw = compact(row["reply"])
    assert sha256(raw).hexdigest() == row["sha256"]
    assert list(row["verdictSha256"]) == list(KINDS)
    for flag, kind in product((True, False), KINDS):
        assert bound(kind, raw) == row["verdictSha256"][kind], row["label"]
        both_kinds(row["label"], raw, row["reply"], flag, kind, row["verdictSha256"][kind])

for row in load("wire", 125):
    raw = bytes.fromhex(row["wireHex"])
    for flag, kind in product((False, True), KINDS):
        if row["canonicalHex"] is None:
            # Include plausible normalized digests. An arbitrary wrong hash could hide a permissive decoder.
            digests = {bound(kind, raw)}
            try:
                obj = json.loads(raw.decode("utf-8-sig", errors="replace"), strict=False)
                def scalar(s):
                    return "".join("\ufffd" if 0xd800 <= ord(c) <= 0xdfff else c for c in s)
                norm = dict(stdout=scalar(obj["stdout"]), stderr=scalar(obj["stderr"]), exitCode=int(obj["exitCode"]))
                digests.add(bound(kind, compact(norm)))
            except json.JSONDecodeError:
                pass
            for digest in sorted(digests):
                check(row["label"], line(raw, kind, flag, digest), None)
        else:
            canonical = bytes.fromhex(row["canonicalHex"])
            # The file's sha256 is the digest of the canonical reply bytes. The line carries the bound digest.
            assert sha256(canonical).hexdigest() == row["sha256"]
            digest = bound(kind, canonical)
            check(row["label"], line(canonical, kind, flag, digest), dict(row, writes=flag, sha256=digest))
            check(row["label"] + " reply-only digest", line(canonical, kind, flag, row["sha256"]), None)
            if raw != canonical:
                # Addendum 19 M6: another spelling of the same reply is refused under either digest.
                check(row["label"] + " respelled", line(raw, kind, flag, digest), None)
                check(row["label"] + " respelled, own digest", line(raw, kind, flag, bound(kind, raw)), None)

base = dict(stdout="", stderr="", exitCode=0)
reply = dict(base, stdout="a" * (65536 - len(compact(base)) - 5) + "🎋/")
exact = compact(reply)
assert len(exact) == 65536
for flag, kind in product((False, True), KINDS):
    digest = bound(kind, exact)
    data = line(exact, kind, flag, digest)
    # The longest line is the longer name with writes false: 65728 bytes. replyTool is one byte shorter.
    assert len(data) == {"replyTool": 65727, "replyError": 65728}[kind] - int(flag)
    check("exact", data, fields(reply, flag, digest))
    check("oversize before canonicalization", line(exact.replace(b"/", b"\\/"), kind, flag, digest), None)
    check("unavailable digest", data, None, no_digest=True)
    check("missing LF", data[:-1], None)
    check("CR instead of LF", data[:-1] + b"\r", None)
    check("suffix", data + b" ", None)
    check("wrong ID", data, None, "1" * 32)
    for identifier in (exchange.upper(), exchange[:-1], exchange + "0"):
        check("invalid ID at both ends", line(exact, kind, flag, digest, identifier), None, identifier)
print("PASS: C complete-line verdicts, exact host bytes, exits, intent and canonical digests.", totals)
