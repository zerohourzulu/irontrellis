"""Compare actual snapshot CLI output on ext4 and tmpfs, including reverse creation.

Run with built base and candidate checkouts and two private scratch parents.
--native-only runs the byte-order oracle on one filesystem for development.
"""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
for arg in ("base", "candidate", "ext4_parent", "tmpfs_parent"):
    parser.add_argument(arg, type=Path)
parser.add_argument("--native-only", action="store_true")
args = parser.parse_args()
os.umask(0o077)


def cli(tree, *argv):
    cmd = ["node", str(tree.resolve() / "packages/mcp-gateway/dist/ops-cli.js"), *map(str, argv)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    print(json.dumps({"argv": cmd, "exit": result.returncode}), flush=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)["status"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(directory):
    raw = (directory / "snapshot.jsonl").read_bytes()
    lines = raw.splitlines(keepends=True)
    header, *entries, trailer = map(json.loads, lines)
    assert all(line.endswith(b"\n") for line in lines)
    assert entries[0]["path"] == "history.jsonl"
    assert trailer == {"files": len(entries), "sha256OfLines": sha(b"".join(lines[:-1]))}
    live = [r for r in entries if r["path"].startswith("records/")]
    # The writer emits live directories, then files, each in full UTF-8 path order.
    ordered = sorted(live, key=lambda r: (not r.get("directory", False), r["path"].encode()))
    canonical = live == ordered
    print(json.dumps({"manifest": str(directory), "sha256": sha(raw), "trailer": trailer,
                      "byteOrdered": canonical}), flush=True)
    return raw, (header, sorted(entries, key=lambda r: r["path"].encode())), canonical


fixture = args.base / "packages/mcp-gateway/test/fixtures/d26-snapshot-copy/format2"
names = ["a/b", "a-.json", "z/child/leaf", "z/child-2", "z-/item", "\ue000-file", "\U00010000-file"]
names += [f"record-{i:04d}.json" for i in range(57)]
parents = [args.ext4_parent, args.tmpfs_parent, args.tmpfs_parent]
if not args.native_only:
    for parent, expected in zip(parents[:2], ("ext4", "tmpfs")):
        actual = subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "-T", parent], text=True).strip()
        print(json.dumps({"parent": str(parent), "filesystem": actual}), flush=True)
        assert actual == expected, f"{parent} is {actual}; expected {expected}"

with ExitStack() as stack:
    orders, sorted_bytes, base_bytes = set(), set(), set()
    for index, parent in enumerate(parents):
        case = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=parent))).resolve()
        records = case / "records"
        records.mkdir()
        for target, source in [("history.jsonl", "history.jsonl"), ("history.jsonl.head", "history-pin.json")]:
            (case / target).write_bytes((fixture / source).read_bytes())
        for name in (reversed(names) if index == 2 else names):
            path = records / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(sha(name.encode()).encode() + b"\n")
        observed = sha(b"\0".join(os.fsencode(name) for name in os.listdir(records)))
        orders.add(observed)
        print(json.dumps({"case": index, "reversedCreation": index == 2, "rootEnumeration": observed}), flush=True)

        old, new = case / "old", case / "new"
        for tree, dest in [(args.base, old), (args.candidate, new)]:
            assert cli(tree, "snapshot", "--history", case/"history.jsonl", "--storage", records,
                       "--directory", dest) == "PRIVATE_SNAPSHOT_CREATED"
            assert cli(args.candidate, "verify", "--directory", dest) == "PRIVATE_SNAPSHOT_VERIFIED"
        before, old_rows, _ = manifest(old)
        after, new_rows, ordered = manifest(new)
        assert old_rows == new_rows, "snapshot header or listed content changed"
        assert ordered, "candidate writer did not emit the live census in UTF-8 path byte order"
        base_bytes.add(before)
        sorted_bytes.add(after)
    assert len(sorted_bytes) == 1, "candidate manifest bytes differ across inputs"
    if not args.native_only:
        assert len(orders) == 3, "the three sources did not expose three distinct directory orders"
        assert len(base_bytes) == 3, "the reference writer did not witness all three orders"
    print(json.dumps({"layouts": 3, "rawDirectoryOrders": len(orders), "baseManifests": len(base_bytes),
                      "candidateManifests": len(sorted_bytes), "candidateSha256": sha(next(iter(sorted_bytes)))}))
