"""Prepare the three exact companion lengths and the raw history line before measurement."""
import hashlib
import json
import shutil
import sys
from pathlib import Path
cold, v1, dest = map(Path, sys.argv[1:])
dest.mkdir()
def write_case(name, history, companions):
    d = dest/name
    d.mkdir()
    (d/"history.jsonl").write_bytes(history)
    for suffix, content in companions.items():
        (d/("history.jsonl."+suffix)).write_bytes(content)
    manifest = {f.name: {"bytes": f.stat().st_size, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
                for f in sorted(d.iterdir())}
    (d/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
h = cold.read_bytes()
line = v1.read_bytes().rstrip(b"\n")
assert json.loads(line)["attestation"]["version"].endswith("/1")
line = line.ljust(65535,b" ")+b"\n"
pin = Path(str(cold)+".head").read_bytes().rstrip().ljust(131071,b" ")+b"\n"
witness = b'{"version":"irontrellis-witness-state/1","witnesses":{},"pending":[]}'.ljust(1048575,b" ")+b"\n"
for label, count in [("companions-small",1),("companions",1024)]:
    write_case(label,h,{"head":pin,"anchors":line*count,"witness.json":witness})
# Same portable history and signature, a valid raw JSON line at the byte limit before LF.
rows = h.splitlines(keepends=True)[:10]
rows[5] = rows[5].rstrip(b"\n").ljust(8388608,b" ")+b"\n"
write_case("line",b"".join(rows),{})
