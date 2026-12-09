"""Create a private, deterministic 100,000-file tree for an actual admitted case."""
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

source, dest = map(Path, sys.argv[1:])
os.umask(0o077)
dest.mkdir()
records = dest / "records"
(records / "barriers").mkdir(parents=True)
for name in ("history.jsonl", "history.jsonl.head"):
    shutil.copyfile(source / name, dest / name)
index = json.loads((source / "packed/seg-00000001.index.json").read_bytes())
stems = sorted({row["operationId"].removeprefix("mcp:") for row in index["items"]})[:100]
assert len(stems) == 100 and all(re.fullmatch("[0-9a-f]{64}", stem) for stem in stems)
contents = b"{}\n"
for stem in stems:
    folder = records / "barriers" / stem
    folder.mkdir()
    for n in range(1000):
        (folder / f"barrier-{n}.json").write_bytes(contents)
# Walk the generated files independently. Bind every relative path, size and digest.
identity = hashlib.sha256()
files = dirs = 0
for parent, children, names in os.walk(records):
    children.sort()
    dirs += len(children)
    for name in sorted(names):
        p = Path(parent) / name
        b = p.read_bytes()
        assert b == contents
        identity.update(f"{p.relative_to(records).as_posix()}\0{len(b)}\0{hashlib.sha256(b).hexdigest()}\n".encode())
        files += 1
manifest = dict(files=files, directories=dirs, recordEntries=files+dirs, treeSha256=identity.hexdigest(),
                head=json.loads((source / "manifest.json").read_bytes())["head"])
assert (files, dirs) == (100000, 101)
(dest / "manifest.json").write_text(json.dumps(manifest, indent=2)+"\n")
print(json.dumps(manifest))
