"""Stage two built trees, synthetic public fixtures and the offline Linux JS runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

p=argparse.ArgumentParser()
p.add_argument("destination",type=Path)
p.add_argument("node_archive",type=Path)
a=p.parse_args()
root=a.destination.resolve()
root.mkdir(mode=0o700,parents=True,exist_ok=False)
def sha(p):
    digest=hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda:f.read(1<<20),b""): digest.update(block)
    return digest.hexdigest()
if sha(a.node_archive)!="14b342e71204f811bde6153be8e04b62aef63c236fef92b55f9c83154b409647":
    raise ValueError("Linux Node archive hash mismatch")
with tarfile.open(a.node_archive) as tar:
    (root/"bin").mkdir()
    node=root/"bin/node"
    with node.open("wb") as dest:
        shutil.copyfileobj(tar.extractfile("node-v24.19.0-linux-x64/bin/node"),dest)
    node.chmod(0o755)
    assert sha(node)=="bc17c508ffeed0ec622934f9b7fa72f8e78da65350e63c3eceb56fa688aa5e12"

def link(dst,src):
    dst.parent.mkdir(parents=True,exist_ok=True)
    dst.symlink_to(os.path.relpath(src,dst.parent))
copied={}
def dep(source):
    source=source.resolve()
    if source in copied:return copied[source]
    package=json.loads((source/"package.json").read_text())
    dest=root/"vendor"/("pkg-"+str(len(copied)))
    copied[source]=dest
    shutil.copytree(source,dest,ignore=shutil.ignore_patterns("node_modules",".git","*.map",".DS_Store"))
    dependencies=package.get("dependencies",{}) | package.get("optionalDependencies",{}) | package.get("peerDependencies",{})
    for name in dependencies:
        for parent in [source,*source.parents]:
            candidate=parent/"node_modules"/name
            if candidate.is_dir() and (candidate/"package.json").is_file():
                link(dest/"node_modules"/name,dep(candidate))
                break
        else:
            if name in package.get("dependencies",{}):raise ValueError(f"{source.name} missing {name}")
    return dest

for label in ["old","repo"]:
    tree=Path(label).resolve()
    subprocess.run(["git","-C",tree,"diff","--quiet","HEAD"],check=True)
    commit=subprocess.check_output(["git","-C",tree,"rev-parse","HEAD"],text=True).strip()
    dest=root/label
    files=["package.json","scripts/with-test-seams.mjs","scripts/with-tmp-guard.mjs"]
    packages=["core","remote","remote-tools","mcp-gateway"]
    for pkg in packages:
        sub=Path("packages",pkg)
        files.append(str(sub/"package.json"))
        if pkg in {"core","mcp-gateway"}:
            files.extend(str(f.relative_to(tree)) for f in (tree/sub/"dist").rglob("*") if f.suffix in {".js",".mjs",".json"})
            files.append(str(sub/"test/support/seams-live.mjs"))
            if label=="repo":
                files.extend(str(f.relative_to(tree)) for f in (tree/sub/"src").rglob("*") if f.is_file() and f.suffix in {".ts",".mjs",".json",".mts"})
        else:
            files.extend(str(f.relative_to(tree)) for f in (tree/sub).rglob("*.mjs") if "test" not in f.relative_to(tree/sub).parts)
    if label=="repo":
        files.extend(["packages/core/test/"+s for s in ["mem52-writer-tenure.test.mjs","record-read-facts.test.mjs","support/relay-fixture.mjs","support/tmp.mjs"]])
        files.extend(["packages/mcp-gateway/test/"+s for s in ["fixtures.mjs","relay-host-history-counter.test.mjs","relay-host-history-boundary.test.mjs","support/relay-storage-fixture.mjs","support/tmp.mjs"]])
        files.append("conformance/v2-human-attestation/vectors.json")
        files.extend(str(f.relative_to(tree)) for f in (tree/"verification/mem52-linux-a").iterdir() if f.is_file())
    binding={}
    for rel in sorted(set(files)):
        src=tree/rel
        if not src.exists():raise ValueError(src)
        dst=dest/rel
        dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(src,dst)
        binding[rel]=sha(dst)
    (dest/"source-binding.json").write_text(json.dumps({"commit":commit,"runtimeFiles":binding},indent=2)+"\n")
    for pkg in packages:
        name=json.loads((dest/"packages"/pkg/"package.json").read_text())["name"]
        link(dest/"node_modules"/name,dest/"packages"/pkg)
    for name in ["@modelcontextprotocol/client","@modelcontextprotocol/server","jose","typescript"]:
        link(dest/"node_modules"/name,dep(tree/"node_modules"/name))

shutil.copytree("scratch/fixtures",root/"fixtures")
for f in (root/"fixtures").rglob("*"):
    if f.is_file() and (f.suffix in {".key",".pem"} or b"PRIVATE KEY-----" in f.read_bytes()):raise ValueError(f)
manifest=root/"payload.sha256"
paths=sorted(f for f in root.rglob("*") if f.is_file() and not f.is_symlink())
manifest.write_text("".join(sha(f)+"  "+str(f.relative_to(root))+"\n" for f in paths))
links={str(f.relative_to(root)):os.readlink(f) for f in root.rglob("*") if f.is_symlink()}
assert all(f.resolve().is_relative_to(root) for f in root.rglob("*") if f.is_symlink())
(root/"links.json").write_text(json.dumps(links,indent=2)+"\n")
print(json.dumps({"files":len(paths),"vendorPackages":len(copied),"links":len(links),"manifestSha256":sha(manifest)}))
