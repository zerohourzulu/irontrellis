"""Normalize local path prefixes in completed receipts and seal each row after all jobs finish."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

parser=argparse.ArgumentParser()
parser.add_argument("worker",type=Path)
parser.add_argument("rows",nargs="+",choices=["M29","M52","M64"])
parser.add_argument("--completed-only",action="store_true")
args=parser.parse_args()
worker=args.worker.resolve()
home=Path.home()
def digest(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda:f.read(2**20),b""):
            h.update(block)
    return h.hexdigest()
def seal(folder,files):
    sums=folder/"SHA256SUMS"
    rows=[f"{digest(p)}  {p.relative_to(folder).as_posix()}\n" for p in sorted(files) if p!=sums]
    sums.write_text("".join(rows))
    subprocess.run(["shasum","-a","256","--strict","-c","SHA256SUMS"],cwd=folder,check=True,stdout=subprocess.DEVNULL)
prefixes=[(str(worker)+"/",""),(str(worker),".")]
if home!=worker and home in worker.parents:
    prefixes.append((str(home)+"/",os.path.relpath(home,worker)+"/"))
def portable(data):
    for prefix,rep in prefixes:
        data=data.replace(("file://"+prefix).encode(),rep.encode())
        data=data.replace(prefix.encode(),rep.encode())
    return data
for row in args.rows:
    root=worker/"out"/row
    pending=[]
    for cmd in sorted(root.rglob("command.json")):
        folder=cmd.parent
        if not (folder/"exit.json").is_file():
            pending.append(folder.relative_to(root).as_posix())
            if args.completed_only:continue
            raise RuntimeError("unfinished run "+str(folder.relative_to(worker)))
        # Verify the initial receipt before rewriting any path.
        subprocess.run(["shasum","-a","256","--strict","-c","SHA256SUMS"],cwd=folder,check=True,stdout=subprocess.DEVNULL)
        files=[p for p in folder.iterdir() if p.is_file()]
        updated={p:portable(p.read_bytes()) for p in files if p.name!="SHA256SUMS"}
        changes=[p for p,after in updated.items() if p.read_bytes()!=after]
        if changes:
            raw=worker/"scratch/raw-receipts"/folder.relative_to(worker/"out")
            if not raw.exists():shutil.copytree(folder,raw)
            for p in changes:p.write_bytes(updated[p])
            seal(folder,files)
    if pending:
        print(f"{row} completed runs sealed; still running: {pending}")
        continue
    seal(root,[p for p in root.rglob("*") if p.is_file()])
    print(f"{row} strict SHA-256 verification passed")
