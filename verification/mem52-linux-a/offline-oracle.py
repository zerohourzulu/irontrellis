"""M12, M30 and M34 with two independently built operator CLIs over one case."""
import argparse
from historical_parity import canonical, historical_reports
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument("row", choices=["M12","M30","M34"])
p.add_argument("node")
p.add_argument("old", type=Path)
p.add_argument("current", type=Path)
p.add_argument("fixtures", type=Path)
p.add_argument("--measure-old-list", action="store_true", help="collect the gate1 old-list heap contrast")
a = p.parse_args()
fixtures = a.fixtures.resolve()
driver = a.current / "verification/mem52-linux-a"
problems = []

def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()

def check(case, clause, test, detail=None):
    print(json.dumps(dict(case=case, clause=clause, passed=test, detail=detail)), flush=True)
    if not test:
        problems.append([case,clause,detail])

def command(case, side, cmd):
    env = dict(os.environ, IRONTRELLIS_TEST_RUN="with-test-seams-v1")
    child = subprocess.run([a.node, "--conditions=irontrellis-test", *map(str,cmd)], capture_output=True, text=True, timeout=300, env=env)
    print(json.dumps(dict(case=case, side=side, argv=command_line(cmd), exit=child.returncode, stdout=child.stdout, stderr=child.stderr)), flush=True)
    return child

def command_line(cmd):
    return [str(item) for item in cmd]

def cli(case, tree, verb, *args):
    return command(case, str(tree), [tree / "packages/mcp-gateway/dist/ops-cli.js",verb,*args])

def compare(case, label, older, newer, inspect=False):
    _, _, differences = historical_reports(older, newer, inspect)
    check(case, label+"-parity", not differences, differences)

def success(case, label, child):
    check(case,label,child.returncode==0)
    return json.loads(child.stdout) if child.returncode==0 else None

def m12(tmp):
    for name in ["migrated-legacy-v2","migrated-format1-v2"]:
        history = fixtures / "formats" / (name+".jsonl")
        storage = tmp / (name+"-records")
        storage.mkdir(mode=0o700)
        initial = sha(history)
        print(json.dumps(dict(case=name,historySha=initial,pinSha=sha(Path(str(history)+".head")))))
        results = {}
        manifests = []
        for tag,tree in [("old",a.old),("H10",a.current)]:
            target=tmp/(name+"-"+tag)
            location=["--history",history,"--storage",storage]
            for verb, args in [("snapshot",location+["--directory",target]),("verify",["--directory",target]),("inspect",location)]:
                report=success(name, tag+"-"+verb,cli(name,tree,verb,*args))
                if report is None: continue
                results[tag,verb]=report
                if tag=="H10":
                    mem=report.get("memory",{})
                    check(name,verb+"-six-keys",set(mem)==set(["version","mode","historyBytes","events","admissions","maxRss"]) and
                          mem.get("mode")=="ORDINARY" and mem.get("version")=="irontrellis-memory/1" and
                          all(type(mem.get(k)) is int and mem[k]>=0 for k in ["events","admissions","historyBytes","maxRss"]),mem)
            if (target/"snapshot.jsonl").is_file(): manifests.append((target/"snapshot.jsonl").read_bytes())
        check(name,"manifest-bytes",len(manifests)==2 and manifests[0]==manifests[1],[hashlib.sha256(m).hexdigest() for m in manifests])
        for verb in ["snapshot","verify","inspect"]:
            if ("old",verb) in results and ("H10",verb) in results:
                compare(name,verb,results["old",verb],results["H10",verb],verb=="inspect")
        check(name,"same-history",sha(history)==initial)

def m30():
    for name in ["fixture-packed135","fixture-gen158","fixture-per-call09"]:
        case=fixtures/name/"case"
        h, records=case/"history.jsonl",case/"records"
        ref=success(name,"old-inspect",cli(name,a.old,"inspect","--history",h,"--storage",records))
        for budget in ["default","paged-all"]:
            reports={}
            for backing in ["bounded","ordinary"]:
                child=command(name,backing+"-"+budget,[driver / "inspect-backings.mjs",a.current,h,records,backing,budget])
                report=success(name,backing+"-"+budget,child)
                if report is None: continue
                counts=json.loads(child.stderr.strip().splitlines()[-1])
                if backing=="bounded":
                    check(name,budget+"-counters",counts["counters"]["fullReplays"]==0 and counts["hook"].get("boundedPasses")==1,counts)
                if budget=="paged-all": check(name,backing+"-paged",counts["hook"].get("pagedOverrides")==1)
                if ref: compare(name,backing+"-"+budget,ref,report,True)
                reports[backing]=report
            if len(reports)==2:
                x,y=reports["bounded"].copy(),reports["ordinary"].copy()
                x.pop("memory"); y.pop("memory")
                check(name,budget+"-backing-parity",canonical(x)==canonical(y),sorted(k for k in set(x)|set(y) if x.get(k)!=y.get(k)))

def m34(tmp):
    if os.uname().sysname!="Linux": raise SystemExit("M34 fixture generation requires Linux")
    h=fixtures/"fixture-per-call09/case/history.jsonl"
    records=tmp/"records"
    records.mkdir(mode=0o700)
    for sub in ["barriers","packed","barriers/"+("a"*64)]: (records/sub).mkdir(mode=0o700)
    def write(rel):
        f=records/rel
        f.write_bytes(b"abc")
        f.chmod(0o600)
    for i in range(3): write("barriers/"+("a"*64)+"/barrier-"+str(i)+".json")
    write("b"*64+".stopping.json")
    count=0
    old_heap={}
    for n in [4095,4096,4097,8192,8193,100000]:
        while count<n-3:
            write("record-"+str(count)+".json")
            count+=1
        check(n,"actual-root-entries",sum(1 for _ in records.iterdir())==n)
        fingerprint=hashlib.sha256()
        for f in sorted(records.rglob("*")):
            fingerprint.update(json.dumps([str(f.relative_to(records)), f.stat().st_mode, sha(f) if f.is_file() else None]).encode()+b"\n")
        print(json.dumps(dict(names=n,recordTreeSha256=fingerprint.hexdigest(),historySha=sha(h))))
        if a.measure_old_list:
            tools = Path(__file__).resolve().parent
            ledger = command(n, "page-ledger", [tools / "gate-page-ledger.mjs", h, records, tools / "c-owner.ts", n])
            check(n, "page-ledger", ledger.returncode == 0)
            if n in [4097, 100000]:
                child=command(n,"old-limit-removed",["--expose-gc",driver / "walk-mutant.mjs",a.old,h,records,"unlimited"])
                reply=success(n,"unlimited-old",child)
                if reply:
                    check(n,"unlimited-count",reply["names"]==n and reply["recordFiles"]==n+1)
                    old_heap[n]=reply["heapWithList"]
            continue
        args=["--history",h,"--storage",records]
        old=cli(n,a.old,"inspect",*args)
        new=success(n,"current-inspect",cli(n,a.current,"inspect",*args))
        if new:
            check(n,"counts",[new["recordFiles"],new["recordBytes"],new["stoppingFiles"],new["limits"]["recordEntries"]]==[n+1,3*(n+1),1,None])
            check(n,"ledger",new["memory"]["commandListEntries"]==n+4 and new["memory"]["commandTables"]<=2*1024**2)
        if n<=4096 and new:
            ref=success(n,"old-inspect",old)
            if ref: compare(n,"inspect",ref,new,True)
        if n>4096: check(n,"old-capacity",old.returncode==2 and old.stdout=="" and json.loads(old.stderr)["reason"]=="RECORD_CAPACITY")
    if a.measure_old_list:
        check("unlimited-old","retained-list-growth",len(old_heap)==2 and old_heap[100000]-old_heap[4097]>2*1024**2,old_heap)
        return
    bad=tmp/"bad.jsonl"
    bad.write_bytes(b'!\n')
    bad.chmod(0o600)
    empty=tmp/"empty"
    empty.mkdir(mode=0o700)
    for tag,tree in [("old",a.old),("H10",a.current)]:
        control=cli("bad-history-empty",tree,"inspect","--history",bad,"--storage",empty)
        result=cli("bad-history",tree,"inspect","--history",bad,"--storage",records)
        check("bad-history",tag,control.returncode==result.returncode==2 and control.stdout==result.stdout=="" and
              json.loads(result.stderr)==json.loads(control.stderr) and json.loads(result.stderr)["reason"]!="RECORD_CAPACITY")
    # Find a real enumeration with the public file before the bad name.
    # os.scandir and Node opendir both expose the physical readdir order on this private Linux directory.
    defect=tmp/"two-defects"
    defect.mkdir(mode=0o700)
    wrong=defect/"permissive"
    wrong.write_text("x")
    wrong.chmod(0o644)
    for i in range(256):
        hidden=defect/(".bad"+str(i))
        hidden.write_text("x")
        hidden.chmod(0o600)
        order=os.listdir(defect)
        if order[0]==wrong.name: break
        hidden.unlink()
    else: raise ValueError("no physical two-defect ordering")
    for tree in [a.old,a.current]:
        child=cli("first-defect",tree,"inspect","--history",h,"--storage",defect)
        check(str(tree),"ordered-defect",child.returncode==2 and json.loads(child.stderr)["reason"]=="RECORD_NAME_INVALID",order)
    changed=command("first-defect","early-privacy",[driver / "walk-mutant.mjs",a.current,h,defect,"early-privacy"])
    check("first-defect","early-privacy",changed.returncode==0,order)

with tempfile.TemporaryDirectory() as work:
    tmp=Path(work).resolve()
    policy=tmp/"policy.json"
    policy.write_text('{"witnesses":[]}')
    policy.chmod(0o600)
    os.environ["IRONTRELLIS_WITNESS_POLICY"]=str(policy)
    if a.row=="M12": m12(tmp)
    elif a.row=="M30": m30()
    else: m34(tmp)
print(json.dumps(dict(disagreements=problems)), flush=True)
raise SystemExit(bool(problems))
