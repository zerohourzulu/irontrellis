"""Run the generated F-inspect duty, capacity, paged-all and omitted-source-receipt cases."""
import json
import os
from historical_parity import canonical, historical_reports, without_memory
import sys
import subprocess
from pathlib import Path
node,old,current,case=sys.argv[1:]
case=Path(case).resolve()
driver=Path(__file__).with_name("inspect-backings.mjs")
issues=[]
def check(test,label,detail):
    if not test: issues.append([label,detail])
def read(tree,h,backing,budget,mode,contrast="normal"):
    cmd=[node,"--conditions=irontrellis-test",str(driver),tree,str(h),str(case/"records"),backing,budget,mode,contrast]
    env = dict(os.environ, IRONTRELLIS_TEST_RUN="with-test-seams-v1")
    child=subprocess.run(cmd,capture_output=True,text=True,timeout=300,env=env)
    print(json.dumps(dict(argv=cmd,status=child.returncode,stdout=child.stdout,stderr=child.stderr)),flush=True)
    check(child.returncode==0,"exit",cmd)
    if child.returncode: return None
    result=json.loads(child.stdout)
    counts=json.loads(child.stderr.splitlines()[-1])
    check(result["capacity"]["mode"]==mode,"capacity",[mode,result["capacity"]["mode"]])
    if backing=="bounded":
        check(counts["hook"].get("boundedPasses")==1 and counts["counters"].get("fullReplays")==0,"bounded-counters",counts)
    if backing=="ordinary":check(counts["hook"].get("factsBackingOrdinary")==1,"ordinary-route",counts)
    if budget=="paged-all":check(counts["hook"].get("pagedOverrides")==1,"paged",counts)
    views={k:1 for k in ["OPEN","COMPLETED_UNDER_POLICY","ESCALATED","CONTESTED","NEEDS_REVIEW","NO_POLICY"]}
    if contrast=="omit-receipts":
        del views["NEEDS_REVIEW"]
        views["COMPLETED_UNDER_POLICY"]=2
        check(counts["receiptsOmitted"]>0,"mutant-activated",counts)
    check(result["duties"]["byView"]==views,"duty-views",[mode,contrast,result["duties"]])
    check(result["stoppingFiles"]>0 and "stoppingNotice" in result,"stopping",mode)
    return result
for mode in ["OPEN","CONTROL_ONLY","RESERVED","FULL"]:
    h=case/("history.jsonl" if mode=="CONTROL_ONLY" else "open.jsonl")
    ref=read(old,h,"oracle","default",mode)
    for budget in ["default","paged-all"]:
        paired={}
        for backing in ["bounded","ordinary"]:
            v=read(current,h,backing,budget,mode)
            if v is None:continue
            paired[backing]=without_memory(v)
            if ref is not None:
                _, _, different = historical_reports(ref, v, inspect=True)
                check(not different,"historical-parity",[mode,budget,backing,different])
        if len(paired)==2:check(canonical(paired["bounded"])==canonical(paired["ordinary"]),"backing-parity",[mode,budget])
read(current,case/"open.jsonl","bounded","default","OPEN","omit-receipts")
print(json.dumps(dict(disagreements=issues)))
sys.exit(bool(issues))
