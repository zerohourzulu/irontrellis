"""Check the two gate denominators and failure propagation without launching a gateway command."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

compare=Path(__file__).with_name("compare-m42.py")
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    def write(name,result):
        target=root/name
        target.write_text(json.dumps({"result":result})+"\n")
        return str(target)

    core=[]
    command_files={"snapshot":[],"verify":[]}
    for i,(admissions,remainder) in enumerate(((10,1000),(40,2000))):
        memory={"admissions":admissions,"residentPopulationBodyBytes":400,"commandListEntries":50+100*i}
        core.append(write(f"core-{i}",{"memory":memory,"gc":{"remainder":remainder}}))
        for cmd,cap in (("snapshot",256),("verify",320)):
            lists={"remainder":remainder+i*100*cap,"physicalEntries":8+50*i,"liveCollectionEntries":9+40*i}
            command_files[cmd].append(write(f"{cmd}-{i}",{"memory":memory,"command":cmd,"lists":lists}))

    argv=[sys.executable,str(compare),*core,"--snapshot",*command_files["snapshot"],"--verify",*command_files["verify"]]
    passed=json.loads(subprocess.check_output(argv))
    for cmd,cap in (("snapshot",256),("verify",320)):
        assert passed[cmd]["bytesPerReportedEntry"]==cap
        assert passed[cmd]["bytesPerPhysicalEntry"]==2*cap

    file=Path(command_files["verify"][1])
    row=json.loads(file.read_text())
    row["result"]["lists"]["remainder"]+=1
    file.write_text(json.dumps(row))
    run=subprocess.run(argv,capture_output=True,text=True)
    result=json.loads(run.stdout)
    assert run.returncode==1 and not result["verify"]["withinLimit"] and result["snapshot"]["withinLimit"]
    print(json.dumps({"atLimits":passed,"oneByteOverVerify":result}))
