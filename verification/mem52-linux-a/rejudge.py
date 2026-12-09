"""Apply the coordinator's rulings to sealed child output, without running a product."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from historical_parity import canonical, historical_reports, without_memory

parser = argparse.ArgumentParser()
parser.add_argument("row", choices=["M05", "M12", "M30", "M34"])
parser.add_argument("receipts", type=Path)
args = parser.parse_args()
root = args.receipts / args.row
formats = ["migrated-legacy-v2", "migrated-format1-v2"]
cases = ["fixture-packed135", "fixture-gen158", "fixture-per-call09"]
modes = ["OPEN", "CONTROL_ONLY", "RESERVED", "FULL"]
budgets = ["default", "paged-all"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def emit(**values):
    print(json.dumps(values))


def read(run):
    folder = root / run
    subprocess.run(["shasum", "-a", "256", "--strict", "--quiet", "-c", "SHA256SUMS"], cwd=folder, check=True)
    output = (folder / "output.log").read_bytes()
    emit(source=run, manifestSha256=sha((folder / "SHA256SUMS").read_bytes()), outputSha256=sha(output),
         originalExit=int((folder / "exit-status").read_text()), trees=json.loads((folder / "command.json").read_text())["trees"])
    lines = output.decode().splitlines()
    if args.row == "M05":
        return [json.loads(line[2:]) for line in lines if line.startswith("ℹ {")]
    return [json.loads(line) for line in lines]


def one(rows, **fields):
    result, = [r for r in rows if all(r.get(k) == v for k, v in fields.items())]
    return result


def report(r):
    assert r.get("exit", r.get("status")) == 0
    return json.loads(r["stdout"])


def compare(label, old, current, inspect=True):
    left, right, differences = historical_reports(old, current, inspect)
    emit(case=label, comparison="historical", oldNormalizedSha256=sha(canonical(left).encode()),
         h10NormalizedSha256=sha(canonical(right).encode()), differences=differences,
         telemetry={key: current[key] for key in ("youngGenerationBound", "oldGenerationGrowth")},
         inspection={"scope": current["inspectionScope"], "oldLimit": old["limits"]["recordEntries"],
                     "h10Limit": current["limits"]["recordEntries"]} if inspect else {})
    assert not differences, label


def census(run):
    rows = read(run)
    source = one(rows, sevenDistinctPhysicalFiles=True)
    shared, = [r for r in rows if "mutant" in r]
    first, second = shared["pages"]
    assert first["admissionPosition"] < second["admissionPosition"]
    stem = first["operationId"].split(":")[1]
    assert second["operationId"].split(":")[1] == stem
    def request(admission):
        return stem + ".request-" + admission["termsCommitment"][2:] + ".json"
    fixed = [stem + "." + suffix + ".json" for suffix in ("attempt", "report", "stopping", "recovery-permit", "recovery-used")]
    family = dict.fromkeys([*fixed, request(second)], "family")
    expected = family | {request(first): "orphan"}
    assert len(expected) == 7 and source["bounded"] == source["ordinary"]
    for backing in ("ordinary", "bounded"):
        value = source[backing]
        assert [value[k] for k in ("entries", "familyFiles", "orphans")] == [7, 6, 1]
        assert len(value["files"]) == 7 and {f["path"]: f["kind"] for f in value["files"]} == expected
    assert one(shared["mutant"]["files"], path=request(second))["kind"] == "orphan"
    emit(source=run, check="MR-1(a)", positions=[first["admissionPosition"], second["admissionPosition"]],
         ordinary=source["ordinary"], bounded=source["bounded"], laterRequestWithFirstAdmissionMutant="orphan", passed=True)
    stream = [*fixed, request(second), fixed[0]]
    digest = sha(json.dumps(stream, separators=(",", ":")).encode())
    for backing in ("ordinary", "bounded"):
        refusal = one(rows, backing=backing, subreason="OPERATION_FILES")
        assert refusal["code"] == "RECORD_CAPACITY" and refusal["tree"] == "seventh yield, repeated name"
        assert refusal["entryNamesSha"] == digest
        emit(source=run, check="MR-1(b)", backing=backing, yieldedNames=stream, streamSha256=digest,
             code=refusal["code"], reason=refusal["subreason"], passed=True)


def legacy(run):
    rows = read(run)
    for fixture in formats:
        hashes = one(rows, case=fixture, clause="manifest-bytes")
        assert hashes["passed"] and len(set(hashes["detail"])) == 1
        emit(case=fixture, manifestDigests=hashes["detail"])
        for verb in ["snapshot", "verify", "inspect"]:
            matched = [r for r in rows if "stdout" in r and r["argv"][1] == verb]
            old = report(one(matched, case=fixture, side="old"))
            current = report(one(matched, case=fixture, side="repo"))
            assert current["memory"]["mode"] == "ORDINARY" and len(current["memory"]) == 6
            compare([fixture, verb], old, current, inspect=verb == "inspect")


def inspect_matrix(run, capacity):
    rows = [r for r in read(run) if "stdout" in r]
    for fixture in modes if capacity else cases:
        if capacity:
            group = [r for r in rows if r["argv"][-2:] == [fixture, "normal"]]
            for r in group:
                backing, budget = r["argv"][-4:-2]
                r["side"] = "old" if backing == "oracle" else backing + "-" + budget
        else:
            group = [r for r in rows if r["case"] == fixture]
        old = report(one(group, side="old"))
        for budget in budgets:
            reports = {}
            for backing in ["bounded", "ordinary"]:
                current = report(one(group, side=backing + "-" + budget))
                compare([fixture, budget, backing], old, current)
                reports[backing] = canonical(without_memory(current))
            assert reports["bounded"] == reports["ordinary"]
            emit(case=[fixture, budget], comparison="same-build", excluded=["memory"],
                 commonSha256=sha(reports["bounded"].encode()))


def defects(run):
    rows = [r for r in read(run) if "stdout" in r]
    names = sorted(set(r["name"] for r in rows))
    assert len(names) == 17 and len(rows) == 34
    for name in names:
        old, current = [one(rows, name=name, tree=tree) for tree in ("old", "repo")]
        if name == "barrier-count-1024":
            compare(name, report(old), report(current))
        else:
            assert old["status"] == current["status"] == 2 and old["stdout"] == current["stdout"] == ""
            assert old["stderr"] == current["stderr"]
            emit(case=name, comparison="historical refusal", status=2, emptyStdout=True,
                 reason=json.loads(current["stderr"])["reason"])


def scale():
    rows = [r for r in read("linux-oracle") if "stdout" in r]
    for size in (4095, 4096, 4097, 8192, 8193, 100000):
        old, current = [one(rows, case=size, side=tree) for tree in ("old", "repo")]
        new = report(current)
        if size <= 4096:
            compare(size, report(old), new)
        else:
            assert old["exit"] == 2 and old["stdout"] == "" and json.loads(old["stderr"])["reason"] == "RECORD_CAPACITY"
            emit(case=size, comparison="size contrast", oldReason="RECORD_CAPACITY", h10Files=new["recordFiles"])


if args.row == "M05":
    for folder in ("mac-distinct", "linux-census"):
        census(folder)
elif args.row == "M12":
    for folder in ("mac-port-02", "linux-oracle"):
        legacy(folder)
elif args.row == "M30":
    for folder in ("mac-port", "linux-oracle"):
        inspect_matrix(folder, capacity=False)
    for folder in ("mac-capacity-matrix", "linux-capacity"):
        inspect_matrix(folder, capacity=True)
elif args.row == "M34":
    for folder in ("mac-fingerprints", "linux-defects"):
        defects(folder)
    scale()
