"""Check MR-79's two keyed joins against the signed history and the M16 held-reader trace."""
import hashlib
import json
import sys
from pathlib import Path

fixture, receipt = map(Path, sys.argv[1:])
raw = (fixture / "history.jsonl").read_bytes()
events = [json.loads(line)["event"] for line in raw.splitlines()]
rows = [json.loads(line) for line in (receipt / "events.jsonl").read_bytes().splitlines()]
result = json.loads((receipt / "result.json").read_text())
assert result["inputSha256"] == hashlib.sha256(raw).hexdigest()
assert result["ordinaryVerdict"] == result["boundedVerdict"] and result["boundedVerdict"]["status"] == "accepted"
grants, terms, transfers, obligations = {}, {}, {}, {}
pairs = set()
assignments = revokes = 0
for p, (event, row) in enumerate(zip(events, rows, strict=True)):
    kind, data, cold = event["type"], event["data"], row["cold"]
    assert (p, kind, "accepted", len(cold)) == (row["position"], row["type"], row["outcome"], row["rereads"])
    assert all(0 <= old < p for old in cold)
    if kind == "AUTHORITY_GRANTED":
        assert not cold, (p, cold)
        grants[data["grant"]["authorityId"]] = p
    elif kind == "AUTHORITY_REVOKED":
        assert cold == [grants[data["authorityId"]]], (p, cold)
        revokes += 1
    elif kind == "AGENT_TERMINATED":
        terms[data["roleTenureId"]] = p
    elif kind == "ROLE_TRANSFERRED":
        assert data["transferKind"] == "SUCCESSION"
        transfers[data["fromRoleTenureId"]] = p
    elif kind == "OBLIGATION_CREATED":
        record = data["record"]
        obligations[record["obligationId"]] = record["creationRoleTenureId"]
    elif kind == "OBLIGATION_PERFORMANCE_ASSIGNED":
        tenure = obligations[data["obligationId"]]
        pair = (terms[tenure], transfers[tenure])
        seen = {i for i in cold if events[i]["type"] in ("AGENT_TERMINATED", "ROLE_TRANSFERRED")}
        assert seen == set(pair), (p, pair, seen)
        pairs.add(pair)
        assignments += 1
total = result["totals"]["eventRereads"]
peak = max(len(row["cold"]) for row in rows)
assert total == sum(len(row["cold"]) for row in rows)
assert peak == result["maxRereads"] and peak <= 64
assert total <= 4 * len(events) and result["findings"] == []
assert assignments == 32 and len(pairs) == 2 and len(terms) == len(transfers) == 42 and revokes == 80
print(json.dumps(dict(events=len(rows), total=total, limit=4 * len(rows), peak=peak,
                      assignments=assignments, pairs=sorted(pairs), grantCount=len(grants), revokes=revokes)))
