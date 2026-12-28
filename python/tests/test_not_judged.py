"""What the commands say about a question or an input that this package cannot judge: never a definite answer. Each group has
the other side too: what is wrong for a real reason keeps its refusal."""
from __future__ import annotations

import copy
import hashlib
import json

import pytest

from conftest import CONFORMANCE, LEGACY_FIXTURES, load_json
from irontrellis import transparency as t
from irontrellis.__main__ import main as cli_main
from irontrellis.canonical import canonical_encode, to_plain
from irontrellis.refusals import ROWS
from irontrellis.replay import replay
from irontrellis.store import MAX_FIRST_LINE_BYTES, load_events
from irontrellis.survives import QUERY_VERSION, survives_portable

HISTORY = LEGACY_FIXTURES / "handover-history.jsonl"


def _run(capsys, *args):
    try:
        code = cli_main([str(a) for a in args])
    except SystemExit as stop:
        code = stop.code
    return code, json.loads(capsys.readouterr().out)


# ---------------------------------------------------------------- survives: an invalid question


@pytest.mark.parametrize("agent,at,expected", [
    ("", None, "INVALID_INPUT"), ("x" * 257, None, "INVALID_INPUT"), ("a\nb", None, "INVALID_INPUT"),
    ("a:first-look", 2**53, "INVALID_INPUT"), ("a:first-look", 10**30, "INVALID_INPUT"), ("a:first-look", -2**53, "INVALID_INPUT"), ("a:first-look", 0, "CAUSAL_TIME_INVALID"),
    ("a:first-look", 2**53 - 1, None), ("nobody", None, None),
], ids=["empty", "too long", "control character", "unsafe time", "huge time", "negative unsafe time", "before the head", "last safe time", "unknown agent"])
def test_survives_checks_the_question_as_the_portable_operation_does(agent, at, expected, capsys):
    events = load_events(str(HISTORY))
    code, report = _run(capsys, "survives", HISTORY, "--agent", agent, *([] if at is None else ["--at", at]))
    portable = survives_portable(QUERY_VERSION, events, agent, report["head"]["canonicalTime"] if at is None and expected is None else 10**15 if at is None else at)
    assert (report["established"], report.get("code"), code) == (portable.established, portable.code, 0 if expected is None else 2)
    assert report.get("code") == expected
    if agent == "nobody":
        assert report["answer"]["lifecycleStatus"] == "ABSENT"


# ---------------------------------------------------------------- verify-receipt: a format-2 receipt, a malformed key

ORIGIN = "irontrellis-witness/vectors"
WITNESS = t.note_signer_from_seed(ORIGIN, bytes([0x77]) * 32)
VKEY = t.verifier_key(WITNESS.name, WITNESS.public_key)
VECTORS = [v["receipt"] for v in load_json(CONFORMANCE / "transparency" / "vectors.json")["receipts"] if v["expect"]["ok"]]
STORE_2 = [json.loads(line) for line in (CONFORMANCE / "v2" / "histories" / "budget-v2.jsonl").read_text(encoding="utf-8").splitlines()]


def _entry(kind):
    return copy.deepcopy(next(r["entry"] for r in VECTORS if r["entry"]["kind"] == kind and (kind != "HEAD" or r["entry"]["signedStatement"]["statement"]["previous"])))


def _receipt(entry):
    """``entry`` as leaf 1 of 3 of a log this witness key signed."""
    leaves = [t.leaf_hash(b"a"), t.entry_leaf_hash(entry), t.leaf_hash(b"b")]
    return {**copy.deepcopy(VECTORS[0]), "entry": entry, "index": 1, "inclusionProof": [t.encode_base64(p) for p in t.inclusion_proof(leaves, 1)],
            "checkpoint": t.sign_note(t.format_checkpoint(ORIGIN, 3, t.root_of(leaves)), WITNESS)}


def _format2(kind):
    entry = _entry(kind)
    for side in ("signedStatement", "chain", "first", "second"):
        if side in entry:
            entry[side]["statement"]["domain"]["version"] = "2"
    if kind == "REGISTERED":
        entry.update(genesis=STORE_2[0]["event"], historyId=STORE_2[0]["recordHash"])
    return entry


def _record_hash(previous, event, position):
    text = canonical_encode(event).encode("utf-8")
    return "0x" + hashlib.sha256(b"irontrellis-record/2\0" + bytes.fromhex(previous[2:]) + hashlib.sha256(text).digest() + position.to_bytes(8, "big")).hexdigest()


def _recovery():
    entry = _format2("HEAD")
    statement = entry["signedStatement"]["statement"]
    before, rotation = statement["previous"], {**_entry("ROTATED")["rotation"], "timestamp": 77}
    statement["head"] = {"hash": _record_hash(before["hash"], rotation, before["position"] + 1), "position": before["position"] + 1, "canonicalTime": 77}
    return {**entry, "version": "irontrellis-witness-entry/2", "recovery": {"rotation": rotation, "previousHead": dict(before)}}


def test_the_record_hash_of_these_rows_is_the_stores():
    assert all(_record_hash(a["recordHash"], b["event"], i + 1) == b["recordHash"] for i, (a, b) in enumerate(zip(STORE_2, STORE_2[1:])))


UNJUDGED = {**{kind: lambda kind=kind: _format2(kind) for kind in ("REGISTERED", "HEAD", "EQUIVOCATION", "SUPERSEDED")}, "recovery": _recovery}


@pytest.mark.parametrize("name", list(UNJUDGED))
def test_a_format_2_receipt_gets_no_verdict(name, tmp_path, capsys):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(_receipt(UNJUDGED[name]())), encoding="utf-8")
    code, report = _run(capsys, "verify-receipt", path, "--verifier-key", VKEY)
    assert (code, report["status"], report["code"]) == (1, "ERROR", "UNIMPLEMENTED") and "witness entry" in report["feature"]
    result = t.verify_witness_receipt(json.loads(path.read_text(encoding="utf-8")), [VKEY])
    assert not result["ok"] and result["reason"] == "ENTRY_MALFORMED"  # the library's reason is unchanged


def _broken(name):
    """Receipts in format 2 with a defect of their own."""
    entry = _recovery() if name.startswith("recovery") else _format2("REGISTERED" if name == "genesis hash" else "EQUIVOCATION" if name == "one head" else "HEAD")
    signed = entry.get("signedStatement", {})
    if name == "extra field":
        entry["extra"] = 1
    elif name == "genesis hash":
        entry["historyId"] = "0x" + "ab" * 32
    elif name == "other history":
        entry["historyId"] = "0x" + "ab" * 32
    elif name == "domain":
        signed["statement"]["domain"]["protocol"] = "other"
    elif name == "domain version 3":
        signed["statement"]["domain"]["version"] = "3"
    elif name == "one head":
        entry["second"] = entry["first"]
    elif name == "recovery head":
        signed["statement"]["head"]["canonicalTime"] = 78
    elif name == "recovery field":
        entry["recovery"]["extra"] = 1
    elif name == "recovery previous":
        entry["recovery"]["previousHead"]["position"] += 1
    receipt = _receipt(entry)
    if name == "changed after signing":
        receipt["entry"]["receivedAt"] += 1
    elif name == "proof":
        receipt["inclusionProof"].reverse()
    elif name == "index":
        receipt["index"] = 3
    elif name == "checkpoint":
        receipt["checkpoint"] = receipt["checkpoint"].replace("\n3\n", "\n4\n")
    return receipt


BROKEN = ["extra field", "genesis hash", "other history", "domain", "domain version 3", "one head", "recovery head", "recovery field", "recovery previous",
          "changed after signing", "proof", "index", "checkpoint"]


@pytest.mark.parametrize("name", BROKEN)
def test_a_format_2_receipt_with_a_defect_stays_invalid(name, tmp_path, capsys):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(_broken(name)), encoding="utf-8")
    code, report = _run(capsys, "verify-receipt", path, "--verifier-key", VKEY)
    assert (code, report["status"], report["reason"]) == (1, "INVALID", "NOTE_UNVERIFIED" if name == "checkpoint" else "ENTRY_MALFORMED")


def test_a_malformed_key_is_the_callers_error_and_a_wrong_key_is_not(tmp_path, capsys):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(VECTORS[0]), encoding="utf-8")
    assert _run(capsys, "verify-receipt", path, "--verifier-key", VKEY)[1]["status"] == "VALID"
    for keys in (["garbage"], [VKEY[:-4]], [VKEY, "garbage"]):
        code, report = _run(capsys, "verify-receipt", path, *[a for key in keys for a in ("--verifier-key", key)])
        assert (code, report["status"], report["code"]) == (1, "ERROR", "INVALID_INPUT") and "--verifier-key" in report["error"] and report["nextStep"]
    other = t.note_signer_from_seed(ORIGIN, bytes([0x78]) * 32)
    code, report = _run(capsys, "verify-receipt", path, "--verifier-key", t.verifier_key(other.name, other.public_key))
    assert (code, report["status"], report["reason"]) == (1, "INVALID", "NOTE_UNVERIFIED")
    path.write_text("{}", encoding="utf-8")  # what is no receipt under any key stays INVALID
    assert _run(capsys, "verify-receipt", path, "--verifier-key", "garbage")[1]["reason"] == "RECEIPT_MALFORMED"


# ---------------------------------------------------------------- verify: an event format this package does not know


@pytest.mark.parametrize("command", [["verify"], ["survives", "--agent", "a"], ["authorize", "--actor", "a", "--action", "b", "--resource", "c"]], ids=lambda c: c[0])
def test_an_unknown_event_format_gets_no_verdict(command, tmp_path, capsys):
    path = tmp_path / "events.json"
    events = [copy.deepcopy(record["event"]) for record in STORE_2]
    events[0]["data"]["versions"]["eventSchemaVersion"] = "irontrellis-event/9"
    path.write_text(json.dumps(events), encoding="utf-8")
    code, report = _run(capsys, command[0], path, *command[1:])
    assert (code, report["status"], report["code"], report["position"]) == (1, "ERROR", "UNSUPPORTED_VERSION", 0) and report["nextStep"]
    assert replay(events).code == "UNSUPPORTED_VERSION" and not replay(events).accepted  # the library's answer is unchanged


@pytest.mark.parametrize("change", ["first type", "no version", "later event", "other version field"])
def test_a_defect_in_a_known_format_stays_rejected(change, tmp_path, capsys):
    events = [copy.deepcopy(event) for event in load_events(str(LEGACY_FIXTURES / "handover-history.jsonl"))]
    if change == "first type":
        events[0]["type"] = "PRINCIPAL_CREATED"
    elif change == "no version":
        events[0]["data"]["versions"]["eventSchemaVersion"] = 9
    elif change == "later event":
        events[3]["type"] = "NO_SUCH_EVENT"
    else:
        events[0]["data"]["versions"]["stateSchemaVersion"] = "other/9"
    path = tmp_path / "events.json"
    path.write_text(json.dumps(events, default=lambda n: {"$continuity.bigint": str(int(n))}), encoding="utf-8")
    code, report = _run(capsys, "verify", path)
    assert (code, report["status"]) == (1, "REJECTED"), report
    assert report["nextStep"] == ROWS["UNSUPPORTED_VERSION" if report["code"] == "UNSUPPORTED_VERSION" else "HISTORY_REJECTED"]["nextStep"]
    assert "error" not in report and "chain" not in report


# ---------------------------------------------------------------- words: what was checked, and what to do next


def test_an_array_of_events_claims_no_record_chain(tmp_path, capsys):
    path = tmp_path / "events.json"
    path.write_text(json.dumps(to_plain(load_events(str(HISTORY)))), encoding="utf-8")
    code, report = _run(capsys, "verify", path)
    assert (code, report["status"], report["chain"], report["store"]) == (0, "ACCEPTED", "NOT_CHECKED", None)
    assert "no store records" in report["chainReason"]
    code, stored = _run(capsys, "verify", HISTORY)
    assert (code, stored["status"], stored["chain"], stored["notes"]) == (0, "ACCEPTED", "OK", []) and stored["head"] == report["head"] and "chainReason" not in stored


@pytest.mark.parametrize("name,text", [("segment.jsonl", "[]\n"), ("damaged.jsonl", None), ("long.jsonl", " " * (MAX_FIRST_LINE_BYTES + 1) + "\n"), ("receipt.json", "{}")])
def test_the_next_step_asks_for_the_right_file_before_any_restore(name, text, tmp_path, capsys):
    path = tmp_path / name
    path.write_text(HISTORY.read_text(encoding="utf-8").replace("a:first-look", "z:first-look", 1) if text is None else text, encoding="utf-8")
    code, report = _run(capsys, "verify", path)
    assert (code, report["status"]) == (1, "REJECTED" if name == "receipt.json" else "ERROR"), report
    assert (report["code"] == "LINE_TOO_LONG") is (name == "long.jsonl"), report
    step = report["nextStep"]
    assert 0 <= step.find("the history file you meant") < step.find("Keep the original") < step.find("independent records") < step.find("before restoring")
