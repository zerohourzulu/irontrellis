"""Format 2 (``irontrellis-event/2``): the owner control plane is replayed (``irontrellis.format2``); every other format-2
feature raises :class:`Format2Unsupported` (no verdict, never a guess). The frozen format-2 conformance suites are the
oracle: every vector this package answers must match the TypeScript engine's recorded answer."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys

import pytest
from conftest import CONFORMANCE, PYTHON_ROOT, REPO_ROOT, load_json

from irontrellis import StoreError, read_history_text, replay
from irontrellis.canonical import json_loads_with_bigints
from irontrellis.events import FORMAT2_EVENT_TYPES, Format2Unsupported
from irontrellis.hashing import hash_canonical
from irontrellis.store import HistoryRejected, format1_line_v1, replay_history_bytes

FORMAT2_HISTORY = CONFORMANCE / "v2" / "histories" / "budget-v2.json"
FORMAT2_STORE = CONFORMANCE / "v2" / "histories" / "budget-v2.jsonl"
ROTATION_HISTORY = CONFORMANCE / "v2-regenerated" / "histories" / "rotation-v2.json"
needs_v2 = pytest.mark.skipif(not FORMAT2_HISTORY.exists(), reason="conformance/v2 is not present")
SUITES = ("v2", "v2-g3", "v2-regenerated", "v2-owner-policy", "v2-human-attestation", "v2-renamed-literals", "v2-version-set-2-4")
# The reviewed per-vector support matrix (conformance/python-format2-support/check.mjs runs every operation through the
# real runner and writes it); this test holds the replay and attestation part of it without Node.
MATRIX = CONFORMANCE / "python-format2-support" / "matrix.json"


def _format2_genesis():
    return load_json(FORMAT2_HISTORY)[0]


@needs_v2
def test_format2_genesis_alone_replays_with_the_pinned_root():
    vector = next(v for v in load_json(CONFORMANCE / "v2-g3" / "vectors.json") if v["id"] == "replay/v2/accepts-genesis-only")
    result = replay(vector["events"])
    assert result.status == "ACCEPTED"
    assert (result.head, result.state_root, result.projection_head) == (vector["expect"]["head"], vector["expect"]["stateRoot"], vector["expect"]["projectionHead"])


@needs_v2
def test_a_format2_history_outside_the_subset_is_unimplemented_not_rejected():
    with pytest.raises(Format2Unsupported) as caught:
        replay(load_json(FORMAT2_HISTORY))
    assert caught.value.position is not None and caught.value.position > 0


TYPES_TS = REPO_ROOT / "packages" / "core" / "src" / "types.ts"


@pytest.mark.skipif(not TYPES_TS.exists(), reason="packages/core/src/types.ts is not present")
def test_the_event_type_names_are_the_typescript_list():
    source = TYPES_TS.read_text(encoding="utf-8").split("export const EVENT_TYPES = Object.freeze([", 1)[1].split("] as const);", 1)[0]
    names = re.findall(r'"([A-Z0-9_]+)"', re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL))
    assert FORMAT2_EVENT_TYPES == tuple(names)


@needs_v2
@pytest.mark.parametrize("event_type", [
    "OVERRIDE_DISPOSITION_RECORDED", "ADMISSION_LAPSE_RECORDED", "STORAGE_GENERATION_ADVANCED", "RECORD_RETENTION_POLICY_SET",
    "RELAY_POLICY_SET", "RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED",
])
def test_a_later_event_type_after_a_2_0_genesis_is_unimplemented_not_rejected(event_type):
    genesis = _format2_genesis()
    with pytest.raises(Format2Unsupported) as caught:
        replay([genesis, {"id": "event:later", "type": event_type, "timestamp": genesis["timestamp"] + 1, "data": {}}])
    assert caught.value.position == 1
    assert event_type in str(caught.value)


VS24 = CONFORMANCE / "v2-version-set-2-4" / "histories"


@pytest.mark.skipif(not VS24.exists(), reason="conformance/v2-version-set-2-4 is not present")
@pytest.mark.parametrize(("history", "position", "named"), [
    ("native-v2-4.json", 0, "version set 2.4"),
    ("plain-v2-3.json", 0, "version set 2.3"),
    ("upgraded-v2-2-to-2-4.json", 0, "version set 2.2"),
    ("upgraded-v2-1-to-2-4.json", 0, "version set 2.1"),
    ("upgraded-v2-0-hop-by-hop-to-2-4.json", None, "HISTORY_VERSION_UPGRADED"),
    # A 2.0 genesis (read here) upgraded straight to 2.4: refused at the upgrade, before any 2.4 event is read.
    ("upgraded-v2-0-to-2-4.json", None, "HISTORY_VERSION_UPGRADED"),
])
def test_older_python_reader_refuses_later_version_sets_without_a_verdict(history, position, named):
    """The "old readers refuse" promise of version set 2.4: never ACCEPTED, never misread; no verdict, and the set or
    the event that stops it is named exactly."""
    events = load_json(VS24 / history)
    with pytest.raises(Format2Unsupported) as caught:
        replay(events)
    if position is None:
        position = next(i for i, e in enumerate(events) if e["type"] == "HISTORY_VERSION_UPGRADED")
    assert caught.value.position == position
    assert named in str(caught.value)


@needs_v2
def test_format2_store_lines_are_an_unsupported_version():
    with pytest.raises(StoreError) as caught:
        replay_history_bytes(FORMAT2_STORE.read_bytes())
    assert caught.value.code == "UNSUPPORTED_VERSION"


@needs_v2
def test_format2_genesis_in_format1_lines_is_refused_as_the_typescript_store_refuses_it():
    # A known event format in the wrong lines: the format-1 schema refuses the format-2 domain (EVENT_DATA_INVALID at 0),
    # exactly the TypeScript `applyEvent` answer on a format-1 state.
    version = "irontrellis-portable-file-store/1"
    event = json_loads_with_bigints(json.dumps(_format2_genesis()))
    record_hash = hash_canonical({"version": version, "previousHash": None, "event": event}, "sha256")
    data = format1_line_v1(version, None, event, record_hash) + "\n"  # the format-1 writer's line form (F1C)
    with pytest.raises(HistoryRejected) as caught:
        read_history_text(data)
    assert (caught.value.code, caught.value.position) == ("EVENT_DATA_INVALID", 0)
    _, result = replay_history_bytes(data.encode("utf-8"))
    assert (result.status, result.code, result.position) == ("REJECTED", "EVENT_DATA_INVALID", 0)


def _cli(path):
    run = subprocess.run([sys.executable, "-m", "irontrellis", "verify", str(path)], capture_output=True, text=True, encoding="utf-8",
                         cwd=PYTHON_ROOT / "src", timeout=120)
    return run.returncode, json.loads(run.stdout)


@needs_v2
def test_cli_verify_reports_unimplemented_and_unsupported_store_lines():
    code, report = _cli(FORMAT2_HISTORY)
    assert code == 1 and (report["status"], report["code"]) == ("ERROR", "UNIMPLEMENTED")
    code, report = _cli(FORMAT2_STORE)
    assert code == 1 and (report["status"], report["code"]) == ("ERROR", "UNSUPPORTED_VERSION")


@pytest.mark.skipif(not ROTATION_HISTORY.exists(), reason="conformance/v2-regenerated is not present")
def test_cli_verify_accepts_a_control_plane_history_with_its_root():
    code, report = _cli(ROTATION_HISTORY)
    vector = next(v for v in load_json(CONFORMANCE / "v2-regenerated" / "vectors.json") if v["id"] == "replay/v2r/accepts-owner-key-rotation")
    assert code == 0 and report["status"] == "ACCEPTED"
    assert (report["stateRoot"], report["projectionHead"]) == (vector["expect"]["stateRoot"], vector["expect"]["projectionHead"])


def _adapter():
    spec = importlib.util.spec_from_file_location("irontrellis_conformance_adapter", CONFORMANCE / "adapters" / "python.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _matches(expected, actual) -> bool:
    """The runner's comparison: on objects only the fields `expected` names; arrays and scalars exactly."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and _matches(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(_matches(e, a) for e, a in zip(expected, actual))
    return type(expected) is type(actual) and expected == actual


def _requests(suite: str):
    for vector in load_json(CONFORMANCE / suite / "vectors.json"):
        if vector["kind"] not in ("replay", "attestation"):
            continue
        if "events" in vector:
            events = vector["events"]
        else:
            ref = vector["history"]
            events = load_json(CONFORMANCE / suite / "histories" / f"{ref['ref']}.json")
            events = events[: ref["eventCount"]] if ref.get("eventCount") is not None else events
        op = {"op": "replay", "operationVersion": "continuity-replay/0.2", "events": events, **vector.get("input", {})}
        if vector["kind"] == "attestation":
            op = {"op": "verify-attestation", "events": events, "attestation": vector["input"]["attestation"]}
        yield vector, op


@pytest.mark.parametrize("suite", SUITES)
def test_every_answered_format2_vector_matches_and_the_support_matrix_is_unchanged(suite):
    if not (CONFORMANCE / suite / "vectors.json").exists():
        pytest.skip(f"conformance/{suite} is not present")
    pinned = load_json(MATRIX)["suites"][suite]
    adapter = _adapter()
    answered, unimplemented = set(), set()
    for vector, request in _requests(suite):
        try:
            answer = adapter.handle(request)
        except Format2Unsupported:
            # UNIMPLEMENTED: no answer at all, so never ACCEPTED and never a verdict.
            unimplemented.add(vector["id"])
            continue
        assert _matches(vector["expect"], answer), f"{vector['id']}: {answer}"
        answered.add(vector["id"])
    selected = answered | unimplemented
    assert selected <= set(pinned["answered"]) | set(pinned["unimplemented"]), f"not in the pinned matrix: {sorted(selected - set(pinned['answered']) - set(pinned['unimplemented']))}"
    # Exactly the pinned split: a vector that stops being answered, or starts being answered, fails until it is re-pinned.
    assert answered == set(pinned["answered"]) & selected, f"answered changed: {sorted(answered ^ (set(pinned['answered']) & selected))}"
    assert unimplemented == set(pinned["unimplemented"]) & selected, f"unimplemented changed: {sorted(unimplemented ^ (set(pinned['unimplemented']) & selected))}"
