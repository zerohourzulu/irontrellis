"""SPEC §5.1.1 (format 2.1, prototype): the renamed query-envelope and remote-report ACK literals.

This package replays a subset of format 2 (irontrellis.format2) and does not implement version set 2.1 yet: a 2.1
genesis raises Format2Unsupported (UNIMPLEMENTED), never a verdict. A version set neither engine knows is
UNSUPPORTED_VERSION, with or without ``writtenBy``; a 2.0 genesis with ``writtenBy`` is refused as an unknown key, as
the TypeScript engine refuses it. The renamed envelope literal is an accepted SURVIVES operation version with the same
answer; the adapter policy hashes of E1–E6 (keccak over unchanged descriptors) are byte-identical.
"""
from __future__ import annotations

import copy

import pytest
from conftest import CONFORMANCE, load_json

from irontrellis import QUERY_VERSION, QUERY_VERSION_2, from_plain, replay, survives_portable
from irontrellis import adapters
from irontrellis.events import Format2Unsupported

FORMAT2_HISTORY = CONFORMANCE / "v2" / "histories" / "budget-v2.json"
V1_VECTORS = CONFORMANCE / "v1" / "vectors.json"


def test_literals():
    assert QUERY_VERSION == "continuity-query-envelope/0.2"
    assert QUERY_VERSION_2 == "irontrellis-query-envelope/2"
    assert adapters.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION == "continuity-remote-service-report-ack/1"
    assert adapters.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION_2 == "irontrellis-remote-service-report-ack/1"


def test_e1_to_e6_hashes_unchanged():
    assert adapters.ADAPTER_POLICY_E5_HASH == "0x32c2a5608c7110f1a291517e136cedf62d59a2cb81be1141dd2705bce307ab29"
    assert adapters.ADAPTER_POLICY_E6_HASH == "0xa90baac702f22f5a5f71141318a7651c1d963bbbee28138bbea835d942d0114c"
    assert adapters.ADAPTER_POLICY_HASHES["E1"] == "0x00c3498e2744943663475d0187ca979cdd09763b88427781883693c4b8c163a7"
    assert len(adapters.POLICIES) == 6, "E7–E9 are format-2.1 editions; this package never resolves them"


@pytest.mark.skipif(not FORMAT2_HISTORY.exists(), reason="conformance/v2 is not present")
def test_format2_1_genesis_is_unimplemented_never_a_verdict():
    for written_by in (None, {"implementation": "irontrellis", "release": "1.0.0-rc.3"}, {"implementation": "BAD"}):
        genesis = copy.deepcopy(load_json(FORMAT2_HISTORY)[0])
        genesis["data"]["versions"]["queryEnvelopeVersion"] = QUERY_VERSION_2
        if written_by is not None:
            genesis["data"]["writtenBy"] = written_by
        with pytest.raises(Format2Unsupported) as caught:
            replay([from_plain(genesis)])
        assert caught.value.position == 0 and "2.1" in caught.value.feature


@pytest.mark.skipif(not FORMAT2_HISTORY.exists(), reason="conformance/v2 is not present")
def test_written_by_outside_2_1_is_answered_as_the_typescript_engine_answers():
    base = load_json(FORMAT2_HISTORY)[0]
    # 2.0 with writtenBy: an unknown genesis key (EVENT_DATA_INVALID at the probe), exactly as before the field existed.
    genesis = copy.deepcopy(base)
    genesis["data"]["writtenBy"] = {"implementation": "irontrellis", "release": "1.0.0"}
    result = replay([from_plain(genesis)])
    assert (result.status, result.code, result.position) == ("REJECTED", "EVENT_DATA_INVALID", 0)
    # A set neither engine knows: UNSUPPORTED_VERSION by its literal, with or without writtenBy (a later set may carry it).
    for written_by in (None, {"implementation": "irontrellis", "release": "9.0.0"}):
        genesis = copy.deepcopy(base)
        genesis["data"]["versions"]["queryEnvelopeVersion"] = "irontrellis-query-envelope/3"
        if written_by is not None:
            genesis["data"]["writtenBy"] = written_by
        result = replay([from_plain(genesis)])
        assert (result.status, result.code, result.position) == ("REJECTED", "UNSUPPORTED_VERSION", 0)


def test_format1_genesis_with_renamed_literal_is_unsupported():
    events = load_json(CONFORMANCE / "v1" / "histories" / "handover-v1.json")
    genesis = copy.deepcopy(events[0])
    genesis["data"]["versions"]["queryEnvelopeVersion"] = QUERY_VERSION_2
    result = replay([from_plain(genesis)])
    assert (result.status, result.code, result.position) == ("REJECTED", "UNSUPPORTED_VERSION", 0)


def _survives_vectors():
    vectors = [v for v in load_json(V1_VECTORS) if v["kind"] == "survives" and "history" in v]
    assert vectors
    return vectors


@pytest.mark.parametrize("vector", _survives_vectors(), ids=lambda v: v["id"])
def test_survives_accepts_either_envelope_literal_with_the_same_answer(vector):
    events = load_json(CONFORMANCE / "v1" / "histories" / f"{vector['history']['ref']}.json")[: vector["history"]["eventCount"]]
    request = vector["input"]
    old = survives_portable(QUERY_VERSION, from_plain(events), request["targetAgentId"], request["evaluationTime"])
    new = survives_portable(QUERY_VERSION_2, from_plain(events), request["targetAgentId"], request["evaluationTime"])
    assert old == new
    assert old.established == vector["expect"]["established"]


def test_unknown_envelope_literal_is_unsupported():
    assert survives_portable("irontrellis-query-envelope/3", [], "a", 1).code == "UNSUPPORTED_VERSION"
