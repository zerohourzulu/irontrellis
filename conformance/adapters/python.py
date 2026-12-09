#!/usr/bin/env python3
"""Conformance adapter for the Python `irontrellis` package (conformance/legacy/ADAPTER.md).

One JSON request per line on stdin, one JSON response per line on stdout:
`{"ok":true,"result":{...}}` or `{"ok":false,"error":"reason"}`. Diagnostics go
to stderr only. The adapter runs from a source checkout (python/src is put on
sys.path) or from an installed `irontrellis` distribution.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(os.path.dirname(HERE)), "python", "src")
if os.path.isdir(SRC):
    sys.path.insert(0, SRC)

from irontrellis import __version__, from_plain, to_plain  # noqa: E402
from irontrellis.authority import authorize_portable  # noqa: E402
from irontrellis.canonical import CanonicalError, json_loads  # noqa: E402
from irontrellis.events import Format2Unsupported  # noqa: E402
from irontrellis.strict_json import strict_json_problem  # noqa: E402
from irontrellis.owner_keys import verify_head_attestation_at  # noqa: E402
from irontrellis.replay import replay, replay_portable  # noqa: E402
from irontrellis.survives import survives_portable  # noqa: E402


def revive(value):
    """Amounts arrive as {"$continuity.bigint":"…"}; a malformed tag is an adapter input error."""
    try:
        return from_plain(value)
    except CanonicalError as error:
        raise ValueError("INVALID_QUANTITY_ENCODING") from error


def is_format2_history(events) -> bool:
    """Format-2 vectors carry decimal-string Amounts and never the marker: their events go to the engine as they are, so a
    planted marker reaches the format-2 schema (SPEC §3.1), exactly as the node adapter does."""
    first = events[0] if isinstance(events, list) and events else None
    data = first.get("data") if isinstance(first, dict) else None
    versions = data.get("versions") if isinstance(data, dict) else None
    return isinstance(versions, dict) and versions.get("eventSchemaVersion") == "irontrellis-event/2"


def revive_events(events):
    return events if is_format2_history(events) else revive(events)


def strict_format2_check(line: str, request, depth_offset: int = 0) -> None:
    """A-34 / SPEC §3.1: a format-2 request line is parsed strictly (duplicate keys, non-integers, -0, lone surrogates →
    INVALID_INPUT), as the node adapter does. ``depth_offset``: the containers a caller's own wrapper adds around it."""
    if isinstance(request, dict) and is_format2_history(request.get("events")):
        problem = strict_json_problem(line, 40 + depth_offset)
        if problem is not None:
            raise ValueError(f"INVALID_INPUT: {problem}")


def format2_unsupported_ops(request: dict) -> None:
    """Format-2 requests outside the replay subset of irontrellis.format2 are refused as UNIMPLEMENTED (an adapter error)."""
    if request.get("testCapacityLimits") is not None:
        raise Format2Unsupported("test capacity limits")


def handle(request: dict) -> dict:
    op = request.get("op")
    if op == "describe":
        return {
            "implementation": "irontrellis-python", "language": "python", "version": __version__,
            "levels": ["verifier", "evaluator"], "operations": ["replay", "authorize", "survives", "verify-attestation"],
            "formats": ["continuity-event/0.2", "irontrellis-event/1", "irontrellis-event/2"],
        }
    if op == "replay":
        if is_format2_history(request.get("events")):
            format2_unsupported_ops(request)
        result = replay_portable(request.get("operationVersion"), revive_events(request.get("events")))
        state = result.state if result.accepted else None
        epochs = state.owner_key_epochs if state is not None else []
        # Format-1 facts a replay establishes (declared in `expect` when a vector tests them): the bound witnesses in binding
        # order, the owner-signed witness policy minimum, and the next-key commitment of the owner keys in force.
        return {
            "status": result.status, "head": to_plain(result.head) if result.accepted else None, "code": None if result.accepted else result.code,
            "boundWitnesses": [w["verifierKey"] for w in state.bound_witnesses] if state is not None else None,
            "boundPolicy": (dict(state.bound_policy) if state.bound_policy is not None else None) if state is not None else None,
            "nextKeyDigests": (list(epochs[-1]["nextKeyDigests"]) if epochs and "nextKeyDigests" in epochs[-1] else None) if state is not None else None,
            # Format 2 (SPEC-IRONTRELLIS-CORE-v2 §17): rootAt(head.position) and the projection head; null unless the history is format 2 and accepted.
            "stateRoot": result.state_root if result.accepted else None, "projectionHead": result.projection_head if result.accepted else None,
        }
    if op == "verify-attestation":
        # An owner head attestation against the history: signed by an owner key in force at its position, and a prefix of the history.
        events = request.get("events")
        result = replay(revive_events(events))
        if not result.accepted:
            raise ValueError(f"history rejected: {result.code}")
        if is_format2_history(events):
            # SPEC §7.4: signature, prefix, rootAt(head.position) and the projection head at that position.
            from irontrellis.format2 import head_attestation_facts
            return head_attestation_facts(request.get("attestation"), result.state)
        state, attestation = result.state, request.get("attestation")
        head = attestation.get("head") if isinstance(attestation, dict) else None
        position = head.get("position") if isinstance(head, dict) else None
        signature_valid = verify_head_attestation_at(attestation, state)
        prefix = (isinstance(position, int) and not isinstance(position, bool) and 0 <= position <= state.head["position"]
                  and state.event_history_hashes[position] == head.get("hash"))
        # Format 2 also binds the attested stateRoot and projectionHead; both are true for the formats this package reads.
        return {"valid": signature_valid and prefix, "signatureValid": signature_valid, "prefix": prefix, "stateRootValid": True, "projectionValid": True}
    if op in ("verify-export", "open-for-write", "evaluate-authority"):
        # Format-2-only operations (conformance/v2-regenerated) whose requests carry no event array (a view, store files,
        # a supplied scope): this package implements none of them, so they are UNIMPLEMENTED, never a generic error.
        raise Format2Unsupported(f"operation {op}")
    if op in ("authorize", "survives", "headroom", "export", "duty-view", "verify-export", "evaluate-authority", "open-for-write") and is_format2_history(request.get("events")):
        raise Format2Unsupported(f"operation {op}")
    if op == "authorize":
        body = {key: request[key] for key in ("operationVersion", "events", "expectedHistoryHead", "domain", "policyVersion", "rootRecognitionPolicy",
                                              "request", "evaluationTime", "authoritative", "consequential", "binding") if key in request}
        result = authorize_portable(revive(body))
        return {
            "decision": result["decision"], "code": result.get("code"), "scopeAssurance": result.get("scopeAssurance"),
            "controllingAuthorityIds": to_plain(result["proof"]["controllingAuthorityIds"]) if result["decision"] == "ALLOW" else None,
            "failureCodes": [failure["code"] for failure in result.get("failures", [])],
            "budgetId": None,  # format-2 budgets decide nothing in formats 0.2 and 1
        }
    if op == "survives":
        result = survives_portable(request.get("operationVersion"), revive(request.get("events")), request.get("targetAgentId"), request.get("evaluationTime"))
        if not result.established or result.answer is None:
            return {"established": False, "code": result.code, "epistemicStatus": result.epistemic_status}
        answer = result.answer
        return {
            "established": True, "exists": answer["exists"], "lifecycleStatus": answer["lifecycleStatus"],
            "obligationIds": sorted(row["obligationId"] for row in answer["obligations"]),
            "currentAssignments": [{"obligationId": row["obligationId"], "assigneeId": row["assigneeId"], "successionRuleId": row.get("successionRuleId")}
                                   for row in answer["currentPerformanceAssignments"]],
            "currentRoleTenureCount": len(answer["currentRoleTenures"]), "transferredRoleTenureCount": len(answer["transferredRoleTenures"]),
            "invalidatedAuthorityIds": sorted(row["authorityId"] for row in answer["invalidatedAuthorityDependencies"]),
            "unresolvedIntentIds": sorted(row["intentId"] for row in answer["unresolvedIntents"]),
        }
    raise ValueError(f"unsupported op: {op}")


def main() -> None:
    # The protocol is UTF-8 with LF line ends on every platform; Windows would otherwise decode the pipe with the ANSI
    # code page and write CRLF.
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8", newline="\n")  # type: ignore[union-attr]
    for line in sys.stdin:
        if line.strip() == "":
            continue
        try:
            # json_loads reads `-0` as JavaScript does (negative zero, refused as a U53), as the TypeScript adapter sees it (fuzz F4).
            request = json_loads(line)
            strict_format2_check(line, request)
            response = {"ok": True, "result": handle(request)}
        except Exception as error:  # a broken adapter reports, never crashes the runner
            response = {"ok": False, "error": f"{type(error).__name__}: {error}"[:500]}
        sys.stdout.write(json.dumps(response, separators=(",", ":"), allow_nan=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
