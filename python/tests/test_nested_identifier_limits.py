"""KI 89. Legacy checks named identifier limits first. Format 1 keeps the closed schema first."""
from copy import deepcopy

import pytest

from irontrellis.events import validate_event
from irontrellis.hashing import LEGACY_FORMAT, TRELLIS_FORMAT


@pytest.mark.parametrize(("event_type", "field"), [
    ("DEPLOYMENT_INITIALIZED", "versions.recordChainVersion"),
    ("DEPLOYMENT_INITIALIZED", "versions.stateDerivationVersion"),
    ("DEPLOYMENT_INITIALIZED", "versions.projectionVersion"),
    ("TRANSACTION_INTENT_DECLARED", "declarationAuthorization.credentialKeyId"),
    ("TRANSACTION_INTENT_DECLARED", "declarationAuthorization.runtimeSessionId"),
    ("TRANSACTION_INTENT_ADMITTED", "authorizationProof.request.metric"),
    ("OBLIGATION_CREATED", "administrativeAuthorization.authorityProof.request.metric"),
    ("OBLIGATION_CREATED", "administrativeAuthorization.challenge.request.metric"),
])
@pytest.mark.parametrize("history_format", [LEGACY_FORMAT, TRELLIS_FORMAT])
def test_nested_identifier_precedence(legacy_histories, v1_histories, event_type, field, history_format):
    history = legacy_histories["first-look"] if history_format == LEGACY_FORMAT else v1_histories["handover-v1"]
    position = next(i for i, event in enumerate(history) if event["type"] == event_type)
    original = history[position]
    assert validate_event(original, history_format, position).ok

    # These newer fields are outside the old closed records. They remain rejected
    # at every length. Only the choice of the first diagnostic can differ.
    for value in ("a" * 256, "a" * 257, "é" * 128, "é" * 128 + "a"):
        event = deepcopy(original)
        target = event["data"]
        *parents, key = field.split(".")
        for parent in parents:
            target = target.setdefault(parent, {})
        target[key] = value
        result = validate_event(event, history_format, position)
        assert not result.ok
        over = len(value.encode("utf-8")) > 256
        expected = "INVALID_INPUT" if history_format == LEGACY_FORMAT and over else "EVENT_DATA_INVALID"
        assert result.code == expected, (history_format, field, len(value.encode("utf-8")))
        if expected == "INVALID_INPUT":
            assert result.reason.startswith(f"$.data.{field}:")


@pytest.mark.parametrize(("event_type", "field"), [("DEPLOYMENT_INITIALIZED", "canonicalLineageId"), ("PRINCIPAL_CREATED", "principalId")])
@pytest.mark.parametrize("history_format", [LEGACY_FORMAT, TRELLIS_FORMAT])
def test_an_undeclared_field_beside_an_over_long_identifier(legacy_histories, v1_histories, event_type, field, history_format):
    """KI 75, as packages/core/src/events.ts: with both faults, format 1 names the undeclared field, legacy the limit."""
    history = legacy_histories["first-look"] if history_format == LEGACY_FORMAT else v1_histories["handover-v1"]
    position = next(i for i, event in enumerate(history) if event["type"] == event_type)
    event = deepcopy(history[position])
    event["data"][field] = "a" * 300
    assert validate_event(event, history_format, position).code == "INVALID_INPUT"
    event["data"]["note"] = "x"
    result = validate_event(event, history_format, position)
    assert result.code == ("INVALID_INPUT" if history_format == LEGACY_FORMAT else "EVENT_DATA_INVALID")
    assert result.reason.startswith(f"$.data.{field if history_format == LEGACY_FORMAT else 'note'}:")
