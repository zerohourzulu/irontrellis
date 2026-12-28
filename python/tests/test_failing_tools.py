"""A computer that fails while a check runs (no memory left, a file error, a missing module) is no verdict about the input:
every check lets such an exception through (canonical.TOOL_FAILURES), and the command reports ERROR, exit 1. Each row makes one
step of a check fail on a valid input, and first shows that the check says yes without the failure."""
from __future__ import annotations

import base64
import json
import sys
from types import SimpleNamespace

import pytest

from conftest import CONFORMANCE, load_json
from irontrellis import adapters, authority, format2, owner_keys, state, store, transparency as t
from irontrellis.__main__ import main as cli_main
from irontrellis.canonical import TOOL_FAILURES
from irontrellis.crypto import ed25519, suites

ROTATION = CONFORMANCE / "v1" / "histories" / "rotation-v1.jsonl"
SEED = bytes([7]) * 32
PUBLIC = "0x" + ed25519.public_key_from_seed(SEED).hex()
DIGEST = "0x" + "5a" * 32
HEAD = {"hash": DIGEST, "position": 0, "canonicalTime": 1}
KEY = {"keyId": "owner:1", "scheme": "ed25519", "credential": PUBLIC}


def _sign(content_hash: str) -> str:
    return "0x" + ed25519.sign(SEED, bytes.fromhex(content_hash[2:])).hex()


def _receipt():
    vector = next(v for v in load_json(CONFORMANCE / "transparency" / "vectors.json")["receipts"] if v["expect"]["ok"] and v["receipt"]["entry"]["kind"] == "REGISTERED")
    return vector["receipt"], vector["trustedVerifierKeys"]


def _statement():
    return next(v for v in load_json(CONFORMANCE / "transparency" / "vectors.json")["statements"] if v["desc"] == "chained 3 <- 0")


def _identity():
    domain = {"protocol": "irontrellis", "version": "1", "deploymentId": "d"}
    key = adapters.derive_adapter_idempotency_key(domain, "intent:1")
    return {"idempotencyKey": key, "submissionFingerprint": DIGEST, "durableEventHistoryHash": DIGEST, "domain": domain, "intentId": "intent:1", "admissionHead": HEAD,
            "adapterNoEffectReference": adapters.derive_adapter_no_effect_reference(key, DIGEST, "sha256"),
            "adapterProfile": adapters.PROFILES[adapters.SIMULATED_ADAPTER_ID]}


def _attestation1():
    domain = {"protocol": "irontrellis", "version": "1", "deploymentId": "d"}
    return {"version": owner_keys.HEAD_ATTESTATION_VERSION, "head": HEAD, "keyId": "owner:1", "scheme": "ed25519",
            "signature": _sign(owner_keys.head_attestation_hash(domain, HEAD, "sha256"))}, domain


def _attestation2():
    domain = {"protocol": "irontrellis", "version": "2", "deploymentId": "d"}
    body = {"version": format2.HEAD_ATTESTATION_VERSION_2, "domain": domain, "head": HEAD, "stateRoot": DIGEST, "projectionHead": None}
    return {**body, "keyId": "owner:1", "scheme": "ed25519", "signature": _sign(format2.hash_canonical(body, "sha256"))}, SimpleNamespace(genesis={"domain": domain}, owner_key_epochs=[{"fromPosition": 0, "keys": [KEY]}])


def _bound():
    receipt, keys = _receipt()
    genesis = receipt["entry"]["genesis"]
    view = SimpleNamespace(format="irontrellis-event/1", bound_witnesses=[], events=[genesis], event_history_hashes=[receipt["entry"]["historyId"]], bound_policy=None)
    event = {"id": "event:bind", "type": "WITNESSES_BOUND", "data": {"witnesses": [{"url": "https://w.example", "verifierKey": keys[0], "registration": receipt}],
                                                                        "policy": {"quorum": 1, "requireOnOpen": True, "maxUnwitnessedEvents": 0}}}
    return state._apply_witnesses_bound(view, event, 1)


def _open():
    receipt, keys = _receipt()
    return t.open_note(receipt["checkpoint"], keys).verified_by


_IDENTITY, _RECEIPT, _STATEMENT = _identity(), _receipt(), _statement()
_ACK, _NO_EFFECT = adapters._expected_ack(_IDENTITY, DIGEST), adapters._no_effect_of(_IDENTITY)
_FIRST_LINE = ROTATION.read_text("utf-8").split("\n", 1)[0]
_LEAVES = [t.leaf_hash(bytes([i])) for i in range(3)]
_INCLUSION = (_LEAVES[0], 0, 3, t.inclusion_proof(_LEAVES, 0), t.root_of(_LEAVES))
_CONSISTENCY = (2, 3, t.root_of(_LEAVES[:2]), t.root_of(_LEAVES), t.consistency_proof(_LEAVES, 2))

# name: (module, the step that fails, the check, its answer without the failure)
CHECKS = {
    "suites: Ed25519": (ed25519, "verify_strict", lambda: suites.suite_for("ed25519").verify(DIGEST, _sign(DIGEST), PUBLIC)),
    "suites: Ethereum signer": (suites, "recover_address", lambda: suites.recover_content_hash_signer(DIGEST, "0x" + "00" * 31 + "01" + "00" * 31 + "01" + "1b")),
    "adapters: profile": (adapters, "capture_value", lambda: adapters.validate_known_adapter_profile(adapters.PROFILES[adapters.SIMULATED_ADAPTER_ID])),
    "adapters: acknowledgment": (adapters, "capture_value", lambda: adapters.evaluate_adapter_acknowledgment(_ACK, _IDENTITY)),
    "adapters: no effect": (adapters, "capture_value", lambda: adapters.evaluate_adapter_no_effect(_NO_EFFECT, _IDENTITY)),
    "authority: session signature": (authority, "suite_for", lambda: authority._verify_session_signature(
        SimpleNamespace(credential_scheme="ed25519", credential_address_key=PUBLIC), DIGEST, _sign(DIGEST))),
    "owner_keys: head attestation": (owner_keys, "suite_for", lambda: owner_keys.verify_head_attestation(*_attestation1(), [KEY], "sha256")),
    "format2: head attestation": (format2, "canonical_encode", lambda: format2._verify_attestation_signature(*_attestation2(), 0)),
    "state: registered genesis": (state, "canonical_encode", lambda: _bound() is None),
    "store: first line": (store.json, "loads", lambda: store.read_first_line(_FIRST_LINE)),
    "transparency: inclusion": (t, "node_hash", lambda: t.verify_inclusion(*_INCLUSION)),
    "transparency: consistency": (t, "node_hash", lambda: t.verify_consistency(*_CONSISTENCY)),
    "transparency: note": (ed25519, "verify", _open),
    "transparency: statement": (t, "head_statement_hash", lambda: t.verify_signed_head_statement(_STATEMENT["signed"], _STATEMENT["ownerKeyEpochs"])["ok"]),
    "transparency: statement, owner keys": (owner_keys, "owner_keys_at", lambda: t.verify_signed_head_statement(_STATEMENT["signed"], _STATEMENT["ownerKeyEpochs"])["ok"]),
    "transparency: entry, genesis": (t, "HistoryHasher", lambda: t.validate_entry(_RECEIPT[0]["entry"]) is None),
    "transparency: entry": (t, "canonical_encode", lambda: t.validate_entry(_RECEIPT[0]["entry"]) is None),
    "transparency: receipt, note": (t, "open_note", lambda: t.verify_witness_receipt(*_RECEIPT)["ok"]),
    "transparency: receipt, checkpoint": (t, "parse_checkpoint", lambda: t.verify_witness_receipt(*_RECEIPT)["ok"]),
    "transparency: receipt, entry": (t, "validate_entry", lambda: t.verify_witness_receipt(*_RECEIPT)["ok"]),
    "transparency: receipt, leaf": (t, "entry_leaf_hash", lambda: t.verify_witness_receipt(*_RECEIPT)["ok"]),
    "transparency: nonce": (base64, "urlsafe_b64decode", lambda: t.is_valid_nonce("A" * 22)),
}

def _failing(failure):
    def fail(*_args, **_kwargs):
        raise failure("the computer failed")
    return fail


@pytest.mark.parametrize("failure", TOOL_FAILURES, ids=lambda f: f.__name__)
@pytest.mark.parametrize("name", CHECKS)
def test_a_failing_tool_is_no_verdict(name, failure, monkeypatch):
    module, step, check = CHECKS[name]
    assert check(), "without the failure the answer is yes"
    monkeypatch.setattr(module, step, _failing(failure))
    with pytest.raises(failure, match="the computer failed"):
        check()


def test_the_built_in_key_lookup_that_cannot_be_loaded_is_no_verdict(monkeypatch):
    monkeypatch.setitem(sys.modules, "irontrellis.owner_keys", None)
    with pytest.raises(ImportError, match="owner_keys"):
        t.verify_signed_head_statement(_STATEMENT["signed"], _STATEMENT["ownerKeyEpochs"])


@pytest.mark.parametrize("failure", TOOL_FAILURES, ids=lambda f: f.__name__)
def test_the_callers_own_key_function_that_raises_is_an_unknown_key(failure):
    """Documented, and the same in the TypeScript core."""
    assert t.verify_signed_head_statement(_STATEMENT["signed"], _failing(failure)) == {"ok": False, "reason": "UNKNOWN_KEY"}


@pytest.mark.parametrize("failure,code", [(MemoryError, "INTERNAL_ERROR"), (OSError, "FILE_UNAVAILABLE"), (ImportError, "INTERNAL_ERROR")], ids=["memory", "file", "module"])
def test_the_command_reports_an_error_and_no_verdict(failure, code, monkeypatch, capsys):
    monkeypatch.setattr(ed25519, "verify_strict", _failing(failure))
    assert cli_main(["verify", str(ROTATION)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["status"], report["code"]) == ("ERROR", code)


def test_a_bad_input_is_still_refused_not_raised():
    """The contrast: the input's own faults stay answers."""
    assert suites.suite_for("ed25519").verify(DIGEST, _sign("0x" + "5b" * 32), PUBLIC) is False
    assert adapters.validate_known_adapter_profile({"profileId": object()}) is False
    assert t.verify_signed_head_statement(_STATEMENT["signed"], [{}]) == {"ok": False, "reason": "UNKNOWN_KEY"}
    assert t.verify_inclusion(*_INCLUSION[:3], [], _INCLUSION[4]) is False
    with pytest.raises(store.StoreError, match="unparsable"):
        store.read_first_line("{not json")
    for text in ('["object",[["id",["string","event:1"]]]]', "null", "5", '"text"'):  # the first one is how a store's segment file begins
        with pytest.raises(store.StoreError, match="^first record is unparsable: line 1 is not a history record") as caught:
            store.read_first_line(text)
        assert caught.value.code is None
