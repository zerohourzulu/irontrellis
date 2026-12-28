"""Format 2 (``irontrellis-event/2``, SPEC-IRONTRELLIS-CORE-v2 r5.2) replay for the owner control plane.

This is a partial port of the TypeScript engine (``packages/core/src/replay.ts``, ``state.ts``, ``state-records.ts``,
``owner-keys.ts``, ``owner-policy.ts``). It replays, with the TypeScript check order and codes:

* the record chain (§4.2–4.4: event hash, ``irontrellis-record/2`` record hash, the head), the proof projection (§12)
  and the state root over the §7.2 records (§7.1);
* every owner-signed (◆) event of the control plane: principals, agents, roles, succession rules, appointments,
  transfers, terminations, runtime session admissions, control epochs, authority grants and revocations, anchors,
  owner key rotations (pre-rotation, policy rotations, recovery), witness bindings without a registration receipt,
  and ``STATE_CHECKPOINT`` (§7.3) — under the ``/2`` control challenge (§6.1), owner approval policies with
  co-signatures (§6.5.2–6.5.4), human attestation (§6.5.5) and the time rule T2 (§6.5.6);
* ``/2`` head attestations (§7.4: signature, prefix, state root, projection head).

Everything else (intents and admissions, receipts, lifecycle records, obligations and duties, budgets, counterparties,
refusals, effects, reconciliation, migrated histories, witness registration receipts, the capacity limits near the
absolute caps) raises :class:`Format2Unsupported`: the verifier does not guess, and the caller reports
``UNIMPLEMENTED`` instead of a verdict. Within the subset a non-control (◇/▲) event never occurs, so the envelope time
rules T1 and T3 and the declared capacity limits (which never refuse a control event) have nothing to decide.
"""
from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Any

from .canonical import TOOL_FAILURES, CanonicalError, BigInt, canonical_encode
from .crypto import ed25519
from .crypto.suites import suite_for
from .events import (
    ADDITIONAL_CONTROL_AUTHORIZATIONS, CONTROL_AUTHORIZATION_VERSION_2, EVENT_TYPE_CODES, FORMAT2_CONTROL_EVENT_TYPES, PROJECTION_VERSION,
    SESSION_SIGNED_EVENT_TYPES, Format2Unsupported, declared_digest_failure, ed25519_key_problem, owner_key_digest, session_credential,
    signed_control_effect_2, validate_event,
)
from .hashing import TRELLIS2_FORMAT, TRELLIS_FORMAT, hash_canonical
from .owner_policy import (
    MAX_TIME, PR_TYPES, attestation_horizon, credential_id, effective_threshold, is_attested_policy, owner_policy_failure, same_owner_policy,
    signer_class,
)
from .state import (
    ReplayState, _apply_agent_appointed, _apply_agent_created, _apply_agent_terminated, _apply_agent_unappointed, _apply_anchor_recorded,
    _apply_authority_granted, _apply_authority_revoked, _apply_control_epoch_advanced, _apply_principal_created, _apply_role_created,
    _apply_role_transferred, _apply_runtime_session_admitted, _apply_succession_rule_declared, _apply_witnesses_bound, _apply_witnesses_unbound,
)

__all__ = ["Format2Unsupported", "Format2State", "replay2", "head_attestation_facts", "HEAD_ATTESTATION_VERSION_2"]

HEAD_ATTESTATION_VERSION_2 = "irontrellis-head-attestation/2"
RECORD_CHAIN_PREFIX = b"irontrellis-record/2\x00"
HARD_RECORDS = 1_048_576
HARD_BYTES = 1_073_741_824
_ZERO32 = bytes(32)
_ENVELOPE_BYTES = len('{"version":"irontrellis-portable-file-store/2","previousHash":') + len(',"event":') + len(',"recordHash":"') + 66 + len('"}\n')


def _sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()


def _hex(raw: bytes) -> str:
    return "0x" + raw.hex()


def line_bytes(position: int, event_bytes: int) -> int:
    """SPEC §4.1: the UTF-8 length of the exact store line (plus its ``\\n``) of an event whose canonical text is ``event_bytes`` long."""
    return _ENVELOPE_BYTES + (4 if position == 0 else 68) + event_bytes


# ---------------------------------------------------------------- signatures (§6.1, §6.3)


def _verify(scheme: str, content_hash: str, signature: Any, credential: str) -> bool:
    """A suite verification; Ed25519 under the format-2 profile (A-32.1: S < L, canonical R and A, A not of small order)."""
    suite = suite_for(scheme)
    if not suite.is_signature(signature):
        return False
    if scheme == "ed25519":
        try:
            return ed25519.verify_strict(bytes.fromhex(credential[2:].lower()), bytes.fromhex(content_hash[2:]), bytes.fromhex(signature[2:]))
        except ValueError:
            return False
    return suite.verify(content_hash, signature, suite.normalize_credential(credential))


def control_challenge_hash(domain: dict[str, Any], event: dict[str, Any], previous_head: dict[str, Any] | None) -> str:
    """SPEC §6.1: ``hashCanonical`` of the ``/2`` challenge; ``effectHash`` over the signed effect (A-170.8)."""
    challenge = {
        "version": CONTROL_AUTHORIZATION_VERSION_2, "domain": domain, "eventId": event["id"], "eventType": event["type"], "timestamp": event["timestamp"],
        "previousHead": None if previous_head is None else {"hash": previous_head["hash"], "position": previous_head["position"]},
        "effectHash": hash_canonical(signed_control_effect_2(event["data"]), "sha256"),
    }
    return hash_canonical(challenge, "sha256")


# ---------------------------------------------------------------- the state


class Format2State(ReplayState):
    """A replay state of a format-2 history: the format-1 maps, plus the record chain, the §7.2 records and the projection."""

    def __init__(self) -> None:
        super().__init__(TRELLIS_FORMAT)  # the format-1 maps; the format-1 wrapper hasher is unused
        self.format = TRELLIS2_FORMAT
        self.hash_algorithm = "sha256"
        self.hasher = None
        self.event_hashes: list[str] = []
        self.previous_record: bytes = _ZERO32
        self.refs: dict[tuple[str, str], dict[str, Any]] = {}
        self.records: dict[tuple[str, str], tuple[dict[str, Any], bytes]] = {}
        self.projection_heads: list[str] = []
        self.canonical_bytes = 0
        self.checkpoint_ids: set[str] = set()
        self.bound_policy_position: int | None = None
        self.roots: dict[int, str] = {}
        # §9.1 budgets and §11.1 counterparties: the §7.2 records themselves (Amounts as strings, as stored).
        self.budgets: dict[str, dict[str, Any]] = {}
        self.counterparties: dict[str, dict[str, Any]] = {}

    # -- §7.1 root
    def root(self) -> str:
        return state_root(self.records)

    def projection_head(self) -> str | None:
        if self.genesis.get("projection", PROJECTION_VERSION) is None:
            return None
        return self.projection_heads[-1] if self.projection_heads else None


def _sort_key(item: tuple[tuple[str, str], Any]) -> bytes:
    kind, key = item[0]
    return f"{kind}\u0000{key}".encode("utf-8")


def mth(leaves: list[bytes]) -> bytes:
    """RFC 6962 MTH over already-hashed leaves (§7.1; ``MTH([]) = sha256("")``)."""
    n = len(leaves)
    if n == 0:
        return _sha256(b"")
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _sha256(b"\x01", mth(leaves[:k]), mth(leaves[k:]))


def state_root(records: dict[tuple[str, str], tuple[dict[str, Any], bytes]]) -> str:
    return _hex(mth([leaf for _, (_, leaf) in sorted(records.items(), key=_sort_key)]))


def leaf_of(kind: str, key: str, record: dict[str, Any]) -> bytes:
    """§7.1: ``sha256(0x00 ‖ kind ‖ 0x00 ‖ key ‖ 0x00 ‖ sha256(canonical(record)))``."""
    inner = _sha256(canonical_encode(record).encode("utf-8"))
    return _sha256(b"\x00", kind.encode("utf-8"), b"\x00", key.encode("utf-8"), b"\x00", inner)


def position_key(position: int) -> str:
    return str(position).zfill(16)


# ---------------------------------------------------------------- projection (§12)


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def projection_fields(event: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """§12.2 for the implemented types (actor, subject, amount)."""
    d, t = event["data"], event["type"]
    if t == "DEPLOYMENT_INITIALIZED":
        return None, _str(d.get("canonicalLineageId")), None
    if t == "PRINCIPAL_CREATED":
        return None, _str(d.get("principalId")), None
    if t == "AGENT_CREATED":
        return _str(d.get("agentId")), _str(d.get("principalId")), None
    if t == "ROLE_CREATED":
        return None, _str(d.get("roleId")), None
    if t == "SUCCESSION_RULE_DECLARED":
        return _str(d.get("predecessorAgentId")), _str(d.get("ruleId")), None
    if t in ("AGENT_APPOINTED", "AGENT_UNAPPOINTED", "AGENT_TERMINATED"):
        return _str(d.get("agentId")), _str(d.get("roleTenureId")), None
    if t == "ROLE_TRANSFERRED":
        return _str(d.get("toAgentId")), _str(d.get("toRoleTenureId")), None
    if t == "RUNTIME_SESSION_ADMITTED":
        return _str(d.get("agentId")), _str(d.get("sessionId")), None
    if t == "CONTROL_EPOCH_ADVANCED":
        return _str(d.get("agentId")), _str(d.get("controllerId")), None
    if t == "AUTHORITY_GRANTED":
        g = d["grant"]
        return (_str(g.get("granteeId")) if g.get("kind") == "PERMISSION" else _str(g.get("subjectActorId")), _str(g.get("authorityId")),
                _str((g.get("constraints") or {}).get("maxAmount")))
    if t == "AUTHORITY_REVOKED":
        return _str(d.get("revokerId")), _str(d.get("authorityId")), None
    if t == "ANCHOR_RECORDED":
        return None, _str(d.get("anchor")), None
    if t == "OWNER_KEYS_ROTATED":
        return None, _str(d["ownerKeys"][0].get("keyId")), None
    if t == "WITNESSES_BOUND":
        return None, _str(d["witnesses"][0].get("verifierKey")), None
    if t == "WITNESSES_UNBOUND":
        return None, _str(d["verifierKeys"][0]), None
    if t == "STATE_CHECKPOINT":
        return None, _str(d.get("checkpointId")), None
    if t in ("BUDGET_DECLARED", "BUDGET_UPDATED"):
        return None, _str(d.get("budgetId")), _str(d.get("amountCap"))
    if t == "BUDGET_CLOSED":
        return None, _str(d.get("budgetId")), None
    if t in ("COUNTERPARTY_REGISTERED", "COUNTERPARTY_RETIRED"):
        return None, _str(d.get("counterpartyId")), None
    raise Format2Unsupported(f"projection of {t}")


def projection_row(event: dict[str, Any], position: int, event_hash: str) -> bytes:
    actor, subject, amount = projection_fields(event)
    flags = (1 if event["type"] in FORMAT2_CONTROL_EVENT_TYPES else 0) | (2 if event["type"] in SESSION_SIGNED_EVENT_TYPES else 0) | (4 if amount is not None else 0)
    return (position.to_bytes(8, "big") + event["timestamp"].to_bytes(8, "big") + EVENT_TYPE_CODES[event["type"]].to_bytes(2, "big") + flags.to_bytes(2, "big")
            + (_ZERO32 if actor is None else _sha256(actor.encode("utf-8"))) + (_ZERO32 if subject is None else _sha256(subject.encode("utf-8")))
            + (_ZERO32 if amount is None else int(amount).to_bytes(32, "big")) + bytes.fromhex(event_hash[2:]) + bytes(12))


def projection_head_after(previous: str | None, row: bytes) -> str:
    return _hex(_sha256(PROJECTION_VERSION.encode("utf-8"), b"\x00", _ZERO32 if previous is None else bytes.fromhex(previous[2:]), row))


# ---------------------------------------------------------------- §7.2 records


def _nullable(value: Any) -> Any:
    return value


def _derive(s: Format2State, kind: str, key: str) -> dict[str, Any] | None:
    refs = s.refs.get((kind, key), {})
    if kind == "genesis":
        return {k: v for k, v in s.events[0]["data"].items() if k not in ("ownerKeys", "nextKeyDigests", "ownerPolicy")}
    if kind == "ownerKeyEpoch":
        index = int(key)
        if index >= len(s.owner_key_epochs):
            return None
        epoch = s.owner_key_epochs[index]
        record = {"epoch": index, "fromPosition": epoch["fromPosition"], "keys": [{"keyId": k["keyId"], "scheme": k["scheme"], "credential": k["credential"]} for k in epoch["keys"]],
                  "nextKeyDigests": list(epoch["nextKeyDigests"]) if "nextKeyDigests" in epoch else None}
        if "policy" in epoch:
            record["policy"] = epoch["policy"]
        return record
    if kind == "principal":
        p = s.principals.get(key)
        return None if p is None else {"principalId": p.id, "eventId": p.creation_event_id, "position": p.creation_event_position}
    if kind == "agent":
        a = s.agents.get(key)
        return None if a is None else {
            "agentId": a.id, "principalId": a.principal_id, "controllerId": a.controller_id, "controlEpoch": a.current_control_epoch,
            "status": "TERMINATED" if a.terminated else "ACTIVE", "eventId": refs["eventId"], "position": refs["position"],
            "terminatedEventId": refs.get("terminatedEventId"), "terminatedPosition": refs.get("terminatedPosition")}
    if kind == "role":
        r = s.roles.get(key)
        return None if r is None else {"roleId": r.id, "principalId": r.principal_id, "exclusive": True, "currentTenureId": r.current_tenure_id,
                                       "eventId": refs["eventId"], "position": refs["position"]}
    if kind == "tenure":
        t = s.tenures.get(key)
        return None if t is None else {
            "roleTenureId": t.id, "roleId": t.role_id, "agentId": t.agent_id, "tenureNumber": t.tenure_number, "status": "ENDED" if t.closed else "CURRENT",
            "eventId": refs["eventId"], "position": refs["position"], "endedEventId": refs.get("endedEventId"), "endedPosition": refs.get("endedPosition")}
    if kind == "succession":
        if key not in s.succession_rules:
            return None
        return {"rule": signed_control_effect_2(s.events[refs["position"]]["data"]), "eventId": refs["eventId"], "position": refs["position"]}
    if kind == "session":
        x = s.runtime_sessions.get(key)
        return None if x is None else {
            "sessionId": x.id, "agentId": x.agent_id, "controllerId": x.controller_id, "controlEpoch": x.control_epoch, "credentialKeyId": x.credential_key_id,
            "credentialScheme": x.credential_scheme, "credential": x.credential_address_key, "expiresAt": x.expires_at,
            "eventId": x.admission_event_id, "position": x.admission_event_position}
    if kind == "authority":
        a = s.authorities.get(key)
        if a is None:
            return None
        written = s.events[a.grant_event_position]["data"]["grant"]
        c = written["constraints"]
        grant = {**written, "constraints": {**c, "actions": _byte_sorted(c["actions"]), "resources": _byte_sorted(c["resources"]),
                                            "requiredIntersectionIds": _byte_sorted(c["requiredIntersectionIds"])}}
        return {"grant": grant, "eventId": a.grant_event_id, "position": a.grant_event_position, "revoked": a.revocation_event_id is not None,
                "revokerId": a.revoker_id, "revocationEventId": a.revocation_event_id, "revocationPosition": a.revocation_event_position}
    if kind == "anchor":
        position = int(key)
        a = next((anchor for anchor in s.anchors if anchor.event_position == position), None)
        return None if a is None else {"position": position, "eventId": a.event_id, "anchor": a.anchor,
                                       "head": {"hash": a.head["hash"], "position": a.head["position"], "canonicalTime": a.head["canonicalTime"]}}
    if kind == "witnessBinding":
        w = next((witness for witness in s.bound_witnesses if witness["verifierKey"] == key), None)
        if w is None:
            return None
        policy = s.events[w["eventPosition"]]["data"]["policy"]
        return {"url": w["url"], "verifierKey": w["verifierKey"], "name": w.get("name"), "boundAtPosition": w["eventPosition"],
                "policy": {"quorum": policy["quorum"], "requireOnOpen": policy["requireOnOpen"], "maxUnwitnessedEvents": policy["maxUnwitnessedEvents"]}}
    if kind == "witnessPolicy":
        p = s.bound_policy
        if p is None or s.bound_policy_position is None:
            return None
        return {"policy": {"quorum": p["quorum"], "requireOnOpen": p["requireOnOpen"], "maxUnwitnessedEvents": p["maxUnwitnessedEvents"]}, "position": s.bound_policy_position}
    if kind == "budget":
        return s.budgets.get(key)
    if kind == "counterparty":
        return s.counterparties.get(key)
    raise Format2Unsupported(f"state record kind {kind}")


def _byte_sorted(ids: list[str]) -> list[str]:
    return sorted(ids, key=lambda text: text.encode("utf-8"))


def _touched(s: Format2State, event: dict[str, Any], position: int) -> list[tuple[str, str]]:
    d, t = event["data"], event["type"]
    if t == "DEPLOYMENT_INITIALIZED":
        return [("genesis", "0"), ("ownerKeyEpoch", "0")]
    if t == "PRINCIPAL_CREATED":
        return [("principal", d["principalId"])]
    if t in ("AGENT_CREATED", "CONTROL_EPOCH_ADVANCED"):
        return [("agent", d["agentId"])]
    if t == "ROLE_CREATED":
        return [("role", d["roleId"])]
    if t == "SUCCESSION_RULE_DECLARED":
        return [("succession", d["ruleId"])]
    if t in ("AGENT_APPOINTED", "AGENT_UNAPPOINTED"):
        return [("tenure", d["roleTenureId"]), ("role", d["roleId"])]
    if t == "ROLE_TRANSFERRED":
        return [("tenure", d["fromRoleTenureId"]), ("tenure", d["toRoleTenureId"]), ("role", d["roleId"])]
    if t == "RUNTIME_SESSION_ADMITTED":
        return [("session", d["sessionId"])]
    if t == "AUTHORITY_GRANTED":
        return [("authority", d["grant"]["authorityId"])]
    if t == "AUTHORITY_REVOKED":
        return [("authority", d["authorityId"])]
    if t == "AGENT_TERMINATED":
        return [("agent", d["agentId"]), ("tenure", d["roleTenureId"])]
    if t == "ANCHOR_RECORDED":
        return [("anchor", position_key(position))]
    if t == "OWNER_KEYS_ROTATED":
        return [("ownerKeyEpoch", str(len(s.owner_key_epochs) - 1))]
    if t == "WITNESSES_BOUND":
        return [*(("witnessBinding", w["verifierKey"]) for w in d["witnesses"]), ("witnessPolicy", "0")]
    if t == "WITNESSES_UNBOUND":
        return [*(("witnessBinding", key) for key in d["verifierKeys"]), ("witnessPolicy", "0")]
    if t == "STATE_CHECKPOINT":
        return []
    if t in ("BUDGET_DECLARED", "BUDGET_UPDATED", "BUDGET_CLOSED"):
        return [("budget", d["budgetId"])]
    if t in ("COUNTERPARTY_REGISTERED", "COUNTERPARTY_RETIRED"):
        return [("counterparty", d["counterpartyId"])]
    raise Format2Unsupported(f"state records of {t}", position)


def _set_record(s: Format2State, kind: str, key: str, record: dict[str, Any] | None) -> None:
    if record is None:
        s.records.pop((kind, key), None)
    else:
        s.records[(kind, key)] = (record, leaf_of(kind, key, record))


def _apply_records(s: Format2State, event: dict[str, Any], position: int, event_hash: str, record_hash: str) -> None:
    for kind, key in _touched(s, event, position):
        _set_record(s, kind, key, _derive(s, kind, key))
    actor, subject, _ = projection_fields(event)
    _set_record(s, "event", position_key(position), {"position": position, "eventId": event["id"], "type": event["type"], "timestamp": event["timestamp"],
                                                     "eventHash": event_hash, "recordHash": record_hash, "actorId": actor, "subjectId": subject})
    if s.genesis.get("projection", PROJECTION_VERSION) is not None:
        s.projection_heads.append(projection_head_after(s.projection_heads[-1] if s.projection_heads else None, projection_row(event, position, event_hash)))


# ---------------------------------------------------------------- owner key epochs, policies and the quorum (§6.1, §6.5)


def _epoch_at(s: Format2State, position: int) -> dict[str, Any] | None:
    for epoch in reversed(s.owner_key_epochs):
        if epoch["fromPosition"] <= position:
            return epoch
    return None


def _epoch_opened_at(s: Format2State, position: int) -> int | None:
    epoch = _epoch_at(s, position)
    if epoch is None:
        return None
    index = max(0, epoch["fromPosition"] - 1)
    return s.events[index]["timestamp"] if index < len(s.events) else None


def _policy_guard(event: dict[str, Any], epoch: dict[str, Any] | None) -> bool:
    """A-108.1 ``G(e, p)``: the rotation carries ``ownerPolicy`` or the epoch in force carries ``policy``."""
    return "ownerPolicy" in event["data"] or (epoch is not None and "policy" in epoch)


def _admissible_keys(epoch: dict[str, Any] | None, event: dict[str, Any]) -> list[dict[str, Any]]:
    """A-97.2 ``adm(e)``: the keys in force, extended for a recovery rotation by the revealed committed keys."""
    keys = [] if epoch is None else epoch["keys"]
    policy = None if epoch is None else epoch.get("policy")
    if event["type"] != "OWNER_KEYS_ROTATED" or policy is None or policy.get("recovery") != "COMMITTED_NEXT_KEYS" or "nextKeyDigests" not in epoch:
        return keys
    committed = epoch["nextKeyDigests"]
    recovery = [key for key in event["data"]["ownerKeys"] if not any(current["keyId"] == key["keyId"] for current in keys) and owner_key_digest(key) in committed]
    return keys if not recovery else [*keys, *recovery]


def _same_key(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return a["scheme"] == b["scheme"] and suite_for(a["scheme"]).normalize_credential(a["credential"]) == suite_for(b["scheme"]).normalize_credential(b["credential"])


def keeps_every_owner_key(current: list[dict[str, Any]], keys: list[dict[str, Any]]) -> bool:
    return len(keys) == len(current) and all(any(c["keyId"] == k["keyId"] and _same_key(c, k) for c in current) for k in keys)


def _is_restoration(event: dict[str, Any], epoch: dict[str, Any] | None, t_set: int) -> bool:
    """A-107.3 with A-118.2 ``isRestoration(e)``."""
    before = None if epoch is None else epoch.get("policy")
    after = event["data"].get("ownerPolicy")
    if event["type"] != "OWNER_KEYS_ROTATED" or not is_attested_policy(before) or after is None or after.get("humanFloor") != "ATTESTED":
        return False
    if not keeps_every_owner_key(epoch["keys"], event["data"]["ownerKeys"]) or same_owner_policy(after, before):
        return False

    def same(a: Any, b: Any) -> bool:
        return a is b if a is None or b is None else canonical_encode(a) == canonical_encode(b)
    for field in ("threshold", "byType", "keyClasses", "attesters", "recovery", "acknowledged"):
        if not same(after.get(field), before.get(field)):
            return False
    nxt, committed = event["data"].get("nextKeyDigests"), epoch.get("nextKeyDigests")
    if (nxt is None) != (committed is None) or (nxt is not None and (len(nxt) != len(committed) or not all(d in committed for d in nxt))):
        return False
    old, renewed = before.get("attestations", []), after.get("attestations", [])
    if sorted(credential_id(a["subject"]) for a in old) != sorted(credential_id(a["subject"]) for a in renewed):
        return False
    for statement in renewed:
        if any(same(carried, statement) for carried in old):
            continue
        previous = next(a for a in old if credential_id(a["subject"]) == credential_id(statement["subject"]))
        if not (max(previous["notBefore"], t_set) < statement["notBefore"] <= event["timestamp"] and statement["expiresAt"] > previous["expiresAt"]):
            return False
    return True


def _unrevoked_prohibitions(s: Format2State) -> list[Any]:
    return [r for r in s.authorities.values() if r.revocation_event_id is None and r.grant["kind"] == "PROHIBITION"]


def _ancestors(s: Format2State, prohibition: Any) -> list[Any]:
    seen: set[str] = set()
    found: list[Any] = []
    parent = prohibition.grant.get("parentAuthorityId")
    while parent is not None and parent not in seen:
        record = s.authorities.get(parent)
        if record is None:
            break
        seen.add(parent)
        found.append(record)
        parent = record.grant.get("parentAuthorityId")
    return found


def _pr_effective(event: dict[str, Any], s: Format2State) -> bool:
    """A-116.1 ``PR_eff(e, σ)`` for the implemented types (no budgets or counterparties exist in the subset)."""
    d, t = event["data"], event["type"]
    if t == "AUTHORITY_REVOKED":
        record = s.authorities.get(d["authorityId"])
        return (record is not None and record.revocation_event_id is None and record.grant["kind"] == "PERMISSION"
                and not any(any(a.grant["authorityId"] == d["authorityId"] for a in _ancestors(s, p)) for p in _unrevoked_prohibitions(s)))
    if t == "CONTROL_EPOCH_ADVANCED":
        agent = s.agents.get(d["agentId"])
        return (agent is not None and not agent.terminated and agent.current_control_epoch == d["fromEpoch"] and d["toEpoch"] > d["fromEpoch"]
                and not any(s.runtime_sessions[i].control_epoch == d["toEpoch"] for i in s.runtime_session_ids_by_agent.get(agent.id, []) if i in s.runtime_sessions))
    if t == "AGENT_TERMINATED":
        agent = s.agents.get(d["agentId"])

        def on_anchor_path(p: Any) -> bool:
            return p.grant["grantorId"] == agent.id or any(a.grant["grantorId"] == agent.id or a.grant.get("granteeId") == agent.id for a in _ancestors(s, p))
        return agent is not None and not agent.terminated and not any(on_anchor_path(p) for p in _unrevoked_prohibitions(s))
    if t == "AGENT_UNAPPOINTED":
        # No budget that can still match the agent through the role at a time >= t.
        for b in s.budgets.values():
            subjects = b["subjects"]
            if (b["status"] == "ACTIVE" and subjects["roleIds"] is not None and d["roleId"] in subjects["roleIds"]
                    and (subjects["actorIds"] is None or d["agentId"] in subjects["actorIds"]) and not (b["expiresAt"] is not None and b["expiresAt"] <= event["timestamp"])):
                return False
        return True
    if t == "BUDGET_DECLARED":
        return True
    if t == "BUDGET_UPDATED":
        old = s.budgets.get(d["budgetId"])
        if old is None or old["status"] != "ACTIVE" or (old["period"]["kind"] == "FIXED_WINDOW" and old["period"]["carryUnused"]):
            return False

        def cap_not_raised(before: Any, after: Any) -> bool:
            return before is None if after is None else (before is None or int(after) <= int(before))

        def covered_by(before: Any, after: Any) -> bool:
            return after is None or (before is not None and all(item in after for item in before))
        return (cap_not_raised(old["amountCap"], d["amountCap"]) and cap_not_raised(old["countCap"], d["countCap"]) and cap_not_raised(old["perOperationCap"], d["perOperationCap"])
                and all(covered_by(old["subjects"][k], d["subjects"][k]) for k in ("actorIds", "roleIds", "actions", "resources"))
                and (d["expiresAt"] is None if old["expiresAt"] is None else (d["expiresAt"] is None or d["expiresAt"] >= old["expiresAt"])))
    if t == "COUNTERPARTY_RETIRED":
        c = s.counterparties.get(d["counterpartyId"])
        return c is not None and c["status"] == "ACTIVE"
    return False


def _control_threshold(policy: dict[str, Any] | None, event: dict[str, Any], s: Format2State) -> int:
    required = effective_threshold(policy, event["type"])
    if policy is not None and required < policy["threshold"] and event["type"] in PR_TYPES and not _pr_effective(event, s):
        return policy["threshold"]
    return required


def _counts_as(attested: bool, event_type: str, klass: str, exempt: bool, restoration: bool) -> bool:
    if not attested:
        return not (klass == "AGENT" and event_type == "OWNER_KEYS_ROTATED")
    if event_type == "OWNER_KEYS_ROTATED":
        return klass == "HUMAN" or (restoration and klass == "LAPSED")
    return klass in ("HUMAN", "AGENT") or (exempt and klass == "LAPSED")


def _control_rule(s: Format2State, event: dict[str, Any], position: int) -> dict[str, Any]:
    """A-92.2 step 0 (``controlRuleAt``): decided from the data, the epoch record and the pre-event state."""
    epoch = _epoch_at(s, position)
    policy = None if epoch is None else epoch.get("policy")
    attested = is_attested_policy(policy)
    restoration = attested and _is_restoration(event, epoch, _epoch_opened_at(s, position) or 0)
    return {
        "domain": s.genesis["domain"], "previousHead": None if position == 0 else {"hash": s.event_history_hashes[position - 1], "position": position - 1},
        "keys": _admissible_keys(epoch, event), "policy": policy, "required": _control_threshold(policy, event, s),
        "epochKeys": [] if epoch is None else epoch["keys"], "restoration": restoration,
        "exempt": attested and (restoration or event["type"] == "STATE_CHECKPOINT" or _pr_effective(event, s)),
    }


def _control_signature_failure(event: dict[str, Any], rule: dict[str, Any], challenge: str) -> str | None:
    authorization = event["data"].get("controlAuthorization")
    if not isinstance(authorization, dict):
        return "control event is unsigned"
    key_id = authorization.get("keyId")
    if len(authorization) != 2 or not isinstance(key_id, str):
        return "control authorization is malformed"
    owner_key = next((key for key in rule["keys"] if key["keyId"] == key_id), None)
    position = 0 if rule["previousHead"] is None else rule["previousHead"]["position"] + 1
    if owner_key is None:
        return f"owner key {key_id} is not an owner key in force at position {position}"
    if not suite_for(owner_key["scheme"]).is_signature(authorization.get("signature")):
        return "control signature is malformed"
    return None if _verify(owner_key["scheme"], challenge, authorization["signature"], owner_key["credential"]) else "control signature does not verify"


def _quorum_signers(event: dict[str, Any], rule: dict[str, Any]) -> list[dict[str, Any]]:
    entries = [event["data"].get("controlAuthorization"), *event["data"].get(ADDITIONAL_CONTROL_AUTHORIZATIONS, [])]
    attested = is_attested_policy(rule["policy"])
    signers = []
    for entry in entries:
        key_id = entry.get("keyId") if isinstance(entry, dict) else None
        key_id = key_id if isinstance(key_id, str) else "undefined"
        key = next((k for k in rule["keys"] if k["keyId"] == key_id), None)
        klass = ("NONE" if attested else "HUMAN") if key is None else signer_class(rule["policy"], rule["epochKeys"], key, event["timestamp"])
        signers.append({"keyId": key_id, "class": klass, "counts": _counts_as(attested, event["type"], klass, rule["exempt"], rule["restoration"])})
    return signers


def _quorum_failure(event: dict[str, Any], rule: dict[str, Any], challenge: str) -> str | None:
    """A-92.2 steps 2–6 (``controlQuorumFailure``)."""
    cosigned = ADDITIONAL_CONTROL_AUTHORIZATIONS in event["data"]
    if rule["policy"] is None and not cosigned:
        return None
    required, signers = rule["required"], _quorum_signers(event, rule)
    present = sum(1 for signer in signers if signer["counts"])
    if cosigned != (required >= 2):
        return "additionalControlAuthorizations does not match the required signature count (A-92.2 step 2)"
    for index, entry in enumerate(event["data"].get(ADDITIONAL_CONTROL_AUTHORIZATIONS, [])):
        key = next((k for k in rule["keys"] if k["keyId"] == entry["keyId"]), None)
        if key is None:
            return f"additionalControlAuthorizations[{index}]: owner key {entry['keyId']} is not an owner key in force (A-92.2 step 3)"
        if not _verify(key["scheme"], challenge, entry["signature"], key["credential"]):
            return f"additionalControlAuthorizations[{index}]: the signature of {entry['keyId']} does not verify (A-92.2 step 3)"
    key_ids = [signer["keyId"] for signer in signers]
    credentials = [credential_id(next(k for k in rule["keys"] if k["keyId"] == key_id)) for key_id in key_ids]
    for index in range(1, len(signers)):
        if key_ids.index(key_ids[index]) != index or credentials.index(credentials[index]) != index:
            return "signers must be distinct keys (A-92.2 step 4)"
    attested = is_attested_policy(rule["policy"])
    if present < required:
        return f"{event['type']} needs {required} counting owner signatures, has {present} (A-92.2 step 5)"
    if event["type"] == "OWNER_KEYS_ROTATED":
        return None
    if not any(signer["counts"] and (signer["class"] == "HUMAN" or (attested and rule["exempt"] and signer["class"] == "LAPSED")) for signer in signers):
        return f"{event['type']} has no counting human signer (A-92.2 step 6)"
    return None


def _single_signer_time_failure(s: Format2State, event: dict[str, Any], position: int, rule: dict[str, Any]) -> str | None:
    """A-119.1 rule T2."""
    if position == 0 or not is_attested_policy(rule["policy"]):
        return None
    horizon = min(attestation_horizon(rule["policy"]), MAX_TIME - 1)
    if event["timestamp"] == s.head["canonicalTime"] or event["timestamp"] <= horizon:
        return None
    if sum(1 for signer in _quorum_signers(event, rule) if signer["counts"] and signer["class"] in ("HUMAN", "LAPSED")) >= 2:
        return None
    return f"time: a single human signer may not advance time past the attestation horizon ({horizon}) (A-119.1)"


def _foreign_keys(s: Format2State) -> list[dict[str, Any]]:
    """A-117.1 ``foreign(σ)``: every session and counterparty credential of the state before the event."""
    return [*({"scheme": x.credential_scheme, "credential": x.credential_address_key} for x in s.runtime_sessions.values()),
            *(key for c in s.counterparties.values() for key in c["keys"])]


def _foreign_credentials(s: Format2State) -> set[str]:
    return {credential_id(key) for key in _foreign_keys(s)}


def _foreign_digests(s: Format2State) -> set[str]:
    return {owner_key_digest(key) for key in _foreign_keys(s)}


def _owner_key_event_transition(s: Format2State, event: dict[str, Any], position: int) -> dict[str, Any]:
    """``ownerKeyEventTransition`` with ``policies: true`` (HF1 §7.1–7.2 as read in §6.5.4)."""
    epochs = s.owner_key_epochs
    current = epochs[-1]
    keys = [{"keyId": k["keyId"], "scheme": k["scheme"], "credential": k["credential"]} for k in event["data"]["ownerKeys"]]
    seen: dict[str, dict[str, Any]] = {}
    for epoch in epochs:
        for key in epoch["keys"]:
            seen.setdefault(key["keyId"], key)
    for key in keys:
        earlier = seen.get(key["keyId"])
        if earlier is not None:
            if not _same_key(earlier, key):
                return {"ok": False, "reason": f"owner key rotation: key id {key['keyId']} was already bound to a different key"}
            if not any(c["keyId"] == key["keyId"] for c in current["keys"]):
                return {"ok": False, "reason": f"owner key rotation: retired owner key id {key['keyId']} cannot return"}
            continue
        if any(_same_key(other, key) for other in seen.values()):
            return {"ok": False, "reason": f"owner key rotation: the key of new key id {key['keyId']} was already declared"}
    revealed = [k for k in keys if not any(c["keyId"] == k["keyId"] for c in current["keys"])]
    authorizations = event["data"].get("nextKeyAuthorizations", [])
    policy = event["data"].get("ownerPolicy")
    policy_rotation = keeps_every_owner_key(current["keys"], keys) and not same_owner_policy(policy, current.get("policy"))
    guarded = _policy_guard(event, current)
    commitment = current.get("nextKeyDigests")
    if policy_rotation and commitment is not None:
        if "nextKeyAuthorizations" in event["data"]:
            return {"ok": False, "reason": "owner key rotation: a policy rotation reveals no key"}
        digests = event["data"].get("nextKeyDigests")
        if digests is None or len(digests) != len(commitment) or not all(d in commitment for d in digests):
            return {"ok": False, "reason": "owner key rotation: a policy rotation carries the current commitment unchanged"}
    if authorizations:
        challenge = control_challenge_hash(s.genesis["domain"], event, {"hash": s.event_history_hashes[position - 1], "position": position - 1})
        for proof in authorizations:
            key = next((k for k in revealed if k["keyId"] == proof["keyId"]), None)
            if key is None:
                return {"ok": False, "reason": f"owner key rotation: next-key authorization by {proof['keyId']} names no owner key this rotation reveals"}
            if proof["scheme"] != key["scheme"]:
                return {"ok": False, "reason": f"owner key rotation: next-key authorization by {proof['keyId']} uses another scheme"}
            if not _verify(key["scheme"], challenge, proof["signature"], key["credential"]):
                return {"ok": False, "reason": f"owner key rotation: next-key authorization by {proof['keyId']} does not verify"}
    if commitment is not None and not policy_rotation:
        for key in revealed:
            if owner_key_digest(key) not in commitment:
                return {"ok": False, "reason": f"owner key rotation: new owner key {key['keyId']} is not a committed next key (pre-rotation)"}
        if not revealed:
            return {"ok": False, "reason": "owner key rotation: the rotation must reveal at least one committed key"}
        if guarded and any(sum(1 for proof in authorizations if proof["keyId"] == key["keyId"]) != 1 for key in revealed):
            return {"ok": False, "reason": "owner key rotation: every revealed key must prove possession"}
        if not authorizations:
            return {"ok": False, "reason": "owner key rotation: no revealed next key signed nextKeyAuthorizations"}
        if "nextKeyDigests" not in event["data"]:
            return {"ok": False, "reason": "owner key rotation: a pre-rotated rotation must commit to the next keys (nextKeyDigests)"}
    commitment_only = keeps_every_owner_key(current["keys"], keys) and not policy_rotation
    if commitment_only and "nextKeyDigests" not in event["data"]:
        return {"ok": False, "reason": "owner key rotation: a rotation that keeps every owner key changes nothing unless it adds a next-key commitment"}
    following = list(event["data"]["nextKeyDigests"]) if "nextKeyDigests" in event["data"] else None
    if following is not None:
        clash = declared_digest_failure("owner key rotation", [*(k for e in epochs for k in e["keys"]), *keys], following)
        if clash is not None:
            return {"ok": False, "reason": clash}
        if guarded:
            introduced = [d for d in following if commitment is None or d not in commitment]
            if introduced:
                attesters = [*(current.get("policy") or {}).get("attesters", []), *(policy or {}).get("attesters", [])]
                if any(owner_key_digest(entry) in introduced for entry in attesters):
                    return {"ok": False, "reason": "owner key rotation: a next-key digest names an attester (A-117.3)"}
                foreign = _foreign_digests(s)
                if any(d in foreign for d in introduced):
                    return {"ok": False, "reason": "owner key rotation: a next-key digest names a session credential (A-110.2, A-117.3)"}
    epoch: dict[str, Any] = {"fromPosition": position + 1, "keys": keys}
    if following is not None:
        epoch["nextKeyDigests"] = following
    if policy is not None:
        epoch["policy"] = policy
    return {"ok": True, "epochs": [*epochs, epoch]}


def _owner_credential_clash(s: Format2State, position: int, scheme: str, credential: str) -> str | None:
    """A-110.2 / A-117.4 (row 8): under a policy a session credential is no owner, committed or attester credential."""
    epoch = _epoch_at(s, position)
    if epoch is None or "policy" not in epoch:
        return None
    ident = credential_id({"scheme": scheme, "credential": credential})
    if any(credential_id(k) == ident for k in epoch["keys"]):
        return "session credential is an owner credential (A-110.2)"
    if owner_key_digest({"scheme": scheme, "credential": credential}) in epoch.get("nextKeyDigests", []):
        return "session credential is committed as a next owner key (A-110.2)"
    if any(credential_id(a) == ident for a in epoch["policy"].get("attesters", [])):
        return "session credential is an attester credential (A-117.4)"
    return None


# ---------------------------------------------------------------- transitions


def _engine_grant(written: dict[str, Any]) -> dict[str, Any]:
    """The grant with engine amounts (the schema admitted Amount strings; the authority engine compares integers)."""
    c = dict(written["constraints"])
    for key in ("maxAmount", "maxCumulativeAmount"):
        if isinstance(c.get(key), str):
            c[key] = BigInt(int(c[key]))
    return {**written, "constraints": c}


def _ref(s: Format2State, kind: str, key: str, **fields: Any) -> None:
    s.refs[(kind, key)] = {**s.refs.get((kind, key), {}), **fields}


def _transition(s: Format2State, event: dict[str, Any], position: int) -> tuple[str, str] | None:
    """Apply a schema-valid, authorized event; ``(code, reason)`` on failure, the state untouched."""
    d, t = event["data"], event["type"]
    by = {"eventId": event["id"], "position": position}
    failure: str | None
    if t == "DEPLOYMENT_INITIALIZED":
        from .adapters import resolve_adapter_policy
        if position != 0 or resolve_adapter_policy(d["adapterPolicyHash"]) is None:
            return "TRANSITION_INVALID", "genesis misplaced or policy unknown"
        s.genesis = d
        s.signature_scheme = d["versions"]["signatureScheme"]
        epoch: dict[str, Any] = {"fromPosition": 0, "keys": list(d["ownerKeys"])}
        if "nextKeyDigests" in d:
            epoch["nextKeyDigests"] = list(d["nextKeyDigests"])
        if "ownerPolicy" in d:
            epoch["policy"] = d["ownerPolicy"]
        s.owner_key_epochs = [epoch]
        return None
    if t == "PRINCIPAL_CREATED":
        failure = _apply_principal_created(s, d, event, position)
    elif t == "AGENT_CREATED":
        failure = _apply_agent_created(s, d)
        if failure is None:
            _ref(s, "agent", d["agentId"], **by)
    elif t == "ROLE_CREATED":
        failure = _apply_role_created(s, d)
        if failure is None:
            _ref(s, "role", d["roleId"], **by)
    elif t == "SUCCESSION_RULE_DECLARED":
        failure = _apply_succession_rule_declared(s, signed_control_effect_2(d))
        if failure is None:
            _ref(s, "succession", d["ruleId"], **by)
    elif t == "AGENT_APPOINTED":
        failure = _apply_agent_appointed(s, d)
        if failure is None:
            _ref(s, "tenure", d["roleTenureId"], **by)
    elif t == "AGENT_UNAPPOINTED":
        failure = _apply_agent_unappointed(s, d)
        if failure is None:
            _ref(s, "tenure", d["roleTenureId"], endedEventId=event["id"], endedPosition=position)
    elif t == "ROLE_TRANSFERRED":
        failure = _apply_role_transferred(s, d)
        if failure is None:
            _ref(s, "tenure", d["fromRoleTenureId"], endedEventId=event["id"], endedPosition=position)
            _ref(s, "tenure", d["toRoleTenureId"], **by)
    elif t == "RUNTIME_SESSION_ADMITTED":
        failure = _session_admitted(s, event, position)
    elif t == "CONTROL_EPOCH_ADVANCED":
        failure = _apply_control_epoch_advanced(s, d)
    elif t == "AUTHORITY_GRANTED":
        failure = _apply_authority_granted(s, _engine_grant(d["grant"]), event, position)
    elif t == "AUTHORITY_REVOKED":
        failure = _apply_authority_revoked(s, d, event, position)
    elif t == "AGENT_TERMINATED":
        failure = _apply_agent_terminated(s, d)
        if failure is None:
            _ref(s, "agent", d["agentId"], terminatedEventId=event["id"], terminatedPosition=position)
    elif t == "ANCHOR_RECORDED":
        failure = _apply_anchor_recorded(s, event, position)
    elif t == "OWNER_KEYS_ROTATED":
        outcome = _owner_key_event_transition(s, event, position)
        failure = None if outcome["ok"] else outcome["reason"]
        if outcome["ok"]:
            s.owner_key_epochs = outcome["epochs"]
    elif t in ("WITNESSES_BOUND", "WITNESSES_UNBOUND"):
        if t == "WITNESSES_BOUND" and any("registration" in w for w in d["witnesses"]):
            raise Format2Unsupported("witness registration receipts", position)
        failure = (_apply_witnesses_bound if t == "WITNESSES_BOUND" else _apply_witnesses_unbound)(s, event, position)
        if failure is None:
            s.bound_policy_position = position
    elif t == "STATE_CHECKPOINT":
        return _checkpoint(s, event, position)
    elif t in ("BUDGET_DECLARED", "BUDGET_UPDATED", "BUDGET_CLOSED"):
        failure = _budget_transition(s, event, position)
    elif t == "COUNTERPARTY_REGISTERED":
        previous = s.counterparties.get(d["counterpartyId"])
        failure = None
        if previous is not None and previous["status"] == "ACTIVE":
            failure = "counterparty is already registered"
        for key in d["keys"] if failure is None else []:
            clash = _owner_credential_clash(s, position, key["scheme"], key["credential"])
            if clash is not None:
                failure = f"counterparty key {key['keyId']} {clash}"
                break
        if failure is None:
            # Re-registration keeps the receipt chain (SPEC §11.1).
            s.counterparties[d["counterpartyId"]] = {"counterpartyId": d["counterpartyId"], "keys": d["keys"], "status": "ACTIVE",
                                                     "lastReceiptDigest": None if previous is None else previous["lastReceiptDigest"],
                                                     "receiptCount": 0 if previous is None else previous["receiptCount"], "position": position}
    elif t == "COUNTERPARTY_RETIRED":
        current = s.counterparties.get(d["counterpartyId"])
        failure = "counterparty is not active" if current is None or current["status"] != "ACTIVE" else None
        if failure is None:
            s.counterparties[d["counterpartyId"]] = {**current, "status": "RETIRED"}
    else:
        raise Format2Unsupported(f"event type {t}", position)
    return None if failure is None else ("TRANSITION_INVALID", failure)


def _session_admitted(s: Format2State, event: dict[str, Any], position: int) -> str | None:
    d = event["data"]
    agent = s.agents.get(d["agentId"])
    scheme, key = session_credential(d, TRELLIS_FORMAT)
    used = s.credential_address_keys_by_agent.get(d["agentId"], set())
    # The TypeScript order: the preconditions, the one-live-session rule, then the owner-credential clash (A-110.2).
    if (agent is None or agent.terminated or d["controllerId"] != agent.controller_id or d["controlEpoch"] != agent.current_control_epoch
            or d["sessionId"] in s.runtime_sessions or d["credentialKeyId"] in s.credential_key_ids or key in used):
        return "session admission preconditions failed"
    for session_id in s.runtime_session_ids_by_agent.get(d["agentId"], []):
        prior = s.runtime_sessions[session_id]
        # A-62.3: a session without expiresAt (only a migrated prefix has one) is expired for every purpose in format 2.
        live = prior.expires_at is not None and event["timestamp"] < prior.expires_at
        if prior.control_epoch == agent.current_control_epoch and live:
            return "agent already has a live session in this epoch"
    clash = _owner_credential_clash(s, position, scheme, key)
    if clash is not None:
        return clash
    return _apply_runtime_session_admitted(s, event, position)


MAX_BUDGETS = 256


def _period_index(period: dict[str, Any], t: int) -> int | None:
    if period["kind"] == "NONE":
        return 0
    return None if t < period["originMs"] else (t - period["originMs"]) // period["lengthMs"]


def _carry_in(b: dict[str, Any], k: int) -> int:
    """§9.5 ``carryIn`` (A-50) with no recorded usage (admissions are outside the subset): the closed form."""
    period = b["period"]
    if period["kind"] == "NONE" or not period["carryUnused"] or b["amountCap"] is None:
        return 0
    cap, ccap = int(b["amountCap"]), int(period["carryCap"])
    p0, c0 = b["firstPeriod"], 0
    base = b["carryBase"]
    if base is not None:
        if k == base["periodIndex"]:
            return int(base["carryIn"])
        if k > base["periodIndex"]:
            p0, c0 = base["periodIndex"], int(base["carryIn"])
    if k <= p0:
        return 0
    return min(ccap, c0 + (k - p0) * cap)


def _budget_transition(s: Format2State, event: dict[str, Any], position: int) -> str | None:
    d = signed_control_effect_2(event["data"])
    t = event["type"]
    if t == "BUDGET_DECLARED":
        if d["budgetId"] in s.budgets:
            return "budget id already declared"
        if len(s.budgets) >= MAX_BUDGETS:
            return f"at most {MAX_BUDGETS} budgets per history"
        first = _period_index(d["period"], max(event["timestamp"], d["notBefore"] if d["notBefore"] is not None else 0))
        s.budgets[d["budgetId"]] = {**d, "status": "ACTIVE", "declaredAtPosition": position, "firstPeriod": 0 if first is None else first,
                                    "carryBase": None, "updatedAtPosition": None, "closedAtPosition": None}
        return None
    old = s.budgets.get(d["budgetId"])
    if old is None or old["status"] != "ACTIVE":
        return "budget is not active"
    if t == "BUDGET_CLOSED":
        s.budgets[old["budgetId"]] = {**old, "status": "CLOSED", "closedAtPosition": position}
        return None
    k = _period_index(old["period"], event["timestamp"])
    period = old["period"]
    carry_base = ({"periodIndex": k, "carryIn": str(_carry_in(old, k))} if period["kind"] == "FIXED_WINDOW" and period["carryUnused"] and k is not None else None)
    s.budgets[old["budgetId"]] = {**old, "subjects": d["subjects"], "amountCap": d["amountCap"], "countCap": d["countCap"], "perOperationCap": d["perOperationCap"],
                                  "expiresAt": d["expiresAt"], "carryBase": carry_base, "updatedAtPosition": position}
    return None


def _checkpoint(s: Format2State, event: dict[str, Any], position: int) -> tuple[str, str] | None:
    d = event["data"]
    if position == 0 or d["head"]["position"] != position - 1 or d["head"]["hash"] != s.event_history_hashes[position - 1]:
        return "TRANSITION_INVALID", "checkpoint does not cite the head immediately before it"
    if d["checkpointId"] in s.checkpoint_ids:
        return "TRANSITION_INVALID", f"checkpoint id {d['checkpointId']} is already used (A-46.3)"
    if d["stateRoot"] != s.root() or d["recordCount"] != len(s.records):
        return "STATE_ROOT_MISMATCH", "checkpoint stateRoot or recordCount differs from the state before it"
    if d["projectionHead"] != s.projection_head():
        return "PROJECTION_HEAD_MISMATCH", "checkpoint projectionHead differs from the projection head before it"
    s.checkpoint_ids.add(d["checkpointId"])
    return None


# ---------------------------------------------------------------- the reducer (TypeScript ``applyEvent``, format 2)


def _rejected(code: str, reason: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "reason": reason}


def _declared_key_failure(event: dict[str, Any]) -> str | None:
    d = event["data"]
    if event["type"] == "RUNTIME_SESSION_ADMITTED":
        problem = ed25519_key_problem(d["credentialPublicKey"]) if d["credentialScheme"] == "ed25519" else None
        return None if problem is None else f"$.data.credentialPublicKey: {problem}"
    if event["type"] != "OWNER_KEYS_ROTATED":
        return None
    for index, key in enumerate(d["ownerKeys"]):
        problem = ed25519_key_problem(key["credential"]) if key["scheme"] == "ed25519" else None
        if problem is not None:
            return f"$.data.ownerKeys[{index}].credential: {problem}"
    return None


def apply_event2(s: Format2State, raw: Any) -> dict[str, Any]:
    """Validate and apply one raw event at the next position; on failure the state is unchanged (the transitions check
    every precondition before writing)."""
    position = len(s.events)
    validation = validate_event(raw, TRELLIS2_FORMAT, position)
    if not validation.ok or validation.event is None:
        return _rejected(validation.code or "INVALID_INPUT", validation.reason or "")
    event = validation.event
    if position > 0 and event["type"] == "DEPLOYMENT_INITIALIZED":
        return _rejected("GENESIS_DUPLICATE", "a second genesis is not allowed")
    if event["id"] in s.event_positions_by_id:
        return _rejected("EVENT_ID_DUPLICATE", f"event id {event['id']} already accepted")
    if s.last_timestamp is not None and event["timestamp"] < s.last_timestamp:
        return _rejected("EVENT_TIME_REGRESSION", "timestamps must not decrease")
    control = event["type"] in FORMAT2_CONTROL_EVENT_TYPES
    if position > 0 and not control:
        raise Format2Unsupported(f"non-control event {event['type']}", position)
    if control:
        rule = _control_rule(s, event, position)
        challenge = control_challenge_hash(rule["domain"], event, rule["previousHead"])
        failure = _control_signature_failure(event, rule, challenge) or _quorum_failure(event, rule, challenge)
        if failure is not None:
            return _rejected("CONTROL_AUTHORIZATION_INVALID", failure)
        time = _single_signer_time_failure(s, event, position, rule)
        if time is not None:
            return _rejected("TRANSITION_INVALID", time)
    try:
        text = canonical_encode(event).encode("utf-8")
    except CanonicalError as error:
        return _rejected("INVALID_INPUT", error.reason)
    event_hash_raw = _sha256(text)
    record_hash_raw = _sha256(RECORD_CHAIN_PREFIX, s.previous_record, event_hash_raw, position.to_bytes(8, "big"))
    event_hash, record_hash = _hex(event_hash_raw), _hex(record_hash_raw)
    # A-32.2 / A-79.2 then A-117.2 and the rotation's ownerPolicy validity (EVENT_DATA_INVALID), before HF1's rules.
    rotation = event["type"] == "OWNER_KEYS_ROTATED"
    failure = _declared_key_failure(event)
    if failure is None and rotation and _policy_guard(event, _epoch_at(s, position)):
        foreign = _foreign_credentials(s)
        index = next((i for i, key in enumerate(event["data"]["ownerKeys"]) if credential_id(key) in foreign), None)
        if index is not None:
            failure = f"$.data.ownerKeys[{index}].credential: is a session or counterparty credential of this history (A-117.2)"
    if failure is None and rotation and "ownerPolicy" in event["data"]:
        epoch = _epoch_at(s, position)
        failure = owner_policy_failure(event["data"]["ownerPolicy"], event["data"]["ownerKeys"], setting={
            "domain": s.genesis["domain"], "timestamp": event["timestamp"], "nextKeyDigests": list(event["data"].get("nextKeyDigests", [])), "genesis": False,
            "previous": None if epoch is None else epoch.get("policy"), "historyId": s.event_history_hashes[0], "foreign": lambda: _foreign_credentials(s)})
    if failure is not None:
        return _rejected("EVENT_DATA_INVALID", failure)
    # Capacity (§5.2): control events meet only the absolute limits, which a history this verifier reads never nears.
    added = line_bytes(position, len(text))
    if len(s.records) + 64 >= HARD_RECORDS or s.canonical_bytes + added > HARD_BYTES - 16_777_216:
        raise Format2Unsupported("capacity near the absolute limits", position)
    result = _transition(s, event, position)
    if result is not None:
        return _rejected(*result)
    s.previous_record = record_hash_raw
    s.events.append(event)
    s.event_history_hashes.append(record_hash)
    s.event_hashes.append(event_hash)
    s.event_positions_by_id[event["id"]] = position
    s.last_timestamp = event["timestamp"]
    s.head = {"hash": record_hash, "position": position, "canonicalTime": event["timestamp"]}
    _apply_records(s, event, position, event_hash, record_hash)
    s.canonical_bytes += added
    s.roots[position] = s.root()
    return {"ok": True, "event": event, "head": s.head}


def replay2(events: list[Any]) -> dict[str, Any]:
    """Replay a format-2 history: ``{status, state?, head?, code?, position?, reason?, stateRoot?, projectionHead?}``.
    Raises :class:`Format2Unsupported` when the history needs a feature outside the implemented subset."""
    s = Format2State()
    for raw in events:
        result = apply_event2(s, raw)
        if not result["ok"]:
            return {"status": "REJECTED", "code": result["code"], "position": len(s.events), "reason": result["reason"], "state": None}
    if not s.events:
        return {"status": "REJECTED", "code": "GENESIS_REQUIRED", "position": None, "reason": "", "state": None}
    return {"status": "ACCEPTED", "state": s, "head": s.head, "stateRoot": s.roots[len(s.events) - 1], "projectionHead": s.projection_head(), "eventCount": len(s.events)}


# ---------------------------------------------------------------- head attestations (§7.4)


def _projection_head_at(s: Format2State, position: int) -> str | None:
    if s.genesis.get("projection", PROJECTION_VERSION) is None:
        return None
    return s.projection_heads[position]


def _verify_attestation_signature(attestation: dict[str, Any], s: Format2State, position: int) -> bool:
    if attestation.get("version") != HEAD_ATTESTATION_VERSION_2:
        return False
    head, key_id = attestation.get("head"), attestation.get("keyId")
    if not isinstance(head, dict) or not isinstance(key_id, str):
        return False
    epoch = _epoch_at(s, position)
    key = next((k for k in ([] if epoch is None else epoch["keys"]) if k["keyId"] == key_id and k["scheme"] == attestation.get("scheme")), None)
    if key is None:
        return False
    from .canonical import is_content_hash
    h, p, c = head.get("hash"), head.get("position"), head.get("canonicalTime")

    def safe(value: Any) -> bool:
        return type(value) is int and -(2**53 - 1) <= value <= 2**53 - 1
    if not is_content_hash(h) or not safe(p) or not safe(c):
        return False
    try:
        if not suite_for(key["scheme"]).is_signature(attestation.get("signature")):
            return False
        root, projection, label = attestation.get("stateRoot"), attestation.get("projectionHead"), attestation.get("domain")
        if not is_content_hash(root) or not (projection is None or is_content_hash(projection)):
            return False
        if not isinstance(label, dict) or canonical_encode(label) != canonical_encode(s.genesis["domain"]):
            return False
        body = {"version": HEAD_ATTESTATION_VERSION_2, "domain": s.genesis["domain"], "head": {"hash": h, "position": p, "canonicalTime": c},
                "stateRoot": root, "projectionHead": projection}
        return _verify(key["scheme"], hash_canonical(body, "sha256"), attestation["signature"], key["credential"])
    except TOOL_FAILURES:
        raise
    except Exception:
        return False


def head_attestation_facts(attestation: Any, s: Format2State) -> dict[str, bool]:
    """§7.4: ``signatureValid``, ``prefix``, ``stateRootValid``, ``projectionValid`` and ``valid = all`` (``verifyHeadAttestationFacts``)."""
    def facts(sig: bool, prefix: bool, root: bool, projection: bool) -> dict[str, bool]:
        return {"valid": sig and prefix and root and projection, "signatureValid": sig, "prefix": prefix, "stateRootValid": root, "projectionValid": projection}
    if not isinstance(attestation, dict):
        return facts(False, False, False, False)
    head = attestation.get("head")
    position = head.get("position") if isinstance(head, dict) else None
    u53 = type(position) is int and 0 <= position <= 2**53 - 1
    at = position if u53 and position <= s.head["position"] else None
    signature = u53 and _verify_attestation_signature(attestation, s, position)
    prefix = at is not None and s.event_history_hashes[at] == head.get("hash")
    root = at is not None and s.roots.get(at) == attestation.get("stateRoot")
    projection = at is not None and _projection_head_at(s, at) == attestation.get("projectionHead")
    return facts(bool(signature), prefix, root, projection)


_ = (replace, _nullable)  # keep the imports stable for readers of this module
