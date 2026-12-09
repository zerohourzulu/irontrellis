"""Owner approval policy (format 2; SPEC-IRONTRELLIS-CORE-v2 §6.5, A-91 … A-119): the pure parts, ported from the
TypeScript ``packages/core/src/owner-policy.ts``.

The policy belongs to an owner key epoch (``epoch["policy"]``, copied as written): the genesis sets epoch 0's, every
accepted rotation sets the next epoch's, and a rotation without ``ownerPolicy`` sets the default ``{threshold: 1}``
(absent). Every ◆ event is authorized under the policy in force BEFORE it. This module holds the thresholds (``M_eff``,
``M_rot``), the class of a key, "as written" equality, the human-attestation class function and the validity rules of
the setting event (all ``EVENT_DATA_INVALID``).
"""
from __future__ import annotations

from typing import Any

from .canonical import canonical_encode
from .crypto.ed25519 import key_check as ed25519_key_check
from .crypto.suites import suite_for
from .events import FORMAT2_CONTROL_EVENT_TYPES, owner_key_digest
from .hashing import hash_canonical

MAX_TIME = 2**53 - 1
PR_TYPES = frozenset(("AUTHORITY_REVOKED", "CONTROL_EPOCH_ADVANCED", "AGENT_TERMINATED", "AGENT_UNAPPOINTED", "BUDGET_DECLARED", "BUDGET_UPDATED", "COUNTERPARTY_RETIRED"))
LOW_TYPES = PR_TYPES | {"STATE_CHECKPOINT"}
_P = "$.data.ownerPolicy"

Policy = dict[str, Any]
Key = dict[str, Any]


def effective_threshold(policy: Policy | None, event_type: str) -> int:
    """``byType[type] ?? threshold`` (default 1)."""
    if policy is None:
        return 1
    by_type = policy.get("byType")
    if isinstance(by_type, dict) and event_type in by_type:
        return by_type[event_type]
    return policy.get("threshold", 1)


def rotation_threshold(policy: Policy | None) -> int:
    return effective_threshold(policy, "OWNER_KEYS_ROTATED")


def credential_id(key: Key) -> str:
    """§3.3 credential identity: the scheme and the normalised credential."""
    return f"{key['scheme']}\u0000{suite_for(key['scheme']).normalize_credential(key['credential'])}"


def owner_key_class(policy: Policy | None, keys: list[Key], key: Key) -> str:
    """A-99: ``AGENT`` when the policy classes any key id of ``keys`` with the same credential as AGENT, else ``HUMAN``."""
    classes = None if policy is None else policy.get("keyClasses")
    if classes is None:
        return "HUMAN"
    ident = credential_id(key)
    return "AGENT" if any(classes.get(k["keyId"]) == "AGENT" and credential_id(k) == ident for k in keys) else "HUMAN"


def is_attested_policy(policy: Policy | None) -> bool:
    return policy is not None and policy.get("humanFloor") == "ATTESTED"


def statement_of(policy: Policy | None, key: Key) -> dict[str, Any] | None:
    if policy is None:
        return None
    ident = credential_id(key)
    return next((s for s in policy.get("attestations", []) if credential_id(s["subject"]) == ident), None)


def signer_class(policy: Policy | None, keys: list[Key], key: Key, t: int) -> str:
    """A-107.1 / A-118.4 ``cls``: under ATTESTED, HUMAN while the statement is valid, else AGENT, LAPSED or NONE."""
    agent = owner_key_class(policy, keys, key) == "AGENT"
    if not is_attested_policy(policy):
        return "AGENT" if agent else "HUMAN"
    statement = statement_of(policy, key)
    if statement is not None and statement["notBefore"] <= t < statement["expiresAt"]:
        return "HUMAN"
    if agent:
        return "AGENT"
    return "LAPSED" if statement is not None and t >= statement["expiresAt"] else "NONE"


def attestation_horizon(policy: Policy | None) -> int | None:
    """``H(p)``: the latest ``expiresAt`` of the policy's statements."""
    if policy is None or "attestations" not in policy:
        return None
    horizon = 0
    for statement in policy["attestations"]:
        horizon = max(horizon, statement["expiresAt"])
    return horizon


def human_attestation_hash(statement: dict[str, Any]) -> str:
    return hash_canonical({key: value for key, value in statement.items() if key != "signature"}, "sha256")


def _same_value(a: Any, b: Any) -> bool:
    return a is b if a is None or b is None else canonical_encode(a) == canonical_encode(b)


def same_owner_policy(a: Policy | None, b: Policy | None) -> bool:
    """"As written" equality (A-96.1): an absent policy differs from every present one."""
    if a is None or b is None:
        return a is None and b is None
    return canonical_encode(a) == canonical_encode(b)


def _same_key(a: Key, b: Key) -> bool:
    return a["keyId"] == b["keyId"] and a["scheme"] == b["scheme"] and credential_id(a) == credential_id(b)


def attestation_failure(policy: Policy, keys: list[Key], setting: dict[str, Any] | None = None) -> str | None:
    """A-91.2 rule 8 (A-93.2 with A-97.5, A-107.4, A-112, A-107.5, A-118.3, A-117.4, A-118.1); the TypeScript ``attestationFailure``."""
    attested = is_attested_policy(policy)
    attesters, statements = policy.get("attesters", []), policy.get("attestations", [])
    if "attestations" in policy and "attesters" not in policy:
        return f"{_P}.attesters: attestations need attesters (A-93.2 rule 1)"
    if attested and ("attesters" not in policy or "attestations" not in policy):
        return f"{_P}: humanFloor ATTESTED needs attesters and attestations (A-93.2 rule 1)"
    owners = {credential_id(k) for k in keys}
    digests = set(setting.get("nextKeyDigests", []) if setting is not None else [])
    for index, attester in enumerate(attesters):
        at = f"{_P}.attesters[{index}]"
        if next(i for i, other in enumerate(attesters) if other["keyId"] == attester["keyId"]) != index:
            return f"{at}.keyId: repeats an attester key id (A-93.1)"
        if next(i for i, other in enumerate(attesters) if credential_id(other) == credential_id(attester)) != index:
            return f"{at}.credential: repeats an attester credential (A-93.1)"
        check = ed25519_key_check(bytes.fromhex(attester["credential"][2:]))
        if check != "OK":
            return f"{at}.credential: is not a usable Ed25519 key ({check}; A-32.2)"
        if credential_id(attester) in owners:
            return f"{at}.credential: is an owner credential; an owner key never attests (A-93.2 rule 2)"
        if owner_key_digest(attester) in digests:
            return f"{at}.credential: is committed as a next owner key (A-93.2 rule 2, A-97.5)"
        foreign = None if setting is None else setting.get("foreign")
        if foreign is not None and credential_id(attester) in foreign():
            return f"{at}.credential: is a session or counterparty credential of this history (A-117.4)"
    if attested and len(attesters) < 2:
        return f"{_P}.attesters: humanFloor ATTESTED needs at least two attesters (A-93.2 rule 2, A-112)"
    previous = None if setting is None else setting.get("previous")

    def carried(statement: dict[str, Any]) -> bool:
        return previous is not None and any(_same_value(old, statement) for old in previous.get("attestations", []))
    for index, statement in enumerate(statements):
        at = f"{_P}.attestations[{index}]"
        if next(i for i, other in enumerate(statements) if credential_id(other["subject"]) == credential_id(statement["subject"])) != index:
            return f"{at}.subject: a second statement about one credential (A-93.2 rule 4)"
        if setting is None:
            continue
        attester = next((entry for entry in attesters if entry["keyId"] == statement["attesterKeyId"]), None)
        if not _same_value(statement["audience"], setting["domain"]):
            return f"{at}.audience: is not this history's domain (A-93.2 rule 3)"
        if attester is None:
            return f"{at}.attesterKeyId: names no attester of the policy (A-93.2 rule 3)"
        suite = suite_for("ed25519")
        if not suite.is_signature(statement["signature"]) or not suite.verify(human_attestation_hash(statement), statement["signature"], suite.normalize_credential(attester["credential"])):
            return f"{at}.signature: does not verify under attester {attester['keyId']} (A-93.2 rule 3)"
        if not any(_same_key(key, statement["subject"]) for key in keys) and owner_key_digest(statement["subject"]) not in digests:
            return f"{at}.subject: is neither an owner key of ownerKeys nor a committed next key (A-93.2 rule 3)"
        if not statement["notBefore"] < statement["expiresAt"]:
            return f"{at}: notBefore must be before expiresAt (A-93.2 rule 3)"
        is_carried = carried(statement)
        if not is_carried and not statement["expiresAt"] > setting["timestamp"]:
            return f"{at}.expiresAt: the statement has expired at the setting event (A-93.2 rule 3; a carried statement is exempt, A-118.1)"
        if owner_key_class(policy, keys, statement["subject"]) == "AGENT":
            return f"{at}.subject: is classed AGENT by keyClasses (A-93.2 rule 3)"
        if setting["genesis"]:
            if "historyId" in statement:
                return f"{at}.historyId: must be absent at the genesis (A-107.4)"
        elif not is_carried and statement.get("historyId") != setting.get("historyId"):
            return f"{at}.historyId: a statement set after the genesis names this history (recordHash(0)) unless it is carried (A-107.4)"
    if not attested or setting is None:
        return None
    credentials = list(dict.fromkeys(credential_id(k) for k in keys))

    def statement_for(ident: str) -> dict[str, Any] | None:
        return next((s for s in statements if credential_id(s["subject"]) == ident), None)
    t = setting["timestamp"]
    valid = sum(1 for ident in credentials if (a := statement_for(ident)) is not None and a["notBefore"] <= t < a["expiresAt"])
    needed = max(1, rotation_threshold(policy))
    if valid < needed:
        return f"{_P}.attestations: {valid} owner credential(s) are attested at the setting event; ATTESTED needs {needed} (A-93.2 rule 5, A-107.5 (a))"
    started = sum(1 for ident in credentials if (a := statement_for(ident)) is not None and a["notBefore"] <= t)
    for event_type, value in (policy.get("byType") or {}).items():
        if event_type in PR_TYPES and value > started:
            return f"{_P}.byType.{event_type}: {value} exceeds the {started} owner credential(s) with a started statement; reducing power never needs an agent key (A-118.3)"
    return None


def owner_policy_failure(policy: Policy, keys: list[Key], *, migrated: bool = False, setting: dict[str, Any] | None = None) -> str | None:
    """A-91.2 (with A-99.0 and A-102) for a schema-valid ``ownerPolicy`` against the event's ``ownerKeys``; the
    TypeScript ``ownerPolicyFailure`` (EVENT_DATA_INVALID reason, or None)."""
    credentials = [credential_id(k) for k in keys]
    n = len(set(credentials))
    by_type = list((policy.get("byType") or {}).items())
    if policy["threshold"] > n:
        return f"{_P}.threshold: {policy['threshold']} exceeds the {n} distinct owner credential(s) of ownerKeys (A-91.2 rule 1)"
    for event_type, value in by_type:
        if value > n:
            return f"{_P}.byType.{event_type}: {value} exceeds the {n} distinct owner credential(s) of ownerKeys (A-91.2 rule 1)"
    for event_type, _ in by_type:
        if event_type not in FORMAT2_CONTROL_EVENT_TYPES:
            return f"{_P}.byType.{event_type}: is not the name of a control (◆) event type (A-91.2 rule 3)"
    rotation = (policy.get("byType") or {}).get("OWNER_KEYS_ROTATED")
    if rotation is not None and rotation < policy["threshold"]:
        return f"{_P}.byType.OWNER_KEYS_ROTATED: {rotation} is below threshold {policy['threshold']} (A-91.2 rule 4)"
    key_ids = {k["keyId"] for k in keys}
    for key_id in (policy.get("keyClasses") or {}):
        if key_id not in key_ids:
            return f"{_P}.keyClasses.{key_id}: names no key of ownerKeys (A-91.2 rule 5)"
    for key_id in (policy.get("labels") or {}):
        if key_id not in key_ids:
            return f"{_P}.labels.{key_id}: names no key of ownerKeys (A-91.2 rule 5)"
    if n != len(keys):
        index = next(i for i, ident in enumerate(credentials) if credentials.index(ident) != i)
        return (f"$.data.ownerKeys[{index}].credential: repeats the credential of {keys[credentials.index(credentials[index])]['keyId']}; "
                "under an ownerPolicy owner credentials are pairwise distinct (A-99)")
    humans = sum(1 for k in keys if owner_key_class(policy, keys, k) != "AGENT")
    required = rotation_threshold(policy)
    if humans == 0:
        return f"{_P}.keyClasses: every owner key is AGENT; at least one must not be (A-91.2 rule 6)"
    if humans < required:
        return f"{_P}: {humans} non-AGENT owner credential(s) cannot reach the rotation threshold {required}; the policy could never be changed by humans (A-91.2 rule 6)"
    if "acknowledged" in policy and (policy["threshold"] != 1 or "byType" in policy):
        return f"{_P}.acknowledged: SINGLE_SIGNER requires threshold 1 and no byType (A-91.2 rule 7, A-102)"
    attestation = attestation_failure(policy, keys, setting)
    if attestation is not None:
        return attestation
    if migrated:
        return f"{_P}: a migrated genesis carries no ownerPolicy; the first native rotation after the prefix may set one (A-91.2 rule 9)"
    for event_type, value in by_type:
        if event_type in PR_TYPES and value > humans:
            return f"{_P}.byType.{event_type}: {value} exceeds the {humans} non-AGENT owner credential(s); reducing power never needs an agent key (A-91.2 rule 10, A-106.3)"
    for event_type, value in by_type:
        if value < policy["threshold"] and event_type not in LOW_TYPES:
            return f"{_P}.byType.{event_type}: {value} is below threshold {policy['threshold']}; only a power-reducing type or STATE_CHECKPOINT may be lowered (A-91.2 rule 11, A-116.2)"
    return None
