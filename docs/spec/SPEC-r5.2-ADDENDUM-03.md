# SPEC r5.2 — Addendum 03 (informative): version sets 2.3 and 2.4 event types as implemented in 1.0.0-rc.3

Issued 23 November 2026, after r5.2.

**This addendum is informative.** SPEC r5.2 defines version sets 2.0 and 2.1. For version sets 2.2 to 2.4, the reference implementation in IronTrellis 1.0.0-rc.3 and its tests are normative until the next consolidated edition of the specification. Where this text and the implementation differ, the implementation governs, and the difference is a defect in this text. The version sets themselves, and the event types with codes 43 to 48, have their rows in `docs/HISTORY-FORMAT.md` §1 ("Version sets, signed refusal counts and override dispositions").

This addendum describes five event types that 1.0.0-rc.3 writes and replays and that r5.2 does not list: `ADMISSION_LAPSE_RECORDED` (code 46), `RELAY_POLICY_SET` (49), `RELAY_INTENT_RECORDED` (50), `RELAY_RESULT_RECORDED` (51) and `RELAY_COMPENSATION_RECORDED` (52). A reader that follows r5.2 alone answers `UNSUPPORTED_EVENT_TYPE` for each of the five. It amends no sentence of r5.2 and carries no ruling number.

---

## 1. What this addendum relies on

**Version sets.** r5.2 §5.1 and §5.1.1 define version sets 2.0 and 2.1. Sets 2.2, 2.3 and 2.4 are described in `docs/HISTORY-FORMAT.md` §1 ("Version sets, signed refusal counts and override dispositions"), not in r5.2. This addendum uses two facts from that page:

- a history "is at" the latest set named by its genesis `versions` or by an accepted `HISTORY_VERSION_UPGRADED` event (code 44) at an earlier position, and the sets are ordered 2.0 < 2.1 < 2.2 < 2.3 < 2.4;
- set 2.4 adds the genesis keys `storageGenerationVersion = "irontrellis-storage-generation-event/1"` and `recordRetentionVersion = "irontrellis-record-retention/1"` to set 2.3.

**No version key of their own.** None of the five types adds a key to the genesis `versions` record. `ADMISSION_LAPSE_RECORDED` is admitted by set 2.3 or later; the four relay types are admitted by set 2.4. The gate is a replay rule (§3 and §4 below), not a schema rule.

**The storage generation record.** The relay rules of §6 to §9 read the state record `storageGeneration`, which `STORAGE_GENERATION_ADVANCED` (code 47, set 2.4) creates. They read three of its fields: `storageId`, `retired` (boolean) and `recoveryHeadPosition` (U53: the position of the head that the latest recovery event of that storage id cited as the head immediately before it). A recovery event that rebinds a slot sets `retired: true` on the record of the storage id it replaces. The full definition of code 47 is outside this addendum.

## 2. Additions to the §5 type table

| # | type | signing | `data` (format 2) |
|---|---|---|---|
| 46 | `ADMISSION_LAPSE_RECORDED` ◆ | ◆ | §3 of this addendum; version set 2.3 or later |
| 49 | `RELAY_POLICY_SET` ◆ | ◆ | §4; version set 2.4 |
| 50 | `RELAY_INTENT_RECORDED` ◇ | ◇ | §5, §6; version set 2.4 |
| 51 | `RELAY_RESULT_RECORDED` ◇ | ◇ | §5, §7; version set 2.4 |
| 52 | `RELAY_COMPENSATION_RECORDED` ◇ | ◇ | §5, §8, §9; version set 2.4 |

The number is the projection type code (§12.1). Codes 43, 44, 45, 47 and 48 belong to the types that `docs/HISTORY-FORMAT.md` §1 lists.

This addendum does not amend r5.2's own sentences. The counts and lists in r5.2 do not include the rows given here: "the 42 types" in the headings of §5 and Appendix B, "26 codes" in Appendix A.1 (§11 below adds one), the list of rows that carry `CA` in Appendix B (rows 46 and 49 carry it too), and the ◇ types that §12.1 names for flag bit 1 (50, 51 and 52 set it too).

All five are format-2 types. In a legacy or format-1 history each is `UNSUPPORTED_EVENT_TYPE`. Inside a migrated prefix each is `EVENT_DATA_INVALID` at the schema stage, as r5.2 §5 states for types 32–40 and 42.

The common prefix of Appendix A.2 applies to all five without change: capture, type, closed schema, duplicate id (`EVENT_ID_DUPLICATE`), time regression, then for the ◇ types 50–52 the time rules T1 and T3, and for the ◆ types 46 and 49 the control authorization of §6.1 and §6.5.3 (`CONTROL_AUTHORIZATION_INVALID`) and rule T2 (`TRANSITION_INVALID`). Each of these precedes every check this addendum lists for the type.

**Owner approval for 46 and 49.** `M_eff` of both types is `byType[type] ?? threshold`. Neither is a power-reducing type, so a policy cannot give either a `byType` value below `threshold` (§6.5.2 rule 11).

**Failure code.** Unless a rule below names another code, a failed rule is `TRANSITION_INVALID`. The names in capitals that follow some rules (`VERSION_SET`, `RELAY_HEAD` and so on) are reason tags: in the reference implementation the `reason` text of the rejection starts with the tag and a colon. The tags of §4 to §9 are listed in §11. They are part of the reference implementation's reason text; this addendum does not make them normative.

## 3. `ADMISSION_LAPSE_RECORDED` ◆ (code 46)

The owner records that an admitted call was closed without being dispatched from this host, because the authority or the control that admitted it no longer holds. It is the owner-signed counterpart of the session-signed closure, a `TRANSACTION_OUTCOME_RECORDED` (type 15) with status `NOT_DISPATCHED_AUTHORITY_LAPSED`; both follow the replay rules below and write the same `admissionLapse` record.

```
data = { intentId: Identifier,
         evidenceReference: { eventId: Identifier, type: "TRANSACTION_INTENT_ADMITTED", position: U53, recordHash: ContentHash },
         lapses: [ Lapse ]{1..},
         observation: "NOT_DISPATCHED_BY_THIS_HOST",
         CA }
Lapse = { cause: "REVOKED" | "EXPIRED", authorityId: Identifier }
      | { cause: "FENCED" }
      | { cause: "OTHER", code: <denial code> }
```

`CA` is the control authorization of Appendix B, with the optional co-signatures.

**Schema (`EVENT_DATA_INVALID`).** The reference implementation treats every record above as closed, and accepts `lapses` only as a non-empty list in this order:

1. zero or more `REVOKED` and `EXPIRED` entries, in non-decreasing byte order of `authorityId`, with no `(authorityId, cause)` pair repeated;
2. then at most one `FENCED` entry;
3. then at most one `OTHER` entry, which is last.

The `code` of an `OTHER` entry is one of: `DOMAIN_MISMATCH`, `POLICY_MISMATCH`, `INVALID_REQUEST`, `INVALID_AMOUNT`, `INVALID_DELEGATION`, `AGENT_INACTIVE`, `SESSION_NOT_FOUND`, `SESSION_EXPIRED`, `SESSION_CREDENTIAL_REQUIRED`, `SESSION_CREDENTIAL_INVALID`, `SESSION_FENCED`, `STALE_EPOCH`, `ROLE_TENURE_NOT_CURRENT`, `INTENT_REQUIRED`, `INTENT_NOT_DECLARED`, `INTENT_MISMATCH`, `INTENT_REPLAY`, `NONCE_ALREADY_ADMITTED`, `PROHIBITED`, `REVOKED`, `NOT_YET_VALID`, `EXPIRED`, `MISSING_INTERSECTION`, `ACTION_NOT_ALLOWED`, `RESOURCE_NOT_ALLOWED`, `AMOUNT_REQUIRED`, `AMOUNT_EXCEEDED`, `CUMULATIVE_AMOUNT_EXCEEDED`, `TRANSACTION_COUNT_EXCEEDED`, `NO_AUTHORITY`, `BUDGET_PER_OPERATION_EXCEEDED`, `BUDGET_COUNT_EXCEEDED`, `BUDGET_AMOUNT_EXCEEDED`, `BUDGET_PERIOD_UNDEFINED`, `BUDGET_SET_TOO_LARGE`, `AMOUNT_OVERFLOW`.

**Replay.** The reference implementation applies these checks in order, each `TRANSITION_INVALID`. Let `t` be the event's timestamp and let "the admission" be the accepted `TRANSACTION_INTENT_ADMITTED` event of `intentId`.

1. The history is at version set 2.3 or later.
2. The intent has an admission.
3. The intent has no earlier lapse record, no consumption (type 14) and no terminal outcome.
4. `evidenceReference` names the admission exactly: its event id, the type literal, its position, and the history head hash at that position (§4.4) as `recordHash`.
5. The history holds no dispatch evidence for the intent: no outcome observation (type 21), no effect (type 39), no counterparty receipt (type 40) for the intent, and no `RECONCILIATION_OBSERVED` (type 42) whose `match` is `MATCHED` at the admission's position.
6. The admission's proof path can be read: the admission's `authorizationProof.controllingAuthorityIds`, and every parent authority reached from them, are authorities of this history. Call that set the proof path.
7. Each entry of `lapses` is true at `t`:
   - `REVOKED`: `authorityId` is in the proof path and that authority is revoked;
   - `EXPIRED`: `authorityId` is in the proof path and the grant's `expiresAt` is present and `≤ t`;
   - `FENCED`: the admission's control is not current at `t`. Control is current when the admitted agent exists and is not terminated; the admitting session exists, belongs to that agent, has the admitted `credentialKeyId`, has `t < expiresAt`, and has the admitted `controlEpoch`; the agent's current control epoch is the admitted one; and the admitted role tenure is the role's current tenure, is not closed, and names the admitted role and agent;
   - `OTHER`: the admission's control is current at `t`, and no authority of the proof path is revoked or has expired at `t`.
8. The list is complete. Build the visible list: for each authority of the proof path in byte order of its id, a `REVOKED` entry if it is revoked, then an `EXPIRED` entry if its `expiresAt` is present and `≤ t`; then one `FENCED` entry if the admission's control is not current at `t`.
   - If the visible list is not empty, the reference implementation accepts the event only when `lapses` equals it exactly (compared as canonical text).
   - If the visible list is empty, the reference implementation accepts the event only when `lapses` is exactly one `OTHER` entry whose `code` is the denial code that it derives for the admitted request at `t` on the state before the event. That derivation re-runs the receipt policy on the admission's proof, compares the usage already recorded for the proof path's authorities with their `maxTransactions` and `maxCumulativeAmount` limits, and re-runs the budget check on the budget facts recorded at admission: it counts the call once, not again against a budget charged at admission and once against a matching budget that was not, and it records nothing. <!-- pinned by packages/core/test/admission-dispatch-boundary.test.mjs:351-371 (a budget declared after admission refuses with BUDGET_COUNT_EXCEEDED); code: packages/core/src/budgets.ts:282-287 --> If it yields no denial, the event is refused. This describes one implementation; a definition in the terms of §8.1 and §9.4 is left to the next consolidated edition.

**Effect on state.** In the reference implementation:

- A state record `admissionLapse` is added, keyed by `intentId` (§10).
- The `status` field of the intent's `intent` record becomes `NOT_DISPATCHED_AUTHORITY_LAPSED`.
- A later `TRANSACTION_INTENT_CONSUMED` for the intent fails its preconditions (`TRANSITION_INVALID`), and so does a later `TRANSACTION_OUTCOME_RECORDED` for it, of any status.
- No authority record, usage record or budget usage record changes.

**Capacity (§5.2).** The reference implementation treats type 46 as a control event: the reserve and a declared limit never refuse it. For the lifecycle reservation of §5.2.1 it spends the intent's type-15 slot, if that slot is still unspent.

**What it does not show.** The record states that this host did not dispatch the call. It is a signed statement by the owner; replay checks it against the history only, and cannot check the host's local dispatch files. That check is the writer's (§12).

## 4. `RELAY_POLICY_SET` ◆ (code 49)

The owner names the runtime sessions that may sign relay rows (types 50–52): a connector session, and optionally an operator session.

```
data = { connectorSessionId: Identifier, operatorSessionId: Identifier | null, reason: Identifier, CA }
```

**Schema (`EVENT_DATA_INVALID`).** Closed record. `operatorSessionId` is `null` or an Identifier that differs from `connectorSessionId`.

**Replay, in order (`TRANSITION_INVALID`).**

1. The history is at version set 2.4 (`VERSION_SET`).
2. `connectorSessionId` names a runtime session of this history, and so does `operatorSessionId` when it is not `null` (`RELAY_SESSION_UNKNOWN`). Replay does not require either session to be unexpired or unfenced here; §5 checks the signing session at each row.

**Effect on state.** The single `relayPolicy` record (key `level`) becomes `{connectorSessionId, operatorSessionId, reason, eventId, position}` of this event. A later policy replaces it. Each relay row is judged against the policy in force at the row's own position; rows accepted earlier are unaffected.

**Capacity.** A control event (§5.2 step 1 only).

## 5. Relay rows: authorization common to types 50, 51 and 52

A relay chain records, for one admitted intent, the wait for an outside anchoring service to attest the admission, and what ended that wait. The chain is one `RELAY_INTENT_RECORDED` row followed by `RELAY_RESULT_RECORDED` and `RELAY_COMPENSATION_RECORDED` rows.

Every row carries the session binding `SB` (`runtimeSessionId, credentialKeyId, controlEpoch`), `expectedHistoryHead` (a full head `{hash, position, canonicalTime}`) and `relayAuthorization: {hash: ContentHash, signature}`.

**Challenge (`irontrellis-relay-authorization/1`).**

```
hash = hashCanonical({ version: "irontrellis-relay-authorization/1", domain, eventId, eventType, timestamp,
                       rowHash: hashCanonical(<data without relayAuthorization>),
                       eventHistoryHash: <head before the row>.hash, eventHistoryPosition: <head before the row>.position,
                       runtimeSessionId, credentialKeyId, controlEpoch })
```

Both hashes are SHA-256. `rowHash` covers every other field of `data`, `expectedHistoryHead` included. A writer fixes the final envelope before signing.

**Checks, in order, after the common prefix:**

1. Schema (`EVENT_DATA_INVALID`): §6, §7 or §8.
2. The history is at version set 2.4 (`TRANSITION_INVALID`, `VERSION_SET`).
3. Session authorization, the block S(`RELAY_AUTHORIZATION_INVALID`) of Appendix A.3: the session exists and its `credentialKeyId` matches; the epoch fence (`SESSION_FENCED`); the agent is active and the binding's epoch is the session's; the session is not expired at the timestamp; `relayAuthorization.hash` equals the recomputed challenge hash; the signature verifies.
4. `expectedHistoryHead` equals the head immediately before the row, in all three fields (`RELAY_HEAD`).
5. A relay policy is in force (`RELAY_POLICY_REQUIRED`).
6. `runtimeSessionId` is the session the policy names for the row (`RELAY_SIGNER`):

| Row | Signing session |
|---|---|
| `RELAY_INTENT_RECORDED`; `RELAY_RESULT_RECORDED`; compensation kind `EXPIRED` | `connectorSessionId` |
| compensation kinds `CANCELLED`, `RESCHEDULED`, `HELD`, `RELEASED` | `operatorSessionId` |

A policy whose `operatorSessionId` is `null` admits no operator row.

## 6. `RELAY_INTENT_RECORDED` ◇ (code 50)

Opens the chain of an admitted intent.

```
data = { intentId: Identifier, admissionEventId: Identifier, durableAdmissionHead: { hash: ContentHash, position: U53 },
         target: Identifier, expiresAt: U53, storageId: ContentHash,
         expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature} }
```

**Schema (`EVENT_DATA_INVALID`).** Closed record; every field required.

**Replay, after §5, in order (`TRANSITION_INVALID`).**

1. The intent has an admission; `admissionEventId` is its event id; `durableAdmissionHead.position` is the admission event's position and `durableAdmissionHead.hash` is the history head hash at that position (`RELAY_ADMISSION`).
2. The intent has no relay chain yet (`RELAY_CHAIN`).
3. `expiresAt > timestamp` (`RELAY_DEADLINE`).
4. A `storageGeneration` record exists for `storageId` and its `retired` is false (`RELAY_STORAGE`).
5. That record's `recoveryHeadPosition` is lower than the admission's position (`RELAY_STORAGE_RECOVERED`). An admission at or before the recovery head is refused.

Replay does not test dispatch evidence for this row: a chain can be opened for an intent whose history already holds dispatch evidence.

**Effect on state.** A `relay` record keyed by `intentId`:

```
{ intentId, status: "PENDING", held: false, target, expiresAt, seq: 0, lastPosition: p, lastEventId: <this event's id>,
  anchoredPosition: <the admission's position>, anchoredHash: <the head hash there>, admissionEventId, intentPosition: p, storageId }
```

## 7. `RELAY_RESULT_RECORDED` ◇ (code 51)

Records that the anchoring report arrived for the chain's admission.

```
data = { intentId: Identifier, seq: U53, kind: "ANCHORED", reportDigest: ContentHash, statementHead: { hash: ContentHash, position: U53 },
         expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature} }
```

**Schema (`EVENT_DATA_INVALID`).** Closed record; every field required; `kind` is the one literal.

**Replay, after §5, in order (`TRANSITION_INVALID`).**

1. The intent has a chain and its `status` is `PENDING` (`RELAY_CHAIN`).
2. The chain's storage is not recovered: predicate R of §9 is false (`RELAY_STORAGE_RECOVERED`).
3. `seq` is the chain's `seq` plus one (`RELAY_CHAIN`).
4. The history head hash at `anchoredPosition` is `anchoredHash` (`RELAY_ADMISSION`).
5. `timestamp < expiresAt` of the chain (`RELAY_DEADLINE`).
6. `anchoredPosition ≤ statementHead.position < p`, where `p` is this row's position, and the history head hash at `statementHead.position` is `statementHead.hash` (`RELAY_REPORT`).

The chain's `held` flag does not block this row. Replay does not read the report itself: `reportDigest` is recorded as written.

**Effect on state.** The `relay` record gets `status: "ANCHORED"`, `seq`, `lastPosition: p`, `lastEventId`, `reportDigest` and `statementPosition: statementHead.position`. `held` and `expiresAt` are unchanged.

## 8. `RELAY_COMPENSATION_RECORDED` ◇ (code 52)

Records one of five things about a chain: its deadline passed (`EXPIRED`), an operator cancelled it (`CANCELLED`), moved its deadline (`RESCHEDULED`), put it on hold (`HELD`) or released the hold (`RELEASED`).

```
data = { intentId: Identifier, seq: U53, kind: "EXPIRED" | "CANCELLED" | "RESCHEDULED" | "HELD" | "RELEASED", reason: Identifier,
         expiresAt?: U53,          // present iff kind = RESCHEDULED
         commandId?: Identifier,   // present iff kind is CANCELLED, RESCHEDULED, HELD or RELEASED
         expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature} }
```

**Schema (`EVENT_DATA_INVALID`).** Closed record. `kind` is one of the five literals. `expiresAt` is present exactly for `RESCHEDULED`. `commandId` is absent for `EXPIRED` and required for the other four kinds.

**The command row id.** The event id of an operator row (any kind but `EXPIRED`) is fixed by its command id:

```
relayCommandRowId(intentId, commandId) = "relay:" + hashCanonical(["irontrellis-relay-command/1", intentId, commandId])    (SHA-256)
```

Two operator rows with the same `intentId` and `commandId` therefore have the same event id, and the second is refused by the common prefix (`EVENT_ID_DUPLICATE`), whatever its kind and whatever lies between the two. The same `commandId` may be used on another intent. No state record is kept per command id.

**Replay, after §5, in order (`TRANSITION_INVALID`).**

1. For an operator kind, the event id equals `relayCommandRowId(intentId, commandId)` (`RELAY_COMMAND_ID`).
2. The history holds no dispatch evidence for the intent: predicate D of §9 is false (`RELAY_DISPATCHED`).
3. The intent has a chain, and its `status` is neither `EXPIRED` nor `CANCELLED` (`RELAY_CHAIN`).
4. The chain's storage is not recovered: predicate R of §9 is false (`RELAY_STORAGE_RECOVERED`).
5. `seq` is the chain's `seq` plus one (`RELAY_CHAIN`).
6. The rule of the kind, in the order given:
   - `EXPIRED`: `status` is `PENDING` (`RELAY_CHAIN`); `timestamp ≥ expiresAt` of the chain (`RELAY_DEADLINE`).
   - `RESCHEDULED`: `status` is `PENDING` (`RELAY_CHAIN`); the new `expiresAt` is `> timestamp` and differs from the chain's (`RELAY_DEADLINE`); `seq ≤ 250` (`RELAY_CHAIN_FULL`).
   - `HELD`: the chain is not held (`RELAY_HOLD`); `seq ≤ 250` (`RELAY_CHAIN_FULL`).
   - `RELEASED`: the chain is held (`RELAY_HOLD`); `seq ≤ 250` (`RELAY_CHAIN_FULL`).
   - `CANCELLED`: no further rule. It is accepted on a `PENDING` or an `ANCHORED` chain, held or not.

A `RESCHEDULED` row that fails both the deadline rule and the bound is `RELAY_DEADLINE`.

**Effect on state.** Every accepted row sets `seq`, `lastPosition: p` and `lastEventId` on the `relay` record, and:

| kind | effect |
|---|---|
| `EXPIRED` | `status: "EXPIRED"`, `held: false`, `reason` (the row's); the chain is closed |
| `CANCELLED` | `status: "CANCELLED"`, `held: false`, `reason`; the chain is closed |
| `RESCHEDULED` | `expiresAt` replaced; `status` stays `PENDING` |
| `HELD` | `held: true` |
| `RELEASED` | `held: false` |

The `reason` of a `RESCHEDULED`, `HELD` or `RELEASED` row is not copied into the record.

## 9. The chain: predicates D and R, and the transition table

A chain's state is `(status, held)`, with `status` one of `PENDING`, `ANCHORED`, `EXPIRED`, `CANCELLED`.

**D, dispatch evidence.** `D(intent)` is true when the history holds for the intent a consumption (type 14), any outcome (type 15), an outcome observation (type 21), an effect (type 39), a counterparty receipt (type 40), or a `RECONCILIATION_OBSERVED` whose `match` is `MATCHED` at the admission's position, or when the intent has no accepted admission. <!-- pinned by packages/core/test/admission-lapse-source.test.mjs:47; code: packages/core/src/state.ts:1743 -->

**Observed behavior: the two lapse closures differ here.** An owner lapse closure (type 46) writes no outcome state, so D stays false and compensation rows for an open chain of the same intent are still accepted after it. A session-signed closure (type 15 with status `NOT_DISPATCHED_AUTHORITY_LAPSED`) writes an outcome state, so D becomes true and rule 2 of §8 refuses every later compensation row for that intent (`RELAY_DISPATCHED`). This is what the reference implementation does.

**R, storage recovered.** `R(chain)` is true when there is no `storageGeneration` record for `chain.storageId`, or that record's `retired` is true, or its `recoveryHeadPosition ≥ chain.anchoredPosition`. The boundary is inclusive: an admission at the recovery head counts as recovered. Once R is true for an open chain, every later row for it is refused (`RELAY_STORAGE_RECOVERED`), and the `relay` record keeps the `status` and `held` it had. A recovery of another storage id does not affect the chain. A chain that was closed before the recovery answers `RELAY_CHAIN`, by the order of §8.

**Transitions**, for a chain with D false and R false and the right `seq`. "full" means `seq > 250`.

| Current state | ANCHORED (51) | EXPIRED | CANCELLED | RESCHEDULED | HELD | RELEASED |
|---|---|---|---|---|---|---|
| no chain | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` |
| PENDING, not held | accept if `timestamp < expiresAt`, else `RELAY_DEADLINE`; then §7 rule 6 | accept if `timestamp ≥ expiresAt`, else `RELAY_DEADLINE` | accept | `RELAY_DEADLINE` unless the new deadline is later than the timestamp and differs; then `RELAY_CHAIN_FULL` if full; else accept | accept unless full | `RELAY_HOLD` |
| PENDING, held | as above | as above | accept | as above | `RELAY_HOLD` | accept unless full |
| ANCHORED, not held | `RELAY_CHAIN` | `RELAY_CHAIN` | accept | `RELAY_CHAIN` | accept unless full | `RELAY_HOLD` |
| ANCHORED, held | `RELAY_CHAIN` | `RELAY_CHAIN` | accept | `RELAY_CHAIN` | `RELAY_HOLD` | accept unless full |
| EXPIRED or CANCELLED | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` | `RELAY_CHAIN` |

Consequences of the rules:

- `EXPIRED` and `CANCELLED` close a chain for good; no row reopens it. The intent keeps its admission.
- `ANCHORED` does not close the chain: it stays open to `CANCELLED`, `HELD` and `RELEASED` until D is true.
- The deadline keeps running while a chain is held.
- Only `RESCHEDULED`, `HELD` and `RELEASED` are bounded: their `seq` is at most 250. `ANCHORED`, `EXPIRED` and `CANCELLED` are never refused as full. The longest chain the rules admit is therefore 253 rows: the intent row (`seq` 0), 250 non-closing rows, one `ANCHORED` and one `CANCELLED` (last `seq` 252).
- No connector row changes `expiresAt`, and none but the closing `EXPIRED` changes `held`. <!-- pinned by packages/core/test/relay-format-contract.test.mjs:258 (EXPIRED accepted on a held PENDING chain); code: packages/core/src/state.ts:1561, 1586-1587 -->

## 10. State records, projection, flags and capacity

**State records (additions to the §7.2 table).**

| kind | key | record fields |
|---|---|---|
| `admissionLapse` | intentId | `{intentId, evidenceReference, lapses, observation, eventId, position}`; `evidenceReference`, `lapses` and `observation` as written. One per intent closed by type 46 or by a type-15 event with status `NOT_DISPATCHED_AUTHORITY_LAPSED` |
| `relayPolicy` | `"level"` | `{connectorSessionId, operatorSessionId: Identifier\|null, reason, eventId, position}`; present once a type-49 event is accepted; carries the latest one |
| `relay` | intentId | `{intentId, status, held: boolean, target, expiresAt: U53, seq: U53, lastPosition: U53, lastEventId, anchoredPosition: U53, anchoredHash: ContentHash, admissionEventId, intentPosition: U53, storageId: ContentHash, reportDigest?: ContentHash, statementPosition?: U53, reason?: Identifier}` |

In the `relay` record, `reportDigest` and `statementPosition` are present from the first accepted `ANCHORED` row on, and `reason` from the closing `EXPIRED` or `CANCELLED` row on. Before that the reference implementation writes the record without those keys: they are absent, not `null`. This differs from the sentence of §7.2 that absent optional values are written as `null`, and it matters to a verifier because the leaf hash of §7.1 covers the record exactly as written.

A history with none of these events has no `relayPolicy` or `relay` record, and an `admissionLapse` record only from a type-15 lapse closure; a history without relay events keeps the state roots it had before the relay types existed. <!-- pinned by packages/core/test/relay-format-contract.test.mjs:160 (AT-002, relay-free roots) and packages/core/test/admission-lapse-source.test.mjs:89 (the session-signed twin); code: packages/core/src/state.ts:877, packages/core/src/state-records.ts:513-514 -->

Besides its own `event` record, each type touches: 46, the `intent` and `admissionLapse` records of its intent; 49, `relayPolicy`; 50–52, the `relay` record of its intent. A `STORAGE_GENERATION_ADVANCED` event changes no `relay` record.

**Projection (additions to §12.2).** `(actor, subject, amount)`: 46 `(—, intentId, —)`; 49 `(—, connectorSessionId, —)`; 50, 51, 52 `(runtimeSessionId, intentId, —)`.

**Flags (§12.1).** 46 and 49 set bit 0. 50, 51 and 52 set bit 1. None sets bit 2.

**Capacity (§5.2).** 46 and 49 are control events. 50, 51 and 52 are non-control events: the reserve refuses them (`CAPACITY_RESERVED`), they are not in the always-admitted set, and each is growth for a declared `maxEvents` (`CAPACITY_CONTROL_ONLY`).

## 11. Codes and literals

**Replay code (addition to §18 and Appendix A.1).** `RELAY_AUTHORIZATION_INVALID`: a well-formed `relayAuthorization` of a type 50–52 event that fails §6.2 (other than the fence), its hash or its signature.

**Reason tags** (all with code `TRANSITION_INVALID`): `VERSION_SET`, `RELAY_SESSION_UNKNOWN`, `RELAY_HEAD`, `RELAY_POLICY_REQUIRED`, `RELAY_SIGNER`, `RELAY_ADMISSION`, `RELAY_CHAIN`, `RELAY_DEADLINE`, `RELAY_STORAGE`, `RELAY_STORAGE_RECOVERED`, `RELAY_REPORT`, `RELAY_COMMAND_ID`, `RELAY_DISPATCHED`, `RELAY_HOLD`, `RELAY_CHAIN_FULL`. The refusals of §3 carry plain reason text and no tag.

**Appendix A rows.**

| # | type | after the common prefix, in order |
|---|---|---|
| 46 | `ADMISSION_LAPSE_RECORDED` ◆ | step 0; control authorization (quorum per §6.5.3) → `CONTROL_AUTHORIZATION_INVALID`; T2; the eight rules of §3 → `TRANSITION_INVALID`; capacity step 1 |
| 49 | `RELAY_POLICY_SET` ◆ | step 0; control authorization → `CONTROL_AUTHORIZATION_INVALID`; T2; version set 2.4; both sessions known → `TRANSITION_INVALID`; capacity step 1 |
| 50 | `RELAY_INTENT_RECORDED` ◇ | T1 and T3 precede this list; version set 2.4 → `TRANSITION_INVALID`; S(`RELAY_AUTHORIZATION_INVALID`); head, policy, signer; §6 rules 1–5 → `TRANSITION_INVALID`; capacity steps 1–4 (growth) |
| 51 | `RELAY_RESULT_RECORDED` ◇ | as 50 through the signer; §7 rules 1–6 → `TRANSITION_INVALID`; capacity steps 1–4 (growth) |
| 52 | `RELAY_COMPENSATION_RECORDED` ◇ | as 50 through the signer; §8 rules 1–6 → `TRANSITION_INVALID`; capacity steps 1–4 (growth) |

**Appendix B rows.**

| # | type | `data` |
|---|---|---|
| 46 | `ADMISSION_LAPSE_RECORDED` | `{intentId, evidenceReference: {eventId, type: "TRANSACTION_INTENT_ADMITTED", position: U53, recordHash: ContentHash}, lapses: [Lapse]{1..}, observation: "NOT_DISPATCHED_BY_THIS_HOST", CA}` (§3) |
| 49 | `RELAY_POLICY_SET` | `{connectorSessionId, operatorSessionId: Identifier\|null, reason, CA}` (§4) |
| 50 | `RELAY_INTENT_RECORDED` | `{intentId, admissionEventId, durableAdmissionHead: {hash, position}, target, expiresAt: U53, storageId: ContentHash, expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature}}` (§6) |
| 51 | `RELAY_RESULT_RECORDED` | `{intentId, seq: U53, kind: "ANCHORED", reportDigest: ContentHash, statementHead: {hash, position}, expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature}}` (§7) |
| 52 | `RELAY_COMPENSATION_RECORDED` | `{intentId, seq: U53, kind, reason, expiresAt?: U53, commandId?, expectedHistoryHead: Head, SB, relayAuthorization: {hash, signature}}` (§8; `expiresAt` iff RESCHEDULED; `commandId` iff not EXPIRED) |

Rows 46 and 49 carry `CA` and may carry `ACA`.

**Appendix C rows.**

| object | version / domain string | signer or use | definition |
|---|---|---|---|
| Relay row authorization | `irontrellis-relay-authorization/1` | the runtime session the relay policy names | §5 |
| Relay command row id | `irontrellis-relay-command/1` | the event id of an operator row | §8 |

## 12. Writer contract (not replay rules)

This is the short form. The host configuration, the operator commands and their results are in `packages/mcp-gateway/docs/RELAY-INTEGRATION.md`.

- **Type 46.** The owner interface writes it only through the fenced-admission reconciliation path. Under the history writer lock it derives the event's data from the history (the visible list of §3 rule 8, or the single `OTHER` entry), hands the host a synchronous guard that has to confirm no dispatch attempt exists, and checks both again at the append. A guard that returns a value or a promise is `INVALID_INPUT`. An intent that is not eligible is `TRANSITION_REJECTED {reason: OWNER_RECONCILE_INELIGIBLE}`. The general control-event methods refuse the type (`INVALID_INPUT {reason: USE_ADMISSION_RECONCILE}`).
- **Type 49.** `setRelayPolicy({connectorSession, operatorSession?, reason})` on the owner handle. Below version set 2.4 it is `FORMAT_READ_ONLY {reason: RELAY_VERSION_REQUIRED}`; an operator session equal to the connector session is `INVALID_INPUT`; an unknown session is `RUNTIME_NOT_CURRENT`.
- **Types 50–52.** The writers set `expectedHistoryHead` to the head appended to and `seq` to the chain's `seq` plus one, generate the event id of a connector row, and derive the event id of an operator row from its command id (§8). Before signing they check the policy, the signer, the chain's state, its storage and the deadline rules on the state they read, and refuse with `TRANSITION_REJECTED` and a reason (`INVALID_INPUT` for a malformed call, and below version set 2.4); a `RESCHEDULED` row that fails both the deadline rule and the bound is refused for the deadline. An operator command whose row id is already in the history with the same `kind`, `reason` and `expiresAt` is answered with that recorded row and nothing is signed; with any other content it is `TRANSITION_REJECTED {reason: RELAY_COMMAND_ID_REUSED}`.
- **Witness gate.** The write classification used when a remote witness refuses the head puts types 49 and 51 in the class that creates authority or can begin a new outside effect, and types 46, 50 and 52 in the class that records what already happened.

## 13. Tests that hold this text

- Type 46: `packages/core/test/admission-lapse-source.test.mjs` (schema :64; version set, reference, evidence and duplicate closure :74; the session-signed twin :89, :107; evaluation at the closure time :141; the visible list :161) and `packages/core/test/admission-dispatch-boundary.test.mjs` (the owner path :226–:263, :551).
- Types 49–52: `packages/core/test/relay-format-contract.test.mjs` (version set :117; twelve replayed histories :127; unchanged roots without relay events :160; policy :181; signer matrix :194; intent :225; ANCHORED :238; the 42 transition cells :252; the 250 bound :280; dispatch evidence :304; order of checks :326), `packages/core/test/relay-command-id.test.mjs`, `packages/core/test/relay-storage-binding.test.mjs` and `packages/core/test/relay-deadline-precedence.test.mjs`.

**Conformance vectors.** No conformance vector exists yet for any of the five types. The suite `conformance/v2-version-set-2-4` covers the version sets, `STORAGE_GENERATION_ADVANCED` and `RECORD_RETENTION_POLICY_SET` only. Until vectors are published, the tests listed above are the only executable check of this text. Vectors for the relay types and for the lapse type will be published with the next consolidated spec edition.

**Unchanged.** This addendum amends nothing in r5.2: every rule for types 0–42, the envelope, the record chain, the state root construction (§7.1), the projection row layout (§12.1) and the capacity steps (§5.2) stand as written.
