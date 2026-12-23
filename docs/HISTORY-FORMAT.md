# History format

An IronTrellis (formerly Continuity) history is a file of events: who granted what to whom, which actions were admitted or refused, and which duties survive when an agent is replaced. A reader takes none of it on trust. Signatures bind particular requests and effects to particular heads, and hashes detect changed content, so a verifier checks both on every line and replays every event under its format's rules. Anyone holding the file and the owner's keys reaches the same answers.

Say an auditor receives a history and the owner's published keys, and asks whether an agent was allowed to make a payment on Tuesday. Her verifier reads line 0 to learn the format, checks every line, and replays every event. The recorded admission must re-derive exactly, or the history is refused at that position. What the file alone can't tell her is whether it's the newest copy: someone may have removed a complete suffix. For that she compares its head with the pin, the anchors and the remote witnesses (§9, §10).

**Scope.** IronTrellis Core 1.0.0-rc.3 writes format 2 (new histories in version set 2.4). Non-format-2 histories and fenced migration sources are read-only: writers refuse them with `FORMAT_READ_ONLY`. This page explains the current format, then the older encoding and signature rules needed to inspect historical files.

The `docs/reference/` pages keep the exact legacy and format-1 byte tables. The format-2 bytes as released (session-challenge profile `g3`) are pinned by the `conformance/v2-g3` and `conformance/v2-regenerated` vectors, with `conformance/v2-owner-policy` and `conformance/v2-human-attestation` for owner policies and PHL, Proof of Human Lineage. `conformance/v2` keeps the frozen record of the r2.3 rules, which verifies only under the `frozen-r2.3` profile. This page does not restate the format-2 bytes field by field.

**Not covered.** Signatures do not establish external truth, and hashes alone do not detect removal of a valid suffix. This page explains the format; it is not an audit of the engine or a conformance run. The [owner-policy reference](reference/owner-policy.md) gives the current policy rules, and [legacy-semantics](legacy-semantics/README.md) describes the historical transition rules. [CONFORMANCE](CONFORMANCE.md) and the [conformance README](../conformance/README.md) describe the test suites.

## 1. Current format and compatibility

### Releasing format 2

Format 2 was released with 1.0.0-rc.2. Histories written by 1.0.0-rc.2 keep their verdicts: later versions must read them exactly as 1.0.0-rc.2 does, or refuse them. Rule fixes after 1.0.0-rc.2 come as a new format.

Format 2 as released means session-challenge profile `g3`. The `frozen-r2.3` profile only verifies the frozen conformance vectors ([CONFORMANCE](CONFORMANCE.md#format-2-as-released-means-profile-g3)).

### What format 2 is

Format 2 uses `irontrellis-event/2` and `irontrellis-portable-file-store/2`. Its history head is the chain tip. Amounts are decimal strings under the format-2 scalar rules; older bigint-marker encodings must not be copied into format-2 data. The first store-line version and genesis event-schema version select the interpretation. Version literals inside signed structures are exact protocol identifiers, not labels to rename casually.

Format 2 assigns projection codes to event types. Code 41 is unassigned. The table below gives the codes for signed refusal counts, upgrades, override dispositions, admission lapses, storage records and relay records. Format 1 has the first 29. Legacy has the first 25, and a legacy history may also carry the three duty-policy types, 29–31, which the engine reads as the frozen Continuity reference does.

In format 2 a `PublicKey32` is `0x` and 64 lowercase hex digits. An uppercase digit is `EVENT_DATA_INVALID` at that event, and `admitRuntime` refuses such a session key before signing (`INVALID_INPUT`, reason `PUBLIC_KEY_CASE`). Legacy and format-1 histories, and a migrated prefix, keep their older any-case rule.

Format 2 adds the features below, and a projection and export view. They are distinct from the older event-count budget and whole-history hash.

| Addition | What to know |
|---|---|
| State records and their Merkle root | The state root commits the prescribed record set; the root at a position includes that position's own event record. A checkpoint carries the root just before it, and adds only its own event record. |
| Checkpoints and snapshot resume | Resume recomputes the root; a saved root field is not trusted. A snapshot whose records do not reproduce its root is not used: the store replays the full history, `verify()` reports a `SNAPSHOT_STALE` note, and the snapshot is rebuilt. No error is thrown, and no answer comes from the stale snapshot. |
| `usage` counters and nonce records | The format-2 `usage` counters are distinct from the older capped authority-usage accounting. Nonce records arise at declaration, rather than at admission. |
| Native budgets | Budgets are evaluated after the authority result, with their documented group, role, period and charging rules. An authority path alone is not the complete format-2 admission decision. |
| Signed intent declarations, refusal and effect records, counterparty receipts | Each carries its own bindings. Recording them does not prove the outside effect happened, or that all provider events were captured. Not every refusal is recorded: in this release the coding-agent hook's protective rules and, on macOS and Linux, its check of the installation refuse a call before the history is opened, so those refusals leave no record, and refusals past the rate limit are only counted (`REFUSALS_RATE_LIMITED`). |
| Attestation v2 | Includes the domain. Pins, anchors, witness statements and snapshot and export checks must use the corresponding versioned rules, never an older challenge with a renamed literal. |

### Version sets, signed refusal counts and override dispositions

A format-2 genesis declares its version set in `versions`. Set 2.1 is 2.0 with the renamed query-envelope literal (`queryEnvelopeVersion = "irontrellis-query-envelope/2"`). Set 2.2 adds `refusalAccountingVersion = "irontrellis-refusal-accounting/1"` to 2.1. Set 2.3 adds `overrideDispositionVersion = "irontrellis-override-disposition/1"`. Set 2.4 adds `storageGenerationVersion = "irontrellis-storage-generation-event/1"` and `recordRetentionVersion = "irontrellis-record-retention/1"`. New histories use 2.4. A genesis must match one of the five sets exactly. This release reads all five. Releases through 1.0.0-rc.2.3 cannot read histories that require 2.2 or later. Code 46 comes with set 2.3 and codes 49 to 52 with set 2.4; neither adds a genesis key. [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) (informative) gives their full rules.

| Event | What it records, and the rules replay applies |
|---|---|
| `REFUSALS_RATE_LIMITED` (code 43) | A signed count of refusals the rate limit did not record one by one. Session-signed, by the agent's own session (`signedBy: SESSION`) or by a connector session (`CONNECTOR`, with `connectorId`), and never itself rate-limited. `data`: `actorId`, `signedBy`, 1 to 16 `batches` of `{batchId, count ≥ 1, firstAttemptAt, lastAttemptAt, merged, saturated}`, `evaluationTime`, `expectedHistoryHead`, the session binding fields and `countAuthorization`, a signature over the challenge with domain `"irontrellis-rate-count-authorization/1"`. A batch id is `ratelimit:` + 32 lowercase hex and is counted once in the history. Replay requires version set 2.2 (by the genesis or an earlier upgrade), a current session of that signer at the event time, `evaluationTime` equal to the timestamp with the head immediately before, and per batch `firstAttemptAt ≤ lastAttemptAt ≤ timestamp + 300 s` (the clock-skew allowance). Each batch adds a `rateCountBatch` state record, a kind appended after the existing ones, so the state roots of 2.0 and 2.1 histories are unchanged. |
| `HISTORY_VERSION_UPGRADED` (code 44) | The owner signs a one-way change from the current set to 2.2, 2.3 or 2.4. The target must be later than the current set. A direct upgrade may skip intermediate sets. The writer requires the signatures specified by the policy in force and refuses upgrades while a succession is in progress. The `historyVersion` state record keeps the latest upgrade and, when present, the immediately preceding upgrade. From the next position the history accepts the events of its new set. |
| `OVERRIDE_DISPOSITION_RECORDED` (code 45, set 2.3) | An operator's disposition of an override, accept or force path, owner-signed like any ◆ control event; the signature authenticates the signer and the statement, not the person at the keyboard. `data`: `intentId` (32 lowercase hex), `path`, `noticeId` and `noticeSha256` (the [notice](reference/override-notices.md) the operator was shown), `reason` (a comment string: 1–200 code points, one line, any script, no Unicode Bidi_Control character), `operator` (`{osUser, uid, host, verification: "UNVERIFIED"}`: what the machine reported, kept as long as the history), `recordedFrom` (`SAME_APPEND` in the same append as the events it covers, or `LOG_IMPORT` from the disposition log), `coveredEventIds` (0–64), `outcome`, `intentAt`, and for `LOG_IMPORT` the imported lines' positions, hashes and signature status (`VERIFIED`, `UNSIGNED` or `UNKNOWN_KEY`), the history it was imported into (`originHistoryId`) and how that was established (`historyBinding`: `MATCHES` or `OWNER_CONFIRMED_UNBOUND`). Replay requires set 2.3 or later, an `intentId` recorded once, covered events at lower positions of a type the path writes, no event covered twice by the same path, `intentAt ≤ timestamp + 300 s`, and for `LOG_IMPORT` an `originHistoryId` equal to this history's id. It cannot check that a SAME_APPEND disposition shared one append with its events: that is the writer's guarantee. Each adds an `overrideDisposition` state record (key `intentId`), appended last, so older roots are unchanged. The outcomes, the path table and the disposition log: [override dispositions](reference/history-override-dispositions.md). |
| `ADMISSION_LAPSE_RECORDED` (code 46, set 2.3) | The owner records that an admitted call was closed without being dispatched from this host, because the authority or control that admitted it no longer holds. Owner-signed like any ◆ control event. `data`: `intentId`; `evidenceReference` (`{eventId, type: "TRANSACTION_INTENT_ADMITTED", position, recordHash}`, the admission); `lapses`, a non-empty ordered list of `{cause: "REVOKED" or "EXPIRED", authorityId}` in authority-id order, then at most one `{cause: "FENCED"}`, then at most one `{cause: "OTHER", code}` with a denial code; and `observation: "NOT_DISPATCHED_BY_THIS_HOST"`. Replay requires set 2.3 or later; an admitted intent with no earlier lapse record, consumption or terminal outcome; a reference equal to the admission; no dispatch evidence for the intent in the history (an outcome observation, an effect, a counterparty receipt, or a matched reconciliation observation of the admission); every listed cause true at the event's time; and a list equal to what the history shows (or, when it shows no revoked or expired authority and no fence, a single `OTHER` naming the denial the admission now meets). It adds an `admissionLapse` state record (key `intentId`) and sets the intent's status to `NOT_DISPATCHED_AUTHORITY_LAPSED`; a later consumption or outcome for the intent is refused. The session-signed form is a `TRANSACTION_OUTCOME_RECORDED` with that status, under the same rules. The record is the owner's statement; replay cannot check the host's local dispatch files. Full rules: [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) §3. |
| `STORAGE_GENERATION_ADVANCED` (code 47, set 2.4) | The owner records a storage recovery generation for the named slot and storage identity. |
| `RECORD_RETENTION_POLICY_SET` (code 48, set 2.4) | Replay recognizes a signed retention policy record. The 1.0.0-rc.3 owner interface keeps this writing path disabled. |
| `RELAY_POLICY_SET` (code 49, set 2.4) | The owner names the runtime sessions that may sign relay rows. Owner-signed ◆ control event. `data`: `connectorSessionId`, `operatorSessionId` (or `null`; it must differ from the connector's) and `reason`. Replay requires set 2.4 and that each named session is a runtime session of the history. The single `relayPolicy` state record (key `level`) holds the latest policy; each relay row is judged against the policy in force at its own position. Full rules: [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) §4. |
| `RELAY_INTENT_RECORDED` (code 50, set 2.4) | Opens the relay chain of an admitted call: the signed record that the call waits for an anchoring report. Session-signed by the policy's connector session over the challenge with domain `"irontrellis-relay-authorization/1"`, which binds the row, its event id and time, and the head immediately before it. `data`: `intentId`, `admissionEventId`, `durableAdmissionHead` (`{hash, position}` of the admission), `target`, `expiresAt`, `storageId`, `expectedHistoryHead`, the session binding fields and `relayAuthorization`. Replay requires set 2.4, a valid session signature, the head immediately before, a policy in force and its connector as signer; then the exact admission, no chain yet for the intent, `expiresAt` after the timestamp, a `storageId` the history has bound and not retired, and a storage recovery head before the admission. It adds a `relay` state record (key `intentId`) with status `PENDING`. Full rules: [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) §5, §6. |
| `RELAY_RESULT_RECORDED` (code 51, set 2.4) | Records that the anchoring report arrived for the chain's admission. Signed by the connector session, as code 50. `data`: `intentId`, `seq`, `kind: "ANCHORED"`, `reportDigest`, `statementHead` (`{hash, position}`), `expectedHistoryHead`, the binding fields and `relayAuthorization`. Replay requires a `PENDING` chain whose storage was not recovered after the admission, the next `seq`, the admission still at its position, a timestamp before the deadline, and a `statementHead` that is a head of this history at or after the admission and before the row. The chain's status becomes `ANCHORED`. Replay does not read the report. Full rules: [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) §5, §7. |
| `RELAY_COMPENSATION_RECORDED` (code 52, set 2.4) | Records that a chain's deadline passed (`EXPIRED`, signed by the connector session) or an operator's command (`CANCELLED`, `RESCHEDULED`, `HELD`, `RELEASED`, signed by the policy's operator session). `data`: `intentId`, `seq`, `kind`, `reason`, `expiresAt` (for `RESCHEDULED` only), `commandId` (for the four operator kinds only), `expectedHistoryHead`, the binding fields and `relayAuthorization`. An operator row's event id must be `"relay:"` + the SHA-256 canonical hash of `["irontrellis-relay-command/1", intentId, commandId]`, so a repeated command is refused as a duplicate event id. Replay refuses every kind once the history holds dispatch evidence for the intent, once the chain is closed, or once the chain's storage was recovered after its admission; it requires the next `seq`; `EXPIRED` needs a `PENDING` chain at or after its deadline; `RESCHEDULED` needs a `PENDING` chain and a new, later deadline; `HELD` and `RELEASED` must change the hold; `RESCHEDULED`, `HELD` and `RELEASED` are refused past `seq` 250. `EXPIRED` and `CANCELLED` close the chain for good; `CANCELLED` is allowed after `ANCHORED`. Full rules: [SPEC r5.2 Addendum 03](spec/SPEC-r5.2-ADDENDUM-03.md) §5, §8, §9. |


From set 2.3 onward, `OWNER_KEYS_ROTATED.reason` and `WITNESSES_UNBOUND.acceptedLoss.reason` follow the comment rule (1–200 code points, one line) instead of the 256-byte Identifier rule, because one `--reason` is also the disposition comment; in 2.0–2.2 they keep the old rule.

Until a count is signed, it waits beside the history in `<history>.refusals.ratelimited` (lines tagged `"irontrellis-rate-count-pending/1"`), and a batch being signed is moved to a claim file `<basename>.refusals.ratelimited.claimed.<host>.<pid>.<8 hex>` ([OPERATOR §5.1](OPERATOR.md#51-format-2-cost-and-caches)).

Owner approval policies and the PHL attestation policy ship in 1.0.0-rc.2: thresholds, per-type thresholds, `PR_eff`, credential separation, committed-key recovery (replayed by 1.0.0-rc.2 and later; written by `irontrellis owner recover` from 1.0.0-rc.3), `ATTESTED`, lapse, restoration and T1/T2. See [§15](#15-format-2-owner-approval-policies). Reconciliation observations have their own current schema in [§14](#14-format-2-reconciliation-observations).

Migration targets format 2, with a plan, a fence and resumable phases; see [§11](#11-migration-and-read-only-sources) and [MIGRATION](MIGRATION.md). Upgrading a reader does not convert a historical file in place or authorize an old-format writer.

### IDs generated for Hooks

| Operation | Rule |
|---|---|
| Create a name | Core reserves `grant-sha256:` and `tenure-sha256:` for [compact grants and appointments](reference/api-owner.md#ids-generated-for-hooks). This covers owners, controllers, agents, roles, authorities and tenures, including a successor’s tenure. |
| Reference an existing name | Use the recorded ID, including for revocation. A new agent can reuse a controller recorded for the same principal. |
| Read, replay or verify | Names already recorded in the history remain valid. |
| Migrate | `migrateHistory` preserves the names in the verified source history. |
| Import or append | Direct imports and new events after migration follow the current naming rules. |

### Read-only compatibility catalog

Use these historical formats for reading and verification only. Their original write commands and byte examples are obsolete.

| Property | Legacy | Format 1 |
|---|---|---|
| Event schema | `continuity-event/0.2` | `irontrellis-event/1` |
| Store line | `continuity-portable-file-store/0.2` | `irontrellis-portable-file-store/1` |
| Stored event | tagged tuples | plain JSON with bigint markers |
| History hash | Keccak-256 | SHA-256 |
| Control events | unsigned | owner-signed |
| Runtime suites | EIP-191 | Ed25519 or EIP-191, per session |
| Historical file cap | 64 MiB | 1 GiB |
| Whole-history capture bound | 4,096 events / 16 MiB canonical text | no equivalent whole-history canonical bound |

The [encoding](reference/history-encoding.md) and [event](reference/history-events.md) references keep this older catalog, its domain shapes and exact literals. Don't treat their field tables, scalar grammars, event count or writer behavior as a complete format-2 specification.

## 2. Canonical encoding

The historical profiles summarized here hash UTF-8 canonical text, not a caller's JSON formatting. Format 2 has its own scalar and capture rules, including Amount strings and the rejection of reserved `$continuity.` data keys; read its exact grammar from the current specification, don't infer it from these marker rules.

| Value | Historical rule |
|---|---|
| Record keys | Sorted by unsigned UTF-8 byte order |
| Arrays | Keep their order |
| Strings | Must be well-formed Unicode |
| Numbers | Safe integers only; negative zero, fractions, infinities and unsupported host values are refused |
| Bigints | The single-key `$continuity.bigint` marker, not interchangeable with JSON numbers or arbitrary decimal strings |

Capture has separate limits for strings, record keys, array members, depth and total text, and the event envelope adds its own data limit. A value that parses as JSON is therefore not necessarily an admissible protocol value. When translating a history, don't normalize missing fields into `null`, reorder lists, or coerce scalar types.

The [encoding reference](reference/history-encoding.md#2-canonical-encoding) keeps the exact escaping and bigint grammar, limits and hash examples. Keccak-256 here is the Ethereum variant, not SHA-3; SHA-256 is the format-1 history algorithm. Implementers must resolve any ambiguity against the normative specification and vectors, not by choosing a host serializer by name.

## 3. Historical store lines

For the legacy and format-1 read path, a store is UTF-8 JSON Lines. Each line has exactly `version`, `previousHash`, `event` and `recordHash`, and the record hash covers the **decoded** event. A line must be exactly the line its writer wrote: a name used twice, or any other spelling of the same record, is refused. A file may be all LF or all CRLF, but not mixed. A defect in the chain, the stored encoding or a record hash, or a rejected replay, invalidates the history as a whole. The exact rules and a complete two-event file are in the [encoding reference](reference/history-encoding.md#3-store-lines).

Removing a complete suffix can leave a valid hash chain. That is why reading the pin and consulting external evidence are separate from replay.

## 4. Historical history hash and head

For legacy and format 1, the **history hash** covers a canonical wrapper and every decoded event through a position, and the head is `{hash, position, canonicalTime}`. Format 2 uses its record-chain tip instead. The wrappers, the empty-history values and the incremental method are in the [hash reference](reference/history-encoding.md#4-history-hash-and-head). Compare heads field by field.

The head **before** an event and the head **including** it are not substitutes. Control authorization signs the previous head; runtime authorization and admission use the head their own recorded challenge and proof require.

A hash establishes correspondence to bytes under the chosen algorithm. It does not establish that the named history is the newest copy, or that an external outcome occurred.

## 5. Historical event envelope and rejection order

An event has exactly `id`, `type`, `timestamp` and `data`. IDs are unique across the history, position zero is the only genesis, and timestamps are non-negative safe integers that never regress; their units belong to the application, and the local API uses milliseconds.

For the legacy and format-1 path, replay checks the envelope, genesis, type, schema, duplicates, time and format-1 control authorization, in a fixed order, before the transition's preconditions. A rejected event leaves state unchanged and reports its position. The order matters when an input has several defects; it and every rejection code are in the [envelope and event reference](reference/history-events.md). Its 29-type count is the format-1 catalog (legacy has the first 25, plus types 29–31); format 2 has 42.

## 6. Reading genesis, grants and evidence

Genesis declares the domain, lineage, adapter policy, version literals, policy version, root recognition, global policy source, time source and finality. Format 1 also declares owner keys, and may declare capacity, next-key commitments and migration provenance. These declarations become part of the history's identity; they are not configuration a reader can replace later.

A permission names its grantor, grantee, root and optional parent. A root permission names itself as root and has no parent. A delegation inherits its parent's root and must attenuate its constraints. ROOT and GLOBAL prohibitions have distinct shapes and scopes. Constraints describe actions, resources, time, quantitative ceilings, delegation depth and required intersections. Proofs carry normalized grants; history events keep their written lists.

Evidence references identify events, authority grants, runtime credentials, receipt commitments or external evidence, with the kind-specific fields needed to locate and interpret the claim. Obligation records also carry their causal receipt, durable role and creation tenure, assignee, terms commitment and transition policies.

The [event reference](reference/history-events.md) contains the closed schemas and full genesis versions. The cited legacy specifications define transition preconditions such as tenure currency, succession locks and usage changes; a field table alone does not implement replay.

## 7. Control authorization and owner epochs

Current format-2 counting and authorization follow [§15](#15-format-2-owner-approval-policies) and the owner-policy reference. This section explains the older signature and epoch model needed to read historical data. Never reconstruct the current `/2` challenge by editing an old literal.

In format 1, marked control events carry `{keyId, signature}` in `controlAuthorization`. The named owner key must be in force at that event's position. Its challenge binds the domain, event ID, type, timestamp, previous head and an effect hash. The effect excludes the signatures over that same challenge, not arbitrary application fields. Runtime-signed admissions, receipts and administrative events are not owner control events.

This binds approval to both the proposed effect and its place in the history: moving the event, changing its effect, or signing with a key not in force fails authorization. The exact exclusion list, canonical challenge and worked hash are in the [signature reference](reference/history-signatures.md#7-control-authorization-format-1). Format-2 co-signatures follow the owner-policy reference, not this single-signature shape.

### 7.1 Rotation boundaries

Owner epochs are immutable once opened, and genesis supplies epoch zero. For a rotation at position `r`:

| Position | Keys |
|---|---|
| up to `r` | The old set. It authorizes the rotation at `r`, and still attests the head ending at `r`. |
| `r + 1` onward | The new set, which opens the new epoch. |

An older valid attestation stays valid after the key retires, because the position it attests has not changed.

A key ID cannot be rebound to another credential, a retired ID cannot return, and a credential already declared cannot be introduced under another ID. Carrying current keys forward is different from reintroducing retired ones. Remote rotation verification uses the prior epochs and the supplied heads; the format-2 policy reference states which checks need full replay state.

### 7.2 Committed next keys

A next-key commitment belongs to the event that opens an epoch, and it cannot be replaced in place. Its digest binds the scheme and the normalized credential, not the future key ID. Rotating out of a committed epoch must reveal committed keys, verify the required proofs of possession over the rotation challenge, and continue the commitment chain. Keep the next key beyond the current signer's reach.

Under the documented format-1 rules, an uncommitted epoch can acquire a commitment through a rotation that keeps its keys and adds the commitment. A committed epoch cannot use that operation to erase or replace its commitment. Format-2 policy rotations and recovery add rules of their own: use the [owner-policy reference](reference/owner-policy.md), not a single-key recovery shortcut.

The [epoch and pre-rotation reference](reference/history-signatures.md#71-owner-key-epochs-and-owner_keys_rotated) keeps the ordered tests, errors and local API behavior. [CUSTODY](CUSTODY.md) explains where current, next and retired keys belong.

## 8. Historical runtime signatures and receipts

The byte reference for this section is legacy and format 1; current format-2 declarations, challenges, receipts and admission bindings need their current versioned definitions. A signature covers the history algorithm's hash of the signed structure. The scheme of the particular owner key or admitted session selects the verifier; byte length alone is not the authorization decision.

A consequential runtime challenge binds the request, evaluation time, policy, history head, session and control epoch, role tenure, intent and nonce. Replay re-derives the challenge and the authorization proof from the pre-event state and requires the recorded values to match. Administrative events and receipts have bindings of their own.

See [signature suites, complete challenges, proof fields and receipt commitments](reference/history-signatures.md#8-signatures). An external signer produces the same protocol signature as a local key; its custody mechanism is not encoded in the history.

## 9. Pinned heads

After a successful append, the store atomically rewrites `<history>.head`. The pin holds the history head, the last record hash and the pinning time, with an owner attestation when available. An asynchronous signer may add the attestation after the first pin write. The store reads the pin before the history, so an append in progress can leave the file ahead of the pin without falsely indicating a rollback.

| Pin result | Meaning |
|---|---|
| `MATCHES` | file and pin agree |
| `AHEAD` | file extends the pinned prefix |
| `ROLLBACK` | file is shorter or differs at the pinned position |
| `MALFORMED` | the pin cannot be interpreted as a valid pin |
| `MISSING` | a required pin is absent |
| `UNPINNED` | no pin is required for this documented format/state |

The [pin reference](reference/history-storage.md#9-pinned-head-file) gives the exact required-pin cases, retries, open and verify codes, and attestation checks. An attestation must be by a key in force at its position, and must cover a prefix. A valid earlier attestation can be carried forward when later writers cannot sign; verification reports that distinction.

Events written with a runtime session's key instead of the owner key, such as the refusals the coding-agent hook and the gateway record, leave the pin attested at an earlier head. They stay unattested, and unwitnessed (§10.1), until the next owner write; sooner, `irontrellis repin` attests the head and `irontrellis witness sync` submits it to the witnesses.

`acceptRollback` deliberately repins and records acceptance provenance; it is not a silent repair. `allowUnpinned` permits specified read cases while writes stay refused. Inspection defers findings to verification and does not write. A missing pin during an open writer's lifetime is not silently recreated by its next append.

An attacker who restores both an old history and its genuine old attested pin defeats evidence kept only beside that file. Exposing the newer head needs a witness or an anchor kept beyond that attacker's reach.

## 10. Anchors and witness bindings

An anchor gives an owner-signed head attestation to a target and records the receipt as `ANCHOR_RECORDED`. Replay checks that the anchored head precedes the event and matches the history prefix. An anchor is informational: it grants no authority, and cannot bind, remove or change a remote witness.

The local anchor log is an append-only sequence of attestations. Verification checks signatures, prefix membership, missing recorded logs and unreadable logs. A newer or non-prefix head is rollback evidence; an invalid signature is a different finding. Accepting a local rollback does not erase a log's contrary evidence. Rekor receipts are checked by `anchor verify` against pinned log keys ([the Rekor anchoring reference](reference/anchoring-rekor.md)).

Chain anchoring is a separate path that does not write `ANCHOR_RECORDED`: the anchor outbox sends anchor statements to a chain, and the gateway's pre-dispatch barrier checks anchor reports before an admitted call is dispatched. This release doesn't verify chain anchors itself (its `verify` checks the `ANCHOR_RECORDED` receipts: Rekor offline, and local anchor-log entries): the outbox's anchor check produces no report, and the barrier takes the mode a supplied report declares on its producer's word. The separate tools used for the demonstration anchoring records report `TRUSTED_NODE` only, never consensus-verified ([known issues 54 and 71](records/KNOWN-ISSUES-r4.md)). The [anchoring profiles](spec/SPEC-IRONTRELLIS-ANCHORING-PROFILES-r2.md) define the modes.

### 10.1 Binding remote witnesses

`WITNESSES_BOUND` and `WITNESSES_UNBOUND` record owner-signed witness identities and a policy minimum. Bound URLs, verifier keys and insecure-HTTP choices come from the binding, not from a writable side file. The latest binding event supplies the bound policy; clients combine it with other policy sources only as documented, never weakening that minimum.

A verified registration receipt records that a witness accepted this genesis. A later denial of that registration is different from an unreachable service. A binding created without a receipt cannot make the same assertion. An accepted-loss unbinding records the owner's decision and the heads being abandoned; it does not restore lost events.

The [binding reference](reference/history-storage.md#101-remote-witness-bindings-witnesses_bound-and-witnesses_unbound) keeps the field sets, policy constraints and replay errors. [WITNESS](WITNESS.md) explains freshness, quorum intersections, outages and rotation delivery. Its protocol reference also records the format-2 policy extensions; don't use older format-1-only descriptions as a complete format-2 support matrix.

## 11. Migration and read-only sources

Migration turns a legacy or format-1 history into format 2, using a plan, a fence marker and resumable phases. The source bytes stay unchanged. Each phase is read from the files themselves:

```mermaid
flowchart LR
    P["PLANNED<br/>the plan exists"] --> W["WRITTEN<br/>the format-2 target is complete"]
    W --> N["PINNED<br/>the owner attests the target's head"]
    N --> F["FENCED<br/>a .migrated marker beside the source names the target"]
```

Once fenced, the source is read-only, with `FORMAT_READ_ONLY` and reason `MIGRATED`. Re-running completes the recorded migration rather than starting an unrelated successor, and `--status` reports the actual phase.

Some format-1 sources are refused at plan time with `MIGRATION_UNSUPPORTED`. Each stays readable and verifiable.

| Source | `detail.reason` |
|---|---|
| A format-1 history that was itself migrated from legacy | `SOURCE_ALREADY_MIGRATED` |
| A format-1 history that rotated its owner keys | `SOURCE_KEY_ROTATED` |
| A format-1 history that bound or unbound witnesses | `SOURCE_WITNESS_BOUND` |

Amount conversion follows the specified field-path list and its inverse. It is not a global rewrite of every decimal-looking string or nested signed value. Use [MIGRATION](MIGRATION.md) for the current operational path; a changed package version alone is not a migration.

The older **legacy-to-format-1** migration and its legacy shadow are kept in the [historical migration reference](reference/history-migration-examples.md#11-migration-and-the-legacy-shadow), only to interpret existing histories. `migrateHistory` and `irontrellis migrate` write format 2 only.

## 12. Historical worked history

The [worked example](reference/history-migration-examples.md#12-worked-example), with the [two stored lines](reference/history-encoding.md#32-format-1-stored-encoding-plain-json), follows a genesis and a principal creation through canonical bytes, effect hash, control challenge, signature, record hashes and history heads. Its fixed test seed is example material, not a deployment key. The values and Python output are kept from an earlier edition of this page; this page does not claim to have rerun the example.

It is a read-only format-1 example, not a current initialization recipe. Use it to tell apart three things often confused during implementation: the stored line bytes, a line's record hash, and the history-prefix hash used in a challenge.

## 13. Side files and limits

Side files share the history path as a prefix. They don't all have the same trust role: some hold secrets, some are signed evidence, and some are attacker-writable caches that must be validated before use. They include:

| Role | Side files, named after `<history>` |
|---|---|
| Secrets | current and staged owner keys (`.owner-key.json`, `.owner-key.pending.json`), committed next keys (`.owner-next-key.json`), retired keys (`.owner-key.<keyId>.retired.json`), the hook's session keys (`.sessions/`) |
| Signed evidence | the pin (`.head`), the anchor log (`.anchors`), the prepared rotation (`.rotation.pending.json`), key-event bundles (`.key-event-<position>.bundle.json`) |
| Writable cache, validated before use | the witness state (`.witness.json`), the pin cache (`.reader-pins`: disposable) |
| Locks and records | the writer lock (`.writer-lock`), the witness state's lock (`.witness.json.lock`), the hook's handovers (`.handovers/`) |
| Local, unsigned counts | rate-limited refusal counts waiting to be signed (`.refusals.ratelimited` and its `.claimed.<host>.<pid>.<8 hex>` files): never delete them by hand |

The [side-file reference](reference/history-storage.md#13-side-files-and-limits) keeps the exported names, schemas, file modes, atomic-write procedures and crash-settlement rules, plus the catalog's capture, evidence and file bounds. It does not supply a complete current snapshot or state-record specification. Interpret pending files against the actual history; deleting them as general cleanup can interrupt recovery. A writer also checks that it still owns its lock before appending.

### 13.1 Key references

A current, next or retired key file may hold a signer reference instead of private material. The loader distinguishes owner and next-key versions. References are closed records, protected like key files, and signer results are verified against the pinned public key before use. The command signer's `purpose` and `historyId` are advisory, not authenticated policy inputs. The exact reference and command-request fields are in the [reference](reference/history-storage.md#131-key-references-and-the-command-signer-request); operational choices are in [CUSTODY](CUSTODY.md).

## 14. Format-2 reconciliation observations

`RECONCILIATION_OBSERVED` records an admitted session's signed claim about a provider event. The history stores the event's digest, not its full contents. The claim names the supplied call fields, explicitly identifies unsupplied fields, and says whether it matches an earlier admission or refusal for the same actor. It binds the pre-event head and the session context; it has no owner control signature.

Replay distinguishes schema, session fencing, signature and context, transition, duplicate and capacity failures, in a defined order. Repeating the same stream, event and digest is a duplicate; a new digest for the same stream and event records the earliest conflicting observation. State records track both observations and a per-reconciler stream cursor.

The [format-2 extension reference](reference/history-reconciliation.md#14-format-2-reconciliation_observed-type-42) keeps the exact type code, fields, challenge, ordering, record counts and projection flags. A matched claim does not prove that the provider sent every event, or that an external effect happened. Conflicting digests show a changed account, not which account is true.

## 15. Format-2 owner approval policies

An `ownerPolicy` decides how many owner signatures a control event needs, and which keys count.

| Rule | What it means |
|---|---|
| Thresholds | M-of-N control signatures, with per-type thresholds, and rules for events that actually reduce power (`PR_eff`). |
| Co-signatures | Every co-signature covers the same challenge, so the signers approve the same effect at the same position. |
| Rotation | Authorized under the outgoing policy. The new policy belongs to the next epoch; omitting it opens the documented default policy. |
| Agent keys | Cannot authorize alone, or count toward a rotation. |
| Credential separation | Owner, committed-next, attester, session and counterparty credentials are kept apart. |
| Committed-next recovery | Has explicit policy conditions. Replay accepts a recovery rotation; `irontrellis owner recover` writes one (with remote witnesses and no current owner key, only under the witness conditions in [OPERATOR §4.3](OPERATOR.md#43-recovering-lost-or-stolen-owner-keys)). |
| PHL, `humanFloor: "ATTESTED"` | Current attester statements decide whether a key is HUMAN; expiry produces LAPSED. Lapsed credentials keep specified power-reducing, checkpoint and restoration uses, not general power expansion. |
| T1 and T2 | Restrict time movement in the contexts the policy rules define. |

Readers without full replay state have a narrower task. Witness, resume and export checks apply the available epoch, counting and time rules; `stateChecked: false` identifies omitted full-state checks. A qualified witness signer and a single-key snapshot seed are subject to their own conditions, not merely a valid cryptographic signature.

**A limit today.** The coding-agent hook signs the events of each new session with the single owner key file beside the history and can't collect co-signatures, so it can't yet be used with a multi-signature owner policy or an owner key kept offline ([CUSTODY](CUSTODY.md) §9). The CLI and the programming interface can collect co-signatures ([OPERATOR](OPERATOR.md#signing-with-several-owners)).

Use the [owner-policy reference](reference/owner-policy.md) for the exact predicates, ordering and codes. These checks do not establish real-world human identity, or custody beyond the recorded attestation assumptions.

*Last reviewed: 24 October 2026. This page is revisited at each release.*
