# Witness protocol and independent verification reference

This page is the exact reference for the witness protocol (`irontrellis-witness/1`) and for checking a witness's receipts yourself: head statements, the rules a witness applies before it accepts one, its log and checkpoints, receipts, the HTTP API, what the client checks, latest notes and key-event bundles. It is for someone who implements a client or a witness, or who audits one. Why the protocol works is explained in [The remote witness](../WITNESS.md#9-implement-the-protocol-from-the-reference); the format-2 owner-policy rules are in the [owner-policy reference](owner-policy.md). This page states exact fields, codes, limits and the order of checks; it is not a new audit of the engine or a deployment test.

The four witness reference pages share one section numbering: §4 is the [service reference](witness-service.md), §5 the [client policy](witness-policy.md), §6 and §7 the [findings and rotation reference](witness-operations.md), and §9 and §10 the [protocol reference](witness-protocol.md). §3 and §8 are sections of [The remote witness](../WITNESS.md).

## 9. Protocol reference (`irontrellis-witness/1`)

All hashes are SHA-256. Canonical JSON is the IronTrellis canonical encoding (`canonicalEncode`, [HISTORY-FORMAT §2](../HISTORY-FORMAT.md#2-canonical-encoding)). History hashes are `0x` + 64 lowercase hex; Merkle hashes and proofs are standard base64 with padding, decoded strictly.

### 9.1 History id and head statements

`historyId` is the history hash at position 0 (`historyIdOfGenesis`: for a format-2 history its record hash at position 0, for a format-1 history `eventHistoryHashes[0]`): it commits to the genesis, hence to the domain, the lineage id and the first owner key set. Legacy (`continuity-event/0.2`) histories cannot be witnessed (`UNSUPPORTED_FORMAT`); migrate them first.

```
statement = {
  version:  "irontrellis-head-statement/1",
  historyId,                                   // 0x…
  domain:   { protocol: "irontrellis", version: "1" | "2", deploymentId },   // the registered domain: "1" in format 1, "2" in format 2
  head:     { hash, position, canonicalTime },
  previous: { hash, position } | null          // the witness latest this statement extends
}
signedStatement = { statement, keyId, scheme, signature }
```

The owner key signs `hashCanonical(statement, "sha256")` exactly as it signs a head attestation, with the owner key's scheme (Ed25519 over the 32 raw hash bytes, or `eip191-personal-sign-keccak256`; `signature` is `0x` + hex). Validity: exact field sets; `previous` is null or `previous.position <= head.position`, with equal hashes at equal positions; a head (or previous) at position 0 has `hash === historyId`; `keyId`/`scheme` name an owner key in force at `head.position` ([HISTORY-FORMAT §7.1](../HISTORY-FORMAT.md#71-rotation-boundaries)).

### 9.2 Acceptance rules

**Register** (`{ genesis }`): the genesis must validate as a format-2 or format-1 genesis (a legacy one is `UNSUPPORTED_FORMAT`); `historyId` is computed from it; registering an existing history is idempotent (200 with the original receipt).

**Head** (a signed statement), in this order:

1. The history is registered; the statement is well formed, names this history and the registered domain, and verifies with a key in force at its head position (an identical resubmission of a held statement is not re-checked, since its key may have been retired since). Under a format-2 owner approval policy the signer must also be qualified at the head's `canonicalTime` under the policy in force at that position: not `AGENT`, and `HUMAN` under `humanFloor: "ATTESTED"` ([owner-policy §7](owner-policy.md#7-readers-that-do-not-replay)). Otherwise 400 `WITNESS_SIGNER_UNQUALIFIED`, and nothing is recorded. A witness that does not know that epoch's policy answers 409 `WITNESS_POLICY_UNKNOWN`.
2. The head, or `previous`, is a head a supersede overrode (§7.4) → 409 `SUPERSEDED` with the latest head: nothing extends a superseded head (the same head stated again on the new chain is held again).
3. No head held yet: accept only `previous: null`, else 409 `STALE_PREVIOUS` with `latest: null`.
4. `previous` equals the latest head: the same head again → 200 `ALREADY_WITNESSED`; a head further on → 201 `APPENDED`; otherwise 400 `INVALID_STATEMENT`.
5. Otherwise, the witness holds a different hash at `head.position` → it appends an `EQUIVOCATION` entry (the held statement and this one) and answers 409 `EQUIVOCATION` with its receipt and the latest head. The history stays open. The evidence is **capped**: at most one `EQUIVOCATION` entry per (history, position) and at most 64 per history. A further conflicting statement at a position that has one is answered 409 `EQUIVOCATION` with that position's recorded entry (a resubmission of a statement already recorded as evidence gets its own recorded entry back); past 64 for the history, with the most recent recorded entry. Once 32 are recorded, a conflict signed by an owner key that a recorded rotation retired is answered that way too, so a retired key can't use up the room. Nothing is appended beyond the cap (`irontrellis_witness_equivocations_capped_total` counts those answers), so even a stolen owner key cannot grow the log without bound this way; the replay of `log.jsonl` refuses a log beyond the cap.
6. Otherwise, the witness holds this very head (not the latest) → 200 `ALREADY_WITNESSED` with the actual latest.
7. Otherwise → 409 `STALE_PREVIOUS` with the latest head.

**Key event** (`POST …/key-events`, `{ event, previousHead, eventHead, statement?, chain? }`). `event` is an `OWNER_KEYS_ROTATED` event, verbatim (the only owner key event: epoch 0's next-key commitment is in the registered genesis, a later one rides on a rotation); `eventHead` is the head that ends with it, `previousHead` the one before it; `statement` is the signed statement for `eventHead` (its key in force there, `previous` the witness's latest); `chain` is the supersede statement (§7.4). In this order:

1. The history is registered; the body has exactly those fields, with `previousHead` and `eventHead` as `{ hash, position }` (400 `INVALID_REQUEST`); the event has an id and is an `OWNER_KEYS_ROTATED` (400 `KEY_EVENT_INVALID`).
2. The same event id with the same event and heads again → 200 with the recorded receipt, once a `statement` or `chain` sent with it verifies as in rule 5 (a bad one is refused the same way); another event with that id, or other heads → 400 `KEY_EVENT_INVALID`.
3. `eventHead.position === previousHead.position + 1`, and not before the current epoch's first position (400 `KEY_EVENT_INVALID`).
4. The event passes `verifyRotationEvent` against the epochs this witness knows (schema, the owner signature by a key in force at `previousHead`, the key-set rules; a rotation out of an epoch with a commitment must reveal a committed key with its proof of possession and satisfy `nextKeyAuthorizations`; a commitment-only rotation out of a committed epoch reveals no committed key and is refused). 400 `KEY_EVENT_INVALID` with the reason. A rotation that satisfies the commitment of the epoch it leaves is **pre-rotated**.
5. The witness holds a HEAD at exactly `eventHead` (and, with `chain`, that head is its latest) → 201: it appends the `ROTATED` entry bound to it. A `statement` or `chain` given with the event must still verify: a byte-identical copy of the held statement is accepted as it is (rule 1), and any other must state `eventHead` and verify with a key and a signer in force there (another valid signature over the same head is accepted). A bad one is 400 `INVALID_STATEMENT` / `SIGNATURE_INVALID`, or the signer refusal of rule 1. Nothing new is stored: the held statement stays. One exception: when the witness's latest head comes after `eventHead` and is signed by a key the rotation retires, a rotation without `chain` is 409 `STALE_PREVIOUS` with the latest head, and nothing is recorded: the owner's `chain` (rule 7) has to replace that head, and a recorded rotation could no longer do it. This applies where a `chain` can work: the rotation is pre-rotated and the witness holds a head before `eventHead`. Otherwise the rotation is recorded, which at least ends the use of the retired key.
6. It does not: if `statement` (or `chain`) states `eventHead`, verifies with a key in force there, and extends the witness's latest head (`previous` equals the latest, or is null when it holds none) → 201: it appends `HEAD eventHead` and then the key-event entry, in one write. A statement that does not extend the latest → 409 `STALE_PREVIOUS` with the latest head; neither given → 409 `KEY_EVENT_HEAD_UNKNOWN`. With only a `chain`, a witness that holds no head answers 409 `KEY_EVENT_HEAD_UNKNOWN`. A bad statement is 400 `INVALID_STATEMENT` / `SIGNATURE_INVALID`.
7. **Supersede** (a `chain` that does not extend the latest, §7.4). The checks, in this order: the chain states `eventHead` and verifies there, and `chain.previous` (L) is non-null and not after `previousHead` (400 `INVALID_STATEMENT` otherwise); then the rotation is pre-rotated; L is a head the witness holds; no supersede yet out of the current epoch; at least one head held after L (each 409 `SUPERSEDE_REFUSED`, with `latest`). There is no limit on the number of heads superseded. Then it appends, in one write, `SUPERSEDED` (the range: `supersededFromIndex` = L's leaf, `supersededToIndex` = its own leaf, `supersededLatest` = the latest head it held, `supersededCount` = the heads it held after L), `HEAD eventHead` (the chain; the latest was reset to L, so it extends it), and `ROTATED`; answers 201 with a `superseded` receipt too. The superseded heads leave the heads the witness holds (`GET …/heads/:position` answers 404 for them) and are answered 409 `SUPERSEDED` from then on. One exception: a superseded head that had the hash of `eventHead` and another `canonicalTime`. The witness holds `eventHead` itself again, so that statement, sent again, conflicts with it: 409 `EQUIVOCATION`, with one evidence entry at that position (the head statement's rule 5). The latest head doesn't change.

**The time of the rotation's head (format 2).** It is the event's `timestamp`. A `statement` or `chain` that names another `canonicalTime` is 400 `INVALID_STATEMENT`. If the witness holds the rotation's hash at `eventHead.position` with another `canonicalTime`, earlier or later, the event is 400 `KEY_EVENT_INVALID` and nothing is recorded. One exception: a `chain` whose `previous` is a head the witness held before that one supersedes it by rule 7, like any other head a retired key signed. That needs a pre-rotated rotation, and it never applies to a head signed by a key in the rotation's new set. The replay of `log.jsonl` and `check-log` judge a `SUPERSEDED` entry the same way.

The new epoch starts at `eventHead.position + 1` with the rotation's keys, its `nextKeyDigests` and, in format 2, its `ownerPolicy` as written. Epoch 0 is the genesis's owner keys, next-key commitment and owner approval policy, learned from the REGISTERED entry. In format 2, rule 4 applies the policy of the epoch the rotation leaves: its quorum and counting, recovery signers, and the time rule T2 ([owner-policy §7](owner-policy.md#7-readers-that-do-not-replay)). T2 needs the time of the head before the rotation. If the witness does not hold that head and T2 would decide, the answer is 409 `KEY_EVENT_HEAD_UNKNOWN`; send that head's statement first. Rotation replies list each epoch with its `policy` when it has one.

**A statement by a recovery signer.** A key event's `statement` or `chain` may be signed by a key the rotation reveals: in its new owner keys, not in force before it, committed by the keys it replaces, with its proof of possession. This is how an owner recovers after losing every current owner key. The witness accepts it only when:

1. the history is format 2 (`RECOVERY_SIGNER_FORMAT` otherwise);
2. the rotation is structurally valid (`KEY_EVENT_INVALID`);
3. the rotation is a valid recovery against the witness's epochs;
4. `eventHead` and the statement name the computed head (§9.3) (400 `KEY_EVENT_INVALID` / `INVALID_STATEMENT` otherwise), with `previous = previousHead` (400 `RECOVERY_SUPERSEDE_GAP` otherwise);
5. the signature verifies with the revealed key;
6. that key is `HUMAN` at that time under the policy in force before the rotation (`WITNESS_SIGNER_UNQUALIFIED`).

Then:

* when the witness already holds the computed head: it appends a `ROTATED` entry (version 1), except in the case of rule 5 above (a later head by a retired key), where the cases below apply;
* when `previousHead` is the witness's latest head: it appends one version-2 HEAD entry;
* when the witness holds `previousHead` and heads after it: a `chain` supersedes them (SUPERSEDED, then the version-2 HEAD; once per rotation), while a `statement` alone is `STALE_PREVIOUS`;
* when the witness does not hold `previousHead`: `RECOVERY_SUPERSEDE_GAP`.

A retry of the recorded recovery is 200 with its receipt. A plain HEAD (version 1) signed by a revealed key is refused as before.

**A supersede pending.** A `SUPERSEDED` entry is written in one append with its completion: the chain's version-1 `HEAD` and then the `ROTATED` entry, or, for a recovery signer, one version-2 `HEAD`. If that append is torn after the `SUPERSEDED` line, the history has a supersede pending until its completion is recorded. Meanwhile:

* a head statement for the history (including one that would be recorded as an `EQUIVOCATION`) is answered 409 `SUPERSEDE_PENDING` with `latest`, before any signature check, and nothing is appended. The answer says to retry: the supersede completes when the owner's client re-sends the rotation. Reads and other histories are unaffected;
* a key event completes it only with the same event (canonical bytes), `previousHead` and `eventHead` as the stored rotation. Any other well-formed key event for the history is answered 409 `SUPERSEDE_PENDING`;
* before appending, the witness re-validates the stored `SUPERSEDED`: its rotation against the epochs before it (pre-rotated, and in format 2 the computed head), and its chain (structure, head, `previous`, signature, signer standing; a recovery chain under the recovery-signer rules). A stored entry that fails is answered 500 `INTERNAL`: the witness stops accepting writes, as after a storage failure, and leaves the log to `check-log`;
* a `statement` or `chain` sent with the completion must be the stored chain's statement, signed by the same key (`keyId` and `scheme`). Another key is 409 `SUPERSEDE_SIGNER_CHANGED`, another statement 409 `SUPERSEDE_PENDING`, and a signature that does not verify 400 `SIGNATURE_INVALID`;
* a completion may also carry no `statement` and no `chain`. This is deliberate: anyone who has the event bytes may complete it, and that adds nothing, because the completion is the only legal successor of that `SUPERSEDED` and its stored chain was checked when it was accepted and again now;
* the witness appends exactly the missing entries, built from the stored chain, never from the request's signature: the chain's `HEAD` then `ROTATED` (the `ROTATED` alone when the `HEAD` is already there), or the version-2 `HEAD` of a recovery.

The core client uses the attachment-less completion when it cannot sign the statement for the rotation head (no key in force there, `KEY_UNAVAILABLE`): it delivers the rotation without a statement. A witness with nothing pending refuses that as before, and the client then reports `KEY_UNAVAILABLE`.

**Admin import** (`POST /v1/admin/key-events` with the admin token, or `irontrellis-witness import-key-events --data <dir> <bundle…>` under the server lock): the body is first checked as a key-event bundle (§9.9; 400 `INVALID_REQUEST`, naming the field), whose `historyId` names the history; then exactly the key-event rules above apply, with its `statement` and `chain`. The token gates the channel only.

### 9.3 Log entries and the Merkle tree

Each leaf is one entry; `leafHash = SHA-256(0x00 || utf8(canonicalEncode(entry)))`, and the tree is RFC 6962 / RFC 9162 §2.1 (`nodeHash = SHA-256(0x01 || left || right)`, split at the largest power of two below `n`, the empty tree's root is `SHA-256("")`). Inclusion and consistency proofs and their verification follow RFC 9162 §2.1.3–2.1.4. An inclusion proof does not bind the tree size by itself: the size always comes from a signed checkpoint.

```
{ version: "irontrellis-witness-entry/1", kind: "REGISTERED",   historyId, genesis, receivedAt }
{ version: "irontrellis-witness-entry/1", kind: "HEAD",         historyId, signedStatement, receivedAt }
{ version: "irontrellis-witness-entry/1", kind: "ROTATED",      historyId, rotation, previousHead, rotationHead, receivedAt }
{ version: "irontrellis-witness-entry/1", kind: "EQUIVOCATION", historyId, first, second, receivedAt }
{ version: "irontrellis-witness-entry/1", kind: "SUPERSEDED",   historyId, rotation, previousHead, rotationHead, chain,
  supersededFromIndex, supersededToIndex, supersededLatest: { position, hash, index }, supersededCount, receivedAt }
{ version: "irontrellis-witness-entry/2", kind: "HEAD",         historyId, signedStatement, recovery: { rotation, previousHead }, receivedAt }
```

**A recovery HEAD (`irontrellis-witness-entry/2`).** Only this entry has version 2; every other entry, and every log without such a recovery, stays version 1, byte for byte. It records a recovery accepted from a recovery signer (§9.2). Its statement names exactly the head the rotation produces after `previousHead`: position `previousHead.position + 1`, hash `recordHash(previousHead.hash, rotation, position)` ([core specification](../spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md) §4.3), canonical time the rotation's timestamp, with `previous = previousHead`. The head is computed, never taken from the request. The one leaf holds the head and records the rotation: no ROTATED leaf follows. A validator that knows only version 1 refuses it.

`receivedAt` is the witness clock in ms. `genesis` and `rotation` are the events verbatim; `first` is the signed statement the witness held, `second` the conflicting one. A `ROTATED` entry requires `rotationHead.position === previousHead.position + 1`. A `SUPERSEDED` entry carries the rotation that supersedes and its heads (as `ROTATED`), the chain statement (it states `rotationHead`, its `previous` is non-null and before it), and the superseded **range** (so the entry never grows with the number of heads): `supersededFromIndex` (the leaf index of the HEAD entry of L, `chain.previous`), `supersededToIndex` (the log size when the supersede was decided, which is the SUPERSEDED entry's own leaf index), `supersededLatest` (`{ position, hash, index }`, the witness's latest head then, strictly inside the range and after L) and `supersededCount` (the number of heads the witness held after L, at least 1 and at most the leaves inside the range). Every HEAD entry of the history with a leaf index strictly inside the range is superseded; replay (at start and in `check-log`) derives that set from the range and checks the three named values against its own state. It is followed by the chain's `HEAD` entry and the `ROTATED` entry, or, for a recovery signer's chain, by one version-2 `HEAD` entry and no `ROTATED`, unless the log ends first. While a supersede is pending (§9.2), the history's next entries must be exactly that completion: the stored chain byte for byte, then (version 1) a `ROTATED` of the same rotation and heads. Any other entry of that history is refused, naming the line ("supersede at leaf N not completed: …"); other histories interleave freely. A log that ends with a supersede pending is valid, and is reported as an incomplete rotation ([service reference §4.6](witness-service.md#46-the-data-directory-backups-and-key-custody), [§4.7](witness-service.md#47-monitoring)). `conformance/transparency/vectors.json` has vectors for every entry kind (TypeScript and Python validate them alike). `log.jsonl` stores `{"index":N,"entry":…}` per line, nothing else.

### 9.4 Checkpoints and keys (C2SP signed notes)

A checkpoint is a C2SP tlog-checkpoint in a signed note, byte-compatible with `golang.org/x/mod/sumdb/note` (Ed25519 only):

```
<origin>\n<tree size, decimal>\n<base64 root>\n
\n
— <key name> <base64(keyHash[4] || ed25519 signature[64])>\n
```

The signature line starts with U+2014 EM DASH and a space; the signature is over the body bytes. `keyHash = SHA-256(name || "\n" || 0x01 || publicKey[32])[0:4]`. A **verifier key** is `<name>+<8 hex keyHash>+<base64(0x01 || publicKey)>`; a signer key `PRIVATE+KEY+<name>+<8 hex>+<base64(0x01 || seed)>`. Opening a note ignores signatures by unknown keys and rejects a note on which a known key's signature is bad. When the same key signs more than once, the first signature line is checked and later ones are ignored (as Go's `note.Open`; a conformance vector).

### 9.5 Receipts

```
receipt = {
  version: "irontrellis-witness-receipt/1",
  witness: { origin, verifierKey },
  entry,                // the leaf entry
  index,                // its leaf index
  checkpoint,           // signed note of a tree whose size is greater than index
  inclusionProof        // base64 audit path, leaf to root
}
```

Verification (`verifyWitnessReceipt(receipt, trustedVerifierKeys)`): open the note with the **trusted** keys (never the key the receipt names), parse the checkpoint, check its origin against `witness.origin`, validate the entry, check `index < size`, recompute the leaf hash and verify the inclusion proof against the checkpoint root. Failure reasons, in this order: `RECEIPT_MALFORMED`, `NOTE_UNVERIFIED`, `CHECKPOINT_MALFORMED`, `ORIGIN_MISMATCH`, `ENTRY_MALFORMED`, `INDEX_OUT_OF_RANGE`, `INCLUSION_INVALID`.

### 9.6 HTTP API

JSON request bodies must be `application/json` (UTF-8), at most 64 KiB (1 MiB for registration). Every JSON reply that references log entries carries one top-level `checkpoint` (signed note text) whose size covers every index referenced, and every receipt in that reply uses the same note with the inclusion proof for its size. Every reply has `cache-control: no-store`.

**Nonces.** The history routes (`POST /v1/histories`, `GET /v1/histories/:id`, `POST …/heads`, `POST …/key-events`) and `POST /v1/admin/key-events` take an optional query parameter `nonce`: canonical unpadded base64url (RFC 4648 §5) of 16..64 bytes, given at most once (400 `INVALID_REQUEST` otherwise, checked after the registration token and before the history lookup). With it, every reply that carries log state for a known history (success, 409 `STALE_PREVIOUS` and `EQUIVOCATION` included) also carries `latestNote`: the witness's signed latest note over that nonce (§9.8). The core client always sends a fresh 32-byte nonce.

| route | request | success | errors |
|---|---|---|---|
| `GET /v1/witness` | | 200 `{ version: "irontrellis-witness/1", origin, verifierKey, software, recoverySigner? }` | |
| `GET /v1/checkpoint` | | 200 the latest signed note, `text/plain; charset=utf-8` | |
| `POST /v1/histories[?nonce=]` | `{ genesis }`; `Authorization: Bearer <token>` unless `registration: "open"` | 201 new / 200 existing: `{ historyId, receipt, checkpoint, latestNote? }` (the `REGISTERED` entry) | 401 `UNAUTHORIZED` (with `WWW-Authenticate`), 400 `INVALID_REQUEST` / `INVALID_GENESIS` / `UNSUPPORTED_FORMAT`, 503 `HISTORY_LIMIT_REACHED` |
| `GET /v1/histories/:id[?nonce=]` | | 200 `{ historyId, domain, equivocations, supersedes, epochs: [{ fromPosition, keys, nextKeyDigests? }], latest: null \| { head, receipt }, lastEquivocation?, lastSupersede?, supersedePending?, checkpoint, latestNote? }` (`lastSupersede`: the receipt of the newest `SUPERSEDED` entry, exactly when `supersedes > 0`; `supersedePending`: `{ index, stage }`, only while a supersede is pending, §9.2) | 404 `NOT_REGISTERED` |
| `POST /v1/histories/:id/heads[?nonce=]` | signed statement | 201 `{ status: "APPENDED", receipt, latest, checkpoint, latestNote? }`; 200 `{ status: "ALREADY_WITNESSED", … }` (`latest` is the actual latest) | 404 `NOT_REGISTERED`; 400 `INVALID_STATEMENT`, `SIGNATURE_INVALID` (hint `ROTATION_REQUIRED` when the key id is unknown to every epoch the witness knows); 409 `STALE_PREVIOUS` with `latest` (or `null`) and `checkpoint`; 409 `EQUIVOCATION` with `receipt` (that position's `EQUIVOCATION` entry), `latest` and `checkpoint`; 409 `SUPERSEDED` with `latest` and `checkpoint`; 409 `SUPERSEDE_PENDING` with `latest` |
| `POST /v1/histories/:id/key-events[?nonce=]` | `{ event, previousHead, eventHead, statement?, chain? }` (§9.2) | 201 new / 200 same again: `{ receipt, superseded?, epochs, latest, checkpoint, latestNote? }` (`receipt`: the `ROTATED` entry; `superseded`: the `SUPERSEDED` entry of a supersede) | 404 `NOT_REGISTERED`; 400 `INVALID_REQUEST`, `KEY_EVENT_INVALID`, `INVALID_STATEMENT`, `SIGNATURE_INVALID`; 409 `KEY_EVENT_HEAD_UNKNOWN`, `STALE_PREVIOUS` (with `latest`), `SUPERSEDE_REFUSED` (with `latest`), `SUPERSEDE_PENDING` (with `latest`), `SUPERSEDE_SIGNER_CHANGED` (with `latest`); 500 `INTERNAL` when the witness's stored supersede does not validate (§9.2) |
| `POST /v1/admin/key-events[?nonce=]` | a key-event bundle (§9.9); `Authorization: Bearer <admin token>` | as `…/key-events` | 401 `UNAUTHORIZED`; 400 `INVALID_REQUEST` (not a bundle); otherwise as `…/key-events` |
| `GET /v1/histories/:id/heads/:position` | | 200 `{ head, receipt, checkpoint }` | 404 `NOT_REGISTERED`, 404 `NOT_FOUND` (no head held there) |
| `GET /v1/proofs/inclusion?index=&size=` | `size` defaults to the latest checkpoint's | 200 `{ index, size, proof: [b64] }` | 400 `INVALID_REQUEST` (`size` past the log, `index >= size`) |
| `GET /v1/proofs/consistency?from=&to=` | `to` defaults to the latest checkpoint's | 200 `{ from, to, proof: [b64] }` | 400 `INVALID_REQUEST` (`to` past the log, `from > to`) |
| `GET /v1/entries?start=&end=` | `end` exclusive, defaults to `start + 1000` | 200 `{ start, entries: [entry] }`, clamped to 1,000 entries, to 3 MiB (3,145,728 bytes) of log lines and to the log size, but with at least one entry while there is one. A page can therefore be shorter than asked for before the log ends: the next page starts at `start` plus the number of entries given, and a page without entries is the end. For pagination omit `end` or set it above `start`. An empty range always returns an empty page. It carries no `checkpoint`: verify entries through receipts and proofs, never from this list | 400 `INVALID_REQUEST` (`start` past the log, `end < start`) |
| `GET /healthz` | | 200 `{ status: "ok", entries, checkpointSize, checkpointAgeMs }` | 503 `{ status: "failed", … }` after a storage failure; 429 `RATE_LIMITED` (monitoring bucket) |
| `GET /metrics` | `Authorization: Bearer <metricsToken>` when `metricsToken` is configured | 200 Prometheus text (§4.7) | 401 `UNAUTHORIZED`; 429 `RATE_LIMITED` (monitoring bucket) |

`recoverySigner: true` says the witness accepts statements by a recovery signer (§9.2). A client sends one only to a witness that says so. The field is new and optional: an older witness omits it, which a client reads as "no". The supported IronTrellis clients we inspected (releases 1.0.0-rc.2.3 and earlier) read only `version`, `origin`, `verifierKey` and `software`, so they ignore it.

`:id` must be `0x` + 64 lowercase hex and numbers non-negative decimal integers (400 `INVALID_REQUEST` otherwise). Errors are `{ error: { code, message, hint? } }` plus the fields listed. Transport-level answers: unknown route 404 `NOT_FOUND`; wrong method (`HEAD` included) 405 `INVALID_REQUEST` with `Allow`; headers too large 431 `INVALID_REQUEST`; wrong content type 415 `INVALID_REQUEST`; request timeout 408 `INVALID_REQUEST`; body too large 413 `PAYLOAD_TOO_LARGE`; rate limit 429 `RATE_LIMITED` with `Retry-After` (seconds); shutting down or after a storage failure 503 `INTERNAL`; any unexpected failure 500 `INTERNAL` (never a stack trace). The stable codes are `NOT_FOUND`, `UNAUTHORIZED`, `INVALID_REQUEST`, `INVALID_GENESIS`, `UNSUPPORTED_FORMAT`, `NOT_REGISTERED`, `INVALID_STATEMENT`, `SIGNATURE_INVALID`, `STALE_PREVIOUS`, `EQUIVOCATION`, `KEY_EVENT_INVALID`, `KEY_EVENT_HEAD_UNKNOWN`, `SUPERSEDED`, `SUPERSEDE_REFUSED`, `RATE_LIMITED`, `PAYLOAD_TOO_LARGE`, `HISTORY_LIMIT_REACHED`, `INTERNAL`, `WITNESS_POLICY_UNKNOWN`, `WITNESS_SIGNER_UNQUALIFIED`, `RECOVERY_SIGNER_FORMAT`, `RECOVERY_SUPERSEDE_GAP`, `SUPERSEDE_PENDING` (retryable), `SUPERSEDE_SIGNER_CHANGED`. With `checkpointIntervalMs` above 0, entries and proofs may reach past the latest signed checkpoint; nothing past it can be verified until the next checkpoint.

### 9.7 What the client checks

The core client ([API §7a](../API.md#7a-remote-witnesses)) believes nothing it has not checked:

* It verifies each receipt's own `checkpoint` with the **configured** verifier key (it ignores the top-level `checkpoint`), and checks it for consistency with the largest checkpoint it has seen from that origin, in memory and in the side file: a larger tree needs a valid `GET /v1/proofs/consistency?from=<remembered>&to=<new>`, a smaller one must be proven a prefix of the remembered one, an equal size must have the same root. Any failure is `WITNESS_SPLIT_VIEW`, sticky.
* It sends a fresh random nonce on every history route and requires the `latestNote` in the answer (§9.8): opened with the configured key, for this origin, history and nonce, naming exactly the answer's `latest` (head, leaf index, the tree size of its receipt's checkpoint; or none), and the answer's equivocation and supersede counts. A registration or key-event answer's note must be for the tree size of its receipt; a new registration's note must name no head. A 404 "not registered" is unsigned: when the registration's signed latest note then names a head, the client asks again and judges that signed answer; it does not treat the unsigned 404 as evidence. Missing or wrong: `WITNESS_INVALID_RESPONSE` (reason `LATEST_NOTE_MISSING`, `LATEST_NOTE_INVALID` with the verification reason, or `LATEST_NOTE_MISMATCH`).
* It checks that each receipt names the entry it expects: for `APPENDED`, the HEAD leaf canonically equal to the submitted statement; for `ALREADY_WITNESSED`, a HEAD leaf stating the same head; for every `latest`, a HEAD leaf of this history stating exactly that head; for registration, the REGISTERED leaf of this genesis and history id; for a key event, the ROTATED leaf of this event and these heads (and for a `superseded` receipt, the SUPERSEDED leaf of this rotation and this chain); for `EQUIVOCATION`, an EQUIVOCATION leaf of this history plus a verified, non-null `latest` (otherwise `WITNESS_INVALID_RESPONSE`, not an alarm). The answer carries that position's recorded `EQUIVOCATION` entry (rule 5: at most one per position), so its `second` may be another statement than the one submitted. The client treats a verified leaf with a different head at the submitted position as evidence of a fork; a leaf about another position (past the per-history cap) is not, and the fresh signed `latest` decides. A key event's receipt must be for the same tree size as its latest note, and a `superseded` receipt's `supersededToIndex` must be its own leaf index; an answer that names no latest head must carry a `checkpoint`. `GET /v1/histories/:id` must carry a verifiable `lastEquivocation` exactly when `equivocations > 0`, and a verifiable `lastSupersede` (a SUPERSEDED leaf of this history) exactly when `supersedes > 0`; both counts must equal the latest note's. The epochs (with their `nextKeyDigests`) must be well formed: at least one, the first from position 0, `fromPosition` strictly increasing, and each with at least one key.
* Status handling: 404 on a history route means "not registered". For a witness the history binds without a receipt it is an unsigned answer a reader cannot use: it counts as unreachable (an owner-keyed process registers instead and uses the signed note of that answer). For a witness the history binds with its signed REGISTERED receipt that is a contradiction: the client first fetches and checks the witness's current checkpoint (a split view is the stronger finding), then treats the answer as a denial (§6.1) and never registers again. Otherwise the client registers the genesis when it holds the owner key; a 4xx refusal of that registration is the sticky `WITNESS_REJECTED` state (reason `REGISTRATION_REFUSED`). 5xx (including 503 `HISTORY_LIMIT_REACHED`: a full witness is a capacity problem its operator can fix, not a refusal of this history), 408 and 429 are transient (`WITNESS_UNAVAILABLE`, retried with backoff; `Retry-After` is not read); any other non-2xx answer with a JSON error body is `WITNESS_REJECTED` with the server's code and hint. A body that is not JSON (a proxy's page) is `WITNESS_UNAVAILABLE` and retried, since it is not the witness's answer.
* The admin token is sent only on registration, and only when the witness config carries one.
* A witness URL is `https:`, or plain `http:` only to a loopback host or with `allowInsecureHttp` (see [The remote witness §4](../WITNESS.md#4-run-and-maintain-the-service)).
* A bound witness is asked at its bound URL only (§5.3), and every bound witness is part of every check. A client asks a witness at its configured URL only and never follows a redirect: a 3xx is `WITNESS_INVALID_RESPONSE` (reason `REDIRECT`).

### 9.8 Latest notes (freshness)

A receipt proves that a head is **in** the witness's log; it cannot prove that it is the **latest** head, so a relay could hand the client a genuine receipt for an older head as `latest`. Every answer that asserts a history's latest head therefore carries `latestNote`: a signed note (the witness's checkpoint key, the note format of §9.4) whose body is exactly ten lines, each ending in `\n`:

```
irontrellis-witness-latest/1
<origin>
<historyId>
<nonce>
<latest position, decimal, or "none">
<latest head hash, 0x…, or "none">
<leaf index of that HEAD entry, decimal, or "none">
<tree size of the reply's checkpoint, decimal>
<equivocation count, decimal>
<supersede count, decimal>
```

The three head lines are all `none` exactly when the witness holds no head for the history (registration only). Decimals have no leading zeros and are at most 2^53 − 1; the leaf index is below the tree size; the nonce is the request's, in canonical unpadded base64url of 16..64 bytes. Domain separation: a checkpoint's first line is the origin, and a witness refuses to be configured with the origin `irontrellis-witness-latest/1`; the second line of a latest note is the origin, not a decimal. So a latest note never parses as a checkpoint and a checkpoint never parses as a latest note.

The client checks (`verifyLatestNote(note, [configuredKey], { origin, historyId, nonce })`, then the fields): the note verifies with the **configured** key; origin, history id and nonce match the request; head, hash and leaf index are those of the answer's `latest` receipt (or `none` ⇔ `latest: null`); the tree size is that of the `latest` receipt's checkpoint (of the reply's checkpoint when there is no head, of the receipt's for registrations and rotations); the equivocation and supersede counts match the answer's (the supersede count: `supersedes` of `GET /v1/histories/:id`). The expectation is required and fails closed: a plain object (a Python `dict`) whose fields are exactly `historyId` (a content hash), `nonce` (a valid nonce) and optionally `origin`, each a string of that shape; anything else (omitted, `null`, a `Map`, an array, a `MappingProxyType`, a missing or mistyped field, an unknown key) is `EXPECTATION_INVALID`, so a caller cannot skip the nonce check by accident. Verification reasons, in order: `EXPECTATION_INVALID`, `NOTE_UNVERIFIED`, `LATEST_MALFORMED`, `ORIGIN_MISMATCH`, `HISTORY_MISMATCH`, `NONCE_MISMATCH`. `formatLatestNote`, `parseLatestNote`, `verifyLatestNote`, `isValidNonce` and `newNonce` are on `@ramex-labs/irontrellis/transparency`; the Python verifier has `format_latest_note`, `parse_latest_note`, `verify_latest_note` and `is_valid_nonce`; `conformance/transparency/vectors.json` has format, parse and verify vectors (`latestNotes`).

What a latest note establishes: that the holder of the witness key said, after the client chose the nonce, that this was the history's latest head in a log of that size. It is the answer the rollback decisions (`verify`, the `requireOnOpen` gate, the check before an owner write, each submission round) are made on. The owner-sealed cache of earlier answers in the side file stays an optimization for `requireOnOpen` readers within `cacheMs` (§3); writers never use it.

### 9.9 Key-event bundles

A key-event bundle is one JSON file, `<history>.key-event-<position>.bundle.json`, written by the owner (0600, atomically) for each rotation, and by `irontrellis owner export-key-events`:

```
{
  version:      "irontrellis-key-event-bundle/1",
  historyId,                     // 0x…
  event,                         // the OWNER_KEYS_ROTATED event, verbatim
  previousHead: { hash, position },
  eventHead:    { hash, position },   // position = previousHead.position + 1
  statement,                     // signed statement of eventHead, previous = previousHead, by the key in force at eventHead
  chain?                         // a pre-rotated rotation only: the supersede statement of eventHead, previous = L (§7.4)
}
```

Exact field sets (`validateKeyEventBundle` on `@ramex-labs/irontrellis/transparency`); the statements state `eventHead` for this history. The `chain`, when present, starts from the last head the owner knew a bound witness that lacks the rotation held (without one, no chain). The `statement`'s `previous` must be `previousHead`; the admin route refuses a bundle without it (400 `INVALID_REQUEST`). Nothing in a bundle is secret, and it is self-authenticating: a witness imports it (§9.2, admin import) only when every owner signature in it verifies against what the witness already knows, including a statement for a head the witness already holds (§9.2 rule 5).

## 10. Verifying receipts independently

**TypeScript** (`verifyWitnessReceipt`, from `@ramex-labs/irontrellis` or `@ramex-labs/irontrellis/transparency`):

```js
import { verifyWitnessReceipt } from "@ramex-labs/irontrellis";
const result = verifyWitnessReceipt(receipt, ["witness.example.com+1a2b3c4d+AX…"]);
// { ok: true, checkpoint: { origin, size, root }, index, verifiedBy } or { ok: false, reason, message }
```

The same subpath has the building blocks: `verifyInclusion`, `verifyConsistency`, `openNote`, `parseCheckpoint`, `parseVerifierKey`, `validateEntry`, `entryLeafHash`, `verifySignedHeadStatement`, `verifyLatestNote`.

**Python** (zero dependencies) reads receipts of format-1 histories only. This release writes format 2, so for its histories use the TypeScript function above: Python answers `INVALID` (`ENTRY_MALFORMED`) for them, also when the receipt is good.

```sh
curl -s https://witness.example.com/v1/histories/0x…/heads/12 > receipt.json
python -m irontrellis verify-receipt receipt.json --verifier-key 'witness.example.com+1a2b3c4d+AX…'
```

It accepts a bare receipt or a witness reply that carries one (`{ receipt }` or `{ latest: { receipt } }`), takes `--verifier-key` more than once, prints a JSON report (`status` `VALID` with the index, the checkpoint and a summary of the entry, or `INVALID` with the reason code) and exits 0 or 1. From Python code: `irontrellis.transparency.verify_witness_receipt(receipt, [vkey])`, with the TypeScript reason codes.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
