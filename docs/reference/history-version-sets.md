# What version sets 2.1 to 2.4 add

This page is for somebody who writes a program that checks IronTrellis histories of format 2. It gives the fields, rules, refusal codes and state records that version sets 2.1 to 2.4 add to set 2.0, where no other page gives them in full. For event types 46 and 49 to 52, [SPEC r5.2 Addendum 03](../spec/SPEC-r5.2-ADDENDUM-03.md) is complete, and this page only points to it.

It describes what 1.0.0-rc.5 does. It adds no rule and changes no history that is accepted today.

## 1. What each set adds

The five sets are ordered 2.0 < 2.1 < 2.2 < 2.3 < 2.4. A history is at the set its first event declares, or at the `to` of its latest accepted `HISTORY_VERSION_UPGRADED`. An upgrade at position p counts from position p + 1. The version keys of each set are in [HISTORY-FORMAT.md](../HISTORY-FORMAT.md).

| Addition | Allowed when |
|---|---|
| `writtenBy` in the first event | the first event declares 2.1, 2.2, 2.3 or 2.4 |
| adapter editions E7 to E9 in the first event, instead of E4 to E6 | the first event declares 2.1, 2.2, 2.3 or 2.4 |
| type 43 `REFUSALS_RATE_LIMITED` | the history is at 2.2 or later |
| type 44 `HISTORY_VERSION_UPGRADED` | the history is at any set below 2.4 |
| `cause` in type 43 | required at 2.3 or later, refused at 2.2 |
| `hookEvent`, `hostCallId` in type 38 `REQUEST_REFUSED` | the history is at 2.3 or later; each is optional |
| type 45 `OVERRIDE_DISPOSITION_RECORDED`, type 46 `ADMISSION_LAPSE_RECORDED` | the history is at 2.3 or later |
| status `NOT_DISPATCHED_AUTHORITY_LAPSED` in type 15 `TRANSACTION_OUTCOME_RECORDED` | the history is at 2.3 or later |
| the comment rule for `reason` in type 26 and `acceptedLoss.reason` in type 28 | the history is at 2.3 or later; before that, the Identifier rule |
| types 47 `STORAGE_GENERATION_ADVANCED`, 48 `RECORD_RETENTION_POLICY_SET`, 49 to 52 (relay) | the history is at 2.4 |

An upgrade does not change the first event. So `writtenBy` and the adapter edition depend only on the set that the first event declares.

In type 38, `hookEvent` and `hostCallId` are Identifiers. Each is in the signed text exactly when it is in `data`. Below set 2.3 either one is refused with `TRANSITION_INVALID`, before the session checks. Neither is in the `refusal` state record.

`writtenBy` is a closed record `{implementation, release}`. `implementation` is 1 to 32 characters: a lowercase letter, then lowercase letters, digits or `-`. `release` is 1 to 64 characters from `0-9 A-Z a-z . + -`. No rule reads it. In a 2.0 first event it is an unknown key (`EVENT_DATA_INVALID`).

The type names of 44 to 49 may be keys of `ownerPolicy.byType` in every set, 2.0 included.

## 2. Terms and the common order of checks

- **Identifier**: a string of 1 to 256 bytes of UTF-8 without the characters U+0000 to U+001F and U+007F. Longer is `INVALID_INPUT`. Any other fault is `EVENT_DATA_INVALID`.
- **Comment string**: 1 to 200 Unicode code points, without U+0000 to U+001F, U+007F to U+009F, U+2028, U+2029, U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069. Every fault is `EVENT_DATA_INVALID`.
- **Hash**: `0x` and 64 lowercase hex digits. **U53**: an integer from 0 to 2^53 − 1. **Head**: `{hash, position, canonicalTime}`.
- Every record is closed. After the common capture and the named limits, a missing required key or an extra key of the closed effect is `EVENT_DATA_INVALID`. A list longer than its limit is `INVALID_INPUT`.

Types 44 to 49 are control events: the owner signs them. Their `data` also carries `controlAuthorization`, and `additionalControlAuthorizations` where the owner policy asks for co-signatures. The tables below leave these two out. The primary `controlAuthorization` is checked at the signature step, including its presence and its shape (`CONTROL_AUTHORIZATION_INVALID`). Additional signatures, when supplied, have a schema check of 1 to 63 entries. The quorum determines whether they are required. Type 43 is signed by a session.

For a control event the order is: the common checks ([SPEC](../spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md) Appendix A.2), its schema included; the owner's signatures (`CONTROL_AUTHORIZATION_INVALID`); time rule T2; the rules of the type below; capacity as for every control event. For type 43 it is: the common checks; time rules T1 and T3; the rules below; capacity as for every other event that is not a control event.

Each rule below fails with `TRANSITION_INVALID` unless it names another code. In types 43 to 52 the set is the first rule. Rules that fail with the same code can be checked in any order: the verdict and the code are the same.

Inside a migrated prefix, types 43 to 52 are refused at the schema stage with `EVENT_DATA_INVALID`.

## 3. Type 43, REFUSALS_RATE_LIMITED

A session signs how many refusals were counted instead of being recorded one by one.

| Field | Type | |
|---|---|---|
| `actorId` | Identifier | required; the agent whose requests were refused |
| `signedBy` | `SESSION` or `CONNECTOR` | required |
| `connectorId` | Identifier | required with `CONNECTOR`, forbidden with `SESSION` |
| `batches` | list of 1 to 16 batches; more than 16 is `INVALID_INPUT` | required |
| `evaluationTime` | U53 | required |
| `expectedHistoryHead` | Head | required |
| `runtimeSessionId`, `credentialKeyId` | Identifier | required |
| `controlEpoch` | U53 | required |
| `cause` | `RATE_LIMITED` or `COALESCED` | required at set 2.3 or later, forbidden at 2.2 |
| `countAuthorization` | `{hash: Hash, signature: Signature}` (Signature: SPEC §3.3) | required |

A batch is `{batchId, count, firstAttemptAt, lastAttemptAt, merged, saturated}`, all required. `batchId` is `ratelimit:` and 32 lowercase hex digits. `count` is a U53 of at least 1. The two times are U53. `merged` and `saturated` are booleans.

**The signed text.** The session signs `hashCanonical` (SHA-256) of this object. `cause` is in it exactly when it is in `data`:

```text
{ version: "irontrellis-rate-count-authorization/1", domain, eventId, eventType: "REFUSALS_RATE_LIMITED", timestamp,
  actorId, signedBy, connectorId (null when absent), batches, evaluationTime,
  eventHistoryHash: expectedHistoryHead.hash, eventHistoryPosition: expectedHistoryHead.position,
  runtimeSessionId, credentialKeyId, controlEpoch, cause }
```

**Rules, in order.**

1. The history is at set 2.2 or later.
2. `cause` is present at set 2.3 or later and absent at 2.2.
3. The session checks, in this order: the session exists and has this `credentialKeyId`; its stored epoch is the current one of its agent; the agent is active; `controlEpoch` equals the stored epoch; the session has not expired; `countAuthorization.hash` equals the hash above; the signature verifies. A stored epoch that is no longer the agent's current one is `SESSION_FENCED`. Every other failure at this step is `REFUSAL_AUTHORIZATION_INVALID`. A malformed field fails the schema before this; a well-formed value that does not match fails here.
4. With `CONNECTOR`, `connectorId` differs from `actorId`.
5. The session belongs to `actorId` (`SESSION`) or to `connectorId` (`CONNECTOR`). With `CONNECTOR`, `actorId` does not have to be an agent of the history.
6. `evaluationTime` equals the event's timestamp.
7. `expectedHistoryHead` equals the head just before the event, in all three fields.
8. For each batch, in list order: `firstAttemptAt` ≤ `lastAttemptAt`; `lastAttemptAt` ≤ timestamp + 300,000; `batchId` is new in this event and in the history.

**State.** One `rateCountBatch` record per batch, key `batchId`: `{batchId, actorId, count, firstAttemptAt, lastAttemptAt, merged, saturated, signedBy, eventId, position}`, and `cause` when the event has it. `connectorId` is not in the record.

**Projection row.** Actor `actorId`, subject the `batchId` of the first batch, no amount. Flag bit 1.

**Example.** [history-corpus/corpus/release-writers/7d11d0c1/history.jsonl](../../conformance/history-corpus/corpus/release-writers/7d11d0c1/history.jsonl), position 10. The head before it is `0x0f7a6f9c44d5d1da0ca91c45351fa488fb4e3aa71ad07904e5a7655d1ca462de` at position 9, time 1795211799475.

```json
{
 "data": {
  "actorId": "bea",
  "batches": [
   {
    "batchId": "ratelimit:22cd7f63ac27a44aff153e39267fbaca",
    "count": 4,
    "firstAttemptAt": 1795211799513,
    "lastAttemptAt": 1795211799514,
    "merged": false,
    "saturated": false
   }
  ],
  "controlEpoch": 1,
  "countAuthorization": {
   "hash": "0x93c0bc385f7aeaaf75357f055605ca14f12cada7e7d69a168b268f95a3a18725",
   "signature": "0x83b59ebce39ef9d917e5e87ca8553a11728aceeeec13f401531178cb68cdd980f3ce121be042a3a2fab46be1d05da05f613572cabfe8ad2e943c18e0b0f3180b"
  },
  "credentialKeyId": "key:bea",
  "evaluationTime": 1795211799545,
  "expectedHistoryHead": {
   "canonicalTime": 1795211799475,
   "hash": "0x0f7a6f9c44d5d1da0ca91c45351fa488fb4e3aa71ad07904e5a7655d1ca462de",
   "position": 9
  },
  "runtimeSessionId": "session:bea",
  "signedBy": "SESSION"
 },
 "id": "event:baadd80e-0341-45d8-9996-124b0ff572d2",
 "timestamp": 1795211799545,
 "type": "REFUSALS_RATE_LIMITED"
}
```

| | |
|---|---|
| `eventHash` | `0x846810e176f19b0c98a40e80febb1d5aeec8c031fffec6e1191175762eeab57f` |
| `recordHash` | `0x622411c6d45610d3c4e3caf61672200c3afdde2e403065fd18524d606f9cee47` |
| Projection row | `0x000000000000000a000001a1faf62bf9002b0002b6e1557a1ed3900d7be8e28bb5f137d91812f31e59a90ceddac0276bc532d18e3c77ea7d34bb4f7abbbc4105b829378a4e13f9b88e830a103bfba8656e801cde0000000000000000000000000000000000000000000000000000000000000000846810e176f19b0c98a40e80febb1d5aeec8c031fffec6e1191175762eeab57f000000000000000000000000` |
| Record `rateCountBatch`, key `ratelimit:22cd7f63ac27a44aff153e39267fbaca`, leaf 15 of 23 | `{"batchId":"ratelimit:22cd7f63ac27a44aff153e39267fbaca","actorId":"bea","count":4,"firstAttemptAt":1795211799513,"lastAttemptAt":1795211799514,"merged":false,"saturated":false,"signedBy":"SESSION","eventId":"event:baadd80e-0341-45d8-9996-124b0ff572d2","position":10}` |
| State root after the event | `0xfcfd302a3c0e8e4646913e893ed0fd647860e0c4cb8c9bd812be8608a9e204cb` |

This history is at set 2.2, so the event has no `cause`.

## 4. Type 44, HISTORY_VERSION_UPGRADED

The owner moves the history to a later set.

| Field | Type | |
|---|---|---|
| `from` | `2.0`, `2.1`, `2.2` or `2.3` | required |
| `to` | `2.2`, `2.3` or `2.4` | required; later than `from`, else `EVENT_DATA_INVALID` |
| `reason` | Identifier | required |

**Rules.**

1. `to` is later than the current set.
2. `from` is the current set.

**State.** The one `historyVersion` record, key `level`, becomes `{from, to, position, eventId}` of this event. If there was an upgrade before, it also has `prior: {from, to, position, eventId}` of that one upgrade; an older `prior` is dropped.

**Projection row.** No actor, subject `to`, no amount. Flag bit 0.

**Example.** [v2-version-set-2-4/histories/upgraded-v2-0-hop-by-hop-to-2-4.json](../../conformance/v2-version-set-2-4/histories/upgraded-v2-0-hop-by-hop-to-2-4.json), position 5. The head before it is `0x8cd68dbcfdd02b4c8bc12d5917d1f8c7a39def2b7055c9be9c57888f7f5c542d` at position 4, time 102.

```json
{
 "id": "event:hop-by-hop:8",
 "type": "HISTORY_VERSION_UPGRADED",
 "timestamp": 103,
 "data": {
  "controlAuthorization": {
   "keyId": "owner:1",
   "signature": "0x7061814a84a3cf6419094d1ac1803ba65e07a3c352f66b202f4b08b72cd08bd440ea066e5c64e966125a13bfeee0c595f1cb88cf3d9970b9f3ed1779f2ec020d"
  },
  "from": "2.2",
  "reason": "to 2.3",
  "to": "2.3"
 }
}
```

| | |
|---|---|
| `eventHash` | `0xfa58da13b93c0ae2883173748c498c361750b18805e5ad3207fe75fbd79151d3` |
| `recordHash` | `0x4ffe30c3784aa8c6d2f9eb4eb7a40b4c6de5817478b9d1be72e5709d94f1492e` |
| Projection row | `0x00000000000000050000000000000067002c000100000000000000000000000000000000000000000000000000000000000000008771a6c04174b7f719ebdeca5db87304a72a118a5629a5e2ce9ef7d62158b7280000000000000000000000000000000000000000000000000000000000000000fa58da13b93c0ae2883173748c498c361750b18805e5ad3207fe75fbd79151d3000000000000000000000000` |
| Record `historyVersion`, key `level`, leaf 9 of 12 | `{"from":"2.2","to":"2.3","position":5,"eventId":"event:hop-by-hop:8","prior":{"from":"2.0","to":"2.2","position":3,"eventId":"event:hop-by-hop:6"}}` |
| State root after the event | `0xfdc6f3c6f4f85a3a9af370d99bc5fe0998a107ba4a7501ed17f32965d66372c6` |

## 5. Type 45, OVERRIDE_DISPOSITION_RECORDED

The owner records why an override was used and how it ended. The paths, the event types each path writes, and the meaning of the outcomes are in [override dispositions](history-override-dispositions.md).

| Field | Type | |
|---|---|---|
| `intentId` | 32 lowercase hex digits | required |
| `path`, `noticeId` | Identifier | required |
| `noticeSha256` | Hash | required |
| `reason` | comment string | required |
| `operator` | `{osUser, uid, host, verification}` | required; `osUser` and `host` are an Identifier or `null`, `uid` is a U53 or `null`, `verification` is `UNVERIFIED` |
| `recordedFrom` | `SAME_APPEND` or `LOG_IMPORT` | required |
| `coveredEventIds` | list of 0 to 64 different Identifiers; more than 64 is `INVALID_INPUT` | required |
| `outcome` | `done`, `failed`, `not-applied`, `reconciled-done`, `reconciled-not-applied`, `reconciled-unknown` or `unknown-read-only` | required |
| `intentAt` | U53 | required |
| `originHistoryId` | Hash | `LOG_IMPORT` only, required there |
| `historyBinding` | `MATCHES` or `OWNER_CONFIRMED_UNBOUND` | `LOG_IMPORT` only, required there |
| `log` | see below | `LOG_IMPORT` only, required there |

`log` is `{seq, lineSha256, intentSignature, outcomeSeq, outcomeLineSha256, outcomeSignature, headSha256}`, all required. `seq` is a U53, `lineSha256` and `headSha256` are Hashes, and `intentSignature` is `VERIFIED`, `UNSIGNED` or `UNKNOWN_KEY`. The three outcome fields are either all `null` or a U53 greater than `seq`, a Hash and one of the same three words.

These conditions belong to the schema (`EVENT_DATA_INVALID`):

- A path that writes no history event has an empty `coveredEventIds`.
- `SAME_APPEND` needs a path that writes history events, at least one covered event and the outcome `done`.
- When the three outcome fields of `log` are `null`, `outcome` is `reconciled-unknown` or `unknown-read-only`.

**Rules.**

1. The history is at set 2.3 or later.
2. `intentId` has no record yet.
3. With `LOG_IMPORT`, `originHistoryId` is the id of this history, the `recordHash` at position 0.
4. Each covered id is the id of an earlier event, of a type that the path writes.
5. No covered event is already covered by an earlier disposition of the same path. Another path may cover it again.
6. `intentAt` ≤ timestamp + 300,000.

**State.** One `overrideDisposition` record, key `intentId`: every field of `data` as written, then `eventId` and `position`. The state root covers the owner's signature fields too.

**Projection row.** No actor, subject `intentId`, no amount. Flag bit 0.

**Example.** [history-corpus/corpus/release-writers/11fd74c0/history.jsonl](../../conformance/history-corpus/corpus/release-writers/11fd74c0/history.jsonl), position 4. The head before it is `0x519c91475b92b6c9fe19ea7dc1c3b52eb08d175686af266b3fc9ae7290b4e73d` at position 3, time 1795211803507.

```json
{
 "data": {
  "controlAuthorization": {
   "keyId": "owner:1",
   "signature": "0x53cdb62d429d1b4dd18f80de7e9cf8b4756a42ebfe5aa8eab15496d9a8da185e888ef39093974716f026a441a3488e0cc3a7e2a97d824676e7eb57303f495809"
  },
  "coveredEventIds": [
   "event:604d5605-ca18-46fd-9daa-086ce9cd0e5d"
  ],
  "intentAt": 1795211803505,
  "intentId": "11111111111111111111111111111111",
  "noticeId": "counterparty.allow-key-rebind/1",
  "noticeSha256": "0xf25774853b365995ce89eea337bca2f0fee89d349b716accd89b81781eeed879",
  "operator": {
   "host": "fixture",
   "osUser": "fixture",
   "uid": 1000,
   "verification": "UNVERIFIED"
  },
  "outcome": "done",
  "path": "counterparty register --allow-key-rebind",
  "reason": "release-history corpus",
  "recordedFrom": "SAME_APPEND"
 },
 "id": "event:5691eaca-c2e3-437c-a8c6-d0b1ddb2d503",
 "timestamp": 1795211803507,
 "type": "OVERRIDE_DISPOSITION_RECORDED"
}
```

| | |
|---|---|
| `eventHash` | `0x0a4c3f9bccd77d13b9b365e824cde8fc3e8f58ce84884129ec88a64c35dcb63c` |
| `recordHash` | `0x045faba838ce440048ba815fee1325b0d818d98ebff6ef6061c1ce17a80f19c3` |
| Projection row | `0x0000000000000004000001a1faf63b73002d000100000000000000000000000000000000000000000000000000000000000000008a83665f3798727f14f92ad0e6c99fdab08ee731d6cd644c131223fd2f4fed2a00000000000000000000000000000000000000000000000000000000000000000a4c3f9bccd77d13b9b365e824cde8fc3e8f58ce84884129ec88a64c35dcb63c000000000000000000000000` |
| Record `overrideDisposition`, key `11111111111111111111111111111111`, leaf 8 of 11 | `{"controlAuthorization":{"keyId":"owner:1","signature":"0x53cdb62d429d1b4dd18f80de7e9cf8b4756a42ebfe5aa8eab15496d9a8da185e888ef39093974716f026a441a3488e0cc3a7e2a97d824676e7eb57303f495809"},"coveredEventIds":["event:604d5605-ca18-46fd-9daa-086ce9cd0e5d"],"intentAt":1795211803505,"intentId":"11111111111111111111111111111111","noticeId":"counterparty.allow-key-rebind/1","noticeSha256":"0xf25774853b365995ce89eea337bca2f0fee89d349b716accd89b81781eeed879","operator":{"host":"fixture","osUser":"fixture","uid":1000,"verification":"UNVERIFIED"},"outcome":"done","path":"counterparty register --allow-key-rebind","reason":"release-history corpus","recordedFrom":"SAME_APPEND","eventId":"event:5691eaca-c2e3-437c-a8c6-d0b1ddb2d503","position":4}` |
| State root after the event | `0x17886285f5a62cacb6a11213f34fcb59066f329d3131df25eee179a2cac19975` |

## 6. Type 47, STORAGE_GENERATION_ADVANCED

The owner records that a gateway's record directory starts a new generation. A *slot* is a fixed name in the gateway's configuration. A `storageId` names the directory. Each recovery of the directory gets a new `generationId`.

| Field | Type | |
|---|---|---|
| `slot`, `reason` | Identifier | required |
| `storageId` | Hash | required |
| `generationId` | Hash | required |
| `previousGenerationId` | Hash or `null` | required; differs from `generationId` |
| `recoveryHead` | Head | required |
| `rebind` | `{previousStorageId: Hash}` | optional; `previousStorageId` differs from `storageId` |

**Rules.**

1. The history is at set 2.4.
2. `recoveryHead` equals the head just before the event, in all three fields.
3. If `storageId` already has a record, that record names this `slot` and is not retired.
4. With `rebind`: the slot is bound, `previousStorageId` is its active id, and `storageId` is new in the history. Without `rebind`: the slot is not bound yet, or `storageId` is its active id.
5. `previousGenerationId` is the latest `generationId` of this `storageId`, or `null` when the id is new.
6. No earlier event of this type, for any slot, used this `generationId`.
7. A new `storageId` is refused when the history already has 64 of them. Retired ids count.

**State.** With `rebind`, the `storageGeneration` record of `previousStorageId` gets `retired: true` and keeps its other fields. Then two records are written:

- `storageGeneration`, key `storageId`: `{storageId, slot, generationId, previousGenerationId, eventPosition, recoveryHeadPosition, generationCount, retired, eventId, position}`. `previousGenerationId` is `null` for the first generation. `eventPosition` and `position` are this event's position. `recoveryHeadPosition` is `recoveryHead.position`. `generationCount` is the number of events so far for this id. `retired` is `false`.
- `storageSlot`, key `slot`: `{slot, storageId, eventId, position}`.

No `relay` record changes. But Addendum 03 §9 reads the new `recoveryHeadPosition` and `retired`, so later rows of an open relay chain of an affected id are refused.

**Projection row.** No actor, subject `storageId`, no amount. Flag bit 0.

**Example.** [v2-version-set-2-4/histories/native-v2-4-with-retention.json](../../conformance/v2-version-set-2-4/histories/native-v2-4-with-retention.json), position 3. The head before it is `0xf91939f02182f49d450071a76633c58b178c1a32bec4b9c2651f15c46bb68b09` at position 2, time 100.

```json
{
 "id": "event:native:6",
 "type": "STORAGE_GENERATION_ADVANCED",
 "timestamp": 101,
 "data": {
  "controlAuthorization": {
   "keyId": "owner:1",
   "signature": "0xca6764d85796c56a2850385bfaa3d8ede83f4443caa2ac474a9c63a4908c8a19051f6ec5ccf0a89ecb891d00d3cc8ca2153fa237c2392d53e8a99bcc455c1504"
  },
  "generationId": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee1",
  "previousGenerationId": null,
  "reason": "first-recovery",
  "recoveryHead": {
   "canonicalTime": 100,
   "hash": "0xf91939f02182f49d450071a76633c58b178c1a32bec4b9c2651f15c46bb68b09",
   "position": 2
  },
  "slot": "attempts",
  "storageId": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 }
}
```

| | |
|---|---|
| `eventHash` | `0x6157d72aa439794bcbe2d5bbb0fbdd76fc3200335fcdffda7b4faa197799f2d3` |
| `recordHash` | `0x65de55bb74f193eb7403e0f48a7bf7cc25a0797757137b3c10368288539db1e7` |
| Projection row | `0x00000000000000030000000000000065002f000100000000000000000000000000000000000000000000000000000000000000008d8b3cc160bb728e13db1c032741ad9566b3affd16fc0c805d3caf863694643e00000000000000000000000000000000000000000000000000000000000000006157d72aa439794bcbe2d5bbb0fbdd76fc3200335fcdffda7b4faa197799f2d3000000000000000000000000` |
| Record `storageGeneration`, key `0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, leaf 8 of 10 | `{"storageId":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"attempts","generationId":"0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee1","previousGenerationId":null,"eventPosition":3,"recoveryHeadPosition":2,"generationCount":1,"retired":false,"eventId":"event:native:6","position":3}` |
| Record `storageSlot`, key `attempts`, leaf 9 of 10 | `{"slot":"attempts","storageId":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","eventId":"event:native:6","position":3}` |
| State root after the event | `0x1c90702766faac2f7d2b4d171bde50e9d543f8a43e8e41fe843a9e73272156c3` |

## 7. Type 48, RECORD_RETENTION_POLICY_SET

The owner states how long the gateway's records are to be kept. The owner interface refuses to write this event (`RETENTION_INACTIVE`). A checker accepts it. So this release deletes no records after a time: don't plan on space becoming free after 30 days.

| Field | Type | |
|---|---|---|
| `slot`, `reason` | Identifier | required |
| `storageId` | Hash | required |
| `policy` | `KEEP_ALL` or `PRUNE_AFTER_DAYS` | required |
| `days` | U53 | optional; forbidden with `KEEP_ALL` |
| `custody` | `{disclosureHash: Hash, location: Identifier}` | optional; forbidden with `KEEP_ALL` |

**Rules.**

1. The history is at set 2.4.
2. `storageId` is the active id of `slot`.
3. With `PRUNE_AFTER_DAYS`, `days` is present and at least 30, and `custody` is present. These two are rules, not schema: their code is `TRANSITION_INVALID`.
4. This `storageId` has fewer than 256 retention records.

**State.** A new `recordRetention` record, key `storageId`, `@` and the position as a decimal number without leading zeros: `{storageId, slot, policy, effectivePosition, eventId, position}`, with `days` when present and `custodyDisclosureHash` (the `disclosureHash`) when `custody` is present. `effectivePosition` and `position` are this event's position. `custody.location` is not in the record. Earlier records stay.

**Projection row.** No actor, subject `storageId`, no amount. Flag bit 0.

**Example.** [v2-version-set-2-4/histories/native-v2-4-with-retention.json](../../conformance/v2-version-set-2-4/histories/native-v2-4-with-retention.json), position 6. The head before it is `0x91303a10be89a6d06b3518d30d6d599e8298ac83f52376b65d04963721c415f8` at position 5, time 103.

```json
{
 "id": "retention:keep",
 "type": "RECORD_RETENTION_POLICY_SET",
 "timestamp": 104,
 "data": {
  "slot": "attempts",
  "storageId": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "policy": "KEEP_ALL",
  "reason": "policy",
  "controlAuthorization": {
   "keyId": "owner:1",
   "signature": "0x550e5c1a38638965287210fdc81f3588345c227f41ba8a170a5a266b19aa2d798db4d62b3aae834765af2e29558e47ebba3b5d3e7d3602ce8615dbba77a6400e"
  }
 }
}
```

| | |
|---|---|
| `eventHash` | `0x4cf3114a054916c3e61745c0f72a85567fedb21e896cae96845ea30233888927` |
| `recordHash` | `0x800957162300552e264e18d4a0ace2b805f3456fe9a75ad46540d23b84b85748` |
| Projection row | `0x00000000000000060000000000000068003000010000000000000000000000000000000000000000000000000000000000000000d8200f3407f942daeee8fab0d6e3a334ddd395949fb19d06f8b8b965296ff2b200000000000000000000000000000000000000000000000000000000000000004cf3114a054916c3e61745c0f72a85567fedb21e896cae96845ea30233888927000000000000000000000000` |
| Record `recordRetention`, key `0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb@6`, leaf 11 of 15 | `{"storageId":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","slot":"attempts","policy":"KEEP_ALL","effectivePosition":6,"eventId":"retention:keep","position":6}` |
| State root after the event | `0xa76bdb02350affdb3c23c89ce4e5860ca571eae9edf4953fc62bd7acdd8634d6` |

## 8. Type 15 with status NOT_DISPATCHED_AUTHORITY_LAPSED

This is the session-signed form of type 46. In a history of format 2, outside a migrated prefix, its `data` is a closed record of seven fields, all required. `intentId`, `status`, `attesterId` and `recordAuthorization` are those of every `TRANSACTION_OUTCOME_RECORDED`. `evidenceReference`, `lapses` and `observation` have the form of Addendum 03 §3, so `evidenceReference` differs from the one in other type-15 events. `noEffect` is forbidden.

**Rules, in order.** The session checks and the signature of every type-15 event (`SESSION_FENCED` or `RECORD_AUTHORIZATION_INVALID`); the intent is admitted (a missing admission is `TRANSITION_INVALID`, before the signer is compared); the session belongs to the intent's actor or to the attester (`RECORD_AUTHORIZATION_INVALID`); set 2.3 or later; then the rules of Addendum 03 §3 from its rule 2 on.

The limit of 16 outcomes per intent does not apply to this event. It can be the seventeenth outcome if all other checks pass. It is always the last one, because it closes the intent.

**State.** The `admissionLapse` record of Addendum 03 §10. Unlike type 46, the event is also added to `outcomes` in the `intent` record. In both forms the intent's `status` becomes `NOT_DISPATCHED_AUTHORITY_LAPSED`.

**Projection row.** As for every type-15 event: no actor, subject `intentId`, no amount. Flag bit 1.

**Example.** No published history has this event yet. This one was made for this page.

```json
{
 "id": "case:closure:16",
 "type": "TRANSACTION_OUTCOME_RECORDED",
 "timestamp": 100,
 "data": {
  "intentId": "intent:lapse",
  "evidenceReference": {
   "eventId": "admission:0x0ec8d9744f49cd9f8f6fa1a98a85c4ed835070dbd5a6b3653b8deee6cfadb255",
   "type": "TRANSACTION_INTENT_ADMITTED",
   "position": 14,
   "recordHash": "0x4541ee0b31f7a06995c9e05e4bf67d8b6df94784fa29004cd2b0e4ff38a37562"
  },
  "lapses": [
   {
    "cause": "REVOKED",
    "authorityId": "read"
   }
  ],
  "observation": "NOT_DISPATCHED_BY_THIS_HOST",
  "status": "NOT_DISPATCHED_AUTHORITY_LAPSED",
  "attesterId": "bea",
  "recordAuthorization": {
   "runtimeSessionId": "session:actor",
   "credentialKeyId": "key:relay-actor",
   "controlEpoch": 1,
   "hash": "0x909960240389bf8aa83471a514094da72862a8f7c77a65f452f87664cb239609",
   "signature": "0x9a44231f7ccc175539d86938788cea8ed6f5d34755c794eaa8ac3ab57c82f9f1880b0e3ef266c0be0824a6516a851cb8f83ca546b63e6138cd01c65c38d65b0d"
  }
 }
}
```

Its `admissionLapse` record, key `intent:lapse`: `{"intentId":"intent:lapse","evidenceReference":{"eventId":"admission:0x0ec8d9744f49cd9f8f6fa1a98a85c4ed835070dbd5a6b3653b8deee6cfadb255","position":14,"recordHash":"0x4541ee0b31f7a06995c9e05e4bf67d8b6df94784fa29004cd2b0e4ff38a37562","type":"TRANSACTION_INTENT_ADMITTED"},"lapses":[{"authorityId":"read","cause":"REVOKED"}],"observation":"NOT_DISPATCHED_BY_THIS_HOST","eventId":"case:closure:16","position":16}`.

The entry in `outcomes` of the `intent` record: `{"eventId":"case:closure:16","position":16,"status":"NOT_DISPATCHED_AUTHORITY_LAPSED","digest":"0xaf949c70e89b18e4acc3c65a923e1ac8ee409b17364dbc1c6a12a4d8d56d07b3"}`.

## 9. Order of the records in the state root

The state root (SPEC §7.1) sorts all records by the bytes of kind, one zero byte, and key. The record kinds of the later sets are sorted among the older ones, not after them. For example `historyVersion` comes after `genesis` and `event` and before `ownerKeyEpoch`, and `rateCountBatch` comes before `role`.
An optional field that is absent from the event is left out of these records. It is not written as `null`, unlike in the older records of SPEC §7.2. A value that is `null` in the event, such as `previousGenerationId`, stays `null`.
