# Draft anchoring profile: Sigstore Rekor v2 (`rekor-v2-test`)

*Proposal, not ruled.* This is a design proposal written against `SPEC-IRONTRELLIS-ANCHORING-PROFILES` (the `-r2` file; its own header still reads r1). No ruling adopts it, it changes no Core rule, and it creates no Core refusal code, field, record kind or vector. Every literal ending in `/draft-1` is a placeholder and is not frozen. Where this text needs something no ruling provides, it says `[GAP: …]`. Section numbers like "§6.2" refer to the anchoring-profiles spec.

## R.1 Scope and class

A Rekor v2 log (rekor-tiles: a C2SP tlog-tiles log whose checkpoints are signed notes) is a **transparency log, not a chain**. It has no consensus, no finality ladder (§8.1) and no L1. This profile therefore defines a **TEST-class, evidence-only** anchor:

- (a) It never satisfies the pre-dispatch barrier. §8.2 requires `L1_FINAL` in `CONSENSUS_VERIFIED`, and this profile has neither.
- (b) It never brackets (§4.1 admits only `CONSENSUS_VERIFIED` anchors with an `l1BlockTime`).
- (c) It never prints `LiveChainFinalized` (§7.1) and never claims "live public anchoring", "production anchoring" or "federated anchoring" (§10.2 (iv)).
- (d) It may claim only: *"statement digest included in Rekor v2 log `<origin>` at index `i` under a checkpoint of size `n`, log-signed [and cosigned by k of the pinned witnesses]."*

`[GAP: §10.1's class table is closed; the pair ("sigstore-rekor-v2:<origin>", "irontrellis-anchoring-profile/rekor-v2-test/1") is not in it, so any current loader refuses it with TRUST_ROOT_INVALID (T6). Adding it, or E-39's class field, needs a ruling. The prototype keeps its own one-row draft table.]`

Writing to the public Sigstore instances is **out of scope until ruled**. They are shared infrastructure with their own retention and rate policies, and the publisher key and anchoring cadence of a history would become public (see R.6 (i)). The prototype refuses `*.sigstore.dev` and `*.sigstage.dev` outright, and any other non-loopback host unless the caller opts in.

## R.2 What is anchored

**The object.** The exact canonical bytes `B = canonical(s)` of one `irontrellis-anchor-statement/1` `s` (§6, unchanged). The fields this profile fills:

- `chain.id = "sigstore-rekor-v2:" + origin`, where `origin` is the checkpoint origin line.
- `chain.destination = "0x" + hex(K)`, where `K` is the log's full C2SP checkpoint key ID: `SHA-256(origin ‖ 0x0A ‖ 0x01 ‖ Ed25519 key)`. The log instance is the destination, as the namespace instance is in §11.3.
- `profile.manifestHash = hashCanonical(payload of R.3)`.
- `availability = "ANCHOR_ONLY"`. Rekor v2 stores no payloads (R.6 (e)).

**The entry.** A `hashedrekord` v0.0.2 entry with:

- `data = {algorithm: SHA2_256, digest: sha256(B)}`. The logged digest **is** the statement digest `hashCanonical(s)` (§11.4's "retained digest is sha256 over those bytes").
- `signature` = ECDSA P-256 / SHA-256 over `B`, by the profile's **publisher key**.
- `verifier = {publicKey: SPKI(publisher), keyDetails: PKIX_ECDSA_P256_SHA_256}`.

**The publisher key** plays the chain-publisher role of Core §7.4 [A-94.2] and §2.3. It is dedicated: distinct from every owner key, the committee key, operator keys, vote keys and session and counterparty credentials. It signs statement bytes only. **The owner key never signs for Rekor.** That follows from the dedicated-key rule (Core §6.3), and it is also forced in practice: the local rekor-tiles server rejects a pure-Ed25519 `hashedrekord` (HTTP 400, `invalid hashedrekord request`). Its allowed algorithms include `ed25519-ph` but not Ed25519. The owner's consent stays where §6.1 puts it: the `/2` head attestation, bound by `attestationDigest` and kept off-log.

## R.3 Manifest payload and trust root (draft)

```
irontrellis-rekor-profile-manifest/draft-1 (closed; hashCanonical → manifestHash)
{ version, id: "irontrellis-anchoring-profile/rekor-v2-test/1",
  domain, historyId, genesisEventHash,                 // as §19.2
  log: { origin, publicKey: base64(raw Ed25519), checkpointKeyId: "0x"+hex(K) },
  publisher: { scheme: "ecdsa-p256-sha256", publicKey: base64(SPKI DER) },
  witnesses: [ { name, publicKey: base64(raw Ed25519) } ], witnessThreshold: U53,
  supersedes: null }                                   // migration as §11.6; not drafted
irontrellis-rekor-trust-root/draft-1 = { version, manifest, manifestHash }
```

Load checks, each failing with `TRUST_ROOT_INVALID {check}`:

| Check | Requirement |
|---|---|
| R1 | Closed shapes; the hashes are ContentHash values. |
| R2 | `manifestHash = hashCanonical(manifest)`. |
| R3 | `checkpointKeyId` equals the C2SP key ID of `origin` and the log key. |
| R4 | The publisher key is P-256 SPKI. |
| R5 | Witness names are distinct; each witness key is Ed25519 and is not the log key; `0 ≤ threshold ≤ |witnesses|`. |
| R6 | The `(chain.id, id)` pair is in the class table (TEST). |

`[GAP: §19.2's payload is Etherlink-shaped (EthereumAddress publisher, evm/l1 nodes), so a log needs either this second payload literal or a ruled generalisation. The §11.2 namespace object likewise names an EthereumAddress publisher. This profile defines no namespaceId.]`

## R.4 Verification (`verifyRekorAnchor`)

Inputs are the trust root, the statement `s` and the `TransparencyLogEntry` `E` as the log returned it. Optional inputs are the predecessor statement, a later checkpoint, and a consistency proof or a tile source.

| Step | Check |
|---|---|
| V1 | **Binding**, the §19.4 read for a log. `s` is closed. `profile.{id, manifestHash}`, `domain`, `historyId`, `genesisEventHash` and `chain.{id, destination}` equal the trust root's. Sequence 0 holds iff `predecessor` and `previousHead` are both `null`. With the predecessor given, §6.3's first obligation also applies: `predecessor` and `previousHead` chain, `sequence` increments by one, and the position does not decrease. |
| V2 | **Bytes.** `B = canonical(s)` and `d = sha256(B)`. |
| V3 | **Body.** `E.canonicalizedBody` parses as `hashedrekord` 0.0.2 (`kindVersion` agrees), `data.digest = d`, the verifier is the pinned publisher SPKI, and **the signature is re-verified locally over `B`**. The log's own check is not relied on. |
| V4 | **Checkpoint.** The note's origin is the pinned origin. A signature line under the pinned key hash verifies with the pinned log key. `E.logId.keyId` equals `K`. |
| V5 | **Inclusion.** `leaf = SHA-256(0x00 ‖ canonicalizedBody)`. The RFC 9162 §2.1.3.2 proof for `E.logIndex` in a tree of the checkpoint's size yields the checkpoint's root. The unsigned `inclusionProof.{logIndex, treeSize, rootHash}` must equal the signed values. |
| V6 | **Extension (optional).** A later checkpoint verifies as V4, and an RFC 9162 consistency proof from the entry's checkpoint to it verifies. The proof may be supplied or built from untrusted tiles: only the signed roots are trusted. |
| V7 | **Witnesses.** Distinct pinned witnesses whose `cosignature/v1` verifies on the entry's checkpoint or on a V6-consistent later one are counted. A cosignature line from a key that is not pinned is ignored; a bad cosignature from a pinned witness fails the check. |

**The report.** The output is `irontrellis-rekor-anchor-report/draft-1`, with `ok` and `failures` (the `REKOR_*` codes), the statement digest and head, `entry.{logIndex, leafHash}`, `checkpoint`, `consistency`, the witnesses' `cosigned: [{name, time}]`, `mode` and `time: null`.

- `mode` is `WITNESSED` iff `threshold ≥ 1` and at least `threshold` distinct pinned witnesses cosigned; otherwise it is `LOG_SIGNED`. These are **not** §8.1 mode literals, and neither is `CONSENSUS_VERIFIED` or `TRUSTED_NODE`.
- The printed headline is derived and never a field, as §14.2 requires: *"transparency-log evidence (not bracketing; no finality claim); test profile"*, followed by *"; witnessed"* or *"; log-signed only, split view not excluded"*.

What V1–V7 do **not** do is §6.3's other obligations: that the Core prefix at `head` extends `previousHead`, that `attestationDigest` resolves to a `/2` attestation that verifies at `head`, and that `stateRoot`/`projectionHead` are the history's. Those remain Core `verify` and replay work over the off-log evidence bundle. A Rekor report is evidence about *publication* of `B`, never about the history's validity.

## R.5 Monitoring (`monitorPublisher`)

Given a verified checkpoint, the monitor reads every entry bundle and checks each entry against its level-0 tile leaf. It re-derives the root **from the entries alone** and requires it to equal the signed root. It then lists every entry whose verifier is the pinned publisher key. A publisher entry whose digest is not in the evidence chain's set of statement digests is reported as `unknown`. That covers equivocation (a second statement at a sequence), publisher-key misuse, or an outbox that lost a journal entry. This scan is the only way this profile detects a conflicting statement; R.6 (c) explains why.

## R.6 What the inclusion proof and signed checkpoint establish, and what they don't

**They establish, under the pinned log key:**
1. **Commitment.** The log operator signed a tree of size `n` whose leaf `i` is a body committing to `d = hashCanonical(s)`, signed by the publisher key. If the operator later shows any tree of size ≥ `n` without that leaf, or with a different leaf at `i`, the two signed checkpoints plus a failed consistency check are transferable proof that the log misbehaved.
2. **Publisher authentication.** The holder of the publisher key produced `B`. V3 checks this locally, as a fact about the key, not the log.
3. **Relative order within this log.** The entry precedes every leaf at a higher index, and precedes the signing of every checkpoint of size > `i`. Two statements' log order follows from their indices.
4. **Public visibility when witnessed.** If `WITNESSED`, the pinned witnesses saw a checkpoint that commits to the entry and is consistent with every checkpoint they had seen. A split view would then need the operator and enough witnesses to collude. A monitor that reads the witnessed tree sees the entry (R.5).

**They do not establish:**
- **(a) Time.** Rekor v2 gives `integratedTime = 0`, no signed entry timestamp, and checkpoints carry no time. A witness cosignature's `time` is that witness's own clock claim, not an RFC 3161 timestamp and not chain time. A Rekor anchor therefore has no `T_i`, never brackets (§4), and its report's `time` is `null`. `[GAP: whether a TSA timestamp over d, or witness time, could ever feed §4 needs a ruling; nothing here proposes it.]`
- **(b) Finality, consensus or non-equivocation by the log alone.** A `LOG_SIGNED` result rests on one operator's key. That operator can show different trees to different readers until someone compares checkpoints, so `LOG_SIGNED` is no stronger than `TRUSTED_NODE` evidence and is labelled as such. A compromised log key can sign anything.
- **(c) Any statement-level rule.** The log checks only that the signature verifies over the digest. It does not enforce §11.4: publisher-only sending (anyone can log any digest under any key, though only the pinned key counts in V3), sequence increments, predecessor chaining, refusal of a conflicting statement at a retained sequence, or idempotent duplicates. Observed on the local log: a conflicting `s1′` at `s1`'s sequence was accepted, and re-submitting `s0` created a **new** index, because ECDSA signatures are randomized and the body differs. So "the" anchor of a statement is any verified entry for its digest, and the absence of a conflicting statement is shown only by an R.5 scan up to a witnessed size.
- **(d) History validity.** Rekor says nothing about Core replay, the `/2` attestation, roots or prefix extension (R.4, last paragraph). The owner never signs for Rekor. A valid Rekor entry for a statement whose attestation does not verify is publication of misleading evidence by the publisher, and the A-185.2 signer test (§20) applies before submission as it does for the chain outbox.
- **(e) Availability.** Only the digest and signature are logged. The statement bytes, the attestation, the bodies and the TLE itself must be kept in the evidence bundle (Rekor v2 has no search or proof-by-hash API). Without the stored TLE, the entry can be found again only by scanning the log.
- **(f) Durability of the service.** Rekor v2 shards are frozen and turned down on a schedule. A stored TLE stays verifiable offline with the pinned log key, but V6 and R.5 need the tiles to stay served.
- **(g) Freshness.** Without witness times there is no notion of "recent". A `maxCheckpointAge`-style rule is not defined.
- **(h) Owner authority, PHL or human lineage.** None of these are touched.
- **(i) Privacy.** Every entry of a history shares one publisher key, so the history's anchoring cadence is public and linkable. A public log would expose it (compare §5.1's row-20 note). A per-history publisher key limits linkage to that one history. Core's `irontrellis anchor --kind rekor` signs each entry with a fresh key instead ([anchoring-rekor.md](../../docs/reference/anchoring-rekor.md)), so the key doesn't link the entries; their digests and times stay public either way.

## R.7 Relation to the shipped `rekorAnchor` and `ANCHOR_RECORDED`

1.0.0-rc.2.3's `packages/core` `rekorAnchor` submitted the **owner's** pure-Ed25519 signature over the head-attestation hash as `PKIX_ED25519`. Against a local rekor-tiles server this request is **refused (HTTP 400)**. Core has since been rebased on R.2's publisher-key approach, with one difference: its artifact is the canonical owner-signed head attestation, not an anchor statement (docs/reference/anchoring-rekor.md). This proposal still does not change any Core rule; adopting the statement form remains a ruling question.

`ANCHOR_RECORDED {anchor: "rekor-v2", receipt}` remains optional (Core §7.4). If used, the receipt should hold `{statementDigest, logIndex, checkpointKeyId}` and not the whole TLE (64 KiB cap).

## R.8 Outbox and operations

`submitStatement` is the analogue of the outbox's `submitOnce`, and the §16–§18 outbox rules carry over:

- The statement is journalled before submission.
- A submission whose answer was lost is reconciled by an R.5 scan for its digest, never by blind resubmission. Resubmission is harmless to the log but creates a second entry.
- The returned TLE is verified (V1–V5) before it is persisted.

There are no nonces, so §18's `haltCode`s do not apply. A suspected publisher-key compromise is handled by migration to a new manifest (§11.6 / §19.6 analogue), after which R.5 on the old key continues.

## R.9 Vectors (proposed, external, unfrozen)

- **Positive:** the recorded `test/fixtures/local-rekor-v2.json` (local log, TEST).
- **Negatives:** each `REKOR_*` failure of R.4, plus `public-log-write-refused`, `owner-ed25519-hashedrekord-refused-by-log` and `conflicting-statement-accepted-by-log` (an R.6 (c) witness, not a failure).
