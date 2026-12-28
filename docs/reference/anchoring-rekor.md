# Anchoring to a Sigstore Rekor v2 log

`irontrellis anchor --kind rekor` records a history's current head (its latest position and hash) in a Sigstore Rekor v2 transparency log (the tile-based log the `rekor-tiles` server runs). `irontrellis anchor verify` checks those records later, offline, against log keys you pin. This page says how it works, what a Rekor anchor proves, and what it does not.

Public Sigstore moved from Rekor v1 to Rekor v2. The Rekor anchor in 1.0.0-rc.2.3 built a request that a Rekor v2 log refuses (HTTP 400), and its default URL, `https://rekor.sigstore.dev`, is the Rekor v1 service. This release replaces it.

## What a Rekor anchor proves

A verified Rekor anchor is evidence that **the log accepted a hash and signed a tree that contains it, with the log's own key**. Here the hash is the hash of the owner's signed statement "the history's head is H at position p".

It does **not** prove:

- **Anything about the history's content.** The log never sees the history. It sees one hash. Whether the history is valid, whether its events were authorized, whether its state roots are right: none of that is checked by Rekor. `irontrellis verify` does that, and it is unchanged.
- **When it happened.** Rekor v2 gives no signed time: its entries carry `integratedTime: 0`, and its checkpoints carry no time. The time in `ANCHOR_RECORDED` (`anchoredAt`) is this machine's clock. A Rekor v2 anchor shows only that the entry was in the log when that checkpoint was signed, and orders it before the entries after it in the same log. (Rekor v1 receipts do carry a log-signed time, `integratedTime`; `anchor verify` checks and reports it for those.)
- **That nobody else sees a different log.** A log with one key can show different trees to different readers. Rekor v2 can be watched by witnesses, run by other operators, that cosign its checkpoints. This release checks and reports the cosignatures of the witnesses it is given (by default four named witnesses, staging or test witnesses by their operators' own account) but requires none, so it does not claim that nobody sees a different log.
- **That the history is the only one.** The log accepts any entry signed by any key. Logging a second, different head for the same position is not refused by the log.
- **That the log keeps serving.** Rekor v2 logs are sharded and old shards are frozen and turned down. A recorded receipt stays checkable offline with the pinned key, because the receipt holds everything needed.

## How it works

1. `anchor` asks the owner key to sign the current head (a head attestation, as for the local anchor log).
2. It logs a `hashedrekord` 0.0.2 entry whose artifact is the exact bytes of that signed attestation (canonical JSON). The entry is signed by a **publisher key**, an ECDSA P-256 key used only for this. The owner key does not sign for Rekor: Rekor v2 does not accept a plain Ed25519 signature over a digest, and the owner key stays reserved for the history.
3. The log answers with a transparency log entry: the logged body, its index, an inclusion proof, and a checkpoint (a signed note) for a tree that contains the entry.
4. Before anything is recorded, `anchor` checks the answer: the body is over this attestation and signed by the publisher key; the checkpoint is signed by the **pinned** log key and names the pinned origin; the inclusion proof takes the entry to the checkpoint's root; the entry's index is inside the checkpoint's tree. If any check fails, nothing is written to the history (the entry may already be in the log).
5. The receipt is recorded in an owner-signed `ANCHOR_RECORDED` event (`data.anchor: "rekor-v2"`). It holds the attestation, the entry as the log returned it, the publisher key, and the log's origin and key ID.

`anchor verify` repeats step 4 for every Rekor anchor in the history, using the log keys you give it, never the key named in the receipt. It also checks that the anchored head is a prefix of the file and that the attestation verifies against the owner keys in force at that head.

## Commands

```
irontrellis anchor --kind rekor --url <rekor-v2-url> --log-key <file|key> [--log-origin <origin>] [--publisher-key <file>] [--allow-remote] [--allow-public-log]
irontrellis anchor verify --log-key <file|key> [--log-origin <origin>] … [--publisher-key <file>]
```

- `--url` is required, unless `--log sigstore` or `--log sigstore-staging` names a public Sigstore log. Then the URL and the log key come from the Sigstore TUF documents this release pins (`conformance/sigstore-trust/`: production targets v14, staging targets v28, each document checked against its targets hash). The log is the signing config's Rekor v2 URL valid at the time of the write, with the trusted root's key for that URL. The output names the targets version and the trusted root's hash. `--allow-public-log` is still needed. `anchor verify --log …` trusts every Rekor v2 log of that environment's trusted root, so receipts from an older shard still verify.
- `--log-key` pins the log's public key: a PEM file, the key as base64, or a C2SP note verifier key (`<origin>+<hash>+<key>`). Ed25519 and ECDSA P-256 log keys are supported. `--log-origin` is the checkpoint origin (the server's `--hostname`); a note verifier key already names it. For `anchor verify`, repeat `--log-key` (and `--log-origin`, in the same order) for each log you trust.
- By default every entry is signed by a fresh publisher key made for it and then dropped, so the key doesn't link your entries; the receipt keeps the public key, and the entry is tied to the history by the attestation hash, not by the key. The key is the only thing this hides: the anchored digest and when you anchor are still visible in the public log, so the same attestation anchored twice, or entries that arrive in a recognizable rhythm, can still be linked, and the log's operator sees the address each entry comes from. `--publisher-key <file>` uses a fixed key instead, created on first use (mode 0600): every entry it signs is then linkable to the others. `anchor verify --publisher-key` additionally requires every entry to be signed by that key.
- Only a log on this machine is allowed by default. `--allow-remote` allows another host (https only). `--allow-public-log` is needed for the public Sigstore logs (`*.sigstore.dev`, `*.sigstage.dev`): entries there are public and permanent, and anyone watching the log can see when entries arrive (with a fixed `--publisher-key`, also which entries belong together). The Rekor v1 hosts `rekor.sigstore.dev` and `rekor.sigstage.dev` are always refused with an explanation, and a server that does not serve `POST /api/v2/log/entries` gets an error that says it may be a Rekor v1 log.

**Consistency between anchors.** When the history already holds an anchor in the same log, `anchor` reads the log's tiles (C2SP tlog-tiles, at `<log URL>/api/v2/tile/…`, where Sigstore's Rekor v2 logs serve them) and derives an RFC 9162 consistency proof from that anchor's checkpoint to the new one. It checks the proof against both signed roots before anything is recorded, and keeps it in the receipt. A proof that does not verify, or a tree smaller than before, refuses the anchor with `REKOR_CONSISTENCY_INVALID`: the log is not consistent with what it showed this history earlier. The new entry is already in the log, but the history records nothing. If the tiles cannot be read, the anchor is recorded and both its output and its receipt say the proof is missing. `anchor verify` checks every recorded proof offline against the earlier receipt's checkpoint and reports each anchor as consistent, not checked (and why), or failed. A failed proof fails the anchor. The first anchor in a log has nothing to be consistent with.

**Witnesses.** Witnesses cosign a log's later checkpoints, not the one returned with an entry. With witnesses to look for, `anchor` reads the log's latest checkpoint (`GET <log URL>/api/v2/checkpoint`) and checks it under the pinned log key. It proves from the tiles that this checkpoint extends the entry's tree, and keeps it in the receipt with the witnesses whose C2SP `cosignature/v1` cosignatures verify. A latest checkpoint that does not extend the entry's tree refuses the anchor (`REKOR_CONSISTENCY_INVALID`). One that cannot be read, or does not cover the entry yet, is noted in the receipt. `--witness <name>+<keyID>+<key>` names a witness; repeat it for each one. With `--log sigstore` or `sigstore-staging`, the default is four witnesses whose cosignatures were on the production checkpoint of 04 November 2026: IPng `krabbel.ct.ipng.ch`, Mullvad `witness.stagemole.eu`, TrustFabric `staging.witness.transparency.goog/ring-any-bells` and Geomys `witness.navigli.sunlight.geomys.org`. Each key comes from its operator's own published source. Every one is a staging or test witness by its operator's account, and Sigstore publishes no witness set or threshold yet. So the witness set is the verifier's choice, and the threshold is too. `anchor verify` says "cosigned by N of the configured witnesses" and requires none by default. A `cosignature/v1` cosignature signs the witness's time with the checkpoint, so each verified witness's time is shown as that witness's time over that checkpoint (its own clock, not the TSA's). `--witness-threshold <n>` fails an anchor with fewer cosigners (`REKOR_WITNESS_THRESHOLD`).

**Time.** Rekor v2 signs no time, so a Rekor anchor alone shows none. With `--log sigstore` or `sigstore-staging`, `anchor` asks that environment's RFC 3161 timestamp authority (TSA) for two times. That authority is `timestamp.sigstore.dev` (or `timestamp.sigstage.dev`), from the pinned signing config. Its certificate chain comes from the pinned trusted root: P-384, limited to time-stamping. The production certificates expire in April 2035, the two staging chains in June 2027 and March 2035. `--tsa-url <url> --tsa-chain <file>` names another authority. Each request sends the TSA a SHA-256 digest and a fresh random nonce, nothing else:

- the first is over the digest the entry logs (SHA-256 of the attestation's canonical bytes). Its time, T1, shows the attestation existed by then. It does not show when the log included the entry: a token over the same attestation could have been obtained before the entry existed.
- the second is asked once the inclusion proof has verified. It is over SHA-256 of the exact signed checkpoint the proof verified against, and the receipt keeps that checkpoint with it. Its time, T2, shows the log contained the entry by then.

The output says `attestation existed by: <T1> (TSA's time)` and `log contained the entry by: <T2> (TSA's time over the checkpoint)`. Both are the TSA's times (`genTime`), never the log's.

Each token is verified before it is kept, to the pinned chain under the supported profile: exactly that chain, every link checked, CA rules (and path length limits) on every certificate above the leaf, a critical time-stamping-only key usage on the leaf, every certificate valid at `genTime` (kept exactly as signed, never rounded), a leaf key the signature algorithm accepts (ECDSA with SHA-256 or SHA-384 on a P-256 or P-384 key, the digest being the one the algorithm names; Ed25519 with an Ed25519 key; nothing else), and one ESS signing-certificate binding naming the leaf.

If the authority cannot be reached, or an answer does not verify, the receipt notes it and holds no time for that request; a missing T2 is said, never inferred. A refused token is kept in the receipt as evidence only (`rejectedToken`, with the nonce sent), so the refusal can be checked again offline; it never counts as a timestamp. An answer that is too large may leave only the reason. The receipt fields are `attestationTimestamp` and `checkpointTimestamp`.

`anchor verify` checks both offline against the pinned chains: those of the named Sigstore environments, or `--tsa-chain <file>` (a PEM file, leaf first). It refuses a checkpoint token kept with another checkpoint than the inclusion one (`REKOR_CHECKPOINT_TIMESTAMP_NOT_INCLUSION`), over another digest (`REKOR_CHECKPOINT_TIMESTAMP_INVALID`), or over the attestation (`REKOR_CHECKPOINT_TIMESTAMP_WRONG_SUBJECT`). `--require-timestamp` fails an anchor unless both verify.

`anchor verify` exits 0 only when every Rekor anchor in the history verifies. A receipt that does not verify is `FAILED`, with `REKOR_*` codes. A receipt in a shape this release cannot check is `UNRECOGNIZED`. Both exit 1.

**Everyday `verify`.** `irontrellis verify` also reads the history's Rekor receipts and checks them offline with the same code as `anchor verify`: the entry, its inclusion proof and checkpoint, both timestamps, consistency, and witnesses. It reports each one in the same wording.

- `verify`'s trust is what this release pins: the Sigstore production and staging logs, their timestamp authorities, and the default witness set, with no threshold. `--log-key` (with `--log-origin`), `--tsa-chain` and `--witness` add to it. A receipt from a log outside that trust is reported as not checked (`REKOR_NOT_CHECKED`, a note), and so is a token from a timestamp authority outside it.
- A receipt whose log origin is trusted but which does not verify fails `verify` with `REKOR_ANCHOR_UNVERIFIED`, exit 1. That includes a trusted origin under another key. A history with no Rekor anchor verifies exactly as before. Receipts sit inside the owner-signed `ANCHOR_RECORDED` events, so an edited receipt breaks the history's signatures (`CONTROL_AUTHORIZATION_INVALID`); it cannot be turned into "not checked".
- When the history records anchors, `verify` prints `anchors: N verified, M not checked, K failed`. Each anchor is counted from its own receipt.
- A local anchor is verified when an anchor log with the file name its receipt gives (`<history>.anchors` or any `--anchors-file`) holds the exact entry: its hash, the anchored head and the owner's signature. A readable log without that entry fails `verify` (`LOCAL_ANCHOR_ENTRY_MISSING`, exit 1); an absent or unreadable log counts as not checked. An entry for the same head that differs (another entry hash) fails as `LOCAL_ANCHOR_ENTRY_MISMATCH`.
- After an accepted rollback, move the old anchor log aside and keep it: the next `anchor` starts a fresh log of the same name, and the anchors recorded before the rollback name the old one. Pass the archived log with `--anchors-file <path>` whenever you verify, under any file name; it counts only on the exact entry, never on its file name.
- If the archived log is lost, `--accept-missing-anchor-entries` counts entries that are truly missing as not checked on that run only. It is your explicit choice, nothing is stored, and `--require-anchor` still fails them. It never covers an unreadable or invalid log, a different entry, rollback evidence or a Rekor receipt.
- A Rekor anchor counts as its receipt check says; a custom anchor's receipt is not read, so it counts as not checked.
- `--require-anchor` fails `verify` (`ANCHOR_REQUIRED`) unless there is at least one anchor and every anchor is verified. It counts only the anchors in the file it checks and doesn't ask the log for later ones: an older copy passes with its older anchors. `--require-timestamp` fails it (`REKOR_TIMESTAMP_REQUIRED`) unless every Rekor anchor has both timestamps verified.

## Finish recording an accepted entry

When an anchor override needs several owners, pass `--cosign-dir <private-directory>`. The initial request identifies the log, publisher, any timestamp authority, the head digest and each override comment. Each additional owner runs the printed `irontrellis cosign` command against an independently trusted history and stays attached. Once the log responds, the owners sign the actual receipt-bearing event and each disposition under its own threshold.

After verifying a Rekor response, the CLI saves the receipt beside the selected history as `<history>.anchor-receipt.<attempt>.json`. If the local append fails or another writer advances the head, keep that file. For an override, `irontrellis dispositions show` identifies the pending attempt and verifies the receipt. Use the same history and disposition log for completion.

```sh
irontrellis anchor --complete <attempt> --history <history>
```

For a multi-owner policy, also give `--cosign-dir` and have the owners verify the current head before signing. Completion checks the original owner's seal, the pinned Rekor key, the anchored prefix and the original intent lines. It signs under the current policy and records the receipt and dispositions together. Repeating completion after success returns the existing anchor. Both operations use the saved evidence and contact neither Rekor nor the timestamp authority (TSA).

If transport started and no verified receipt was saved, delivery is uncertain. Keep the original intent open while investigating the log. Use `anchor --complete` with a retained receipt or verified archived entry. If the receipt is unavailable and you choose to give up recovery, use `anchor --abandon` with the attempt ID and your reason. The disposition preview and the disposition record both list unresolved anchor intents and skip them, and process the other eligible intents.

With `--json`, the error of an `anchor` command that leaves an attempt open can give the next steps in `error.context.recoveryAdvice`. It is text of several lines, with each command on its own line. Replace `<file>` or `<why>` before you run one.

If the log accepted the submission and its reply was lost, keep the original intent open.

- An independent monitor can supply a JSON file containing `{"entry": ...}`, where `entry` is the full Rekor v2 TransparencyLogEntry with its inclusion proof and signed checkpoint. Run `irontrellis anchor --complete <attempt> --archived-entry <file>` against the original history and disposition log. For an attempt with a previous checkpoint in that log, supply `consistencyProof` as an additional array of base64 hashes connecting the two checkpoint sizes. The command verifies the pinned log, owner attestation, publisher and exact signature sent by this attempt. It records the entry offline under the current owner policy.
- Fresh Rekor submissions wait until the original attempt has been recorded or explicitly abandoned. The refusal names the attempt and its original journal, including when the retry selects a different journal.
- If the submitting command has finished and you choose to give up local recovery, run `irontrellis anchor --abandon <attempt> --reason "<why>" --history <history> --disposition-log <original-journal>`. This records an unknown external outcome. A fresh submission can create another permanent entry.
- Preserve the signed dispatch journal and the history’s `.anchor-pending.json` reference when backing up. Older attempts without a dispatch seal need their original retained receipt.

If the original dispatch journal is lost, first confirm that the original submitting command has finished. Restore its journal from backup if possible. Otherwise run `irontrellis anchor --abandon <attempt> --lost-journal --reason "<why>" --history <history> --disposition-log <original-journal>`. If the pending reference identifies a writer on another host, confirm that its process has stopped and add `--writer-gone`. The owner signs that statement with the decision. This preserves the owner's signed decision beside the history in `<history>.anchor-abandoned.<attempt>.json`. Keep that file with the backup. The original entry may already be public, and a new submission can publish another entry.

A refused connection or failed DNS lookup closes the attempt as undelivered. Correct the URL and retry. For an HTTP 409 with a recognizable AlreadyExists reply, obtain and verify the original entry through archive completion. Other error responses, including HTTP 400, proxy errors and unreadable replies, leave delivery uncertain. The Rekor v2 create-entry operation documents a success response and a generic error (see the [Rekor v2 OpenAPI definition](https://github.com/sigstore/rekor-tiles/blob/main/docs/openapi/rekor/v2/rekor_service.swagger.json)).

A pending receipt is bound to the history file’s resolved path and to the resolved path of any disposition journal used for the attempt. Keep those files at their original paths until `anchor --complete` succeeds.

For archive recovery, `anchoredAt` is the local time recorded at the original handoff. The log entry proves inclusion. Witness and timestamp evidence missing from the original response is reported as unavailable. Completion and retry send zero requests to the log and timestamp service.

If the history head changes after Rekor answers an approved submission, the receipt marks any timestamps still to be requested as unavailable. Completing the anchor later cannot recover those timestamps.

## Older receipts stay readable

Histories with `ANCHOR_RECORDED {anchor: "rekor-v2"}` events written by earlier releases open and verify exactly as before. `anchor verify` reads three receipt shapes:

| Shape | Written by | Artifact | Checked |
|---|---|---|---|
| `irontrellis-rekor-v2-receipt/1` | this release | the signed attestation's bytes, signed by the publisher key | checkpoint, inclusion, body, publisher signature, attestation |
| a bare Rekor v2 entry | 1.0.0-rc.2.3 (only if some log accepted it; a real Rekor v2 log refuses it) | the 32-byte attestation hash, signed by the owner's Ed25519 key | checkpoint, inclusion, body, owner signature |
| a Rekor v1 `LogEntry` | no IronTrellis release; read only | the same as 1.0.0-rc.2.3 | checkpoint (ECDSA, shard origin `<name> - <tree>`), inclusion, signed entry timestamp, owner signature |

This release never writes to a Rekor v1 log.

## How it was tested

Tested against local rekor-tiles servers, and once against Sigstore's staging and production logs (04 November 2026); the tests check those runs' receipts offline.

```
git clone https://github.com/sigstore/rekor-tiles && cd rekor-tiles
go build -o rekor-server-posix ./cmd/rekor-server/posix
openssl genpkey -algorithm ed25519 -out log-priv.pem && openssl pkey -in log-priv.pem -pubout -out log-pub.pem
./rekor-server-posix serve --http-address=127.0.0.1 --http-port=3003 --grpc-address=127.0.0.1 --grpc-port=3004 \
  --hostname=rekor-local.irontrellis.test --storage-dir=$PWD/log --signer-filepath=$PWD/log-priv.pem --checkpoint-interval=1s
```

The live tests run when these are set (otherwise they are skipped):

```
REKOR_LOCAL_URL=http://127.0.0.1:3003 REKOR_LOCAL_LOG_PUB=<rekor-tiles>/log-pub.pem REKOR_LOCAL_ORIGIN=rekor-local.irontrellis.test \
  pnpm --filter @ramex-labs/irontrellis test
```

This runs `packages/core/test/rekor-v2-live.test.mjs`; `packages/cli/test/rekor.test.mjs` has live tests too.

`packages/core/test/fixtures/record-rekor-v2.mjs` re-records the offline fixtures (`rekor-v2-local.json`) from two local servers, one with an Ed25519 key and one with an ECDSA P-256 key. The offline tests use those fixtures and an in-process log (`test/helpers/fake-rekor.mjs`).

## Not done in this release

- Witness cosignatures are checked and reported, but none is required by default (the named witnesses are staging witnesses), so "no split view" is never claimed.
- The public Sigstore Rekor v2 logs were used only for the approved runs of 04 November 2026. Their log keys are published in Sigstore's trusted root; use `--allow-public-log` deliberately.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
