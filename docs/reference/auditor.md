# What you can check yourself, and what you can't

A replay explains the recorded decisions in this copy. Compare the history ID, first public keys and latest head with independent records, and payments with the provider's records.

**What to ask for.** H is the copied history file. Ask for H, `H.head` and, if it exists, `H.anchors`. That is enough for every command here. Don't accept `H.witness.json` (it can hold the client's witness token) or any key file. Never use `--accept-rollback`, even if a message suggests it.

**Before you start.** Work on a private copy: the commands write files beside it. They also contact the witness that the copy names, so check its address and key first. A witness that the client runs itself adds nothing to the client's word. For a first look without network, add `--no-remote --reason "first look"` to `verify`. That can't detect an older copy. Read `ok`, `failures` and `notes`, even on exit 0. Start with the first three questions.

## Is this the right history?

`irontrellis verify --history H --json --expect-history-id ID --expect-owner-keys FIRST`

Get ID and FIRST independently of the copy. FIRST lists every first public key, one per line. `identity.confirmed: true` means that both match, even after a key change. If `laterOwnerKeys` appears, you were given a later key: ask for the first ones.

## Is anything missing?

`irontrellis verify --history H --json`

Look for `ok: true` and `pinnedAttestation: VERIFIED`. This checks continuity inside the copy. A shorter history with its older `.head` can still pass when no witness is asked. Ask for independent records of the latest head. Look in business records for actions never logged.

## Is this the newest copy?

`irontrellis witness status --history H --json`

Only `remoteStatus: OK`, where every entry under `remote` has `status: OK` and a `latest` that equals `head` in position and hash, is an answer: these witnesses report nothing later. With several witnesses `remoteStatus` is `OK` as soon as enough of them answered: one that is `UNREACHABLE` or `UNREGISTERED` may hold a later head. `witnessedPosition` and `unwitnessedEvents` can come from the copy itself. `UNREACHABLE` and `NO_WITNESS` leave the question open. `ROLLBACK`: the witness holds another or later head, so ask for the current copy.

## Who allowed the action, and was it within limits?

`irontrellis why --intent I --history H --json`

`irontrellis responsible --intent I --history H --json`

I is the intent ID of the admitted action. `why` names the grants, `responsible` who acted.

If `request` shows an `amount`, compare it with `maxAmount` in the grant. **Calls through a gateway set up with `gateway.json` carry no amount in the history.** For them, ALLOW means permission, count and time only. The amount is in the client's `.attempt.json` for that call, which is the client's own evidence: compare it with the provider's records. ALLOW doesn't show that anything was carried out.

## Was it paid exactly once?

No command can answer this. Ask for the client's attempt and outcome records for I and the provider's settlement statement. Match reference, payee, currency and amount. Count settlements and reversals.

## Who holds the keys?

`irontrellis owner status --history H --json`

Compare the public keys with the client's records of key changes. `custody` with `level: OK` only says that the key isn't on your machine. Ask for a signed statement of who holds each key, never for a private key.

## What does a witness receipt prove?

Get the witness's verifier key V independently. Save this as `check-receipt.mjs` where the npm package `@ramex-labs/irontrellis` is installed:

```js
import { readFileSync } from "node:fs";
import { verifyWitnessReceipt } from "@ramex-labs/irontrellis";
const [file, key] = process.argv.slice(2), given = JSON.parse(readFileSync(file, "utf8"));
const receipt = given.receipt ?? given, result = verifyWitnessReceipt(receipt, [key]), entry = receipt.entry;
console.log({ ok: result.ok, reason: result.reason, kind: entry?.kind, historyId: entry?.historyId, head: entry?.signedStatement?.statement?.head });
```

`node check-receipt.mjs RECEIPT.json V`

`ok: true` means that this entry is in the witness's signed log. A receipt of another history is `ok: true` too: compare `historyId` with your copy and, when `kind` is `HEAD`, `head` too. Other kinds show no head and say nothing about your copy's head. Read `ok`, not the exit code. Later heads may exist.

## What does an anchor prove?

`irontrellis anchor verify --log sigstore --history H --json`

This checks recorded receipts from Sigstore's public log without network. Each anchor has its own `status`. `VERIFIED` on one shows that the log included the head at that anchor's position, not later events: compare that position with `head`. For another log, give its key with `--log-key` instead of `--log`. `NO_REKOR_ANCHORS`: there is none. An anchor named `local-head-file` is the client's own file, not outside evidence, although `verify` counts it as verified.
