# Backup files and verification command contracts

This page is the exact reference for backing up and verifying a history: which files belong with it, what each one holds, and what `verify`, `repin` and `anchor` print and refuse. How to choose what to back up, and how to restore, is in the [operator guide](../OPERATOR.md#2-backups). This page makes no new claim about how the software runs or how fast it is.

If your latest copy may be out of date, follow [Last night’s backup is all I have](operator-restore.md) before restarting any writer.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## File inventory

| File | Required role and boundary |
|---|---|
| `<history>` | Append-only JSONL history; immutable complete lines end in `\n` |
| `<history>.head` | Matched pinned head and owner attestation; missing, malformed or mismatched pins are not ordinary restore success |
| `<history>.owner-key.json` | Current key file or signer reference; contains secrets for a file key, not for a reference |
| `<history>.owner-next-key.json` | Committed next-key material/reference; a file key belongs offline, outside ordinary host backups |
| `<history>.owner-key.<keyId>.retired.json` | Retired key archive used for statements a witness still needs, including a later-added witness |
| `<history>.anchors` | Local anchor log; independent copies can be passed as `--anchors-file` |
| `<history>.witness.json` | Policy, registration tokens, remembered checkpoints/answers and queued work; no private keys; mode 0600 |
| `<history>.dispositions.jsonl`, `<history>.dispositions-binding.json` | Log of the overrides used on this history, and the record that names that log by its full path. After a restore, a move or a copy to another folder, give `--disposition-log <history>.dispositions.jsonl` once |
| `<history>.reader-pins` | Disposable pin cache that only speeds up opens; a restore works without it, and `checkpoint cosign` writes a new one |
| Session key files, such as `<history>.sessions/` | Needed separately to resume retained sessions |
| Gateway `storage` | Retained attempt and reply records used to reconcile outcomes |

Key files and witness tokens are different questions. A snapshot leaves out key files, but that tells you nothing about tokens: `<history>.witness.json` can hold registration tokens, and what a gateway snapshot does with them is in [gateway operations](operator-integrations-platforms.md#gateway-operations). Do not infer that tokens are absent because keys are.

## What to save for each role

Stop writers and configuration changes together. Let pending work finish. Save the history files above and add every role you use. Record actual paths and access restrictions. Keep an independent record of the latest head, revocations and provider receipts.

**One owner using hooks.** Save each project’s `irontrellis-hook.json`, its host-specific policies, each user policy at its configured path and the host settings that invoke the hook. On macOS and Linux, save the account’s `~/.irontrellis/guard/account.json` privately, even if you changed `IRONTRELLIS_HOME`. Treat it as a record of past approvals. Protect `<history>.connector.json` separately. Keep pending connector files for review. Keep the next owner key offline, apart from the current key and ordinary backups.

**Gateway.** Save `gateway.json` and the entire configured storage folder for every case sharing this history. Keep `irontrellis-storage-generation.json` in storage together with all matching `<history>.attempt-storage-<hash>.json` files beside the history. Protect the files named by `keyFile` and `connector.keyFile` outside the case. For HTTP, save the private policy folder separately, including `policy.json`, `binding-<hash>.json` and `token-<hash>.json`. Policy alone misses later denials. Keep job IDs and receipts from the provider so you can check uncertain outcomes without repeating work.

**Witness server.** Save `config.json` and the origin. Protect `witness-key.json` separately. Copy `checkpoints.jsonl` first, then `log.jsonl`. Run `check-log --data <copy>` offline on the copy. Even a valid log can be old. Compare the identity and latest position with checkpoints clients kept independently.

## What must stay out of service

- Never put an older history, owner key or witness log back into service over newer state.
- Never use old approvals or denial lists to grant access. Account for later revocations first.
- Never put old job records over newer ones or retry an uncertain job to see whether it ran.

If any gap remains, keep affected work stopped and follow [Last night’s backup is all I have](operator-restore.md).

## CLI outputs and flags

| Command / flag | Contract |
|---|---|
| `irontrellis verify [--json]` | Replays once, rereads hashes/links/prefixes, checks signatures, pin and anchors; `ok`, `failures`, `notes`; exit 0 iff `ok`, otherwise 1. Ordinary verification is read-only and needs no key. |
| `--anchors-file <file>` | Consults an additional local anchor log; `<history>.anchors` is consulted whenever present |
| `--expect-history-id <0x…>`, `--expect-owner-key <0x…>` (repeatable) or `--expect-owner-keys <file>` | Checked first: refuses a history whose id or first owner key set (compared as a set) is not the published one, with `HISTORY_ID_MISMATCH` / `OWNER_KEYS_MISMATCH`; without them the identity is read from the file and the report says it is unconfirmed. `export verify` takes the same options |
| `--no-remote` | Skips the witness check normally made by witness-aware CLI verification |
| `--allow-unreachable-witness` | Accepts an outage as a note; does not accept rollback, split view or invalid signed evidence |
| `--allow-unpinned` | Missing pin/attestation may be a note for inspection; does not enable writes |
| `irontrellis repin` | Updates attestation of a valid pinned prefix; refuses rollback or an unattested pin with `REPIN_REFUSED` |
| `verify --accept-rollback` / `repin --accept-rollback` | **Never use it in an audit:** ordinary `verify` only reads, but this option accepts loss and can replace the saved pin. It records `rollbackAcceptedAt` and the previous pin; without a usable owner key the replacement is unattested and readers still refuse it |
| `irontrellis anchor [--kind local] [--anchors-file <file>]` | Signs the head, appends to the selected log, records `ANCHOR_RECORDED`; the receipt's filename must be available to verification or `ANCHOR_LOG_MISSING` results |
| `irontrellis anchor --kind rekor` | Writes to a Rekor v2 log (`--url`, `--log-key`); tested against local rekor-tiles servers, and once against Sigstore's staging and production logs (4 November 2026); the tests check those runs' receipts offline. `anchor verify` checks the receipts offline; local verification cannot enumerate the remote log. By default each write uses a fresh publisher key and discards it. If you used `--publisher-key <file>`, protect and back up that file separately. |
| `python -m irontrellis verify history.jsonl` | Legacy/format-1 verifier; refuses a format-2 file; independent chain/signature/migrated-prefix check; does not consult `.head` or `.anchors`, so a valid truncated prefix may be `ACCEPTED` |

`anchor` and `repin` wait about 1.5 seconds for the writer lock and do not submit the same anchor twice. A new anchor adds one anchor event, plus any disposition records written with it, and remains admissible under the documented event-budget rules. These are command limits, not measured performance claims.

A writer without an owner key carries the previous owner attestation; verification reports `PIN_ATTESTED_EARLIER`. A KMS writer can temporarily do the same until its signature arrives. `owner.flush()` waits for pending work; a failed or interrupted flush does not mean the event was undone. Full pin fields and codes are in [signing contracts](api-observations-signing.md).

*Last reviewed: 09 December 2026. This page is revisited at each release.*
