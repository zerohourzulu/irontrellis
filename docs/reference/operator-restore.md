# Last night's backup is all I have

**Keep work stopped.** A restored gateway can show `NOT_STARTED` for a payment the provider already made. Sending it again can pay twice. A revoked grant can work again. An override can disappear.

Stop agents, hooks, gateways, scheduled jobs, outbox workers and other writers on every machine. Turn off retries. Keep healthy witnesses available for checks. Preserve what remains on each disk, including newer files, logs and unfinished work. Protect it like a key. Work in fresh private directories. Leave the backups intact.

## 1. Match the copies

Choose copies made during the same pause in writing. Match the [history and its files](operator-start-backups.md#file-inventory), including the pin, anchors, witness policy and queue, rotation files and storage markers, with the gateway configuration and complete storage, including packed records and relay work.

For all histories sharing a publisher and chain, find the outbox journal, reservations, signed transactions and clearances from that pause. Collect each account’s hook settings and enrollment, session and operator records, acknowledgements and override logs. Check shared records too. Keep later independent evidence.

Match owner, retired, session and connector keys or signer references to the heads they served. Keep secrets separate from general backups, the next owner key offline and witness tokens separate from redacted snapshots.

## 2. Find the latest history you can prove

In the commands below, replace placeholders such as `<snapshot>` with your own paths and values. Check a gateway snapshot with `irontrellis-mcp-ops verify --directory <snapshot>`. This checks the saved copy, not whether it is current. Before you restart from it, compare its head with independent evidence and settle pending jobs. A gateway without recorded calls may have no snapshot.

For a damaged witness, copy `checkpoints.jsonl` before `log.jsonl`. Keep the key and configuration separately. Run `irontrellis-witness check-log --data <dir> --verifier-key <key> --origin <origin>` offline on the copy. Compare it with later independent checkpoints before serving.

Compare the history ID, original owner keys, last position and hash, current owner and latest restrictions with independent records. Use the same history path throughout.

```sh
irontrellis --history <history> verify --expect-history-id <id> --expect-owner-key <key>
```

Repeat the key flag for each original owner. Review the notes even on success. Check every expected witness and the independent minimum policy. With two witnesses and quorum two, one answer can satisfy a read check.

A witness ahead detects missing entries but cannot supply them. Look for a newer matching copy. Never roll a witness back to make it agree. Restoring an old `<history>.witness.json` alongside the history can hide loss. If verification fails, keep work stopped. For `WITNESS_AHEAD`, check effects in step 3 before deciding about loss in step 4. For any other failure, including different heads at the same position, a split view, an invalid answer or an unreachable witness, stop and investigate.

## 3. Check what actually happened

**Keep the gateway stopped until you have checked each job since the backup with the provider.** After a restore, `NOT_STARTED` means only that this copy has no record of the job. Compare receipts and independent logs. Match payments by business reference. A missing attempt, expired session or new storage generation proves nothing about delivery. Hold uncertain jobs. Do not retry them under new IDs.

Compare the whole publisher account with signer and network records, including nonces and transaction IDs. An old outbox can show an already sent transaction waiting for its first send. Do not advance it. Without a send marker, reconciliation skips the network lookup but can record a halt. Refer discrepancies and uncertain signatures to the operator.

## 4. Restore controls before restarting

If you restore from a gateway snapshot, copy its files to the paths in its `gateway.json`. Put the owner key beside the history, and the session and gateway keys where `gateway.json` names them. Your tool server's own files aren't in the snapshot.

Check pending rotations and handovers. Compare revocations, prohibitions, limits, budget use and ended sessions with independent records.

**If a witness is ahead**, follow [Recovering from a detected rollback](witness-operations.md#62-recovering-from-a-detected-rollback). Only if no newer copy exists and the owner accepts permanent loss may the owner run `irontrellis --history <history> witness remove <url> --accept-loss --reason "<text>"`. This requires a verified answer from that witness and the current owner key. The old witness cannot rejoin this branch. If refused, stop and get help.

**Restore missing restrictions first.** For each missing grant revocation, run `irontrellis --history <history> revoke <grant>` and check the result. Do this before granting anything or recovering storage.

**No complete notes? Then trust no permission in the copy.** `irontrellis --history <history> handover <agent>` lists the grants in force; look in `irontrellis export` for grants that start later. Check which prohibitions depend on them. Then revoke each one, for every agent, and grant again what you still want, with new names: a name is never used twice.

**Check what was spent since the backup.** The copy doesn't know it, so `budget show` says too much is left. Used budget can't be entered into a history, and nobody may repeat calls to rebuild it. Compare calls, amounts and unfinished operations with the provider's records. If some are missing in the copy, lower the cap by them: `irontrellis --history <history> budget update <budget> --count-cap <old cap minus the missing calls>`, or `--amount-cap <old cap minus the missing amount>`. For a budget with periods you can instead wait until the present period has ended; if you lowered its cap, set the old one again then. If the provider's records are missing or disagree, stay stopped and get help.

Compare `irontrellis --history <history> dispositions show` and `irontrellis --history <history> dispositions record --dry-run` with the matching logs and signed history. A missing outcome can leave an override looking open. An entire override can vanish. “Not created yet” does not prove there was none. Check the actual effect before recording a conclusion.

Run `irontrellis --history <history> brief` for each account without `--from` or acknowledgement. Compare saved reports separately. An old mark can hide a gap.

Verify final paths, private permissions and the gateway’s storage binding. Review changed storage IDs separately. **After recovery the gateway can send again.** For replaced recorded storage run `irontrellis-mcp-ops recover-storage --config gateway.json --new`. For `GENERATION_UNPUBLISHED`, repeat without `--new` to publish the generation already recorded.

If sessions have ended, run `irontrellis-mcp-gateway renew --config gateway.json --fence`. **This makes every grant in the copy work again that hasn't reached its end date, also one that you withdrew after the backup.** So run it only after the steps above. A grant that has ended must be given again, with a new name.

If you accepted loss, add a new witness with `irontrellis --history <history> witness add <new-url> --verifier-key <key> --token <token>`. Recheck hook installation for each account and project, including Node, grants, keys and fail-open settings. Repeat verification. If the history has a witness, run `irontrellis --history <history> witness status`, require success and review every answer. Resolve any disagreement before restarting one component at a time. Enable automatic sending last. Keep the original evidence.
