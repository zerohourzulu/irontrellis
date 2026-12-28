# Upgrading from 1.0.0-rc.4

**Use this order for each history.** Pause work everywhere. Check for an open key change. Back up. Upgrade witnesses, then all writers together. Upgrade the HTTP router before its backends. Resolve the key change with the new edition. Check the history and hooks before restarting.

On one computer without witnesses, skip the witness steps. Replace placeholders including the brackets.

## Before the day: check your scripts and settings

These can stop an installation that works today.

| Who | Check |
|---|---|
| Services | The gateway and evidence commands need Node 22.18.0 or later and exit 2 below it. Start them by their command name: the files behind the names moved to `bin`. |
| Coding-agent hooks | An unapproved file named `irontrellis-hook.<host>.json` in a project now blocks calls there. Run `irontrellis doctor` in each project; it has new failures. |
| Hooks after a key change | A hook no longer finishes an open owner key change. Until the owner has run `irontrellis witness sync`, sessions and calls that must write are refused. |
| Hooks on Windows | A read-only history blocks tool calls even with `failOpen`. Point the hook at the successor history. |
| New Claude Code policies | After `init --force`, reading an MCP resource needs a `call-mcp` grant for its server. |
| Migrated histories | Calls already failed for sessions without expiry. Admit replacements with an expiry. |
| Owner scripts | Exit 4 means the event is recorded and a later step found a problem (`COMMITTED_WITH_FINDING`). Never retry on 4. |
| Key-change scripts | Both `owner rotate-key` and `owner recover` can exit 0 after finishing an earlier change instead of yours. Check the JSON for `finishedEarlierChange: true`. |
| Set-up scripts | `init` and `migrate` refuse `--public-key` beside `--owner-key-ref`. |
| Check scripts | `verify --report-lines` refuses options that name trust, such as `--expect-history-id`. For a format-2 history its `ok` is `null`. |
| Monitoring | `brief --exit-status` returns 20 when the history can't be opened. |
| Job repair | `irontrellis-mcp-ops reconcile-fenced` returns 2 when nothing is settled, even with JSON on stdout, and 4 when the write is unconfirmed. |
| Hook set-up scripts | `init --force` refuses a configuration that names another existing history, unless you pass `--history`. The hook also protects the files of the account's other projects, more key files and more package-manager commands. Ordinary jobs that touch them are refused. |
| Session cleanup | `session list` and `session release --all` exit 1 when a session file can't be read. They still print what they could read or release. `init` refuses `--expires` without `--allow`. |
| Version and help probes | `--version` or `--help` beside another argument exits 2 and does nothing. |
| Prohibitions | `prohibit` refuses an end in the past, and `*` or `?` in an action or resource without `--literal`. |
| Budgets and clock | `budget declare` refuses `--carry-unused` without `--amount-cap`. `doctor` fails a history dated ahead of the clock (`HISTORY_TIME_AHEAD`). |
| Co-signing | A request whose deadline has passed ends with `COSIGN_TIMEOUT`. |
| Doctor in monitoring | `doctor` fails when a witness has lost the history, and says `NOT_CHECKED` where it could not look. |
| Witness monitoring | A witness server that has lost its data folder or its lock stops writing and signing. `/healthz` then answers 503. |
| Withdrawals | Lifting a prohibition, or withdrawing a permission that a prohibition depends on, now waits like a grant for the witness and a handover. |
| Gateway tools | `revoke`, `snapshot` and `recover-dead-host` refuse `--config` beside another `--history` or `--storage`, with exit 2. |
| Cooperative gateway tasks | A job whose task was cancelled before it started could still be started by an ordinary call in 1.0.0-rc.4. After the update it stays closed: the call is refused with `OPERATION_CONFLICT` and nothing is sent. New work needs a job with a new business key. |
| Python | Building the package needs setuptools 77.0.3 or later. `survives` exits 2 for an agent or a time that isn't valid. |
| Services with a required witness | A call can wait for a fresh answer of the witness before it runs. Allow for it in time limits. |
| Witness log readers | A page of `GET /v1/entries` can end early at 3 MiB. Go on from the number of entries received. |

## 1. Stop every writer

List every host using this history. Stop new traffic, agent sessions, hooks, gateways, owner commands and scheduled syncs. Disable automatic restarts. Confirm each stopped. Updating installed files leaves running programs alive. Record unfinished jobs and keep uncertain calls paused.

## 2. Check for an open owner key change

For a witnessed history, use this read-only check in 1.0.0-rc.4.

```sh
irontrellis --history <history> witness status
```

Read the answer even on exit 0. “Prepared rotation … is outstanding” or a pending change in `rotationPending` means the change is open. If unsure, treat it as open.

**Do not finish it in 1.0.0-rc.4.** Keep every 1.0.0-rc.4 program with owner access stopped. Starting a hook session or gateway can lose the pending record. Even `witness sync` can delete staged keys and say SYNCED before a witness records the change. Don't follow the advice that 1.0.0-rc.4's `irontrellis doctor` prints for `KEY_FILE_PENDING`.

## 3. Preserve a recovery copy

Protect the copy before writing it. Preserve the history and its side files together, including the pin, witness settings, receipts, key bundles and pending files. For a file-based key change keep all three files beside the history in the protected copy.

- `<history>.rotation.pending.json`
- `<history>.owner-key.pending.json`
- `<history>.owner-next-key.pending.json`

Restrict access as for private keys. Preserve current, next and retired key material under your custody policy. Save hook settings, gateway configuration, storage and queues. When no change is open, verify the expected history ID and take a gateway snapshot if applicable.

```sh
irontrellis --history <history> verify --expect-history-id <id>
irontrellis-mcp-ops snapshot --config <gateway.json> --directory <new-directory>
```

The snapshot omits keys. Stop on any discrepancy. Have each witness operator stop the service and preserve its data before updating it.

## 4. Upgrade while traffic is paused

1. Install and start the new witnesses.
2. Update readers before enabling writes. Install the matching owner tools, hook and gateway packages on every host. Check each installed build. Verify a separate copy with the new reader before using it on the live history. Keep the saved original untouched. Switch all writers of a history together as required by [witness operations](witness-operations.md). A forgotten 1.0.0-rc.4 host can still write.
3. Upgrade the HTTP router first or with its backends. A 1.0.0-rc.4 router with a new backend can return 401 after work has happened. Signing in and repeating the request may perform the work twice. A 502 or 504 also leaves the outcome uncertain. Check provider records before retrying.

## 5. Finish the change with the new edition

For a witnessed history make the new edition’s sync the first owner command. Keep other writers stopped.

```sh
irontrellis --history <history> witness sync
irontrellis --history <history> verify --expect-history-id <id>
irontrellis --history <history> witness status
```

If sync says `QUEUED` or `WITNESS_UNAVAILABLE`, read the whole message. If a key file is missing or refused, stop and preserve the pending files. If the only problem is that witnesses did not answer, retry `witness sync` when they answer. If a revocation cannot wait, stop the agent’s programs now.

Require SYNCED, VERIFIED, agreement with independent checkpoints and no outstanding rotation. Stop on an alarm.

`ROTATION_CHECKPOINT_MISSING` alone means a new owner key lacks a signed checkpoint. Once the checks above pass, run `irontrellis --history <history> checkpoint create` with each named key signing as directed. Repeat the checks after this write.

## 6. Check before restarting

For each hook entry preview installation with its original scope and settings. For example, from the project folder run

```sh
irontrellis-hook install claude-code --scope project --dir <absolute-project-path>
```

Review changes before repeating with `--write`. On macOS and Linux, reinstall hooks or plugins and confirm they start the new edition.

Run `irontrellis doctor <history>` from the project folder, including in scheduled jobs. Running from home can report HOOKS_USER_POLICY_INSIDE if the account policy is under home. Resolve each failure. Verify every history. Start one session, check a completed job against its saved result, then try one new job before resuming traffic.

## If a witness is ahead after a lost change

Stop everything and preserve the files. WITNESS_AHEAD can also mean missing history. Locate the latest trusted copy. If the three pending files survive, have the owners confirm the histories match and recover the matching set together. Never overwrite an existing set.

Only if recovery is impossible, no later history exists and the owners explicitly accept permanent loss of those witnesses’ protection, name **every witness holding the change in one command**. They must be reachable. For two witnesses the command is

```sh
irontrellis --history <history> witness remove <url-1> <url-2> --accept-loss --reason "key change lost"
```

Verify again. This does not recover lost keys. The removed witnesses cannot return for this history.

## Going back

Never downgrade mid-change. Stop all writers together. Check compatibility before switching back. Ordinary rotations alone did not prevent 1.0.0-rc.4 reading the witness log in the upgrade walk. A repair entry replacing a head with an incorrect time can prevent it. Never restore older logs or histories to force a downgrade. A backup cannot undo a finished rotation or a provider’s work.
