# Monitoring fields, failure codes and recovery command contracts

This page is the exact reference an operator needs while watching a history and answering an incident: the fields to monitor, the bounds of format 2, the alarms a sign-in briefing raises, every verification failure code and the recovery commands. The order of the response is in the [operator incident playbook](../OPERATOR.md#6-incident-playbook): follow it there, and look up the exact codes and commands here. This page states exact fields, codes and commands; it is not a new test of the engine or of its performance.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## Monitoring fields

| signal | where | meaning |
|---|---|---|
| `capacity.mode` | `irontrellis capacity`, `irontrellis-mcp-ops inspect`, `owner.capacity()` | `OPEN`, `CONTROL_ONLY`, `RESERVED` or `FULL`. In a format-2 history, `CONTROL_ONLY` means that a declared limit is reached. New jobs and refusal records are refused; every control event still passes (agents, roles, grants, sessions and withdrawals). At a full `maxEvents` the code is `CAPACITY_CONTROL_ONLY`, and the outcomes of declared jobs still pass. At a declared `maxStateRecords` it is `CAPACITY_EXCEEDED`, and they are refused too. `RESERVED` (`CAPACITY_RESERVED`) refuses the same, close to a hard limit. In `FULL` nothing passes. Alert before it flips: `remainingPhysicalEvents` and `canDeclareJob`. A declared `maxEvents` also counts reserved slots: a call with one intent and two lifecycle events uses 3 events and reserves 9 more, so a `maxEvents` of N holds at most about N ÷ 12 such calls. Leave it unset for no event limit; the 1 GiB file and 1,048,576-record hard limits still apply |
| `verify` | scheduled, [OPERATOR §3](../OPERATOR.md#3-verification-and-anchoring-cadence) | exit code / `ok`; `failures` names each failed check ([OPERATOR §6](../OPERATOR.md#6-incident-playbook)). Also worth graphing: `pinnedHeadStatus`, `pinnedAttestation`, `anchorLogStatus`, and `notes` such as `PIN_ATTESTED_EARLIER`, `ANCHOR_LOG_NONE`, `ROLLBACK_ACCEPTED` |
| `status` | `irontrellis status` | head, event count, format, owner keys, capacity, pinned head status and attestation, witness status, anchors, the failed checks if any (then run `verify`), counts of agents, grants, sessions, open duties |
| file size | `stat` | 64 MiB (legacy) / 1 GiB (formats 1 and 2) hard limit: `HISTORY_FILE_LIMIT` |
| session expiry | `handover <agent>`, `status` | sessions are admitted with `expiresAt`; an expired session's calls are `RUNTIME_NOT_CURRENT` or `DENY / SESSION_EXPIRED`. The hook refuses an expired session's tool calls (`SESSION_EXPIRED`) and admits a fresh session when the host starts or resumes it; other hosts must re-admit themselves |
| open duties | `handover <agent>` | obligations and attempt duties with deadlines; a handover report with open duties for a terminated agent is work nobody holds |
| the writer lock | `<history>.writer-lock` present for more than a minute | a stuck or crashed writer ([OPERATOR §6](../OPERATOR.md#6-incident-playbook)) |
| remote witnesses | `irontrellis witness status` (exit 1 on a rollback, split view or invalid answer, when too few witnesses answer, and for an incomplete rotation batch), `verify` notes `UNWITNESSED_TAIL n` | per witness: the latest witnessed head, receipt and consistency checks, the queue. With too few answers, `ok` is `false` and `remoteStatus` in the `--json` output is `UNREACHABLE`. A short network failure is enough for that, so let a monitor ask again after a minute and raise the alarm if the answer is `UNREACHABLE` again; for any other failure, raise it at once. Don't ignore an outage that lasts: it can hide a rollback. With an incomplete rotation batch the command asks no witness, and `failures` names `ROTATION_BATCH_INCOMPLETE` ([what to do](witness-operations.md#rotations-that-carry-signed-dispositions-version-sets-23-and-later)). A prepared key change that waits for its witnesses is no failure here. `--no-remote` asks no witness and ends with 0 unless a witness finding is already recorded here. A growing `unwitnessedEvents` means the witness is not accepting statements; owner writes stop at `maxUnwitnessedEvents`. A WARNING about recorded equivocations means the owner key signed a conflicting head ([OPERATOR §10](../OPERATOR.md#10-remote-witnesses)) |
| the witness server | its `/healthz` and `/metrics` ([witness service §4.7](witness-service.md#47-monitoring)) | storage failures, checkpoint age, recorded equivocations, disk use |
| `HISTORY_CONFLICT` / `STORE_BUSY` rate | your logs | writers racing on one file. eligible CLI writes retry up to 5 times, which adds about 1.6 to 1.8 s of waiting, before failing, and the message names the lock file and its holder; occasional failures are expected, a pattern means two hosts think they own the history |

## Format-2 bounds

| Field / file | Bound or behavior |
|---|---|
| Refusal coalescing / per-actor rate | 60 seconds / a burst of 6, then one every 10 seconds |
| `snapshot.maxBytes` | Default 2 GiB (`2 × HARD_BYTES`); a larger snapshot is discarded unread |
| `HARD_RECORDS` | A snapshot with more entries is not used; `SNAPSHOT_STALE`, full replay |
| `<history>.state` and journal | Disposable cache; corruption requires replay and rebuilding |
| `<history>.reader-pins` | Disposable pin cache written only by `irontrellis checkpoint cosign`; private (no group or other access, a single link; written with mode 0600), at most 1 MiB and 128 pins; a cache outside these bounds is ignored as a whole. `irontrellis checkpoint coverage` shows which pins are usable |
| Genesis `maxStateRecords` | Immutable within the history; a non-control event exceeding the resulting count is refused |
| Record removal / absolute cap | Control events that remove records can restore room; no permanent control-only latch; the absolute cap refuses every event |
| `<history>.refusals.spool` | Refusals not recorded in time, recorded on the next call |
| `<history>.refusals.ratelimited` and its `.claimed.<host>.<pid>.<8 hex>` files | Counts of rate-limited refusals not yet signed into the history (`irontrellis-rate-count-pending/1`, batch ids `ratelimit:` + 32 lowercase hex). Local and unsigned: never delete them by hand. Above 1,024 waiting batches or 2 MiB, the writer tries to merge older batches of the same agent. The 2 MiB limit applies to new counts |
| `<history>.refusals.log` | Disposable local side log |
| `<history>.refusals.rendered.log` | The rendered requests behind connector refusals recorded by digest: whatever a rule rendered into a resource, such as a path, a command or a secret passed as an argument. Sensitive local data, never replicated. The gateway and the hooks write a line only for a refusal they recorded, and only to a private file: they refuse a symbolic link, a hard-linked file and a file with any group or other permission (on Windows, where the link and mode checks don't apply, the directory's ACL protects it: [Platforms §3](../PLATFORMS.md#3-windows-acls-instead-of-modes-and-full-paths)). A line the gateway can't write is reported on its stderr; the hooks' answer to the agent stays the same, so a hook leaves the refusal recorded by its digest alone. Delete or rotate it like any log that can hold secrets; a refusal whose line is gone keeps its digest but has nothing local to check it against |
| `<history>.refusals.bucket` | The hooks' shared rate limit (`irontrellis-refusal-bucket/1`), a cache of the history: each agent's tokens, bound to that agent's latest refusal in the history by event id and position, so all hook processes of one history share one limit per agent: a burst of six, then one refusal every ten seconds. An entry that does not name the latest refusal (a restored, stale or edited file), and a damaged or missing file, is rebuilt from the history: empty from the agent's latest refusal, then one refusal every ten seconds. Private: a link, a second link or any group or other permission makes it refused, never re-permissioned, and every refusal of the hooks is then rate-limited (counted, not recorded) until it is removed; `status` and `doctor` report that state (`REFUSAL_BUCKET_REFUSED`). Written only when a refusal is recorded. Deleting it is safe. A process of the same account that writes a well-formed entry is outside this limit: it can also sign refusals with the session keys beside the history |

### Reader pins

Moved from the [operator guide](../OPERATOR.md#51-format-2-cost-and-caches), word for word.

`<history>.reader-pins` is a cache too: owner-signed pins written by `irontrellis checkpoint cosign` that let an open holding the owner key resume from the snapshot. It is private (no group or other access; written with mode 0600), at most 1 MiB, and safe to delete: an open without it is only slower. An open with the owner key uses only that key's qualified pins; an open with no owner key may use a qualified pin from any owner key, still checked against the keys and policy the history establishes, its signature and the recomputed commitments. The resident hook guard hashes it with the other files an open trusts, so any change to it means a fresh open.

### How often one command reads the history

These are counts, not times, so they do not depend on the machine. They were taken on 26 December 2026 with Node 24.22.3 on one history filled by recorded gateway calls (three events per call), at 761 and at 10,001 events, and were the same at both sizes. A history with a witness was not measured. A full pass applies every event from the first line. A short pass starts at the newest state root signed by the owner key and applies only the events after it.

| Command | Full passes | Short passes |
|---|---|---|
| `irontrellis status`, `irontrellis brief` | 1 | 0 |
| `irontrellis grant`, `irontrellis epoch advance` | 1 | 1 |
| `irontrellis session admit` | 2 | 1 |
| `irontrellis verify` | 3 | 0 |
| the start of `irontrellis-mcp-gateway` | 1 | 1 |
| `irontrellis-hook check` | 0 | 1 |

So the time of each command grows with the history. Recorded gateway calls do not write a root signed by the owner. After many of them, a short pass is almost as long as a full one. `irontrellis checkpoint ensure` records a new signed root when the newest one is more than 128 events behind, and the next short pass then starts there. The full passes stay as long as before.

A gateway start makes one full pass whatever you do, and an MCP client may stop waiting before it ends. If the start of a gateway becomes slow, raise the client's time limit for starting a server.

### Rate-limited refusal counts

By default each recording process has a token bucket for each agent: a burst of six refusals, then one every ten seconds. The first minute can therefore hold more than six. The hooks, which start one process per tool call, share one bucket per history (`<history>.refusals.bucket`), so this limit holds across processes, however many calls an agent makes.

Refusals past that limit are counted, and in a [version set 2.2](../HISTORY-FORMAT.md#version-sets-signed-refusal-counts-and-override-dispositions) history the count is signed as a `REFUSALS_RATE_LIMITED` event. Each flush writes at most one count event (up to 16 batches). A hook process signs its counts only beside a refusal it recorded; a hook process that recorded nothing only saves its count to the pending file: a rate-limited hook process makes one durable append to the pending-count file, bounded in size; this is not a general write-rate bound.

A long-running process such as the MCP gateway flushes after each refusal it records through the agent's own session, so under sustained refusals it can write a count event per rate-limited refusal. The gateway's connector refusals (a call of an agent without a current session, or a rule rendering tool arguments) keep the count in the process instead: it is signed beside the agent's next recorded refusal, saved to the pending file a minute after the first count not yet saved, and saved when the gateway closes.

A session or connector signs a count for one actor. The count alone can't tell you which session saw each refusal. It doesn't record each one, and doesn't promise completeness during failures.

What can be lost:

- the count of a process killed after rate-limiting and before it saves its count (in the hooks, the gap between the end of the drain and the count's save; in the gateway's connector refusals, up to a minute of counts);
- a count whose file can't be written (a full disk; a non-regular file in its place, which is reported and left alone);
- count or claim files deleted by hand;
- a claim left by a process on another host sharing the volume. A claim whose process id was reused waits until that process exits;
- a hook call whose refusal still loses to another process's append (the history moved first) when its recording budget is spent. A hook retries such an append within that budget; a call still lost is neither recorded nor counted as rate-limited: incomplete refusal evidence.

Other bounds:

- A window is the time the rate limit turned the refusal away. For a refusal drained from the spool, that is the drain time; the original attempt time stays in the side log.
- Only the agent's own later refusals flush its counts (through the programming interface, `drainRefusals()` or `flushRateCounts` also flush them). Counts of an agent that is never refused again stay waiting; `status` and `doctor` show them.
- Counts saturate at 2^53−1 and are then labeled "at least".
- When the count file is full (2 MiB; only when very many agents are rate-limited before any of them is refused again), a new count that doesn't fit is kept in memory and tried again. If the process ends first, it is lost: stderr says so, `doctor` warns `RATE_COUNTS_OVERFLOW`, and `status` shows "rate-limited refusals NOT counted: at least N". After an abrupt kill, or if the process can't take the lock or write its storage at exit, such a count is lost with no counter at all.
- The 2 MiB bound governs new counts. A count that was already safe (one taken back from a process that died, or put back after a failed signed write) is never refused, so the file can briefly exceed 2 MiB.
- `deadlineMs` bounds how long a flush waits for the signed write. Each wait for the history's writer lock can add up to about 2 seconds when another process holds it.
- The coding-agent hooks (Claude Code, Codex and Cursor) don't report unrecorded refusals.

#### The count files

Moved from the [operator guide](../OPERATOR.md#51-format-2-cost-and-caches), word for word.

**Rate-limit count files.** Refusals past the rate limit are counted, not recorded one by one, and the count is later signed into the history as a `REFUSALS_RATE_LIMITED` event (version set 2.2). Until then, IronTrellis may keep next to a history:

- `<history>.refusals.ratelimited`: counts of rate-limited refusals not yet signed into the history, one JSON line per batch, tagged `"irontrellis-rate-count-pending/1"`;
- `<history>.refusals.ratelimited.claimed.<host>.<pid>.<8 hex>`: a batch a process is signing right now. A claim left by a process that has exited on this host is picked up again by the next count.

These files are local and unsigned. **Don't delete them by hand:** deleting them loses those counts (`irontrellis doctor` warns while counts are waiting). Copy them along with the history when you move it. The count file never drops or merges one agent's counts into another's. Above 1,024 waiting batches or 2 MiB, the writer tries to merge older batches of the same agent. The 2 MiB limit applies to new counts: one that doesn't fit is kept in memory and tried again after the next flush, and if the process ends first it is recorded as a loss (`doctor`: `RATE_COUNTS_OVERFLOW`). A count is a lower bound; what can be lost is listed in the [monitoring reference](#rate-limited-refusal-counts).

## Briefing alarms

A sign-in briefing ([how briefings work](operator-briefings.md)) checks, each time it is built, that the history still contains the head you last marked as seen with `irontrellis brief --ack`, at the same position and with the same hash. When the check fails, the first item under "Needs attention" says so, and it repeats in every briefing until you mark one as seen. Each alarm is followed by: "Events you were told about may have been removed or replaced. This briefing cannot tell you who did it. Next: run irontrellis verify, and irontrellis dispositions show to see whether a rollback was accepted and by whom." The briefing then goes on from the last position that still agrees with what you saw, and says which.

| alarm (`cursorCheck.status` in `--json`) | first sentence | what it usually means |
|---|---|---|
| `SHORTER` | "The history is shorter than what you last saw: you marked position <N> as seen on <time>, and the history now ends at position <M>." | events were removed: a restored older copy, or a rollback another operator accepted (`verify --accept-rollback`) |
| `DIFFERENT` | "The history no longer contains what you last saw: at position <N> it now holds a different record than the one you marked as seen on <time>." | the history was replaced from that position on, or this path now holds a copy that diverged |
| `OTHER_HISTORY` | "This path now holds a different history (id <new>) than the one you were last briefed on (id <old>)." | another history was put at this path; the briefing says so when the old one was migrated. The briefing then goes on as a first briefing of the new history |
| `RECORDS_CUT_BACK` | "The record file of <account> on this computer was cut back or rewritten since you last looked. The briefing below may be missing refusals or approvals." | an account's operator-record file was edited or truncated; the briefing reads it again from its start |

The history's own checks still run first: a history shorter than its pin, or one that drops a head the owner attested, is refused when it is opened (`ROLLBACK_DETECTED`, see [Verification failures](#verification-failures) below). These alarms cover what those checks let through by design, such as a rollback another operator accepted. A failed check means either the history changed, or the record of what you saw did (an account can change the records it wrote): `irontrellis verify` tells which. When you have understood the change, `irontrellis brief --ack` records that you accepted it and ends the alarm.

**For services and scheduled jobs.** A command run without a terminal prints no briefing. It writes the briefing as JSON (`irontrellis-briefing/1`) to `~/.irontrellis/briefings/<history id>.json` (under `IRONTRELLIS_HOME` when that is set), at most once every 8 hours for each account and history and only when it changed. Read that file, or run `irontrellis brief --json`, which never waits for input; `irontrellis brief --exit-status` exits 0 when nothing needs anyone, 10 with open items, and 20 when something needs attention. `irontrellis doctor` lists the newest report for each history with its time, and how many refusals could not be recorded, with the cause.

**Before a briefing leaves the computer** (a ticket, a log collector, a chat), run it with `--no-names`: every account name and id becomes "an operator", and every path shows only its file name.

## Verification failures

`verify` prints `CODE: explanation`, returns failures with `--json`, and exits 1 on a failure. Other commands refuse pin/anchor problems on open; `repin` uses `REPIN_REFUSED` with the same reason. The hook refuses tools with exit 2 and names the reason on stderr. `INVALID_HISTORY` throws with the store reason/position rather than producing a verification report.

`INVALID_HISTORY [HISTORY_REJECTED]`: Stop writers. Keep the original and its side files. Verify a private copy on another trusted computer with the same release. If results differ, check the software and signature support (a FIPS mode of OpenSSL can lack Ed25519). A pass elsewhere proves neither the cause nor that the copy is the latest. Compare the history ID and latest head with independent records before restoring or restarting. If uncertain, stay stopped and ask the maintainers.

| failure | what was found | first response |
|---|---|---|
| `PIN_ROLLBACK` (open: `ROLLBACK_DETECTED`, reason `BEHIND_PIN`) | the file does not contain its pinned head: it is shorter than the pin, or holds a different event at the pinned position | "Rollback detected" below |
| `PIN_MISSING` (open: reason `PIN_MISSING`) | a format-1 history with events after genesis and no `<history>.head` | "Rollback detected": a deleted pin is how a truncation would be hidden. If you know the pin was simply not restored, restore it with the history |
| `PIN_MALFORMED` (open: reason `PIN_MALFORMED`) | the pin file cannot be parsed | restore the pin from the same backup as the history; otherwise "Rollback detected" |
| `PIN_ATTESTATION_MISSING` (open: reason `PIN_UNATTESTED`) | the pin carries no owner attestation, so anyone who can write the pin file could have written it, at any truncated head | "Rollback detected": this is exactly what a truncation with a forged pin looks like. If the file is right, `irontrellis repin --accept-rollback` ([OPERATOR §3](../OPERATOR.md#3-verification-and-anchoring-cadence)) |
| `PIN_ATTESTATION_INVALID` (open: reason `PIN_ATTESTATION_INVALID`, or `PIN_ATTESTED_NOT_PREFIX` when the signature is the owner's but its head is not in the file) | the attestation is not an owner signature over a head of this history; `PIN_ATTESTED_NOT_PREFIX`: the owner attested a head the file no longer contains | tampering, a pin copied from another history, or events the owner vouched for were removed: "Rollback detected" |
| `ANCHOR_MISMATCH` | an `ANCHOR_RECORDED` event names a head that is not a prefix of the file | the store never writes this; treat as tampering or corruption (see "Control signature invalid") |
| `ANCHOR_LOG_ROLLBACK` (open: reason `ANCHOR_LOG_ROLLBACK`, from `<history>.anchors`) | an anchor log holds an owner-attested head that the file no longer contains (newer than the file, or a different history at that position) | "Rollback detected": this catches a restored older copy with its own older pin, but only while the newer anchor log is still there or is passed with `--anchors-file`. With its own older anchor log too, such a copy passes, unless a witness holds more |
| `ANCHOR_LOG_INVALID` | an anchor log holds a head no owner key in force at its position signed | the log was edited, or belongs to another history: keep it as evidence and find out which |
| `ANCHOR_LOG_UNREADABLE` (open: `ANCHOR_LOG_UNREADABLE`, for `<history>.anchors`) | an anchor log exists but cannot be read or parsed (permissions, a torn last line) | fix the permissions or restore the log; rollback cannot be excluded until it reads, so every command refuses the history meanwhile (`--accept-rollback` does not pass it) |
| `ANCHOR_LOG_MISSING` | the history records local anchors, but their log (by the file name in the receipt) was not found next to the history or among `--anchors-file` | restore the log, or pass the copy you keep elsewhere with `--anchors-file`; a deleted log is how a rollback would be hidden |
| `REMOTE_WITNESS_ROLLBACK` (open or write: `ROLLBACK_DETECTED`, reason `WITNESS_AHEAD` or `WITNESS_FORK`) | a remote witness holds an owner-signed head that the file does not contain (past its end, or a different head at that position) | "Remote witness rollback" below |
| `REMOTE_WITNESS_SPLIT_VIEW` (any command: `WITNESS_SPLIT_VIEW`) | a remote witness could not prove its log consistent with a checkpoint seen before: it showed two logs | stop trusting that witness; [witness findings §6.1](witness-operations.md#61-what-each-finding-means) |
| `REMOTE_WITNESS_INVALID` (write: `WITNESS_UNAVAILABLE`, reason `INVALID_ANSWER`) | a remote witness's answer does not verify with its configured verifier key (a receipt, a checkpoint, or the latest note signed over the request's nonce: an older answer replayed by something on the path fails it), or a witness the history binds with its signed registration receipt answers that it does not know the history ("denies a registration it signed") | check the URL, the key and the proxy in front of the witness; for a denial, ask the witness's operator whether its data was restored or lost ([witness findings §6.1](witness-operations.md#61-what-each-finding-means)) |
| `ROLLBACK_DETECTED`, reason `FILE_CHANGED_UNDER_WRITER` | the history file was swapped for another copy behind a running owner process, between its append and its submission to the witness; that process signs nothing more | treat it as tampering; find the real copy (`irontrellis witness status`), restore it and start a new process ([witness findings §6.1](witness-operations.md#61-what-each-finding-means)) |
| `REMOTE_WITNESS_UNREACHABLE` | fewer remote witnesses answered than a check needs, so a restored older copy cannot be ruled out | bring the witness back and verify again; `--allow-unreachable-witness` makes it a note when you accept that |

## When an admitted session or agent misbehaves

An agent you admitted can go wrong. It may flood the history with records, write things you did not expect, or sit behind a gateway that will not stop. Every record it signs is valid, so nothing rejects its writes for you. **This release sends no automatic alert and writes no automatic report.** You learn of trouble only when a person, or a job you schedule, runs the commands below. The gateway's per-minute limits guard one host; they do not limit what a session may write to the history (known issue 100 in the [known issues](../records/KNOWN-ISSUES-r4.md)).

**1. Notice it.** Run these on a schedule and compare each result with the last:

```sh
irontrellis status
irontrellis capacity
irontrellis doctor <history>
irontrellis-mcp-ops inspect --config <gateway.json>
```

| Where | Sign of trouble |
|---|---|
| `status` | `events`, `sessions` or `intents declared` climbing faster than the work explains; a line `rate-limited refusals of <agent>` |
| `capacity` | `remaining` falling; `can declare a job` reads `no`; a mode other than `OPEN` |
| `doctor` | `RATE_COUNTS_PENDING`: counts of refusals past the rate limit are waiting to be signed into the history |
| `inspect` (a gateway case: its history file plus its private record directory) | `eventCount`, `declaredJobs` or `recordFiles` climbing; the warning `CAPACITY_CONTROL_ONLY` |
| The gateway's own error output | `INPUT_REFUSED` or `FRAME_TIMEOUT`, after which it exits: its client sent more than 1,024 messages in 60 seconds, or an oversized, invalid or unfinished message |
| The answer to a gateway call | `UPSTREAM_RATE_LIMIT`: an upstream server passed one of its two rate bounds |

Then `irontrellis handover <agent>` lists one agent's sessions, grants and open duties.

**2. Stop it at once.** If writes are flooding in right now, stop the process first: IronTrellis has no command that stops one. A gateway closes cleanly and releases its lease on SIGTERM, or when its input ends. A request it has already sent to an upstream server cannot be recalled. Then one owner write stops every session the agent holds, wherever it runs:

```sh
irontrellis epoch advance <agent> --from 4 --to 5
```

This is an example for an agent at epoch 4. `--from` is the agent's current epoch, which `handover` shows beside a session marked current. If none is current, take `toEpoch` from the agent's last `CONTROL_EPOCH_ADVANCED` in `irontrellis export`, or 1 if there is none. `--to` is always the next number. From that event on, the earlier sessions' keys cannot write again: any record such a session signs is refused (`SESSION_FENCED`), and a gateway answers `RUNTIME_NOT_CURRENT` on its next call. The command still works while capacity reads `CONTROL_ONLY` or `RESERVED`.

Refusal records of the fenced agent's calls can still be written, by the hook's or the gateway's own session, up to the refusal rate limit. Past it they are counted, not recorded one by one ([operator guide, section 5.1](../OPERATOR.md#51-format-2-cost-and-caches)).

**3. Fence it.** The epoch advance shuts out the old session keys for good: a session keeps the epoch it was admitted in, and epochs only go up. Now close the other ways back in.

- **Grants.** `handover` lists the agent's grants. Withdraw each one it should not keep, with either command:

  ```sh
  irontrellis revoke <id>
  irontrellis-mcp-ops revoke --authority <id> --config <gateway.json>
  ```

  A revocation alone does not stop a session that is still current from writing: a refused call can still be recorded.
- **An agent under the coding-agent hook.** The epoch advance alone does not keep it out: when a new session starts, the hook admits a fresh one with the owner key ([operator guide, section 8](../OPERATOR.md#8-the-hooks-state-and-handover-files); known issue 106). To keep the agent out, also end its appointment: `irontrellis unappoint <agent> --role <role> --tenure <id>` (`handover` shows both). The hook then refuses its session starts until you appoint it again: `irontrellis appoint <agent> --role <role> --tenure <new id> --number <next number>` (`unappoint` prints it). If the role was held by another agent since, take the next free number: one more than the tenure's `#<n>` that `irontrellis survives <that agent>` shows. The unappointment alone does not stop a running session: the hook, and a gateway that does not record calls, still pass what its grants allow. So do both, and revoke its grants.
- **Any other host that holds the owner key** can admit a fresh session too. Stop it before you rely on the fence.

**4. Check that the fence holds.**

```sh
irontrellis handover <agent>
irontrellis authorize --actor <agent> --action <name> --resource <id>
irontrellis verify
```

- `handover` marks the old session `not current`.
- `authorize` exits 2 (DENY) for an action whose grant you revoked. If another grant still allows it, the answer is ALLOW.
- `verify` still exits 0: the history is sound.
- Two runs of `status`, a few minutes apart, differ only by your own writes and by refusals a host recorded. Compare the changes with your records.

Keep the gateway stopped meanwhile. Don't send a live call to prove the fence: if something is wrong, it runs.

**5. Resume.** Find the cause first. Then:

1. Admit a fresh session in the agent's new epoch, with a new session id, key id and key:

   ```sh
   irontrellis session admit <id> --agent <a> --epoch <n> --key <keyId> --expires <t> --new-key <file>
   ```

2. Replace each revoked grant with `irontrellis grant` under a new id. A revoked grant stays revoked.
3. For a gateway, close each job that was admitted and has no attempt record with `irontrellis-mcp-ops reconcile-fenced --operation <id> --config <gateway.json>` (see [Reconcile a lapsed admission](../../packages/mcp-gateway/docs/OPERATIONS.md#reconcile-a-lapsed-admission)). Without an option the command closes no open job. It changes nothing and says why. Add `--provider-shows-no-call` only when the gateway is stopped and the provider has no such call; a provider can show a call late. Point `session` and `keyFile` in `gateway.json` at the new session, then start the gateway again. If the start is refused with `HOST_ALREADY_OWNED`, confirm that the old process is gone and run `irontrellis-mcp-ops recover-dead-host --config <gateway.json>`.
4. If `capacity` does not read `OPEN`, the flood used up the history's room and new work stays refused. Plan a successor history ([operator guide, section 5](../OPERATOR.md#5-monitoring)).

## When a session start runs out of memory

A hook session start that runs out of memory part way leaves one of five states: no change to the history; a completed fence with no new session; a key file with no admitted session; a completed admission with its key; or an incomplete last record. None of them turns a key that was not admitted into authority: the history, not the key file, decides whether a session exists. The next session start reclaims the lock the ended process left and admits once. What it can cost is availability: the incomplete record needs a [repair by hand](../OPERATOR.md#torn-lines-and-proof-size-answers), and on a history too large for the hook's heap every session start may run out of memory again.

## A process that was ended for lack of memory

A process ended for lack of memory leaves the history as any crash does: every complete record stays valid; an append that had not started leaves no event; one that finished may have recorded its event without printing a result; one cut short may leave an incomplete last record, which every reader refuses until it is repaired by hand ([Torn lines and proof-size answers](../OPERATOR.md#torn-lines-and-proof-size-answers)).

## A legacy or format-1 line that is not as it was written

From 1.0.0-rc.3, a legacy or format-1 history is read only if every line is exactly as it was written. A refused line gives `INVALID_HISTORY` with "record N: duplicate key", "record N: not in canonical form" or "record N: line ending differs from record 0", followed by a plain explanation. IronTrellis does not change the file. To see every affected line at once:

```
irontrellis --history ./history.jsonl verify --report-lines
```

It reads the whole file and writes nothing. For each affected line it gives the line number and the record number a refusal names, and says whether the record hash still matches. IronTrellis has not changed the file, and this release will not read it until these lines are as they were written. Where the record hash matches, the recorded events are intact and only how the line is written differs. Where it does not match, the content was changed. Restore the original from a backup or snapshot.

## Moving to a new history

A new history knows nothing of the old one. A limit you do not record again is gone, and a call that it refused may pass if nothing else forbids it. Work in this order:

1. **Stop every gateway, hook and agent of the old history, and leave them stopped.** Making the old file read-only is not enough: a gateway without `--record-calls` still forwards calls with the old permissions.
2. Finish or note the open calls and duties. Save `irontrellis export` in a new file and run `irontrellis verify`.
3. Create the new history at another path, with its owner policy and witnesses.
4. Record the agents and roles, then the root permissions that a prohibition depends on. An agent behind a gateway is made by `irontrellis-mcp-gateway create`, which refuses a name the history already has. Make its folder now, but do not start it or give it to anybody.
5. Record the prohibitions.
6. Record everything else that limits: the other permissions with what remains of their limits, and the budgets with what remains of them.
7. **Compare both histories, row by row of this table, while everything stands still.** Every limit that the new one lacks needs a written decision of the owner.
8. Only then point the hook at the new history and start the new gateways.
9. Write down both history ids and which history follows which: neither file says so.

| What limits the agents | Seen with | Watch for |
|---|---|---|
| Prohibitions | `status`, `handover <agent>`; `export` has all details (`"kind": "PROHIBITION"`) | One under a root permission needs that permission first; a global one for one agent needs the agent. In 1.0.0-rc.4, `revoke` can't lift a global one where the policy source has an identity of its own, as `init` makes it. After the update it can. Carry a prohibition over only if the owner still wants it. Write down the decision either way: which prohibition, carried over or left out, who decided, when, why |
| Permissions: actions, resources, end | `handover <agent>`, for each agent | Give the old end, not a new one. Those that start later stand in a block of their own |
| Their amounts, number of transactions, delegation depth, `requires` | `handover <agent>` | What is used counts from zero again: give what remains |
| Delegated permissions and who gave them | `handover <agent>` of the giver | Record the parent first, with `--delegable` |
| Budgets | `budget show`, `budget show <id>` | The new one starts at zero use. Give what remains as the first cap, with the old `--period-ms` and `--origin`, so that the period ends when it did. Raise it with `budget update` only after that time. Unused calls do not carry over; only amounts do, and only with `--carry-unused` |
| Revoked permissions, withdrawn prohibitions | `export` (`AUTHORITY_REVOKED`) | Their names are free again: do not record them anew by mistake |
| Agents, and which were terminated | names: `export`; `status` counts; `handover <agent>` for a name you know | A terminated name can be created again |
| Fenced sessions (control epochs) | `handover <agent>` | Epochs start anew. Never use an old session key again |
| Roles and tenures | `handover <agent>`; roles nobody holds: `export` | |
| Succession rules | `export` (`SUCCESSION_RULE_DECLARED`) | |
| Duties | `handover <agent>`; `duty inspect <duty>` for its policy; `status` counts | A duty cannot be moved. Finish it, or keep a list with its deadline |
| Calls without a known result | `survives <agent>` (`ADMITTED`), `irontrellis-mcp-ops inspect` | The new history does not know them: the same request would run again. Look at the provider first |
| Waits in the relay queue, held ones too | `irontrellis-mcp-ops relay-queue` | Finish, cancel or note each |
| Owner keys, next key, how many owners must sign | `owner status` | `init` starts with one owner. Set the policy before the first permission |
| Witnesses and their policy | `witness status` | Bind the first at `init --witness`, the others with `witness add`. Checks before reads are on by default |
| Counterparties and their keys | `counterparty receipts <id>` for an id you know; ids: `export`; `status` counts | Retired ones stay out |
| Size limits | `capacity` | `init --max-events`, `--max-state-records` |
| How long a session may outlast the last owner event | `export` (genesis, `sessionTimeHorizonMs`) | `init --session-time-horizon` |
| Overrides used | `dispositions show` | They stay with the archive |
| Action and tool rules of the hook and the gateway | their configuration files, not the history | Approve the tools again; do not copy a folder of the old history |

## Recovery command contracts

| Template | Effect and conditions |
|---|---|
| `cat <history>.head`; `irontrellis status`; `irontrellis verify --json` | Compare pinned and actual head; JSON contains `{ ok, path, failures, notes, report }`; a cell missing from this table does not mean the JSON lacks that field |
| `irontrellis verify --accept-rollback` / `irontrellis repin --accept-rollback` | Re-pin as-is; record `rollbackAcceptedAt` and previous pin. `ROLLBACK_ACCEPTED` is visible until the next write. Without an owner key, the pin remains unattested and refused until signed. |
| `irontrellis anchor` after deliberately archiving an obsolete local log | Establishes a new log. Until then the obsolete log gives `ANCHOR_LOG_ROLLBACK` / `ANCHOR_LOG_AFTER_ACCEPTED_ROLLBACK`; removing it without replacement gives `ANCHOR_LOG_MISSING`. Preserve the archived evidence. |
| `irontrellis witness remove <url> [<url>…] --accept-loss --reason "<what happened>"` | Owner-signed unbinding of every witness holding lost heads, together. Continues on a branch they did not see; other witnesses apply, and removed witnesses cannot be added back. Local `--accept-rollback` cannot waive a remote rollback. |
| `irontrellis epoch advance <agent> --from <n> --to <n+1>` | Fences sessions of the prior epoch; admit a fresh key/session. Event-budget admissibility does not waive current policy/time or absolute state limits. |
| `irontrellis owner rotate-key --next-key <file> --reason "key compromise"` | Uses committed key; without a commitment, omit `--next-key`; bound-witness normal, incomplete and emergency outcomes remain distinct. |
| `irontrellis-mcp-ops recover-dead-host` | Gateway's separate host-lease recovery; not a history writer-lock override |
| Query `--position` | Evaluates a selected prefix; a legacy evidence-budget refusal remains indeterminate, never ALLOW |

A writer lock exposes `lockPath` and, when readable, `pid`, `hostname`, `createdAt` and `pidNamespace`. A lock whose process is dead on the same host, in the same PID namespace, is reclaimed at once. A lock from another host, from another PID namespace (another container on a shared volume), without `pidNamespace` (written by 1.0.0-rc.2.3 or earlier), or written where the PID namespace can't be read (`unknown:<platform>`) is never reclaimed automatically, however old: its `STORE_BUSY` says so (`unjudgeable`). The reference SDK's empty lock is reclaimed after 60 seconds. Reclaim renames the exact stale file before deleting it; manual deletion requires independently confirming the writer is gone. The hook's own lock files (`<session key>.admit.lock`, `<handover>.lock`) are not history writer locks: they guard short sections and are taken over when older than 30 seconds by default, whoever holds them, or at once when their holder is a dead process here.

A zero-byte file is `HISTORY_EMPTY`; a defective record is `INVALID_HISTORY` with position. A reader can meet another process's append half-written, for example when several hooks read while one writes. If the history's writer lock names a live writer on this host, the reader by default waits up to 2 seconds for the line to complete. It then reads normally, or reports `STORE_BUSY` naming the writer (try again). A program that opens the history with `promptBusyOnLiveIncompleteTail` gets `STORE_BUSY` at once. Only a torn line with no live writer is `INVALID_HISTORY`, and it still has no automatic repair. Liveness is judged on this host only: a writer on another host sharing the volume (or in another PID namespace) is not seen as live, so a reader there gets `INVALID_HISTORY` for a line still being written. That fails closed: re-run the command once that writer is done.

## A creation that was cut off

The steps under [A torn last line](#a-torn-last-line) are not for a new history whose creation was cut off (`init` or a gateway's `create` that met a full disk or was killed). A creation is written as one piece: cutting its torn line leaves a file that can lack the witness you asked for. Don't cut it, and don't accept it with `--accept-rollback`. No agent and no permission is in it. Stop writers. Preserve this history and its identified side files in a new private folder; an owner key may or may not be among them. If you are unsure which files belong to it, leave the originals in place and choose a fresh path. Then run the same command again. If the history may have been used before, follow [When a local copy may have been rolled back](../OPERATOR.md#when-a-local-copy-may-have-been-rolled-back) instead.

## A torn last line

A torn final line is `INVALID_HISTORY: history file has an incomplete record`, and there is no automatic repair command. A full disk is a common cause; so is a process that was ended while it wrote. Don't use these steps on a new history whose creation was cut off: see [the section above](#a-creation-that-was-cut-off).

1. Stop every program that writes to the history.
2. Check that the path leads to the file itself: `ls -ld <folder> <history>`. If a line begins with `l`, it is a link: use the real path. If the second number in the file's line is above 1, another name leads to the same file: stop and find out why. Then copy the history to **another disk**, under a name that isn't in use there, and compare the copy. Stop on any failure. Require `cmp` exit status 0 before continuing (it then prints nothing):

   ```sh
   cp -p <history> <copy-on-another-disk> &&
   cmp <history> <copy-on-another-disk>
   ```

3. Try the cut on a second copy first, in a new folder with room that only you can read, together with its pin. The history id comes from your own records, not from this file. The command only shortens the file to its last complete line and writes no new data. If the file has no complete line, it says so and changes nothing: restore a verified copy instead. `&&` lets each command run only if the one before it succeeded. Stop on any failure.

   ```sh
   mkdir -m 700 <new-folder> &&
   cp -p <history> <new-folder>/history.jsonl &&
   cp -p <history>.head <new-folder>/history.jsonl.head &&
   python3 -c "import sys,os;p=sys.argv[1];b=open(p,'rb').read();n=b.rfind(b'\n')+1;n or sys.exit('No complete line: stop, nothing was changed.');os.truncate(p,n)" <new-folder>/history.jsonl &&
   irontrellis --history <new-folder>/history.jsonl verify --json --expect-history-id <id>
   ```

4. Compare the copy's last position and hash with a record kept elsewhere: a note, an anchor log or a witness. If that record goes further, or shows another hash for the same position, stop: entries that were once there are missing or changed.
5. Only then make room on the disk, cut the real file and verify. `cmp` must end with exit status 0: then the file is exactly the copy that you checked. Stop on any failure.

   ```sh
   python3 -c "import sys,os;p=sys.argv[1];b=open(p,'rb').read();n=b.rfind(b'\n')+1;n or sys.exit('No complete line: stop, nothing was changed.');os.truncate(p,n)" <history> &&
   cmp <history> <new-folder>/history.jsonl &&
   irontrellis --history <history> verify
   ```

A pin that is neither `MATCHES` nor `AHEAD` means more than a torn append: investigate it. `VERIFIED` and a matching pin show an intact file, not that no entry is missing. Only the record kept elsewhere can show that, up to its own position. None of them says anything about an effect outside the history: a program can have acted just before its record was cut short. Don't use a command that opens the history for writing or redirects into it. Such a command empties the file first, and on a full disk nothing is written back.

Valid-prefix salvage, when no verified complete copy exists, uses a scratch copy in a new folder that only you can read, on a disk with room. It accepts loss after the last good line. `&&` lets each command run only if the one before it succeeded; a `head` that failed can leave a part of the file:

```sh
mkdir -m 700 <new-folder> &&
head -n <position> <history> > <new-folder>/history.jsonl &&
cp -p <owner-key-file> <new-folder>/history.jsonl.owner-key.json &&
irontrellis --history <new-folder>/history.jsonl verify --accept-rollback --reason "<why>" &&
irontrellis --history <new-folder>/history.jsonl export > <new-folder>/events.json
```

`verify --accept-rollback` needs the owner key beside the scratch history; without it, it refuses (`OWNER_KEY_REQUIRED`). `export` prints the events, so save them in this private folder and not on the screen. Remove the scratch key afterwards under the custody policy.

The cut is before the invalid position. A copy without its pin is `PIN_MISSING`; re-pinning without a key leaves `PIN_UNATTESTED`. Exported valid-prefix events can be re-recorded into a successor by the operator's script; this is explicit loss handling, not an automatic repair or general migration command.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
