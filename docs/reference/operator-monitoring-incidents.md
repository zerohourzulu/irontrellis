# Monitoring fields, failure codes and recovery command contracts

This page is the exact reference an operator needs while watching a history and answering an incident: the fields to monitor, the bounds of format 2, the alarms a sign-in briefing raises, every verification failure code and the recovery commands. The order of the response is in the [operator incident playbook](../OPERATOR.md#6-incident-playbook): follow it there, and look up the exact codes and commands here. This page states exact fields, codes and commands; it is not a new test of the engine or of its performance.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## Monitoring fields

| signal | where | meaning |
|---|---|---|
| `capacity.mode` | `irontrellis capacity`, `irontrellis-mcp-ops inspect`, `owner.capacity()` | `OPEN` or `CONTROL_ONLY`. In `CONTROL_ONLY` new agents, roles, grants, sessions and jobs are refused (`CAPACITY_CONTROL_ONLY`); withdrawals still work. Alert before it flips: `remainingPhysicalEvents` and `canDeclareJob`. A declared `maxEvents` also counts reserved slots: each gateway call uses 3 events and keeps 9 lifecycle slots in reserve, so a `maxEvents` of N holds about N ÷ 12 calls. Leave it unset for no event limit; the 1 GiB file and 1,048,576-record hard limits still apply |
| `verify` | scheduled, [OPERATOR §3](../OPERATOR.md#3-verification-and-anchoring-cadence) | exit code / `ok`; `failures` names each failed check ([OPERATOR §6](../OPERATOR.md#6-incident-playbook)). Also worth graphing: `pinnedHeadStatus`, `pinnedAttestation`, `anchorLogStatus`, and `notes` such as `PIN_ATTESTED_EARLIER`, `ANCHOR_LOG_NONE`, `ROLLBACK_ACCEPTED` |
| `status` | `irontrellis status` | head, event count, format, owner keys, capacity, pinned head status and attestation, witness status, anchors, the failed checks if any (then run `verify`), counts of agents, grants, sessions, open duties |
| file size | `stat` | 64 MiB (legacy) / 1 GiB (format 1) hard limit: `HISTORY_FILE_LIMIT` |
| session expiry | `handover <agent>`, `status` | sessions are admitted with `expiresAt`; an expired session's calls are `RUNTIME_NOT_CURRENT` or `DENY / SESSION_EXPIRED`. The hook refuses an expired session's tool calls (`SESSION_EXPIRED`) and admits a fresh session when the host starts or resumes it; other hosts must re-admit themselves |
| open duties | `handover <agent>` | obligations and attempt duties with deadlines; a handover report with open duties for a terminated agent is work nobody holds |
| the writer lock | `<history>.writer-lock` present for more than a minute | a stuck or crashed writer ([OPERATOR §6](../OPERATOR.md#6-incident-playbook)) |
| remote witnesses | `irontrellis witness status` (exit 1 on a rollback, split view or invalid answer), `verify` notes `UNWITNESSED_TAIL n` | per witness: the latest witnessed head, receipt and consistency checks, the queue. A growing `unwitnessedEvents` means the witness is not accepting statements; owner writes stop at `maxUnwitnessedEvents`. A WARNING about recorded equivocations means the owner key signed a conflicting head ([OPERATOR §10](../OPERATOR.md#10-remote-witnesses)) |
| the witness server | its `/healthz` and `/metrics` ([witness service §4.7](witness-service.md#47-monitoring)) | storage failures, checkpoint age, recorded equivocations, disk use |
| `HISTORY_CONFLICT` / `STORE_BUSY` rate | your logs | writers racing on one file. CLI writes retry up to 5 times (about 1.5 s) before failing, and the message names the lock file and its holder; occasional failures are expected, a pattern means two hosts think they own the history |

## Format-2 bounds

| Field / file | Bound or behavior |
|---|---|
| Refusal coalescing / per-actor rate | 60 seconds / 6 per minute |
| `snapshot.maxBytes` | Default 2 GiB (`2 × HARD_BYTES`); a larger snapshot is discarded unread |
| `HARD_RECORDS` | A snapshot with more entries is discarded unread; `SNAPSHOT_STALE`, full replay |
| `<history>.state` and journal | Disposable cache; corruption requires replay and rebuilding |
| `<history>.reader-pins` | Disposable pin cache written only by `irontrellis checkpoint cosign`; private (no group or other access, a single link; written with mode 0600), at most 1 MiB and 128 pins; a cache outside these bounds is ignored as a whole. `irontrellis checkpoint coverage` shows which pins are usable |
| Genesis `maxStateRecords` | Immutable within the history; a non-control event exceeding the resulting count is refused |
| Record removal / absolute cap | Control events that remove records can restore room; no permanent control-only latch; the absolute cap refuses every event |
| `<history>.refusals.spool` | Refusals not recorded in time, recorded on the next call |
| `<history>.refusals.ratelimited` and its `.claimed.<host>.<pid>.<8 hex>` files | Counts of rate-limited refusals not yet signed into the history (`irontrellis-rate-count-pending/1`, batch ids `ratelimit:` + 32 lowercase hex). Local and unsigned: never delete them by hand. At most 1,024 waiting batches before an agent's oldest are merged; 2 MiB for new counts |
| `<history>.refusals.log` | Disposable local side log |
| `<history>.refusals.rendered.log` | The rendered requests behind connector refusals recorded by digest: whatever a rule rendered into a resource, such as a path, a command or a secret passed as an argument. Sensitive local data, never replicated. The gateway and the hooks write a line only for a refusal they recorded, and only to a private file: they refuse a symbolic link, a hard-linked file and a file with any group or other permission (on Windows, where the link and mode checks don't apply, the directory's ACL protects it: [Platforms §3](../PLATFORMS.md#3-windows-acls-instead-of-modes-and-full-paths)). A line the gateway can't write is reported on its stderr; the hooks' answer to the agent stays the same, so a hook leaves the refusal recorded by its digest alone. Delete or rotate it like any log that can hold secrets; a refusal whose line is gone keeps its digest but has nothing local to check it against |
| `<history>.refusals.bucket` | The hooks' shared rate limit (`irontrellis-refusal-bucket/1`), a cache of the history: each agent's tokens, bound to that agent's latest refusal in the history by event id and position, so all hook processes of one history together record at most six refusals a minute per agent. An entry that does not name the latest refusal (a restored, stale or edited file), and a damaged or missing file, is rebuilt from the history: empty from the agent's latest refusal, then one refusal every ten seconds. Private: a link, a second link or any group or other permission makes it refused, never re-permissioned, and every refusal of the hooks is then rate-limited (counted, not recorded) until it is removed; `status` and `doctor` report that state (`REFUSAL_BUCKET_REFUSED`). Written only when a refusal is recorded. Deleting it is safe. A process of the same account that writes a well-formed entry is outside this limit: it can also sign refusals with the session keys beside the history |

### Reader pins

Moved from the [operator guide](../OPERATOR.md#51-format-2-cost-and-caches), word for word.

`<history>.reader-pins` is a cache too: owner-signed pins written by `irontrellis checkpoint cosign` that let an open holding the owner key resume from the snapshot. It is private (no group or other access; written with mode 0600), at most 1 MiB, and safe to delete: an open without it is only slower. An open with the owner key uses only that key's qualified pins; an open with no owner key may use a qualified pin from any owner key, still checked against the keys and policy the history establishes, its signature and the recomputed commitments. The resident hook guard hashes it with the other files an open trusts, so any change to it means a fresh open.

### Rate-limited refusal counts

By default each recording process records at most six refusals per minute for each agent (a token bucket: a burst of six, then one every ten seconds). The hooks, which start one process per tool call, share one bucket per history (`<history>.refusals.bucket`), so their limit holds across processes: however many calls an agent makes, its hook processes record at most six refusals a minute between them.

Refusals past that limit are counted, and in a [version set 2.2](../HISTORY-FORMAT.md#version-sets-signed-refusal-counts-and-override-dispositions) history the count is signed as a `REFUSALS_RATE_LIMITED` event. Each flush writes at most one count event (up to 16 batches). A hook process signs its counts only beside a refusal it recorded; a hook process that recorded nothing only saves its count to the pending file: a rate-limited hook process makes one durable append to the pending-count file, bounded in size; this is not a general write-rate bound.

A long-running process such as the MCP gateway flushes after each refusal it records through the agent's own session, so under sustained refusals it can write a count event per rate-limited refusal. The gateway's connector refusals (a call of an agent without a current session, or a rule rendering tool arguments) keep the count in the process instead: it is signed beside the agent's next recorded refusal, saved to the pending file a minute after the first count not yet saved, and saved when the gateway closes.

A count attests the refusals that one session or connector turned away in its windows. It doesn't record each one, and doesn't promise completeness during failures.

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
- `deadlineMs` bounds how long a flush waits for the signed write. Taking the history's writer lock first can add up to about 2 seconds when another process holds it.
- The coding-agent hooks (Claude Code, Codex and Cursor) don't report unrecorded refusals.

#### The count files

Moved from the [operator guide](../OPERATOR.md#51-format-2-cost-and-caches), word for word.

**Rate-limit count files.** Refusals past the rate limit are counted, not recorded one by one, and the count is later signed into the history as a `REFUSALS_RATE_LIMITED` event (version set 2.2). Until then, IronTrellis may keep next to a history:

- `<history>.refusals.ratelimited`: counts of rate-limited refusals not yet signed into the history, one JSON line per batch, tagged `"irontrellis-rate-count-pending/1"`;
- `<history>.refusals.ratelimited.claimed.<host>.<pid>.<8 hex>`: a batch a process is signing right now. A claim left by a process that has exited on this host is picked up again by the next count.

These files are local and unsigned. **Don't delete them by hand:** deleting them loses those counts (`irontrellis doctor` warns while counts are waiting). Copy them along with the history when you move it. The count file never drops or merges one agent's counts into another's. Above 1,024 waiting batches, the oldest batches of the same agent are merged into one. The file is held to 2 MiB: a new count that doesn't fit is kept in memory and tried again after the next flush, and if the process ends first it is recorded as a loss (`doctor`: `RATE_COUNTS_OVERFLOW`). A count is a lower bound; what can be lost is listed in the [monitoring reference](#rate-limited-refusal-counts).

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

| failure | what was found | first response |
|---|---|---|
| `PIN_ROLLBACK` (open: `ROLLBACK_DETECTED`, reason `BEHIND_PIN`) | the file does not contain its pinned head: it is shorter than the pin, or holds a different event at the pinned position | "Rollback detected" below |
| `PIN_MISSING` (open: reason `PIN_MISSING`) | a format-1 history with events after genesis and no `<history>.head` | "Rollback detected": a deleted pin is how a truncation would be hidden. If you know the pin was simply not restored, restore it with the history |
| `PIN_MALFORMED` (open: reason `PIN_MALFORMED`) | the pin file cannot be parsed | restore the pin from the same backup as the history; otherwise "Rollback detected" |
| `PIN_ATTESTATION_MISSING` (open: reason `PIN_UNATTESTED`) | the pin carries no owner attestation, so anyone who can write the pin file could have written it, at any truncated head | "Rollback detected": this is exactly what a truncation with a forged pin looks like. If the file is right, `irontrellis repin --accept-rollback` ([OPERATOR §3](../OPERATOR.md#3-verification-and-anchoring-cadence)) |
| `PIN_ATTESTATION_INVALID` (open: reason `PIN_ATTESTATION_INVALID`, or `PIN_ATTESTED_NOT_PREFIX` when the signature is the owner's but its head is not in the file) | the attestation is not an owner signature over a head of this history; `PIN_ATTESTED_NOT_PREFIX`: the owner attested a head the file no longer contains | tampering, a pin copied from another history, or events the owner vouched for were removed: "Rollback detected" |
| `ANCHOR_MISMATCH` | an `ANCHOR_RECORDED` event names a head that is not a prefix of the file | the store never writes this; treat as tampering or corruption (see "Control signature invalid") |
| `ANCHOR_LOG_ROLLBACK` (open: reason `ANCHOR_LOG_ROLLBACK`, from `<history>.anchors`) | an anchor log holds an owner-attested head that the file no longer contains (newer than the file, or a different history at that position) | "Rollback detected": this is how a restored older copy with its own older pin is caught |
| `ANCHOR_LOG_INVALID` | an anchor log holds a head no owner key in force at its position signed | the log was edited, or belongs to another history: keep it as evidence and find out which |
| `ANCHOR_LOG_UNREADABLE` (open: `ANCHOR_LOG_UNREADABLE`, for `<history>.anchors`) | an anchor log exists but cannot be read or parsed (permissions, a torn last line) | fix the permissions or restore the log; rollback cannot be excluded until it reads, so every command refuses the history meanwhile (`--accept-rollback` does not pass it) |
| `ANCHOR_LOG_MISSING` | the history records local anchors, but their log (by the file name in the receipt) was not found next to the history or among `--anchors-file` | restore the log, or pass the copy you keep elsewhere with `--anchors-file`; a deleted log is how a rollback would be hidden |
| `REMOTE_WITNESS_ROLLBACK` (open or write: `ROLLBACK_DETECTED`, reason `WITNESS_AHEAD` or `WITNESS_FORK`) | a remote witness holds an owner-signed head that the file does not contain (past its end, or a different head at that position) | "Remote witness rollback" below |
| `REMOTE_WITNESS_SPLIT_VIEW` (any command: `WITNESS_SPLIT_VIEW`) | a remote witness could not prove its log consistent with a checkpoint seen before: it showed two logs | stop trusting that witness; [witness findings §6.1](witness-operations.md#61-what-each-finding-means) |
| `REMOTE_WITNESS_INVALID` (write: `WITNESS_UNAVAILABLE`, reason `INVALID_ANSWER`) | a remote witness's answer does not verify with its configured verifier key (a receipt, a checkpoint, or the latest note signed over the request's nonce: an older answer replayed by something on the path fails it), or a witness the history binds with its signed registration receipt answers that it does not know the history ("denies a registration it signed") | check the URL, the key and the proxy in front of the witness; for a denial, ask the witness's operator whether its data was restored or lost ([witness findings §6.1](witness-operations.md#61-what-each-finding-means)) |
| `ROLLBACK_DETECTED`, reason `FILE_CHANGED_UNDER_WRITER` | the history file was swapped for another copy behind a running owner process, between its append and its submission to the witness; that process signs nothing more | treat it as tampering; find the real copy (`irontrellis witness status`), restore it and start a new process ([witness findings §6.1](witness-operations.md#61-what-each-finding-means)) |
| `REMOTE_WITNESS_UNREACHABLE` | fewer remote witnesses answered than a check needs, so a restored older copy cannot be ruled out | bring the witness back and verify again; `--allow-unreachable-witness` makes it a note when you accept that |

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

A writer lock exposes `lockPath` and, when readable, `pid`, `hostname`, `createdAt` and `pidNamespace`. A lock whose process is dead on the same host, in the same PID namespace, is reclaimed at once. A lock from another host, from another PID namespace (another container on a shared volume), without `pidNamespace` (written by 1.0.0-rc.2.3 or earlier), or written where the PID namespace can't be read (`unknown:<platform>`) is never reclaimed automatically, however old: its `STORE_BUSY` says so (`unjudgeable`). The reference SDK's empty lock is reclaimed after 60 seconds. Reclaim renames the exact stale file before deleting it; manual deletion requires independently confirming the writer is gone. The hook's own lock files (`<session key>.admit.lock`, `<handover>.lock`) are not history writer locks: they guard short sections and are taken over once 30 seconds old whoever holds them, or at once when their holder is a dead process here.

A zero-byte file is `HISTORY_EMPTY`; a defective record is `INVALID_HISTORY` with position. A reader can meet another process's append half-written, for example when several hooks read while one writes. If the history's writer lock names a live writer on this host, the reader waits up to 2 seconds for the line to complete. It then reads normally, or reports `STORE_BUSY` naming the writer (try again). Only a torn line with no live writer is `INVALID_HISTORY`, and it still has no automatic repair. Liveness is judged on this host only: a writer on another host sharing the volume (or in another PID namespace) is not seen as live, so a reader there gets `INVALID_HISTORY` for a line still being written. That fails closed: re-run the command once that writer is done.

A torn final line is `INVALID_HISTORY: history file has an incomplete record`, and there is no automatic repair command. With writers stopped and the damaged bytes kept, this exact operation cuts the file back to its last newline:

```sh
python3 -c "import sys;p=sys.argv[1];b=open(p,'rb').read();open(p,'wb').write(b[:b.rfind(b'\n')+1])" <history>
irontrellis verify
```

The pin should then be `MATCHES` or `AHEAD`; another outcome requires investigation of more than a torn append. Valid-prefix salvage, when no verified complete copy exists, uses a scratch copy and accepts loss after the last good line:

```sh
head -n <position> history.jsonl > scratch/history.jsonl
# Place the owner key beside the scratch history, mode 0600, for this operation.
irontrellis --history scratch/history.jsonl verify --accept-rollback
irontrellis --history scratch/history.jsonl export
# Remove the scratch key after export under the custody policy.
```

The cut is before the invalid position. A copy without its pin is `PIN_MISSING`; re-pinning without a key leaves `PIN_UNATTESTED`. Exported valid-prefix events can be re-recorded into a successor by the operator's script; this is explicit loss handling, not an automatic repair or general migration command.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
