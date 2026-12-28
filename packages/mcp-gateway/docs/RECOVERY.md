# Finding out what happened without doing it twice

An agent asks for a ticket and loses its connection. Was the ticket created? Sending the job again might create a second one. Exactly-once mode is built for this question: the gateway answers it from what it kept. It doesn't send the same job a second time while those records are intact ([known limits](KNOWN-ISSUES.md)).

## What the gateway keeps

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Gateway
    participant H as History
    participant S as Record directory
    participant U as Upstream tool
    A->>G: create_incident_ticket
    G->>H: Declaration and admission of the job
    G->>S: Attempt record, written and synced before the call
    G->>U: The call, sent once
    U-->>G: Reply
    G->>S: Reply record
    G->>H: Consumption, carrying the reply record's digest
    G-->>A: RESPONSE_RETAINED, with the reply
```

An admission in the history means the job was accepted. The gateway may still be waiting to send it. Before calling the upstream, the gateway writes an attempt record in `storage`. When a reply arrives, the gateway tries to retain it and record its digest in the history.

For an admitted job with a matching attempt and verified reply, `irontrellis_status` returns `RESPONSE_RETAINED`. An authorized repeat with the original arguments and session can return `RECONCILIATION_ONLY` with the retained reply. The field `canonicalResponseRecorded` tells you whether the history also holds the acknowledgment.

A crash can interrupt this sequence anywhere. Whatever survives on disk decides what a repeat answers.

## Reading a repeat

```mermaid
flowchart TD
    R["The agent repeats a job that was admitted"] --> I{"Is inspect-operation granted now,<br/>and is the session current?"}
    I -->|No| D["REFUSED: INSPECTION_DENIED,<br/>or RUNTIME_NOT_CURRENT"]
    I -->|Yes| C{"Same arguments, and the same<br/>worker session, as the first call?"}
    C -->|No| X["REFUSED: OPERATION_CONFLICT"]
    C -->|Yes| V{"Attempt and reply records on disk,<br/>and they match?"}
    V -->|Yes| OK["RECONCILIATION_ONLY, with the retained reply"]
    V -->|No| U["OUTCOME_UNKNOWN"]
```

None of these answers sends anything to the upstream. (Under the host API's anchoring barrier, a later run of an admitted job that has neither an attempt record nor a barrier record may still dispatch it once; see [LIVE-ANCHORING](LIVE-ANCHORING.md).) In detail:

| Situation | Repeat of the same job answers | What to do |
|---|---|---|
| Reply retained | `RECONCILIATION_ONLY` with `upstreamResult` | Read `upstreamResult.isError`. The reply is the upstream's word, not proof of the business outcome. |
| Upstream crashed, timed out, replied with unsupported content, or the reply record could not be written | `OUTCOME_UNKNOWN` (`canonicalDisposition: OUTCOME_UNKNOWN`) | Investigate at the upstream. The gateway will not send the job again under any retry, restart or renamed alias. Do not create a new business key to "retry": that is a second operation. |
| Gateway process killed after the upstream acted | `OUTCOME_UNKNOWN` after a restart (the restart takes over the killed process's lease when it can prove that process has ended on this machine; if it refuses with `HOST_ALREADY_OWNED`, follow the next step the refusal names) | Same. The attempt record shows that dispatch started, so the gateway never sends the job again; it does not show that the upstream received it. |
| Reply arrived after the worker was retired | `RESPONSE_RETAINED` for the call in flight, `canonicalDisposition: OUTCOME_UNKNOWN`; the acknowledgment is not recorded | The reply is host-held evidence, not a recorded outcome. A separately authorized replacement can inspect it with `irontrellis_status`. |
| Valid arguments changed, or the job repeated under a new worker session, after inspection is allowed | `REFUSED`, `OPERATION_CONFLICT` | A job is bound to its first declaration, which names the session that made it. A successor inspects it with `irontrellis_status`. |
| Grant revoked after admission | `RECONCILIATION_ONLY` still answers if `inspect-operation` is granted; `INSPECTION_DENIED` otherwise | Inspection is a separate permission from execution and can be granted to a successor without the original action. |

If a reply can't be kept, the call that was sent answers `OUTCOME_UNKNOWN`, and its `reason` names the cause: `UPSTREAM_TIMEOUT` (no answer within `timeoutMs`), `RESPONSE_LIMIT` (over 16 KiB in all, with each text within 4,096 bytes), `UNSUPPORTED_RESULT` (not text, one text over 4,096 bytes, or a number with a fraction), `UPSTREAM_INVALID_FRAME`, `UPSTREAM_RATE_LIMIT`, or `UPSTREAM_UNAVAILABLE` (the server ended or answered with an error). Do not send the work again. A repeat doesn't name the cause.

## Asking without repeating

A refusal answers the current request. A repeat can fail argument validation or inspection even when the first request reached the provider. If `mayHaveCommitted` is true, keep the original job name and business key. Do not submit the work through another route. Ask an operator with permission to inspect the job and check with the provider if the outcome remains unclear. Do the same when the status is `OUTCOME_UNKNOWN`, when the answer has `dispatchPerformed: true`, or when its `outcome` or `notice` says that the call may have reached the provider: `mayHaveCommitted: false` doesn't show that the tool did nothing.

The `irontrellis_status { job }` tool inspects the job's retained state without contacting the upstream. It needs current inspection permission (`INSPECTION_DENIED` otherwise).

| Answer | What the gateway holds |
| --- | --- |
| `NOT_STARTED` | No declaration of the job |
| `NOT_ADMITTED` | A declaration, but no admission |
| `NOT_DISPATCHED` | An admission, and no sign that the call was sent. With live anchoring: the kept request is there, and there is no attempt record, barrier record or used permit. Without it: only while the run that admitted the job still prepares the call |
| `RECONCILIATION_ONLY` | A sign that the call may have been sent, but not all of its records: files of the job without an admission (`ATTEMPT_PRESENT`, `RECORD_PRESENT`), or an entry in the history without an attempt record (`RECORDED_EVIDENCE`). Check with the provider before you do the work another way |
| `STOPPED` | A stop record and no attempt record (`STOPPING`, `AMBIGUOUS_STOP`). It does not show what the provider did. The owner checks that, then runs [`irontrellis-mcp-ops reconcile-fenced`](OPERATIONS.md#reconcile-a-lapsed-admission) |
| `RESPONSE_RETAINED` | An attempt record and a reply record that verifies; `responseDigest` and `reportedError` describe the reply, and `canonicalResponseRecorded` says whether the history recorded it as the outcome |
| `OUTCOME_UNKNOWN` | The gateway cannot establish the outcome. For example, it may have an attempt without a verified reply, a job of an earlier run without an attempt record, with live anchoring, a job whose kept request is missing, or a history it can't verify. |
| `NOT_DISPATCHED_AUTHORITY_LAPSED` | The history closed the job as not sent from this host, because its access no longer held. A run sends nothing. The answer does not show what the provider did (`externalOutcome: NOT_PROVEN`) |

Under the host API's anchoring barrier, an admitted job with no attempt record can also answer `DELAYED`; see [LIVE-ANCHORING](LIVE-ANCHORING.md).

## Per-call mode

Per-call mode forwards on every call and retains nothing unless `recordCalls: true`, in which case each call is its own admitted intent (`mcp-call:…`) with attempt and reply records, but there is no reconciliation: a repeat is a new call. A lost reply in per-call mode is the model's problem to handle, as with any ordinary MCP tool; choose exactly-once mode for effects that must not be repeated.

With `recordCalls: true`, two fields tell you about the record. `recorded: true` says only that the call went the recorded way. It does not say that the history holds the call or its outcome. `outcomeRecorded: true` means that the history holds the outcome. `outcomeRecorded: false` means that this is not confirmed.

- **`FORWARDED` with `outcomeRecorded: false`:** the reply is real, but its outcome is normally missing from the history, for example because the session ended during the call.
- **`OUTCOME_UNKNOWN`:** the history may still hold the outcome, for example when a witness failed after the write.

To look, run `irontrellis survives <agent> --history <history>`; if it refuses because a witness does not answer, run it again when the witness answers. Find the `operationId` of the answer under "Unresolved intents": `SUBMITTED` means that the history holds the outcome, `ADMITTED` that it does not.

Do not repeat the call to get it recorded: a repeat is a new call. Keep the answer, and check with the provider if you need proof of the outcome. If the session has ended, renew it before the next call: see "Renew the sessions" in [OPERATIONS](OPERATIONS.md).

## Cooperating services

For upstreams that implement the cooperative remote contract, the separate `/cooperative` subpath (`createCooperativeGateway`) adds three verbs over a pinned destination: `recover` asks the service for its signed report about the original attempt, `cancel` sends one separately admitted cancellation (it needs its own `cancel-operation` permission and does not undo an effect), and `observe` records a verified report of an applied operation in the history. `/tasks` serves that work through the MCP Tasks extension over the `/http` entrances (see the [README](../README.md#public-imports)). The `irontrellis-mcp-gateway` command serves neither: the record-based recovery above is what it provides. Revocation cannot undo an already sent request, and a retained late reply is not an independently attested outcome.

For a cooperative job, use `irontrellis_status` with the original job name. A refused inspection leaves the outcome unresolved. A successful lookup with `serviceState: null` means the gateway has no authenticated report yet. An authorized `irontrellis_recover` asks the service about the same attempt without resending it.

If `irontrellis_observe` reports that no authenticated report is available, check the job status first. Observation requires a verified report of an applied operation. A refused observation or cancellation does not establish whether the original operation took effect.

A task that ends as `cancelled` before its job started closes the job: a later ordinary call for the job is refused too, and nothing is sent. New work then needs a job with a new business key.

*Last reviewed: 24 October 2026. This page is revisited at each release.*
