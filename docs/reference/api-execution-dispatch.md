# Remote-report dispatch hooks and resumption

*Last reviewed: 09 December 2026.*

Reference for the [API guide](../API.md) §2. It covers one narrow problem. An operation can be admitted durably, which means IronTrellis has written down that it may happen. Then the process can stop before it calls the outside service, through a crash, a restart or a host that is still waiting for evidence. After that, two mistakes are possible. One is never calling the service, even though the admission said it could be called. The other is calling it twice. The hooks below let a trusted host wait before the call and, after a restart, try an admitted call that never started. They never allow a second attempt. The code names on this page were checked against the source (`packages/core/src/execution.ts`, `coordinators.ts`) on the date above.

## `openLocalExecution` with dispatch hooks

`openLocalExecution(options, adapter, mode, dispatchHooks?)` takes an optional fourth argument of type `LocalExecutionDispatchHooks`. The hooks are accepted only with mode `"REMOTE_REPORT"`. With any other mode, or with a member of the wrong type, opening the handle fails.

| Member | Contract |
|---|---|
| `beforeInvoke(context)` | Async. Runs after the admission is durable and outside the history writer lock, so stops and writes that reduce authority can still land while it waits. It must answer `{ status: "READY" }` before the adapter is called. Any other answer, or a thrown error, leaves the operation undispatched. It cannot confer authority and cannot call the adapter. |
| `noDispatchStart(operationId)` | Synchronous. Must return exactly `true` only when the host has proved that no attempt has started. A missing attempt-start record alone doesn't prove it: the host must also rule out that the record was lost. Any other value is not proof of absence, and neither is a thrown error. |
| `resumeUndispatched?` | Optional boolean, on by default when hooks are supplied. `false` keeps the original reconciliation-only behavior for admitted operations. |

`context` is `{ operationId, intentId, admissionEventId, admissionHead, submissionIdentity: { idempotencyKey, submissionFingerprint }, resumed }`. `resumed` is `true` when the call is a resumption after a restart.

**Results.** A handle opened with hooks can return `{ status: "NOT_DISPATCHED", operationId, dispatchPerformed: false, reason }`. The `reason` is the one `beforeInvoke` gave, or `ACCESS_NOT_CURRENT` when it failed or gave no usable answer, or a resumption refusal (below). A resumed call that does reach the adapter returns `EXECUTION_RESULT` with `resumed: true` and `invocation`. It omits `admission` because the operation was admitted earlier. Check `invocation.status` before reporting an outcome. If `noDispatchStart` throws for an admitted operation, no new call goes out. Look for `OUTCOME_UNKNOWN` in `RECONCILIATION_ONLY.result.status` or, at the final check, in `EXECUTION_RESULT.invocation.status`. A handle opened without hooks keeps its original return type, which has no `NOT_DISPATCHED` member, and its reconciliation-only behavior.

**Exactly once.** If an admitted operation's attempt-start record exists, it is never invoked again, including after a restart. A missing attempt-start record alone doesn't prove that nothing was sent, because the record can be lost. Only when the host has ruled that out and answers `true` may a later `run` of the same operation dispatch it once, after it passes the host's checks. Exactly-once comes from the exclusive creation of that attempt-start record, not from the process staying alive.

**What it does not record.** A delayed or undispatched call is an application report. It adds no Core refusal event and no spool entry. A resumed dispatch records its normal receipt and effect only after the actual call.

## `DurableAdmissionCoordinator.resumeInvocation`

`resumeInvocation({ intentId, admissionEventId, admissionHead, submissionIdentity, noDispatchStart })` rebuilds the right to try an existing admission, process-locally. It works under the history writer lock and in this order:

1. The adapter profile must be unchanged.
2. The request must be plain own data with exactly these five fields.
3. The admission must exist, with the same event id and the same head (hash, position and time).
4. The current history must still contain that admission head (otherwise `HISTORY_DIVERGED`).
5. The intent must still be open: no consumption, outcome, terminal record or effect, and no canceled obligation (otherwise `INTENT_NOT_OPEN`).
6. The submission identity is recomputed from the history and must match the caller's.
7. `noDispatchStart()` must return exactly `true` (otherwise `DISPATCH_STARTED`).

It answers `{ status: "RESUMABLE", capability }` or `{ status: "NOT_RESUMABLE", reason }`, where the reason is `ADMISSION_MISMATCH`, `HISTORY_DIVERGED`, `INTENT_NOT_OPEN`, `ADAPTER_PROFILE_CHANGED`, `DISPATCH_STARTED`, `UNAVAILABLE` or `WRITER_BUSY`. `WRITER_BUSY` means another writer held the history's writer lock when the call started: nothing was read or written, and the call can be made again. It appends nothing, submits nothing and does not expose a way to build a capability. `admit`, `invoke` and `reconcile` are unchanged. The returned capability still goes through `invoke` and all of its admission checks, and it can be used once.

## Host-reconciliation helpers

The root package also exports four read-only host-reconciliation helpers. `visibleAdmissionLapses(state, intentId, at)` returns visible revocations, expirations and fencing, or `undefined` if they cannot be established. `currentAdmittedDenial(state, intentId, at)` returns a denial code, `null` for an established allow, or `undefined` when the check is indeterminate. `hasAdmissionDispatchEvidence(state, intentId)` reports dispatch evidence in the supplied replay state. `hasRecordedIntentEffect(state, intentId)` reports whether that state records an effect for the intent; a false result does not prove that no external effect occurred. They neither inspect private host attempt files nor create a dispatch capability; use an authoritative state and perform host checks under the writer lock.

This section was moved here from the API guide in December 2026, after the date above.

## Checkpoint policy advisory

`checkpointPolicyListings(epochs)` (root import) is a pure helper. For each owner-key epoch it lists an explicit `byType.STATE_CHECKPOINT` threshold that is larger than the number of distinct non-`AGENT` credentials in that epoch: `{ fromPosition, policy, checkpointThreshold, nonAgentCredentials }`. Credentials are counted once across all key ids that share them, using the existing owner-key class rules. Such a policy is still valid, and replay does not change. The listing warns that losing that committee could block automatic checkpoints.

`irontrellis verify` lists these findings after it verifies, read against the same verified head. If the history moved between the two reads, or the listing cannot be read, the JSON reports `checkpointPolicies: { status: "UNAVAILABLE", reason }`. The verification verdict is unchanged. Owner-write JSON reports the current listing. The text output of `owner rotate-key` and `owner commit-next-key` shows it too.

## Packages built on these hooks

These packages have their own documentation. The facts below are the boundary they share with Core.

- **MCP gateway live anchoring.** `createGateway` accepts optional `anchoring` host configuration. Only per-call mode requires `recordCalls: true` for anchoring. Exactly-once jobs support narrow resumption. Per-call mode gives each call its own operation and has no same-job resumption. CLI and config-file setup do not enable this profile. Only a `HEAD_POSITIONS` resume horizon is implemented. A stop after an attempt has started can yield `OUTCOME_UNKNOWN` with zero calls, and that never makes a retry safe. The tree contains no qualified finality-report producer and sets no live default. Synthetic reports and structural codecs are not consensus evidence, and the diagnostic `verifyAnchor` answers `UNVERIFIED` with `report: null`, which cannot release a wait. Same-owner file permissions are not a sandbox against hostile code running as that owner. Details: [LIVE-ANCHORING](../../packages/mcp-gateway/docs/LIVE-ANCHORING.md).
- **Anchor outbox** (`@ramex-labs/irontrellis-anchor-outbox`). It reuses the gateway's durable private-file primitives. Its runtime dependencies are Core, the gateway and exactly `viem@2.55.19`. The attempt identity has eight closed fields and a numeric nonce. Its `unsignedTxDigest` covers the whole canonical unsigned legacy transaction, fees included, while the anchor statement's own digest stays independent of fees. A fee change is a new attempt identity, reached only through an explicit clearance and a fresh claim, never automatically. No fee replacement is implemented. The installed-package smoke test contacts no chain and uses no real key. Details: [anchor outbox README](../../packages/anchor-outbox/README.md).

## `openGatewaySharedCore`: the gateway's shared core

Reference for the [API guide](../API.md) §2.

Trusted gateway integrations can import `openGatewaySharedCore(options)` from
`@ramex-labs/irontrellis/adapter`. It owns one fully replayed format-2 attempt
history and returns an opaque, frozen host handle. Options and callbacks are
captured once. The root and `/store` entry points do not export this factory.
Do not give this handle or its configuration to an agent.

`run(operation, adapter, hooks)` serializes work on the owned store, using the
constructor's fixed session and signer. `submit` and `noDispatchStart` receive
fresh, frozen operation facts at the dispatch validation boundary, including
the admission's prefix hash and only the requested anchor hashes. The optional
synchronous `hooks.assertCurrent(facts)` gate runs before and after each signature;
it must return `undefined`. A throwing or asynchronous gate refuses use of the signature.
It cannot replace the signer or authorize a dispatch by itself. The optional
`recordVisibleStop`, `recordAmbiguousStop` and `clearRecordedStop` callbacks
also receive fresh frozen operation facts as their second argument, so trusted
host plumbing can check its fixed storage binding without re-entering Core
while the writer lock is held.

An optional trusted `storageBinding: {slot, id?}` is captured at construction.
Operation projections then include Core's detached storage-generation view for
that fixed binding: the active slot id, the selected generation record and the
slot's retired records. A history holds at most 64 storage IDs for its whole life,
active and retired, over all slots together. A changed storage ID uses up another one.
A new generation under the same ID doesn't. No caller can select another binding
through a query or `run`. This view neither publishes a storage pair nor
permits dispatch: the gateway still checks its configuration, directory and
pair against the fresh view at the pre-dispatch check. Below version set 2.4 the view remains
available for inspection and says that no 2.4 generation is established.
Fully validated operation/status queries also include a detached publication
check for that generation. The admission scan for this diagnostic runs only
on those trusted queries; preparatory and pre-dispatch projections omit it. The
gateway can therefore distinguish unpublished recovery from mismatched storage
without receiving a callback into Core's live state. Preparatory results still
cannot establish a trusted refusal or authorize republishing.

`facts()` returns static identity data. `operationFacts`, `historyHashAt`,
`permission` and `inspectOperationStatus` fully validate trusted reads.
`inspectOperationLocked` provides only preparatory facts: it does not authorize
a trusted result. Both inspection methods invoke the same once-captured,
synchronous, read-only host callback under the history writer lock, returning
bounded detached data. They can include at most two permission requests in the
same locked view. Inspection callbacks must not write side files, call an
upstream or reenter the handle. All cooperating side-file writers must use the
same history lock.

`recording()` borrows actor and optional connector recorders on this store;
they have no close method or raw append capability. Auxiliary recording uses
full validation and can add validation work beyond the checks before dispatch and before recording the outcome.
`prepareWitness()` uses the same owner. `close()` rejects new work, drains
admitted work and late recording, then flushes and closes once. No live
`ReplayState`, store, writer, repin, reopen or signer replacement is exposed.
This interface alone does not establish that the gateway integration works, or
that its performance is acceptable.

## Amounts and budgets

A price in the tool input alone contributes nothing to budget usage. Check that the trusted integration supplies `amount` before using a paid tool. An omitted amount adds zero, and only a grant with `maxAmount` or `maxCumulativeAmount` refuses the operation (`AMOUNT_REQUIRED`). A budget with a `metric` counts only operations with the same `metric`; an operation that names none has the metric `amount`.
