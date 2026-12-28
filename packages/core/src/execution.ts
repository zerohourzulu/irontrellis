import {ownedPublicHandle,closeFailedOwnedConstruction} from "./owned-public-handle.ts";
import {withOwnedStateRead} from "./owned-state-read.ts";
import {firstReceiptForIntent} from "./receipt-lookup.ts";
import { renewWitnessRead, isWitnessRenewalFailure, retainWitnessOutcome, priorWitnessOutcome, headOnceWitnessExpires } from "./witness-renewal.ts";
/**
 * Signed local execution (port of Core 0.3 `execution.ts`): declare an
 * operation, sign the runtime challenge, durably admit it through the
 * coordinator and invoke the fixed adapter. Dispatched admissions reconcile the
 * original attempt; a trusted host may enable A-163/A-168 undispatched resume.
 */
import { EngineError } from "./errors.ts";
import { withPrivateProspectiveEvent } from "./replay.ts";
import { types } from "node:util";
import { canonicalEncode, wireAmounts } from "./canonical.ts";
import { assertSessionWriteTime } from "./session-write-checks.ts";
import { eventHash, hashCanonical } from "./hash.ts";
import { TRELLIS2_FORMAT } from "./events.ts";
import { intentDeclarationHash, lifecycleAuthorizationHash, sessionExpiredAt } from "./session-auth.ts";
import { derivedId, sessionWrites, relayWrites, type SessionWrites } from "./session-writes.ts";
import { boundedRefusal, drainRefusalSpool, REFUSAL_SPOOL_VERSION, refusalSpoolPathFor, type DrainReport } from "./refusal-spool.ts";
import { countIfRateLimited, rateCountsWaiting } from "./refusal-counts.ts";
import { existsSync } from "node:fs";
import { ROOT_RECOGNITION_POLICY, authorizeState, createRuntimeAuthorizationChallenge, hashRuntimeAuthorizationChallenge } from "./authority.ts";
import { INTENT_ADMISSION_VERSION, sameHead } from "./admission.ts";
import { ADMISSION_WRITER_BUSY, DurableAdmissionCoordinator, DurableReceiptCoordinator, type RecordVisibleStop, type RecordAmbiguousStop, type TransactionAdapter } from "./coordinators.ts";
import { claimWrapperBrands, enterWriter, handOverThisWriterBudget, handOverWriterBudget, isStoreWitnessNotChecked, raisedByStore, renewOnceAfterEntryExpiry, rerunWithinBudget, waitForWriterTurn, withWriterBudget, writerBudget, writerBudgetSpent, writerDeadlinePassed, type WriterBudget } from "./writer-wait.ts";
// Only the adapter wrapper's own refusals are retried (coordinators.ts #reconcile). The branding factories are claimed here
// once, at module load, before any adapter code can run; a later claim brands nothing.
const wrapperBrands = claimWrapperBrands();
import type { WriterEntry } from "./writer-wait.ts";
import { createReceiptState, receiptRecordDataForArtifact, RECEIPT_RECORD_ADMISSION_VERSION, type ReceiptArtifact } from "./receipts.ts";
import { enablePooledPrefixChecks, historyCheckOf, withHistoryCheck, witnessSessionOf, type HistoryStore } from "./store.ts";
import { IronTrellisError, amount, captureData, contentHash, identifier, isPermissionLimit, optional, record, requireCondition, time } from "./input.ts";
import { appendEvent, askingWitness, assertEnforceable, configuration, currentState, newEvent, openStore, profileMismatch, translate, witnessBeforeWrite, type Config, type LocalOwnerOptions, type WriteResult } from "./owner.ts";
import { refusedBeforeOperation } from "./before-operation.ts";
import { capturePolicy, evaluatePolicy, type AdditionalPolicy } from "./policy.ts";
import { policyEnablesAttemptDuties } from "./adapter-editions.ts";
import { captureSharedOptions } from "./shared-options.ts";
import { sharedLifecycle } from "./shared-lifecycle.ts";
import { withCompleteValidation, withValidationBoundary } from "./h2-boundaries.ts";
import { h2Await, h2BeforeAwait } from "./h2-trace.ts";
import { coreBeforeInvokeReason, type CoreFailureStage } from "./before-invoke-failure.ts";
import { relayLogDataOf, relayPolicyOf, relayRecordOf, type RelayLogQuery, type RelayLogData, type RelayRecord } from "./outbox-relay.ts";
import { admittedSince, hasAdmissionDispatchEvidence, hasRecordedIntentEffect, storageGenerationView, versionSetAtLeast, type StorageGenerationView } from "./state.ts";
import { observeState } from "./observation.ts";
import { capturePackedItemRequest, type PackedItemFacts, type PackedItemRequest } from "./packed-item-facts.ts";
import { collectRecordReadFamily, recordReadSelectorFor, type RecordReadSelector, type RelayHostFacts } from "./record-read-facts.ts";
import type { ActionRequest, CanonicalEvent, AuthorizationResult, ContentHash, DenialCode, HexSignature, HistoryHead, ReplayState, RuntimeSessionRecord } from "./types.ts";

/**
 * A-11 (as amended by A-23, A-56.3): what a `NOT_AUTHORIZED` run says about its refusal record — `refusalRecorded: true`
 * with the `refusal` write, or `refusalRecorded: false` with the reason (`COALESCED`, `RATE_LIMITED`, or the code of the
 * failed write: a capacity code, `HISTORY_CONFLICT`, `SIGNER_FAILED`, `WRITE_UNCONFIRMED`, …). Absent with `refusals: "off"`
 * and for format 1/legacy.
 */
export type RunRefusalReport =
  | Readonly<{ refusalRecorded: true; refusal: WriteResult }>
  | Readonly<{ refusalRecorded: false; refusalNotRecorded: Readonly<{ reason: string; message?: string }> }>;
/** A-22.4: the default bound on how far a history's head may be dated ahead of an enforcement reader's clock. */
export const MAX_CLOCK_SKEW_MS = 300_000;
/** A-22.4: whether `head.canonicalTime > now + maxClockSkewMs` (the reader reports CLOCK_AHEAD_OF_READER and denies, regardless of failOpen). */
export const clockAheadOfReader = (head: Readonly<{ canonicalTime: number }>, now: number, maxClockSkewMs: number = MAX_CLOCK_SKEW_MS): boolean => head.canonicalTime > now + maxClockSkewMs;
/** An application-owned signing callback. Private keys never enter the history. */
export type SignHash = (hash: ContentHash) => Promise<HexSignature>;
export type LocalExecutionOptions = LocalOwnerOptions & Readonly<{ session: string; signHash: SignHash; additionalPolicy?: AdditionalPolicy }>;
export type LocalOperation = Readonly<{
  id: string;
  action: string;
  resource: string;
  role: string;
  tenure: string;
  termsCommitment: ContentHash;
  /** Unsigned integer in the application's declared smallest unit. No currency conversion. */
  amount?: bigint;
  counterparty?: string;
  /** Format 2 (SPEC §8.2, §8.6): the metric the amount is measured in (absent ≡ `"amount"`); matched against budgets. */
  metric?: string;
  /**
   * A-37.2: a raw intent id (the caller owns its collision risk). Absent: format 2 derives it from the actor and `id`
   * (`hashCanonical(["irontrellis-intent-id/2", actorId, id])`, A-69); format 1 uses `id`.
   */
  intentId?: string;
}>;
export type ExecutionMode = "SIMULATION" | "LOCAL_PACKET" | "REMOTE_REPORT";
/** Trusted host dispatch configuration; never supplied by the requesting agent. No replay input. */
export type ExecutionDispatchContext = Readonly<{
  operationId: string; intentId: string; admissionEventId: string; admissionHead: HistoryHead;
  submissionIdentity: Readonly<{ idempotencyKey: ContentHash; submissionFingerprint: ContentHash }>;
  resumed: boolean;
}>;
export type ExecutionDispatchDecision = Readonly<{ status: "READY" }> | Readonly<{ status: "NOT_DISPATCHED"; reason: string }>;
export type LocalExecutionDispatchHooks = Readonly<{
  /** Default on when these live-anchoring hooks are supplied; absent hooks keep reconciliation-only. */
  resumeUndispatched?: boolean;
  /** Runs after durable admission, outside the writer lock. It cannot confer authority or call the adapter. */
  beforeInvoke(context: ExecutionDispatchContext): Promise<ExecutionDispatchDecision>;
  /** True only when the host has proved that no attempt has started. A missing attempt.json alone is no proof, because the file can be lost; errors must not be collapsed into absence. */
  noDispatchStart(operationId: string): boolean;
  /** Trusted host storage callback; called synchronously while the history writer lock is held. */
  recordVisibleStop?: RecordVisibleStop;
  recordAmbiguousStop?: RecordAmbiguousStop;
  /** Called under the writer lock only after the matching closure is durable. */
  clearRecordedStop?: RecordVisibleStop;
}>;


/** Hash only bounded data (keccak-256, as Core 0.3 did). Keep the actual private terms in application storage. */
export function commitTerms(terms: unknown): ContentHash {
  return hashCanonical(captureData(terms), "keccak256");
}
function operation(input: LocalOperation): LocalOperation {
  const r = record(input, ["id", "action", "resource", "role", "tenure", "termsCommitment"], ["amount", "counterparty", "metric", "intentId"]);
  return Object.freeze({
    id: identifier(r.id), ...optional(r, "intentId", identifier), action: identifier(r.action), resource: identifier(r.resource), role: identifier(r.role), tenure: identifier(r.tenure),
    termsCommitment: contentHash(r.termsCommitment), ...optional(r, "amount", amount), ...optional(r, "counterparty", identifier), ...optional(r, "metric", identifier),
  });
}

/**
 * The store's cached replay state and the head it had when read. The state is
 * the store's live object (extended in place by every append, never copied or
 * replayed here), so `head` is what pins the view: `assertFresh` refuses to use
 * it once the store moved on, and every write path re-reads the store after an
 * `await` and compares heads (`sameHead`) before it proposes or appends.
 */
export type Snapshot = Readonly<{ state: ReplayState; head: HistoryHead }>;
export const snapshotOf = (store: HistoryStore, config: Config): Snapshot => {
  // A refusal of this read is the store's own (marked in the catch only; the read itself is unchanged).
  let state: ReplayState;
  try { state = currentState(store, config); } catch (error) { throw raisedByStore(error); }
  return Object.freeze({ state, head: state.head });
};
export const assertFresh = (snapshot: Snapshot): void => requireCondition(sameHead(snapshot.state.head, snapshot.head), "HISTORY_CONFLICT");
/** The store's current state after an `await`, provided it is still at `snapshot`'s head (HISTORY_CONFLICT otherwise). */
export const unchangedSince = (store: HistoryStore, config: Config, snapshot: Snapshot): Snapshot => {
  const latest = snapshotOf(store, config);
  requireCondition(sameHead(latest.head, snapshot.head), "HISTORY_CONFLICT");
  return latest;
};

/** The session's signer, guarded: a malformed or throwing callback surfaces as SIGNER_FAILED without leaking its error. */
export const guardedSigner = (signHash: SignHash, session: RuntimeSessionRecord): SignHash => {
  const shape = session.credentialScheme === "ed25519" ? /^0x[0-9a-fA-F]{128}$/ : /^0x[0-9a-fA-F]{130}$/;
  return async (hash) => {
    try {
      const result: unknown = await h2Await("execution/guardedSigner/signHash:1", () => (signHash(hash)));
      requireCondition(typeof result === "string" && shape.test(result));
      return result as HexSignature;
    } catch (error) {
      if (isWitnessRenewalFailure(error)) throw error;
      throw new IronTrellisError("SIGNER_FAILED");
    }
  };
};

const executionProfile = (mode: ExecutionMode) => mode === "SIMULATION" ? ("EFFECT_FREE_SIMULATION" as const) : mode === "REMOTE_REPORT" ? ("REMOTE_REPORTED_OUTCOME" as const) : ("LOCAL_EVIDENCE_PACKET" as const);
/**
 * Trusted local application configuration, not an untrusted-agent boundary.
 * This internal constructor accepts approved executable configuration only;
 * public factories pin the supported adapter so no agent can inject one.
 */
function localExecutionWithHooks(options: LocalExecutionOptions, adapter: TransactionAdapter, mode: ExecutionMode, dispatchHooks?: LocalExecutionDispatchHooks, shared?: Readonly<{config: Config; store: HistoryStore; stageFirstAdmission?: boolean; ownPending?: <T>(attempt: Promise<T>) => Promise<T>}>, owned?: Readonly<{store?:HistoryStore|undefined;capture(store:HistoryStore):void;ownPending:<T>(attempt:Promise<T>)=>Promise<T>}>) {
  const config = shared?.config ?? configuration(options), sessionId = identifier(options.session), signHash = options.signHash;
  const beforeInvoke = dispatchHooks?.beforeInvoke, noDispatchStart = dispatchHooks?.noDispatchStart;
  requireCondition(dispatchHooks === undefined || (mode === "REMOTE_REPORT" && typeof beforeInvoke === "function" && typeof noDispatchStart === "function" &&
    (dispatchHooks.resumeUndispatched === undefined || typeof dispatchHooks.resumeUndispatched === "boolean") &&
    (dispatchHooks.recordVisibleStop === undefined || typeof dispatchHooks.recordVisibleStop === "function") &&
    (dispatchHooks.recordAmbiguousStop === undefined || typeof dispatchHooks.recordAmbiguousStop === "function") &&
    (dispatchHooks.clearRecordedStop === undefined || typeof dispatchHooks.clearRecordedStop === "function")));
  const resumeUndispatched = dispatchHooks !== undefined && dispatchHooks.resumeUndispatched !== false;

  requireCondition(typeof signHash === "function");
  const additionalPolicy = capturePolicy(options.additionalPolicy);
  const store = shared?.store ?? owned?.store ?? openStore(config, true);
  owned?.capture(store);
  // A handle with its own store renews as the pool's: the answer may run out while a signer, the host or the adapter works. A
  // renewal that fails changes nothing: the reading after it refuses, or leaves the outcome unknown, as without the renewal.
  const renew = () => shared !== undefined ? renewWitnessRead(store) : witnessSessionOf(store)?.active === true ? renewWitnessRead(store)?.catch(() => {}) : undefined;
  const awaitCurrent = async <T>(name: string, work: () => T | PromiseLike<T>): Promise<T> => {
    const value = await h2Await(name, work);
    const renewal = renew();
    if (renewal !== undefined) {
      try { await renewal; } catch (error) {
        // These values come from our coordinator, never external adapter JSON.
        if (name === "staged/commit-invoke" || name.includes("/coordinator.invoke:") || name.includes("/coordinator.reconcile:")) retainWitnessOutcome(error, value);
        throw error;
      }
    }
    return value;
  };
  // Signatures may be asynchronous even for a non-pooled execution. Validate
  // the full cached prefix and open-time trust files under each writer lock.
  if (shared === undefined) enablePooledPrefixChecks(store);
  // A-41: run(), authorize and the execution API are enforcement callers: no fenced history, and no legacy or format-1
  // history without the opt-in (or the earlier writer named by `format`, A-30).
  assertEnforceable(store, config);
  const initial = currentState(store, config);
  const session = withOwnedStateRead(initial,()=>initial.runtimeSessions.get(sessionId));
  requireCondition(session !== undefined && session.controllerId === config.controller, "RUNTIME_NOT_CURRENT");
  const algorithm = initial.hashAlgorithm;
  // No custom replay: both coordinators read the store's cached `state()` under the writer lock.
  const sign = guardedSigner(signHash, session);
  const format2 = store.format === TRELLIS2_FORMAT;
  // A-51: in format 2 this session (the intent's actor) signs the consumption and the no-effect outcome the coordinator records.
  const recordSigner = Object.freeze({ binding: Object.freeze({ runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch }), signHash: sign });
  const coordinator = new DurableAdmissionCoordinator(store, adapter, { authoritativeNow: config.now, renewWitness: renew, ...(format2 ? { recordSigner } : {}),
    ...(dispatchHooks?.recordVisibleStop === undefined ? {} : { recordVisibleStop: dispatchHooks.recordVisibleStop }),
    ...(dispatchHooks?.recordAmbiguousStop === undefined ? {} : { recordAmbiguousStop: dispatchHooks.recordAmbiguousStop }),
    // openStore() uses HistoryStore's default fsync-on-write configuration.
    ...(dispatchHooks?.clearRecordedStop === undefined ? {} : { clearRecordedStop: dispatchHooks.clearRecordedStop, durableStopCleanup: true }) });
  const receipts = new DurableReceiptCoordinator(store);
  const writes = sessionWrites(store, config, sessionId, session, sign, shared?.ownPending??owned?.ownPending);
  // Shared execution's cheap preparatory checks apply only to an eventual
  // V1/V2 dispatch. Auxiliary evidence writes must independently validate the
  // complete prefix, including late writes after a response budget expires.
  const auxiliary = <T>(work: () => T): T => shared === undefined ? work() : withCompleteValidation(store, work);
  const externalEffect = mode === "SIMULATION" ? ("NONE_SIMULATED" as const) : mode === "REMOTE_REPORT" ? ("REMOTE_REPORTED_OUTCOME" as const) : ("LOCAL_PACKET" as const);

  const current = (snapshot: Snapshot, at: number): ReplayState => {
    assertFresh(snapshot);
    const state = snapshot.state, agent = state.agents.get(session.agentId);
    // A-22.4: a head dated beyond the reader's skew bound is CLOCK_AHEAD_OF_READER (deny), a smaller lag is the format-1 engine's CLOCK_INVALID.
    if (state.head.canonicalTime > at + MAX_CLOCK_SKEW_MS) throw new IronTrellisError("CLOCK_AHEAD_OF_READER", false, `the history's head is dated ${state.head.canonicalTime - at} ms ahead of this reader's clock (bound ${MAX_CLOCK_SKEW_MS} ms)`, { skewMs: state.head.canonicalTime - at, headTime: state.head.canonicalTime, now: at });
    requireCondition(at >= state.head.canonicalTime, "CLOCK_INVALID");
    // A-149.0: in format 2 a session without expiresAt (a migrated prefix session) is expired after the prefix.
    requireCondition(agent !== undefined && !agent.terminated && agent.currentControlEpoch === session.controlEpoch && !sessionExpiredAt(state, session, at), "RUNTIME_NOT_CURRENT");
    return state;
  };
  const requestFor = (op: LocalOperation, at: number): ActionRequest => Object.freeze({
    actorId: session.agentId, action: op.action, resource: op.resource, termsCommitment: op.termsCommitment, claimedAt: at,
    ...(Object.hasOwn(op, "amount") ? { amount: op.amount } : {}), ...(Object.hasOwn(op, "counterparty") ? { counterpartyId: op.counterparty } : {}),
    ...(Object.hasOwn(op, "metric") ? { metric: op.metric } : {}),
  }) as ActionRequest;
  // A-37.2 / A-69 (format 2): the intent id is derived from the actor and the caller's operation id, so another actor
  // cannot take it first; the nonce is derived from that id. Format 1 keeps the format-1 engine's ids (`op.id`).
  const intentIdOf = (op: LocalOperation): string => op.intentId ?? (format2 ? derivedId("intent", session.agentId, op.id) : op.id);
  const declarationFor = (op: LocalOperation) => Object.freeze({
    intentId: intentIdOf(op), nonce: `operation:${intentIdOf(op)}`, adapterProfile: adapter.adapterProfile, actorId: session.agentId, action: op.action, resource: op.resource,
    roleId: op.role, roleTenureId: op.tenure, termsCommitment: op.termsCommitment,
    ...(Object.hasOwn(op, "amount") ? { amount: op.amount } : {}), ...(Object.hasOwn(op, "counterparty") ? { counterpartyId: op.counterparty } : {}),
    ...(Object.hasOwn(op, "metric") ? { metric: op.metric } : {}),
  });
  /**
   * The declaration event. Format 2 (SPEC §8.6): the fields are session-signed over the intent-declaration challenge
   * bound to the head before the event (`declarationAuthorization`), and the amount is written as a decimal string.
   */
  const declarationEvent = async (op: LocalOperation, at: number, head: HistoryHead) => {
    const fields = declarationFor(op);
    if (!format2) return Object.freeze({ ...newEvent(config, "TRANSACTION_INTENT_DECLARED", at, fields), id: declarationId(op) });
    const binding = { runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch };
    // A-54: the envelope (id, timestamp) is fixed before the signature.
    const hash = intentDeclarationHash(config.domain, fields, { hash: head.hash, position: head.position }, binding, { id: declarationId(op), timestamp: at });
    { const hook = h2BeforeAwait("sign-declaration"); if (hook !== undefined) await hook; }
    const signature = await sign(hash);
    return Object.freeze({ ...newEvent(config, "TRANSACTION_INTENT_DECLARED", at, { ...wireAmounts(fields), declarationAuthorization: { ...binding, hash, signature } }), id: declarationId(op) });
  };
  /**
   * docs/API.md §2: a DENY/INDETERMINATE decided before executing is recorded as a `REQUEST_REFUSED` (source CORE or
   * BUDGET, signed by this session) unless `refusals: "off"`; a failure to record it is reported, never hidden.
   */
  /** A-51: the nested `recordAuthorization` of a format-2 type 14–16 event signed by this session over the head before it. */
  const lifecycleBinding = Object.freeze({ runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch });
  const lifecycleAuthorizationOf = async (event: Readonly<Pick<CanonicalEvent, "id" | "type" | "timestamp" | "data">>, head: HistoryHead) => {
    const hash = lifecycleAuthorizationHash(config.domain, event, head, lifecycleBinding);
    return Object.freeze({ ...lifecycleBinding, hash, signature: await awaitCurrent("execution/localExecutionWithHooks/lifecycleAuthorizationOf/sign:1", () => (sign(hash))) });
  };
  const recordedRefusalWork = async (op: LocalOperation, at: number, budgetMs?: number): Promise<RunRefusalReport | undefined> => {
    if (!format2 || config.refusals === "off") return undefined;
    // A-11 / A-56.3: recording never turns the decision into an exception; the result says whether it was recorded and, if not, why.
    try {
      const request = wireAmounts(requestFor(op, at)) as unknown as Parameters<typeof writes.recordRefusal>[0]["request"];
      // A-38.1: with an explicit `refusalPolicy` (hooks, the gateway) the write is bounded by `recordBudgetMs`; past it the
      // input is spooled (SPOOLED / RECORD_DEADLINE). The refusal id is derived first so the spooled entry and the slow
      // write name the same refusal.
      const refusalId = derivedId("refusal", session.agentId);
      // With a budget the refusal may still be spooled, so it is counted only if the write wins (countIfRateLimited).
      const attempt = writes.recordRefusal({ refusalId, request }, { countRateLimited: config.refusalPolicy === undefined });
      const { claimedAt: _time, ...timeless } = request;
      const started = performance.now(), budget = config.refusalPolicy === undefined ? undefined : budgetMs ?? config.refusalPolicy.recordBudgetMs;
      const result = budget === undefined ? await awaitCurrent("execution/localExecutionWithHooks/recordedRefusal/attempt:1", () => (attempt))
        : await awaitCurrent("execution/localExecutionWithHooks/recordedRefusal/boundedRefusal:1", () => (boundedRefusal(config.historyFile, attempt, Object.freeze({ version: REFUSAL_SPOOL_VERSION, refusalId, attemptedAt: at, request: timeless }), budget)));
      if (budget !== undefined) countIfRateLimited(config.historyFile, session.agentId, at, result);
      // The rate-limit count shares what is left of the budget (with none left it is only made durable, not written).
      await awaitCurrent("execution/localExecutionWithHooks/recordedRefusal/flushCounts:1", () => (flushCounts(budget === undefined ? undefined : Math.max(0, budget - (performance.now() - started)))));
      if ("recorded" in result && result.recorded === false) return Object.freeze({ refusalRecorded: false as const, refusalNotRecorded: Object.freeze({ reason: result.reason }) });
      return Object.freeze({ refusalRecorded: true as const, refusal: result as WriteResult });
    } catch (error) {
      const reason = error instanceof IronTrellisError ? error.code : "WRITE_UNCONFIRMED";
      return Object.freeze({ refusalRecorded: false as const, refusalNotRecorded: Object.freeze({ reason, message: error instanceof Error ? error.message : String(error) }) });
    }
  };
  const recordedRefusal = (op: LocalOperation, at: number, budgetMs?: number): Promise<RunRefusalReport | undefined> =>
    auxiliary(async () => {
      if (shared?.stageFirstAdmission !== true || !format2 || config.refusalPolicy === undefined || config.refusals === "off")
        return recordedRefusalWork(op, at, budgetMs);
      // A-38 / KNOWN-ISSUES 70: only a refused call drains the pending audit
      // work. An allowed dispatch must not acquire extra validation tenures.
      const budget = budgetMs ?? config.refusalPolicy.recordBudgetMs, started = performance.now();
      const report: DrainReport = { deadlineReached: false, writeStillRunning: false };
      try {
        await awaitCurrent("execution/shared-refusal/drain", () => drainSpool({ deadlineMs: budget, report }));
        return recordedRefusalWork(op, at, report.deadlineReached ? 0 : Math.max(0, budget - (performance.now() - started)));
      } catch (error) {
        return Object.freeze({ refusalRecorded: false as const, refusalNotRecorded: Object.freeze({
          reason: error instanceof IronTrellisError ? error.code : "WRITE_UNCONFIRMED",
          message: error instanceof Error ? error.message : String(error) }) });
      }
    });
  const declarationId = (op: LocalOperation): string => `operation:${hashCanonical({
    version: "continuity-simulation-operation/1", domain: config.domain, session: sessionId, epoch: session.controlEpoch, key: session.credentialKeyId,
    declaration: declarationFor(op), ...(additionalPolicy === undefined ? {} : { additionalPolicy: additionalPolicy.identity }),
  }, algorithm)}`;
  /** An operation id is bound to its first declaration; any other arguments under the same id are refused. */
  const match = (op: LocalOperation, snapshot: Snapshot): ReplayState => {
    const state = snapshot.state, found = state.intentDeclarations.get(intentIdOf(op));
    if (found !== undefined) {
      const position = state.eventPositionsById.get(declarationId(op));
      requireCondition(position !== undefined && state.events[position]?.type === "TRANSACTION_INTENT_DECLARED" &&
        canonicalEncode(found.data) === canonicalEncode(declarationFor(op)), "OPERATION_CONFLICT");
    }
    return state;
  };
  const policyAt = (op: LocalOperation, snapshot: Snapshot, at: number): AuthorizationResult => {
    const state = current(snapshot, at);
    const role = state.roles.get(op.role), tenure = state.tenures.get(op.tenure);
    requireCondition(role?.currentTenureId === op.tenure && tenure !== undefined && !tenure.closed && tenure.agentId === session.agentId && tenure.roleId === op.role, "RUNTIME_NOT_CURRENT");
    return authorizeState(state, {
      expectedHistoryHead: snapshot.head, domain: config.domain, policyVersion: state.genesis.policyVersion, rootRecognitionPolicy: ROOT_RECOGNITION_POLICY,
      request: requestFor(op, at), evaluationTime: at, consequential: false,
    });
  };

  /** A-38.2 / A-68: drain the refusals this actor spooled (re-derived now; the attempt time goes to the side log). */
  const drainSpool = async (options: Readonly<{ deadlineMs?: number; report?: DrainReport }> = {}) => auxiliary(() => (existsSync(refusalSpoolPathFor(config.historyFile))
    ? drainRefusalSpool(config.historyFile, writes, session.agentId, config.now, (id) => store.state().refusals.has(id), options)
    : Object.freeze([])));
  /** This actor's rate-limit counts, flushed after a drain or a refusal; never throws (the batches stay pending). */
  const flushCounts = async (deadlineMs: number | undefined): Promise<void> => {
    if (!format2 || !rateCountsWaiting(config.historyFile, session.agentId)) return;
    try { await awaitCurrent("execution/localExecutionWithHooks/flushCounts/writes.flushRateCounts:1", () => auxiliary(() => writes.flushRateCounts(session.agentId, deadlineMs === undefined ? {} : { deadlineMs }))); } catch { /* kept pending; status shows them */ }
  };
  const drainRefusals = async () => { const drained = await awaitCurrent("execution/localExecutionWithHooks/drainRefusals/drainSpool:1", () => (drainSpool())); await awaitCurrent("execution/localExecutionWithHooks/drainRefusals/flushCounts:1", () => (flushCounts(undefined))); return drained; };
  const undispatched = (op: LocalOperation, reason: string) => Object.freeze({
    status: "NOT_DISPATCHED" as const, operationId: op.id, dispatchPerformed: false as const, reason,
  });
  const dispatchContext = (op: LocalOperation, state: ReplayState, resumed: boolean): ExecutionDispatchContext => {
    const admitted = state.intentAdmissions.get(intentIdOf(op));
    requireCondition(admitted !== undefined, "HISTORY_CONFLICT");
    return Object.freeze({ operationId: op.id, intentId: admitted.intentId, admissionEventId: admitted.admissionEventId,
      admissionHead: Object.freeze({ ...admitted.admissionHead }), resumed,
      submissionIdentity: Object.freeze({ idempotencyKey: contentHash(admitted.adapterIdentity.idempotencyKey), submissionFingerprint: contentHash(admitted.adapterIdentity.submissionFingerprint) }),
    });
  };
  const waitBeforeInvoke = async (op: LocalOperation, context: ExecutionDispatchContext) => {
    if (beforeInvoke === undefined) return undefined;
    let answer: ExecutionDispatchDecision | undefined;
    let stage: CoreFailureStage = "wait", failureReason: string | undefined;
    try {
      { const hook = h2BeforeAwait("before-invoke"); if (hook !== undefined) await hook; }
      stage = "callback";
      answer = await beforeInvoke(context);
      stage = "renewal";
      { const renewal = renew(); if (renewal !== undefined) await renewal; }
    } catch (error) {
      if (isWitnessRenewalFailure(error)) throw error;
      // Classify here without retaining the exception across later checks. Their original precedence still applies.
      if (answer === undefined) failureReason = coreBeforeInvokeReason(undefined, stage, error);
    }
    if (answer?.status === "READY") return undefined;
    let absent = false;
    try { absent = noDispatchStart!(op.id) === true; } catch { /* Treat an unreadable marker as uncertain. */ }
    if (!absent) return Object.freeze({ status: "RECONCILIATION_ONLY" as const, operationId: op.id, externalEffect,
      reason: "DISPATCH_STATE_UNCERTAIN", result: Object.freeze({ status: "OUTCOME_UNKNOWN" as const, reason: "Dispatch-start state is present or unavailable." }) });
    if (await awaitCurrent("execution/localExecutionWithHooks/waitBeforeInvoke/coordinator.stopIfVisibleLapse:1", () => (coordinator.stopIfVisibleLapse(context.intentId, context.admissionEventId, context.admissionHead)))) return undispatched(op, "STOPPED");
    return undispatched(op, failureReason ?? coreBeforeInvokeReason(answer));
  };
  /** Only synchronous callbacks may inspect a speculative declaration. The
   * fork is dropped before signing, policy evaluation or a host wait. */
  const stagedView = <T>(base: Snapshot, declaration: CanonicalEvent | undefined, work: (view: Snapshot) => T): T => {
    const latest = unchangedSince(store, config, base);
    if (declaration === undefined) return work(latest);
    const next = withPrivateProspectiveEvent(latest.state, declaration);
    if (!next.ok) throw new EngineError(next.code, next.reason);
    return work(Object.freeze({ state: next.state, head: next.head }));
  };
  const runStaged = async (op: LocalOperation, base: Snapshot, declarationAt: number, refusalBudget: number | undefined) => {
    let declaration: CanonicalEvent | undefined;
    if (!base.state.intentDeclarations.has(intentIdOf(op))) {
      assertSessionWriteTime(base.state, { type: "TRANSACTION_INTENT_DECLARED", timestamp: declarationAt }, base.head.position + 1);
      declaration = await awaitCurrent("staged/sign-declaration", () => declarationEvent(op, declarationAt, base.head));
    }
    const at = config.now();
    const binding = { runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch,
      roleId: op.role, roleTenureId: op.tenure, intentId: intentIdOf(op), nonce: `operation:${intentIdOf(op)}` };
    const request = requestFor(op, at);
    const signedOver = stagedView(base, declaration, (view) => {
      current(view, at);
      assertSessionWriteTime(view.state, { type: "TRANSACTION_INTENT_ADMITTED", timestamp: at }, view.head.position + 1);
      const policyVersion = view.state.genesis.policyVersion;
      const challenge = createRuntimeAuthorizationChallenge({ domain: config.domain, request, evaluationTime: at, policyVersion, historyHead: view.head, binding });
      return Object.freeze({ head: view.head, policyVersion, hash: hashRuntimeAuthorizationChallenge(challenge, algorithm) });
    });
    { const hook = h2BeforeAwait("sign-admission"); if (hook !== undefined) await hook; }
    const runtimeSignature = await sign(signedOver.hash);
    if (additionalPolicy !== undefined) {
      // r14b-7 (Coordinator 20261127T024134Z, B): the signature may span the session's expiry. The time is read again and the
      // session and control checked synchronously before the host's policy evaluation starts, and again before its audit.
      const stillCurrent = () => { stagedView(base, declaration, (view) => current(view, config.now())); };
      stillCurrent();
      { const hook = h2BeforeAwait("additional-policy"); if (hook !== undefined) await hook; }
      const evidence = await evaluatePolicy(additionalPolicy, {
        domain: config.domain, actor: session.agentId, action: op.action, resource: op.resource, session: sessionId, epoch: session.controlEpoch,
        role: op.role, tenure: op.tenure, operationId: op.id, termsCommitment: op.termsCommitment, historyHead: signedOver.head.hash,
        ...(Object.hasOwn(op, "amount") ? { amount: op.amount } : {}), ...(Object.hasOwn(op, "counterparty") ? { counterparty: op.counterparty } : {}),
      }, config.now, stillCurrent);
        { const renewal = renew(); if (renewal !== undefined) await renewal; }
      if (evidence.result.decision !== "ALLOW") return Object.freeze({ status: "POLICY_REFUSED" as const,
        operationId: op.id, policyIdentity: evidence.result.identity, reason: evidence.result.decision });
    }
    const latest = unchangedSince(store, config, base);
    const freshPolicy = stagedView(base, declaration, (view) => policyAt(op, view, config.now()));
    if (freshPolicy.decision !== "ALLOW") {
      // Refusal is a separate non-dispatch path. Strengthen all its asynchronous
      // recording locks; never use a cheap preparatory write after signing.
      const refusal = await withCompleteValidation(store, () => recordedRefusal(op, config.now(), refusalBudget));
      return Object.freeze({ status: "NOT_AUTHORIZED" as const, operationId: op.id, evidence: freshPolicy, ...(refusal ?? {}) });
    }
    const prepared = coordinator.prepareStagedState(latest.state, {
      operationVersion: INTENT_ADMISSION_VERSION, expectedHistoryHead: signedOver.head,
      admissionEventId: `admission:${hashCanonical({ declarationId: declarationId(op), head: signedOver.head }, algorithm)}`,
      domain: config.domain, policyVersion: signedOver.policyVersion, request, evaluationTime: at, binding: { ...binding, runtimeSignature },
    }, declaration);
    if (prepared.proposal.status !== "PROPOSED") return Object.freeze({ status: "NOT_ADMITTED" as const, operationId: op.id,
      admission: Object.freeze({ status: "NOT_ADMITTED" as const, result: prepared.proposal }) });
    // The unanchored host may finish discovery here. This context is predicted,
    // not evidence that the staged admission is already durable.
    const proposal = prepared.proposal;
    const context = stagedView(base, declaration, (view) => {
      const next = withPrivateProspectiveEvent(view.state, proposal.admissionEvent);
      if (!next.ok) throw new EngineError(next.code, next.reason);
      return dispatchContext(op, next.state, false);
    });
    if (beforeInvoke !== undefined) {
      { const hook = h2BeforeAwait("before-invoke"); if (hook !== undefined) await hook; }
      const decision = await awaitCurrent("staged/before-invoke", () => beforeInvoke(context));
      if (decision.status !== "READY") return undispatched(op, decision.reason);
    }
    const result = await awaitCurrent("staged/commit-invoke", () => coordinator.invokeStaged(prepared,
      noDispatchStart === undefined ? undefined : () => noDispatchStart(op.id)));
    if (result.admission.status !== "ADMITTED") return Object.freeze({ status: "NOT_ADMITTED" as const, operationId: op.id, admission: result.admission });
    return Object.freeze({ status: "EXECUTION_RESULT" as const, operationId: op.id, externalEffect,
      admission: result.admission.result, invocation: result.invocation! });
  };
  return Object.freeze({
    ...writes,
    drainRefusals,
    profile: executionProfile(mode),
    /** While `attempt.json` exists, the gateway MUST NOT invoke the admitted job again, even after a restart. Its absence alone does not prove that nothing was sent. With live anchoring and no sign of a send (anchoring profiles §16.1), a later `run` MAY dispatch the job once after the checks in §16.3. It MUST append its own barrier record and create `attempt.json` exclusively before the call. A prior barrier record or a send by this process requires a single-use recovery permit from the owner. After a send by this process the permit MUST have been issued after that send. Without live anchoring, resuming an earlier admission always requires a permit. A used permit or a kept reply prevents dispatch. With live anchoring, a missing or unreadable kept request also prevents dispatch. The host checks `noDispatchStart` before the call. Losing records can allow a repeat send. */
    run(input: LocalOperation) {
      // One writer-lock wait budget for this whole run: admission, resume, dispatch, record, stop and reconcile share it. The
      // budget scope's promise is returned as it is (r14b-8: no microtask is added on a free lock).
      return withWriterBudget(async () => {
      const op = operation(input);
      // A-38.2: a bounded caller (hooks, the gateway) drains this actor's spooled refusals first. A-38.1: the drain and this
      // call's own refusal share one recordBudgetMs. The refusal gets what the drain left; when the drain reached its deadline
      // (a write of it may still be running), it waits no further: it is spooled at once, while its own write may still start.
      let drainedMs = 0;
      const drained: DrainReport = { deadlineReached: false, writeStillRunning: false };
      if (shared?.stageFirstAdmission !== true && format2 && config.refusalPolicy !== undefined && config.refusals !== "off" &&
          !(resumeUndispatched && snapshotOf(store, config).state.intentAdmissions.has(intentIdOf(op)))) {
        const draining = performance.now();
        const deadlineMs = config.refusalPolicy.recordBudgetMs;
        await awaitCurrent("execution/localExecutionWithHooks/run/drainSpool:1", () => (drainSpool({ deadlineMs, report: drained })));
        drainedMs = performance.now() - draining;
      }
      const ownBudget = (): number | undefined => config.refusalPolicy === undefined ? undefined
        : drained.deadlineReached ? 0 : Math.max(0, config.refusalPolicy.recordBudgetMs - drainedMs);
      let snapshot = snapshotOf(store, config), state: ReplayState;
      try { state = match(op, snapshot); } catch (error) {
        if (resumeUndispatched && snapshot.state.intentAdmissions.has(intentIdOf(op))) return undispatched(op, "ADMISSION_MISMATCH");
        // The id was admitted before, under another policy, session or other terms: this run does nothing, but that one may have happened.
        if (error instanceof IronTrellisError && error.code === "OPERATION_CONFLICT" && snapshot.state.intentAdmissions.has(intentIdOf(op))) throw new IronTrellisError("OPERATION_CONFLICT", true);
        throw error;
      }
      if (state.intentAdmissions.has(intentIdOf(op))) {
        let absent = false;
        if (resumeUndispatched) {
          try { absent = noDispatchStart!(op.id) === true; } catch {
            return Object.freeze({ status: "RECONCILIATION_ONLY" as const, operationId: op.id, externalEffect, result: Object.freeze({ status: "OUTCOME_UNKNOWN" as const, reason: "Dispatch-start state is unavailable." }) });
          }
        }
        if (!absent) {
          // Observation/reconciliation is allowed after retirement and never creates a new invocation capability.
          return Object.freeze({ status: "RECONCILIATION_ONLY" as const, operationId: op.id, externalEffect, result: await awaitCurrent("execution/localExecutionWithHooks/run/coordinator.reconcile:1", () => handOverWriterBudget(() => coordinator.reconcile(intentIdOf(op)))) });
        }
        // SESSION-WITNESS-GATE: a resume can begin a new external effect: the read round first (only while a head refusal
        // is active and failing); the refusal itself is decided under the lock at resume and again at the dispatch start.
        { const before = witnessBeforeWrite(store, ["TRANSACTION_INTENT_ADMITTED"]); if (before !== undefined) await awaitCurrent("execution/localExecutionWithHooks/run/before:1", () => (before)); }
        const context = dispatchContext(op, state, true), stopped = await awaitCurrent("execution/localExecutionWithHooks/run/waitBeforeInvoke:1", () => (waitBeforeInvoke(op, context)));
        if (stopped !== undefined) return stopped;
        // NOT_RESUMABLE WRITER_BUSY (the lock refused at entry; nothing read or written): wait within the run's budget, renew the
        // witness read and resume again. resumeInvocation() reads the time, control and admission again under the lock; the
        // host's beforeInvoke is not asked again (it may have host effects). Past the bound the admission is reported
        // undispatched with that reason.
        const resumeBudget = writerBudget();
        const resume = () => coordinator.resumeInvocation({ intentId: context.intentId, admissionEventId: context.admissionEventId,
          admissionHead: context.admissionHead, submissionIdentity: context.submissionIdentity, noDispatchStart: () => noDispatchStart!(op.id) });
        let resumed = resume();
        for (let waits = 0; resumed.status === "NOT_RESUMABLE" && resumed.reason === "WRITER_BUSY"; waits += 1) {
          if (!(await waitForWriterTurn(resumeBudget, store, "resume-lock-wait", waits))) break;
          { const renewal = renew(); if (renewal !== undefined) await renewal; }
          resumed = resume();
        }
        if (resumed.status === "NOT_RESUMABLE") {
          if (resumed.reason === "DISPATCH_STARTED" || resumed.reason === "UNAVAILABLE")
            return Object.freeze({ status: "RECONCILIATION_ONLY" as const, operationId: op.id, externalEffect,
              reason: "DISPATCH_STATE_UNCERTAIN", result: Object.freeze({ status: "OUTCOME_UNKNOWN" as const, reason: "Dispatch-start state is present or unavailable." }) });
          return undispatched(op, resumed.reason);
        }
        const invocation = await awaitCurrent("execution/localExecutionWithHooks/run/coordinator.invoke:1", () => handOverWriterBudget(() => coordinator.invoke(resumed.capability, () => noDispatchStart!(op.id))));
        return Object.freeze({ status: "EXECUTION_RESULT" as const, operationId: op.id, externalEffect, resumed: true as const, invocation });
      }
      let at = config.now();
      const policy = policyAt(op, snapshot, at);
      if (policy.decision !== "ALLOW") {
        const refusal = await awaitCurrent("execution/localExecutionWithHooks/run/recordedRefusal:1", () => (recordedRefusal(op, at, ownBudget())));
        return Object.freeze({ status: "NOT_AUTHORIZED" as const, operationId: op.id, evidence: policy, ...(refusal ?? {}) });
      }
      // SESSION-WITNESS-GATE: declaration and admission initiate: the read round first (see above). A policy refusal
      // record (above) never waits on the network.
      { const before = witnessBeforeWrite(store, ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED"]); if (before !== undefined) await awaitCurrent("execution/localExecutionWithHooks/run/before:2", () => (before)); }
      if (shared?.stageFirstAdmission === true) return runStaged(op, snapshot, at, ownBudget());
      if (!state.intentDeclarations.has(intentIdOf(op))) {
        // JOB75-03: T1 and T3 on the declaration's shape before the session signs it (A-179.4).
        assertSessionWriteTime(snapshot.state, { type: "TRANSACTION_INTENT_DECLARED", timestamp: at }, snapshot.head.position + 1);
        const next = await awaitCurrent("execution/localExecutionWithHooks/run/declarationEvent:1", () => (declarationEvent(op, at, snapshot.head)));
        // The declaration signature (format 2) is an async boundary: the event binds the head it was signed over, so a moved history refuses it (HISTORY_CONFLICT).
        const latest = unchangedSince(store, config, snapshot);
        current(latest, config.now());
        await awaitCurrent("execution/localExecutionWithHooks/run/appendEvent:1", () => (appendEvent(store, config, latest.state, next, snapshot.head)));
        snapshot = snapshotOf(store, config);
        state = match(op, snapshot);
      }
      // A refused writer-lock entry at admission is reported, not thrown (nothing was read or written): wait within the run's
      // budget ("admit-lock-wait"), renew the witness read, and prepare the admission again from a fresh snapshot (the time,
      // the signed challenge, policy and the preparation are all taken again; nothing prepared before the wait is reused).
      // Past the bound the run is refused with ADMISSION_WRITER_BUSY. Once it has waited, the deadline is checked again
      // before the host's policy work and before the admission append (r14b-2).
      const admitBudget = writerBudget();
      let admitted: ReturnType<typeof coordinator.admit> | undefined, lastBusy: ReturnType<typeof coordinator.admit> | undefined;
      for (let waits = 0; admitted === undefined; waits += 1) {
        if (waits > 0) { snapshot = snapshotOf(store, config); state = match(op, snapshot); }
        at = config.now();
        current(snapshot, at);
        const binding = { runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch, roleId: op.role, roleTenureId: op.tenure, intentId: intentIdOf(op), nonce: `operation:${intentIdOf(op)}` };
        const request = requestFor(op, at), policyVersion = state.genesis.policyVersion;
        const challenge = createRuntimeAuthorizationChallenge({ domain: config.domain, request, evaluationTime: at, policyVersion, historyHead: snapshot.head, binding });
        // JOB75-03: T1 and T3 on the admission's shape (timestamp = evaluationTime) before the session signs its authorization.
        assertSessionWriteTime(snapshot.state, { type: "TRANSACTION_INTENT_ADMITTED", timestamp: at }, snapshot.head.position + 1);
        { const hook = h2BeforeAwait("sign-admission"); if (hook !== undefined) await hook; }
        const runtimeSignature = await sign(hashRuntimeAuthorizationChallenge(challenge, algorithm));
        // Signing is an async boundary. A stale prefix must not authorize a new operation, and expiry while the signer waited must not be ignored.
        if (lastBusy !== undefined && writerBudgetSpent(admitBudget)) { admitted = lastBusy; break; }
        if (additionalPolicy !== undefined) {
          // r14b-7 (Coordinator 20261127T024134Z, B): the time is read again and the session and control checked synchronously
          // before the host's policy evaluation starts, and again before its audit; an expiry while the signer waited refuses here.
          const stillCurrent = () => { current(unchangedSince(store, config, snapshot), config.now()); };
          stillCurrent();
          { const hook = h2BeforeAwait("additional-policy"); if (hook !== undefined) await hook; }
          const evidence = await evaluatePolicy(additionalPolicy, {
            domain: config.domain, actor: session.agentId, action: op.action, resource: op.resource, session: sessionId, epoch: session.controlEpoch, role: op.role, tenure: op.tenure,
            operationId: op.id, termsCommitment: op.termsCommitment, historyHead: snapshot.head.hash,
            ...(Object.hasOwn(op, "amount") ? { amount: op.amount } : {}), ...(Object.hasOwn(op, "counterparty") ? { counterparty: op.counterparty } : {}),
          }, config.now, stillCurrent);
          { const renewal = renew(); if (renewal !== undefined) await renewal; }
          if (evidence.result.decision !== "ALLOW") {
            return Object.freeze({ status: "POLICY_REFUSED" as const, operationId: op.id, policyIdentity: evidence.result.identity, reason: evidence.result.decision });
          }
        }
        // Policy evaluation and durable audit are asynchronous too. Recheck Core only after both complete; the policy result cannot revive a stale actor.
        const latest = unchangedSince(store, config, snapshot);
        const freshAt = config.now();
        const freshPolicy = policyAt(op, latest, freshAt);
        if (freshPolicy.decision !== "ALLOW") {
          const refusal = await awaitCurrent("execution/localExecutionWithHooks/run/recordedRefusal:2", () => (recordedRefusal(op, freshAt, ownBudget())));
          return Object.freeze({ status: "NOT_AUTHORIZED" as const, operationId: op.id, evidence: freshPolicy, ...(refusal ?? {}) });
        }
        // Proposed over the store's cached state (unchanged since the challenge was signed): no history snapshot, no replay.
        const prepared = coordinator.prepareState(latest.state, {
          operationVersion: INTENT_ADMISSION_VERSION, expectedHistoryHead: snapshot.head,
          admissionEventId: `admission:${hashCanonical({ declarationId: declarationId(op), head: snapshot.head }, algorithm)}`,
          domain: config.domain, policyVersion, request, evaluationTime: at, binding: { ...binding, runtimeSignature },
        });
        if (lastBusy !== undefined && writerBudgetSpent(admitBudget)) { admitted = lastBusy; break; }
        const result = coordinator.admit(prepared);
        if (result.status === "UNAVAILABLE" && result.reason === ADMISSION_WRITER_BUSY) {
          lastBusy = result;
          if (!(await waitForWriterTurn(admitBudget, store, "admit-lock-wait", waits))) { admitted = result; break; }
          { const renewal = renew(); if (renewal !== undefined) await renewal; }
          continue;
        }
        admitted = result;
      }
      if (admitted.status !== "ADMITTED") return Object.freeze({ status: "NOT_ADMITTED" as const, operationId: op.id, admission: admitted });
      // Admission released the writer lock before this await, so stops and power-reducing writes remain possible.
      const stopped = await awaitCurrent("execution/localExecutionWithHooks/run/waitBeforeInvoke:2", () => (waitBeforeInvoke(op, dispatchContext(op, snapshotOf(store, config).state, false))));
      if (stopped !== undefined) return stopped;
      const invocation = await awaitCurrent("execution/localExecutionWithHooks/run/coordinator.invoke:2", () => handOverWriterBudget(() => coordinator.invoke(admitted.capability, noDispatchStart === undefined ? undefined : () => noDispatchStart(op.id))));
      return Object.freeze({
        status: mode === "SIMULATION" ? ("SIMULATION_RESULT" as const) : ("EXECUTION_RESULT" as const), operationId: op.id, externalEffect, admission: admitted.result, invocation,
      });
      });
    },
    /** Issue and record a signed receipt only for this session's actual acknowledgment. */
    async recordReceipt(input: LocalOperation) {
      const op = operation(input), snapshot = snapshotOf(store, config);
      const prepared=withOwnedStateRead(snapshot.state,()=>{
      const state=match(op,snapshot),intentId = intentIdOf(op);
      const admitted = state.intentAdmissions.get(intentId);
      requireCondition(admitted !== undefined && admitted.runtimeSessionId === sessionId && state.intentConsumptions.has(intentId), "RECEIPT_UNAVAILABLE");
      const existing = firstReceiptForIntent(state,intentId);
      if (existing !== undefined) {
        return {existing};
      }
      const at = config.now();
      current(snapshot, at);
      // JOB75-03: T1 and T3 on the receipt record's shape before the session signs the receipt and its record (A-179.4).
      if (format2) assertSessionWriteTime(snapshot.state, { type: "RECEIPT_RECORDED", timestamp: at }, snapshot.head.position + 1);
      return {at};});
      if("existing" in prepared){const existing=prepared.existing!;return Object.freeze({status:"ALREADY_RECORDED" as const,contentHash:existing.receiptContentHash,eventId:existing.eventId,artifactAvailable:false as const});}
      const at=prepared.at!;
      let artifact: ReceiptArtifact;
      try {
        artifact = await awaitCurrent("execution/localExecutionWithHooks/recordReceipt/createReceiptState:1", () => (createReceiptState(snapshot.state, { intentId: intentIdOf(op), issuedAt: at, externalOutcome: mode === "SIMULATION" ? "SIMULATED" : "NOT_PROVEN" }, { keyId: session.credentialKeyId, signHash: sign })));
      } catch (error) {
        // The cached state is live: an append while the signer ran is a conflict, not a malformed receipt.
        if (error instanceof TypeError && !sameHead(snapshot.state.head, snapshot.head)) throw new IronTrellisError("HISTORY_CONFLICT", false, "the history changed while the receipt was being signed");
        throw error;
      }
      const recordEventId = `receipt:${artifact.contentHash}`;
      // A-51 (format 2): the record is session-signed by the issuer over the lifecycle challenge at the head it extends.
      const recordAuthorization = format2 ? await awaitCurrent("execution/localExecutionWithHooks/recordReceipt/lifecycleAuthorizationOf:1", () => (lifecycleAuthorizationOf({ id: recordEventId, type: "RECEIPT_RECORDED", timestamp: artifact.payload.issuance.issuedAt, data: receiptRecordDataForArtifact(artifact, algorithm) }, snapshot.head))) : undefined;
      const latest = unchangedSince(store, config, snapshot);
      withOwnedStateRead(latest.state,()=>current(latest, config.now()));
      const recording = receipts.recordState(latest.state, {
        operationVersion: RECEIPT_RECORD_ADMISSION_VERSION, artifact, expectedHistoryHead: snapshot.head, expectedDomain: config.domain,
        recordEventId, ...(recordAuthorization === undefined ? {} : { recordAuthorization }),
      });
      return Object.freeze({ status: "RECEIPT_RESULT" as const, artifact, recording });
    },
  });
}
type HookedLocalExecution = ReturnType<typeof localExecutionWithHooks>;
/** Existing callers without dispatch hooks cannot produce NOT_DISPATCHED. */
export type LocalExecution = Omit<HookedLocalExecution, "run"> & Readonly<{
  run(input: LocalOperation): Promise<Exclude<Awaited<ReturnType<HookedLocalExecution["run"]>>, { status: "NOT_DISPATCHED" }>>;
}>;
const SYNCHRONOUS_QUERIES = ["counterpartyState", "headroom", "inspectDutyPolicy"] as const;
/** The asynchronous methods of an execution handle; the type keeps the list complete. */
const OPERATIONS: Readonly<Record<Exclude<keyof HookedLocalExecution, "profile" | (typeof SYNCHRONOUS_QUERIES)[number]>, true>> = {
  run: true, recordReceipt: true, drainRefusals: true, recordRefusal: true, recordEffect: true, recordCounterpartyReceipt: true, recordObservation: true, recordRateCount: true, flushRateCounts: true,
};
/**
 * The handle of a history that may not be read before its witnesses have answered. The opening cannot wait for them: the first
 * operation asks (askingWitness) and only then opens the execution, on the same store. A synchronous query until then is
 * refused, as the opening was.
 */
function unopenedExecution(mode: ExecutionMode, open: () => HookedLocalExecution): HookedLocalExecution {
  let handle: HookedLocalExecution | undefined;
  return Object.freeze({ profile: executionProfile(mode), ...Object.fromEntries([...SYNCHRONOUS_QUERIES, ...Object.keys(OPERATIONS)].map((key) =>
    [key, (...args: unknown[]) => Reflect.apply((handle ??= open())[key as "run"], handle, args)])) }) as unknown as HookedLocalExecution;
}
export type OwnedLocalExecution=LocalExecution&Readonly<{close():Promise<void>}>;
type OwnedHookedLocalExecution=HookedLocalExecution&Readonly<{close():Promise<void>}>;
export function openLocalExecution(options: LocalExecutionOptions, adapter: TransactionAdapter, mode: ExecutionMode): OwnedLocalExecution;
export function openLocalExecution(options: LocalExecutionOptions, adapter: TransactionAdapter, mode: ExecutionMode, dispatchHooks: LocalExecutionDispatchHooks | undefined): OwnedHookedLocalExecution;
export function openLocalExecution(options: LocalExecutionOptions, adapter: TransactionAdapter, mode: ExecutionMode, dispatchHooks?: LocalExecutionDispatchHooks) {
  let store:HistoryStore|undefined,ownership:ReturnType<typeof ownedPublicHandle>|undefined;
  try{
   // An opening that fails did nothing of an operation: it reads (refusedBeforeOperation).
   const open=()=>{try{return localExecutionWithHooks(options,adapter,mode,dispatchHooks,undefined,{store,capture:opened=>{if(store!==undefined)return;store=opened;ownership=ownedPublicHandle(opened);},ownPending:attempt=>ownership!.ownPending(attempt)});}catch(error){throw refusedBeforeOperation(error);}};
   let handle:HookedLocalExecution;
   try{handle=open();}catch(error){if(store===undefined||(error as {detail?:{reason?:unknown}}).detail?.reason!=="NOT_CHECKED")throw error;handle=unopenedExecution(mode,open);}
   return ownership!.bind(askingWitness(store!,handle,SYNCHRONOUS_QUERIES),SYNCHRONOUS_QUERIES);
  }catch(primary){if(store!==undefined)return closeFailedOwnedConstruction(store,primary);throw primary;}
}

/** A pool of execution handles over one history (see `createLocalExecutionPool`). */
export type LocalExecutionPool = Readonly<{
  /** Checks the witnesses now when the policy asks for it (checkRequired or requireOnOpen); a no-op otherwise. */
  prepareWitness(): Promise<void>;
  /** One execution handle on the pool's store, after the pooled revalidation of the history and its side files. */
  open(signHash: SignHash, adapter: TransactionAdapter, mode: ExecutionMode, hooks: LocalExecutionDispatchHooks): HookedLocalExecution;
  /** Closes the pool's store. Idempotent. Every later `open`/`prepareWitness`, and every run of a handle it opened, refuses. */
  close(): void;
}>;
/**
 * Experimental trusted-host factory; not yet reviewed for public use. (API review draft, RULING-H2-ACCEPTANCE-01 §4: the
 * comment above goes when Astra-Sec's review passes.)
 *
 * One history store, replayed once (FULL_REPLAY) and kept open, shared by every execution handle the pool opens. Before
 * each handle the pool re-reads the history prefix it already verified (a whole-prefix SHA-256) and judges the pin, the
 * anchor log, the migration marker and the witness side file again, exactly as a fresh open would; anything changed in a
 * way a fresh open refuses is refused here too, and a changed prefix is replayed again. The pool holds no lock between
 * calls: each write takes the history's writer lock, so pools in other processes (or a second pool in this one) and
 * other writers interleave safely, and a crash leaves nothing a new pool cannot open (a crash inside a write is the
 * store's ordinary stale-lock and interrupted-write recovery).
 *
 * The options are `openLocalExecution`'s. Two are refused (INVALID_INPUT), because a long-lived handle must never apply
 * them again on reuse: `acceptRollback` (it would accept every later rollback it met) and `inspect` (a pool writes).
 * `allowUnpinned` reads past a missing or unattested pin exactly as on a fresh handle, and every write still refuses it.
 */
export function createLocalExecutionPool(options: LocalExecutionOptions): LocalExecutionPool {
  requireCondition((options as { acceptRollback?: unknown }).acceptRollback !== true && (options as { inspect?: unknown }).inspect !== true, "INVALID_INPUT");
  const config = configuration(options), store = openStore({ ...config, trust: "FULL_REPLAY" });
  try {
    enablePooledPrefixChecks(store);
    const base = Object.freeze({ ...options, domain: config.domain });
    return executionPoolForStore(config, store, base, () => store.close());
  } catch (error) {
    // The pool has not been returned, so its creator still owns the store.
    // Preserve the initialization error even if cleanup itself also fails.
    try { store.close(); } catch { /* retain the original failure */ }
    throw error;
  }
}

/** Private construction point shared by owned and future borrowed pool views. */
function executionPoolForStore(config: Config, store: HistoryStore, base: LocalExecutionOptions, closeOwned: () => void, stagedHooks?: WeakSet<object>, ownPending?: <T>(attempt: Promise<T>) => Promise<T>): LocalExecutionPool {
  let closed = false;
  return Object.freeze({
    async prepareWitness() {
      requireCondition(!closed, "READ_UNAVAILABLE");
      // checkWitnesses takes its own writer lock before signing witness statements.
      const status = store.witnessStatus();
      if (status !== undefined && (status.checkRequired || status.policy.requireOnOpen)) await h2Await("execution/executionPoolForStore/prepareWitness/store.checkWitnesses:1", () => (store.checkWitnesses()));
    },
    open(signHash: SignHash, adapter: TransactionAdapter, mode: ExecutionMode, hooks: LocalExecutionDispatchHooks) {
      requireCondition(!closed, "READ_UNAVAILABLE");
      store.withExclusiveWriter(() => {});
      return localExecutionWithHooks({ ...base, signHash }, adapter, mode, hooks, { config, store, stageFirstAdmission: stagedHooks?.has(hooks) === true, ...(ownPending === undefined ? {} : { ownPending }) });
    },
    close() { if (!closed) { closed = true; closeOwned(); } },
  });
}

/**
 * Internal work-in-progress gateway composite. Not exported from a package
 * entry point: the gateway's locked status/anchor capabilities and V1/V2 are
 * still under construction. It owns its only store and never returns it.
 */
/** Bounded own-data projection capture, retaining its statically known shape. */
function sharedData<T>(value: T, maxBytes = 16_384, maxNodes = 2048, maxDepth = 16): Readonly<T> {
  return captureData(value, maxBytes, maxNodes, maxDepth) as Readonly<T>;
}
function sharedAnchorPositions(input: readonly number[]): readonly number[] {
  const captured = captureData(input, 65_536, 4097, 2);
  requireCondition(Array.isArray(captured) && captured.length <= 4096 && captured.every((position) => Number.isSafeInteger(position) && position >= 0) && new Set(captured).size === captured.length);
  return captured;
}
type MapEntry<T> = T extends ReadonlyMap<string, infer Value> ? Value : never;
export type SharedOperationFacts = Readonly<{
  intentId: string; historyId: ContentHash; head: HistoryHead;
  relay?: RelayRecord;
  admission?: MapEntry<ReplayState["intentAdmissions"]>;
  /** Chain hash at this admission's position, captured with the admission. */
  admissionPrefixHash?: ContentHash | null;
  declaration?: MapEntry<ReplayState["intentDeclarations"]>;
  consumption?: MapEntry<ReplayState["intentConsumptions"]>;
  outcome?: MapEntry<ReplayState["intentOutcomeStates"]>;
  lapse?: MapEntry<ReplayState["admissionLapses"]>;
  obligationStatus?: string; recordedEffect: boolean; dispatchEvidence: boolean;
  anchorHashes: readonly Readonly<{ position: number; hash: ContentHash | null }>[];
  /** Only the constructor's fixed storage slot/id; no live maps or caller selector. */
  storageGeneration?: StorageGenerationView;
  /** Trusted-query-only evidence for the configured generation's publication check. */
  storagePublication?: Readonly<{ eventPosition: number; admittedSince: boolean }>;
  /** B3 stage 1: present exactly when the query named one packed item and a storage binding is configured. Constant-size
   * derived data for that item only, echoing the exact captured request (packed-item-facts.ts). */
  packedItemFacts?: PackedItemFacts;
  /** B3-W0-BOUND-01: the history's admission count, present whenever a storage binding is configured, so a gateway can bound
   * its listing of packed/ without first naming a packed item (spec r3 §14's allowance with no high-water record). */
  storageAdmissions?: number;
}>;
export type SharedTransactionAdapter = Omit<TransactionAdapter, "submit" | "reconcile"> & Readonly<{
  /** Data captured by Core at call entry. submit runs under V1's writer lock. */
  submit(submission: Parameters<TransactionAdapter["submit"]>[0], facts: SharedOperationFacts): ReturnType<TransactionAdapter["submit"]>;
  /** Reconciliation receives preparatory data; a definitive recording still passes V2. */
  reconcile(submission: Parameters<TransactionAdapter["reconcile"]>[0], facts: SharedOperationFacts): ReturnType<TransactionAdapter["reconcile"]>;
}>;
export type SharedDispatchHooks = Omit<LocalExecutionDispatchHooks, "beforeInvoke" | "noDispatchStart" | "recordVisibleStop" | "recordAmbiguousStop" | "clearRecordedStop"> & Readonly<{
  /** Internal candidate: unanchored preparation is staged until V1. Anchored
   * same-call report sequencing remains under separate review. */
  stageFirstAdmission?: boolean;
  beforeInvoke: (context: ExecutionDispatchContext, relay?: RelayStepWriter) => Promise<ExecutionDispatchDecision>;
  noDispatchStart(operationId: string, facts: SharedOperationFacts): boolean;
  recordVisibleStop?: (record: Parameters<NonNullable<LocalExecutionDispatchHooks["recordVisibleStop"]>>[0], facts: SharedOperationFacts) => void;
  recordAmbiguousStop?: (record: Parameters<NonNullable<LocalExecutionDispatchHooks["recordAmbiguousStop"]>>[0], facts: SharedOperationFacts) => void;
  clearRecordedStop?: (record: Parameters<NonNullable<LocalExecutionDispatchHooks["clearRecordedStop"]>>[0], facts: SharedOperationFacts) => void;
  /** Trusted read-only callback naming at most 4096 report positions at dispatch. */
  anchorPositions?: () => readonly number[];
  /** Trusted synchronous host gate around the fixed constructor signer's await.
   * Does not replace the signer or grant a dispatch/append capability. */
  assertCurrent?: (facts: SharedOperationFacts) => void;
}>;
export type SharedPermissionRequest = Readonly<{
  action: string; resource: string; role?: string; tenure?: string; termsCommitment?: ContentHash; explain?: boolean;
}>;
export type SharedPermissionFacts = Readonly<{
  scope: "CURRENT_PERMISSION_ONLY"; executionCapability: false; head: HistoryHead; at: number;
  decision: AuthorizationResult["decision"]; evidence: AuthorizationResult;
  why?: ReturnType<ReturnType<typeof observeState>["why"]>;
}>;
export type SharedInspectionFacts = SharedOperationFacts & Readonly<{
  scope: "PREPARATORY_ONLY" | "VALIDATED_STATUS";
  permissions: readonly SharedPermissionFacts[];
}>;
function captureInspectionFacts(facts: SharedInspectionFacts): SharedInspectionFacts {
  // Each operation and permission was already captured separately. Only the
  // combined envelope is new here. Caller input and inspector output stay outside.
  try { return sharedData(facts, 1_048_576, 65_536, 32); }
  catch (error) {
    if (facts.permissions.length && error instanceof IronTrellisError && error.code === "INVALID_INPUT") {
      throw new IronTrellisError("OUTPUT_LIMIT_EXCEEDED");
    }
    throw error;
  }
}
function sharedPermissionRequest(input: SharedPermissionRequest): SharedPermissionRequest {
  const requested = record(input, ["action", "resource"], ["role", "tenure", "termsCommitment", "explain"]);
  requireCondition((requested.role === undefined) === (requested.tenure === undefined));
  requireCondition(requested.explain === undefined || typeof requested.explain === "boolean");
  return Object.freeze({ action: identifier(requested.action), resource: identifier(requested.resource),
    ...(requested.role === undefined ? {} : { role: identifier(requested.role), tenure: identifier(requested.tenure) }),
    ...(requested.termsCommitment === undefined ? {} : { termsCommitment: contentHash(requested.termsCommitment) }),
    ...(requested.explain === undefined ? {} : { explain: requested.explain }),
  });
}
function sharedPermissionRequests(input: readonly SharedPermissionRequest[]): readonly SharedPermissionRequest[] {
  const captured = captureData(input, 65_536, 4096, 16);
  requireCondition(Array.isArray(captured) && captured.length <= 2);
  return Object.freeze(captured.map(sharedPermissionRequest));
}
export type RelayDispatchFacts = RelayHostFacts;
export type RelayStepResult = Readonly<{ eventId: string }>;
export type RelayStepWriter = Readonly<{
  recordRelayIntent(input: Readonly<{ intentId: string; target: string; expiresAt: number }>): Promise<RelayStepResult>;
  recordRelayResult(input: Readonly<{ intentId: string; reportDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }> }>): Promise<RelayStepResult>;
  recordRelayExpired(input: Readonly<{ intentId: string }>, selector?: RecordReadSelector): Promise<RelayStepResult>;
}>;
export type SharedRecording = Readonly<{
  format: typeof TRELLIS2_FORMAT;
  actor: Pick<SessionWrites, "recordRefusal" | "flushRateCounts">;
  connector?: Pick<SessionWrites, "recordRefusal" | "recordEffect" | "recordCounterpartyReceipt" | "flushRateCounts"> & Readonly<{ recordRelayExpired(input: Readonly<{ intentId: string }>, selector?: RecordReadSelector): Promise<RelayStepResult> }>;
  connectorAgentId?: string;
  hasRefusal(refusalId: string): boolean;
  /**
   * A-38.4 (SPEC r5.2 §10.1.1 item 9(d)): the code a CONNECTOR refusal records as `connector.refusalCode` for a call of this
   * core's agent (`request`: its action and resource) when the agent's session is not current, derived as the hook derives
   * it (packages/hooks/src/hook.ts `decideTool` and `sessionStatus`): the grants' DENY code when they deny the request,
   * else the session's own code, SESSION_FENCED (agent terminated, or session fenced) or SESSION_EXPIRED. `undefined` when
   * the session is current (a role tenure is not part of the session: see `nonCurrentSessionCode`). Only a code from the
   * closed DenialCode set leaves the core; no state does.
   */
  nonCurrentSessionCode(request: Readonly<{ action: string; resource: string }>): NonCurrentSessionCode | undefined;
}>;
/** What `SharedRecording.nonCurrentSessionCode` returns: a member of the closed DenialCode set. */
export type NonCurrentSessionCode = DenialCode;
/**
 * A-38.4: the code the hook would record for `session`'s agent asking (`action`, `resource`) at `at` on `current`, when the
 * session is not current; `undefined` when it is. Fail closed in the order of the shared permission projection
 * (`permissionProjection` below): CLOCK_AHEAD_OF_READER, then CLOCK_INVALID (both thrown), then the session (agent present and
 * not terminated, the agent's control epoch the session's, not expired: `sessionExpiredAt`, so in format 2 a session without
 * an end date is expired, A-52.2). A session that is current answers `undefined` even when a role tenure the caller asked for is not (A-38.4 is about actors without a current session; the tenure check of the
 * projection is the caller's own refusal). For a session that is not current: the grants' decision (`observeState` at `at`,
 * the hook's `owner.authorize`): its code when it is DENY; else SESSION_FENCED when the agent is terminated or the session
 * fenced (the hook's sessionStatus answers SESSION_FENCED for both), else SESSION_EXPIRED.
 */
export function nonCurrentSessionCode(current: ReplayState, session: RuntimeSessionRecord, request: Readonly<{ action: string; resource: string }>, at: number): NonCurrentSessionCode | undefined {
  requireCondition(Number.isSafeInteger(at) && !clockAheadOfReader(current.head, at), "CLOCK_AHEAD_OF_READER");
  requireCondition(at >= current.head.canonicalTime, "CLOCK_INVALID");
  const agent = current.agents.get(session.agentId);
  const terminated = agent === undefined || agent.terminated;
  const fenced = !terminated && agent.currentControlEpoch !== session.controlEpoch;
  const expired = sessionExpiredAt(current, session, at);
  if (!terminated && !fenced && !expired) return undefined;
  const evidence = observeState(current, { at }).authorize({ actor: session.agentId, action: request.action, resource: request.resource }).evidence;
  if (evidence.decision === "DENY") return evidence.code;
  return terminated || fenced ? "SESSION_FENCED" : "SESSION_EXPIRED";
}
export type SharedStorageBinding = Readonly<{ slot: string; id?: string | undefined }>;
export type SharedCoreOptions = LocalExecutionOptions & Readonly<{
  /** Trusted gateway callback, captured once. Read-only preparatory side-file inspection. */
  inspectOperation?: (projection: SharedInspectionFacts) => unknown;
  connectorSigner?: Readonly<{ session: string; signHash: SignHash }>;
  storageBinding?: SharedStorageBinding;
  relayDispatchNotStarted?: (intentId: string, facts: RelayDispatchFacts) => boolean;
}>;
/** Opaque trusted-host owner returned by the adapter subpath constructor. */
export type SharedCore = Awaited<ReturnType<typeof gatewaySharedCoreForStore>>;
export async function gatewaySharedCoreForStore(options: SharedCoreOptions, config: Config, store: HistoryStore) {
  const sessionId = identifier(options.session), signHash = options.signHash;
  try {
    const selectedStorage = options.storageBinding === undefined ? undefined : captureSharedOptions(options.storageBinding);
    requireCondition(selectedStorage === undefined || selectedStorage !== null && typeof selectedStorage === "object" && !Array.isArray(selectedStorage));
    const storageFields = selectedStorage === undefined ? undefined : record({ slot: selectedStorage.slot,
      ...(selectedStorage.id === undefined ? {} : { id: selectedStorage.id }) }, ["slot"], ["id"]);
    if (selectedStorage !== undefined) requireCondition(Object.keys(selectedStorage).every((key) => key === "slot" || key === "id"));
    const storageBinding = storageFields === undefined ? undefined : Object.freeze({ slot: identifier(storageFields.slot),
      ...(storageFields.id === undefined ? {} : { id: contentHash(storageFields.id) }) });
    requireCondition(storageBinding === undefined || storageBinding.slot.length <= 128);
    enablePooledPrefixChecks(store);
    const witness = store.witnessStatus();
    if (witness !== undefined && (witness.checkRequired || witness.policy.requireOnOpen)) await store.checkWitnesses();
    // Initialization may have awaited witnesses. Revalidate under the lock
    // before returning any composite facts, independently of later V1/V2.
    const connector = options.connectorSigner;
    requireCondition(connector === undefined || connector !== null && typeof connector === "object" && Object.keys(connector).length === 2 && typeof connector.signHash === "function", "INVALID_INPUT");
    const connectorSessionId = connector === undefined ? undefined : identifier(connector.session);
    const { session, connectorSession, facts } = withValidationBoundary(store, "INIT", () => {
      assertEnforceable(store, config);
      const state = currentState(store, config), session = state.runtimeSessions.get(sessionId);
      if (state.format !== TRELLIS2_FORMAT) profileMismatch("FORMAT");
      if (!policyEnablesAttemptDuties(state.genesis.adapterPolicyHash)) profileMismatch("ADAPTER_EDITION");
      requireCondition(session !== undefined && session.controllerId === config.controller, "RUNTIME_NOT_CURRENT");
      const historyId = state.eventHistoryHashes[0]; requireCondition(historyId !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
      const connectorSession = connectorSessionId === undefined ? undefined : state.runtimeSessions.get(connectorSessionId);
      requireCondition(connectorSessionId === undefined || connectorSession !== undefined && connectorSession.controllerId === config.controller, "RUNTIME_NOT_CURRENT");
      const identity = sharedData({ format: state.format, domain: state.genesis.domain, historyId, genesisEventHash: eventHash(state.events[0]!), session, adapterPolicyHash: state.genesis.adapterPolicyHash,
        ...(connectorSession === undefined ? {} : { connectorAgentId: connectorSession.agentId }),
      });
      // Startup observation only. No live maps, clock read, operator usability
      // or authority survives INIT; every query/write/dispatch remains fresh.
      // At most 64 storage records: separately bound the added data, retaining
      // the identity projection's existing 16 KiB output check.
      const initialRelay = sharedData({ scope: "STARTUP_ONLY" as const, head: state.head, policy: relayPolicyOf(state),
        storage: storageBinding === undefined ? null : storageGenerationView(state, { slot: storageBinding.slot, id: storageBinding.id }),
      }, 65_536, 4096, 16);
      const facts = sharedData({ ...identity, initialRelay }, 131_072, 8192, 24);
      return { session, connectorSession, facts };
    });
    const stagedHooks = new WeakSet<object>();
    // A budget ends the response wait, not the admitted writer's ownership.
    // These native write/claim promises may outlive run(); retain the original
    // store until they settle, including failures, without admitting new work.
    const pendingWrites = new Set<Promise<unknown>>();
    const ownPending = <T>(attempt: Promise<T>): Promise<T> => {
      pendingWrites.add(attempt);
      void attempt.then(() => pendingWrites.delete(attempt), () => pendingWrites.delete(attempt));
      return attempt;
    };
    const pool = executionPoolForStore(config, store, options, () => {}, stagedHooks, ownPending);
    const lifecycle = sharedLifecycle(async () => {
      try {
        while (pendingWrites.size > 0) await Promise.allSettled([...pendingWrites]);
        await store.flush();
      } finally { store.close(); }
    }, () => new IronTrellisError("READ_UNAVAILABLE"));
    let inspecting = false;
    // MR-413 site 7: set once the QUERY entry has lent the state to `work` (read in the entry's catch, synchronously). Kept here,
    // beside `inspecting`, so that the query's success path allocates no scope for it.
    let lent = false;
    const outsideInspection = () => requireCondition(!inspecting, "READ_UNAVAILABLE");
    const relayDispatchNotStarted = options.relayDispatchNotStarted;
    requireCondition(relayDispatchNotStarted === undefined || typeof relayDispatchNotStarted === "function");
    const relayHostCheck = (intentId: string, facts: RelayDispatchFacts): void => {
      requireCondition(relayDispatchNotStarted !== undefined, "INVALID_INPUT");
      outsideInspection();
      inspecting = true;
      try {
        let answer: unknown;
        // The session writer supplies the sole complete-host capture, from its current locked state.
        try { answer = relayDispatchNotStarted(intentId, facts); }
        catch { throw new IronTrellisError("TRANSITION_REJECTED", false, "relay host check refused", { reason: "HOST_PRECONDITION_REFUSED", hostCode: "STORAGE_UNAVAILABLE" }); }
        if (types.isPromise(answer)) { void Promise.prototype.then.call(answer, undefined, () => {}); throw new IronTrellisError("INVALID_INPUT"); }
        requireCondition(answer === true || answer === false, "INVALID_INPUT");
        if (!answer) throw new IronTrellisError("TRANSITION_REJECTED", false, "dispatch has started", { reason: "HOST_PRECONDITION_REFUSED", hostCode: "DISPATCH_STARTED" });
      } finally { inspecting = false; }
    };
    const inspect = options.inspectOperation;
    requireCondition(inspect === undefined || typeof inspect === "function");
    const operationProjection = (intentId: string, positions: readonly number[] = [], publication = false, packed?: PackedItemRequest): SharedOperationFacts => {
      let current: ReplayState;
      try { current = currentState(store, config); } catch (error) { throw raisedByStore(error); }
      const family = collectRecordReadFamily(current, config.historyId, storageBinding, intentId, packed);
      const { admission, declaration, consumption, lapse, storageGeneration: storage, packedItemFacts: packedFacts, storageAdmissions } = family;
      const outcome = current.intentOutcomeStates.get(intentId), obligationId = current.obligationIdsBySourceIntent.get(intentId);
      const obligation = obligationId === undefined ? undefined : current.obligations.get(obligationId);
      const relay = relayRecordOf(current, intentId);
      return captureData({
        intentId, historyId: config.historyId, head: current.head,
        anchorHashes: positions.map((position) => ({ position, hash: current.eventHistoryHashes[position] ?? null })),
        ...(storage === undefined ? {} : { storageGeneration: storage }),
        ...(relay === undefined ? {} : { relay }),
        ...(packedFacts === undefined ? {} : { packedItemFacts: packedFacts }),
        ...(storageAdmissions === undefined ? {} : { storageAdmissions }),
        ...(publication && storage !== undefined && storage.record !== null ? {
          storagePublication: { eventPosition: storage.record.eventPosition, admittedSince: admittedSince(current, storage.record.eventPosition) },
        } : {}),
        ...(admission === undefined ? {} : { admission, admissionPrefixHash: current.eventHistoryHashes[admission.admissionHead.position] ?? null }), ...(declaration === undefined ? {} : { declaration }),
        ...(consumption === undefined ? {} : { consumption }), ...(outcome === undefined ? {} : { outcome }),
        ...(lapse === undefined ? {} : { lapse }), ...(obligation === undefined ? {} : { obligationStatus: obligation.status }),
        recordedEffect: hasRecordedIntentEffect(current, intentId),
        dispatchEvidence: admission !== undefined && (consumption !== undefined || outcome !== undefined || hasAdmissionDispatchEvidence(current, intentId)),
      }, 1_048_576, 65_536, 24) as SharedOperationFacts;
    };
    const permissionProjection = (current: ReplayState, requested: SharedPermissionRequest, at: number): SharedPermissionFacts => {
      requireCondition(Number.isSafeInteger(at) && !clockAheadOfReader(current.head, at), "CLOCK_AHEAD_OF_READER");
      requireCondition(at >= current.head.canonicalTime, "CLOCK_INVALID");
      const agent = current.agents.get(session.agentId);
      requireCondition(agent !== undefined && !agent.terminated && agent.currentControlEpoch === session.controlEpoch && !sessionExpiredAt(current, session, at), "RUNTIME_NOT_CURRENT");
      if (requested.role !== undefined && requested.tenure !== undefined) {
        const held = current.tenures.get(requested.tenure);
        requireCondition(current.roles.get(requested.role)?.currentTenureId === requested.tenure && held !== undefined && !held.closed && held.agentId === session.agentId, "RUNTIME_NOT_CURRENT");
      }
      const observation = observeState(current, { at });
      const request = { actor: session.agentId, action: requested.action, resource: requested.resource, ...(requested.termsCommitment === undefined ? {} : { termsCommitment: requested.termsCommitment }) };
      const decision = observation.authorize(request);
      return sharedData({ scope: "CURRENT_PERMISSION_ONLY" as const, executionCapability: false as const, head: decision.head, at, decision: decision.decision, evidence: decision.evidence,
        ...(!requested.explain && decision.decision === "ALLOW" ? {} : { why: observation.why(request) }),
      }, 16_777_216, 1_000_000, 32);
    };
    const inspectUnderLock = (intent: string, anchorPositions: readonly number[], permissionRequests: readonly SharedPermissionRequest[], validated: boolean, packedItem?: unknown) => {
      outsideInspection();
      return lifecycle.runSync(() => {
        const intentId = identifier(intent), positions = sharedAnchorPositions(anchorPositions), requests = sharedPermissionRequests(permissionRequests);
        // B3: the one packed-item request is captured and validated before the lock, never read again.
        let packed: PackedItemRequest | undefined;
        if (packedItem !== undefined) { try { packed = capturePackedItemRequest(packedItem); } catch { throw new IronTrellisError("INVALID_INPUT"); } }
        requireCondition(inspect !== undefined, "READ_UNAVAILABLE");
        const critical = () => {
          const current = currentState(store, config), at = requests.length === 0 ? 0 : config.now();
          const facts = { ...operationProjection(intentId, positions, validated, packed), scope: validated ? "VALIDATED_STATUS" as const : "PREPARATORY_ONLY" as const,
            permissions: requests.map((request) => permissionProjection(current, request, at)),
          };
          const projection = captureInspectionFacts(facts);
          inspecting = true;
          try {
            const result = inspect(projection);
            if (types.isPromise(result)) {
              void Promise.prototype.then.call(result, undefined, () => {});
              throw new IronTrellisError("READ_UNAVAILABLE");
            }
            return captureData(result, 1_048_576, 65_536, 24);
          } catch (error) {
            if (requests.length && isPermissionLimit(error)) throw new IronTrellisError("OUTPUT_LIMIT_EXCEEDED");
            throw new IronTrellisError("READ_UNAVAILABLE");
          }
          finally { inspecting = false; }
        };
        return validated ? withValidationBoundary(store, "QUERY", critical) : store.withExclusiveWriter(critical);
      });
    };
    let queue: Promise<void> = Promise.resolve();
    const enqueue = <T>(work: () => T | PromiseLike<T>): Promise<T> => {
      const result = queue.then(work);
      queue = result.then(() => undefined, () => undefined);
      return result;
    };
    const queuedRecording = <T>(prepare: () => () => Promise<T>): Promise<T> => {
      outsideInspection();
      return lifecycle.run(() => {
        const work = prepare(); // capture inputs after admission, before queueing
        const recording = async () => {
          // This phase precedes the recording factory and cannot have appended.
          // Preserve the stable Core refusal instead of an untyped unknown write.
          try { const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal; }
          catch (error) { translate(error, "READ_UNAVAILABLE"); }
          return work();
        };
        return enqueue(() => withCompleteValidation(store, async () => {
          let recorded: Awaited<T>;
          try { recorded = await h2Await("execution/gatewaySharedCoreForStore/queuedRecording/work:1", recording); }
          catch (error) {
            // MR-413 sites 4 and 5: a write entry refused at its first read (the witness read expired after the renewal, before
            // the prepare, or after the signature before the append) wrote nothing: one renewal for the operation, then the
            // write again from the start (a signature made before the refused append was never appended). Outside any operation
            // the rerun runs inside the budget that renewal was taken from, so nothing it reaches renews again. Its append is
            // checked against that budget's deadline (session-writes): past it, nothing is written and this refusal is the answer.
            const budget = writerBudget();
            if (!(await renewOnceAfterEntryExpiry(budget, error, () => renewWitnessRead(store)))) throw error;
            recorded = await rerunWithinBudget(budget, error, () => h2Await("execution/gatewaySharedCoreForStore/queuedRecording/work:1", recording));
          }
          return sharedData(recorded, 1_048_576, 65_536, 24);
        }));
      });
    };
    // Internal relay factories never become methods on a public runtime/session writer.
    const privateRelayWrites = new WeakMap<object, (expectedAdmissionEventId?: string) => ReturnType<typeof relayWrites>>();
    const recordingFor = (selected: RuntimeSessionRecord, selectedSign: SignHash) => {
      // Fresh recorder logic, same owned store: preserve existing per-call
      // coalescing behavior without reopening/replaying or bypassing witnesses.
      const guarded = guardedSigner(selectedSign, selected);
      const recordingSign: SignHash = async hash => {
        const signature = await guarded(hash);
        const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal;
        return signature;
      };
      const writes = () => sessionWrites(store, config, selected.id, selected, recordingSign, ownPending);
      const relay = (expectedAdmissionEventId?: string) => relayWrites(store, config, selected.id, selected, recordingSign, ownPending, storageBinding, expectedAdmissionEventId);
      const recorder = Object.freeze({
        recordRefusal(input: Parameters<SessionWrites["recordRefusal"]>[0], writeOptions: Parameters<SessionWrites["recordRefusal"]>[1] = {}) {
          return queuedRecording(() => {
            const captured = captureData(input) as Parameters<SessionWrites["recordRefusal"]>[0], capturedOptions = captureData(writeOptions) as Parameters<SessionWrites["recordRefusal"]>[1];
            return () => writes().recordRefusal(captured, capturedOptions);
          });
        },
        recordRelayExpired(input: Readonly<{ intentId: string }>, selector?: RecordReadSelector): Promise<RelayStepResult> {
          return queuedRecording(() => {
            const captured = record(input, ["intentId"]), intentId = identifier(captured.intentId);
            const selected = recordReadSelectorFor(intentId, selector);
            requireCondition(relayDispatchNotStarted !== undefined, "INVALID_INPUT");
            return async () => { const result = await relay().compensation({ intentId, kind: "EXPIRED", reason: "deadline" }, relayHostCheck, selected); return { eventId: result.eventId }; };
          });
        },
        recordEffect(input: Parameters<SessionWrites["recordEffect"]>[0]) {
          return queuedRecording(() => { const captured = captureData(input) as Parameters<SessionWrites["recordEffect"]>[0]; return () => writes().recordEffect(captured); });
        },
        recordCounterpartyReceipt(input: Parameters<SessionWrites["recordCounterpartyReceipt"]>[0]) {
          return queuedRecording(() => { const captured = captureData(input) as Parameters<SessionWrites["recordCounterpartyReceipt"]>[0]; return () => writes().recordCounterpartyReceipt(captured); });
        },
        flushRateCounts(actor: string, flushOptions: Parameters<SessionWrites["flushRateCounts"]>[1] = {}) {
          return queuedRecording(() => {
            const actorId = identifier(actor), capturedOptions = captureData(flushOptions) as Parameters<SessionWrites["flushRateCounts"]>[1];
            return () => writes().flushRateCounts(actorId, capturedOptions);
          });
        },
      });
      privateRelayWrites.set(recorder, relay);
      return recorder;
    };
    const actorRecording = recordingFor(session, signHash), connectorRecording = connectorSession === undefined || connector === undefined ? undefined : recordingFor(connectorSession, connector.signHash);
    const recording: SharedRecording = Object.freeze({
      format: TRELLIS2_FORMAT,
      actor: Object.freeze({ recordRefusal: actorRecording.recordRefusal, flushRateCounts: actorRecording.flushRateCounts }),
      ...(connectorRecording === undefined || connectorSession === undefined ? {} : { connector: connectorRecording, connectorAgentId: connectorSession.agentId }),
      hasRefusal(refusalId: string) {
        outsideInspection();
        return lifecycle.runSync(() => { const id = identifier(refusalId); return withValidationBoundary(store, "QUERY", () => currentState(store, config).refusals.has(id)); });
      },
      nonCurrentSessionCode(input: Readonly<{ action: string; resource: string }>) {
        outsideInspection();
        return lifecycle.runSync(() => {
          const requested = record(input, ["action", "resource"]), request = Object.freeze({ action: identifier(requested.action), resource: identifier(requested.resource) });
          return withValidationBoundary(store, "QUERY", () => nonCurrentSessionCode(currentState(store, config), session, request, config.now()));
        });
      },
    });
    // A run owns its existing queue/lifecycle entry. Relay steps use its private
    // chain; a second queue entry here would deadlock behind the awaiting run.
    type StepKind = "intent" | "result" | "expired";
    type StepBody = (captured: Readonly<Record<string, unknown>>, context: ExecutionDispatchContext, selector?: RecordReadSelector) => Promise<RelayStepResult>;
    const withStepWriter = (hook: NonNullable<SharedDispatchHooks["beforeInvoke"]>, runIntent: string, bodies: Readonly<Record<StepKind, StepBody>>, stagedFirst: boolean) =>
      async (context: ExecutionDispatchContext): Promise<ExecutionDispatchDecision> => {
        if (stagedFirst && !context.resumed) return await hook(context);
        let live = true, cancelQueued = false, failed = true;
        let chain: Promise<unknown> = Promise.resolve();
        const closed = () => new IronTrellisError("INVALID_INPUT", false, "this run's relay step writer is closed", { reason: "RELAY_STEP_CLOSED" });
        const step = (kind: StepKind, input: unknown, selector?: RecordReadSelector): Promise<RelayStepResult> => {
          try {
            if (!live) throw closed();
            requireCondition(!inspecting, "READ_UNAVAILABLE");
            const captured = captureData(input) as Readonly<Record<string, unknown>>;
            requireCondition(captured !== null && typeof captured === "object" && !Array.isArray(captured));
            const target = identifier(captured.intentId);
            if (kind !== "expired") requireCondition(target === runIntent);
            const selected = kind === "expired" ? recordReadSelectorFor(target, selector) : undefined;
            const work = chain.then(() => {
              if (cancelQueued) throw closed();
              const stepWork = async () => {
                try { const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal; }
                catch (error) { translate(error, "READ_UNAVAILABLE"); }
                if (kind !== "expired") {
                  // A refusal of this read is the store's own (marked in the catch only).
                  let admitted: string | undefined;
                  try { admitted = currentState(store, config).intentAdmissions.get(runIntent)?.admissionEventId; } catch (error) { throw raisedByStore(error); }
                  if (admitted !== context.admissionEventId) throw new IronTrellisError("TRANSITION_REJECTED", false, "the run's admission changed", { reason: "RELAY_ADMISSION" });
                }
                return bodies[kind](captured, context, selected);
              };
              return withCompleteValidation(store, async () => {
                let stepped: Awaited<ReturnType<typeof stepWork>>;
                try { stepped = await h2Await("execution/gatewaySharedCoreForStore/relayStep/work:1", stepWork); }
                catch (error) {
                  // MR-413 site 6: the admission read or the step's write entry refused at its first read (the witness read
                  // expired after the renewal) wrote nothing: one renewal for the operation, then the step again from the start.
                  // The step's append is checked against the deadline, as at the recording's rerun.
                  const budget = writerBudget();
                  if (!(await renewOnceAfterEntryExpiry(budget, error, () => renewWitnessRead(store)))) throw error;
                  stepped = await rerunWithinBudget(budget, error, () => h2Await("execution/gatewaySharedCoreForStore/relayStep/work:1", stepWork));
                }
                return sharedData(stepped, 1_048_576, 65_536, 24);
              });
            });
            chain = work.then(() => undefined, () => undefined);
            // Own the whole step as well as the factory's native append. The
            // run-owned chain also drains it; a surviving single-layer mutant
            // is not proof that future multi-write bodies need no ownership.
            return ownPending(work);
          } catch (error) {
            const refused = Promise.reject<RelayStepResult>(error);
            void Promise.prototype.then.call(refused, undefined, () => {});
            return refused;
          }
        };
        const relay: RelayStepWriter = Object.freeze({
          recordRelayIntent: input => step("intent", input),
          recordRelayResult: input => step("result", input),
          recordRelayExpired: (input, selector) => step("expired", input, selector),
        });
        try { const decision = await hook(context, relay); failed = false; return decision; }
        finally { live = false; cancelQueued = failed; await chain; }
      };
    const relayBodies = (): Readonly<Record<StepKind, StepBody>> | undefined => {
      const writes = connectorRecording === undefined ? undefined : privateRelayWrites.get(connectorRecording);
      if (writes === undefined) return undefined;
      return Object.freeze({
        intent: async (captured, context) => {
          const r = record(captured, ["intentId", "target", "expiresAt"]);
          const result = await writes(context.admissionEventId).intent({ intentId: identifier(r.intentId), target: identifier(r.target), expiresAt: time(r.expiresAt) });
          return { eventId: result.eventId };
        },
        result: async (captured, context) => {
          const r = record(captured, ["intentId", "reportDigest", "statementHead"]), head = record(r.statementHead, ["hash", "position"]);
          const result = await writes(context.admissionEventId).result({ intentId: identifier(r.intentId), reportDigest: contentHash(r.reportDigest), statementHead: { hash: contentHash(head.hash), position: time(head.position) } });
          return { eventId: result.eventId };
        },
        expired: async (captured, _context, selector) => {
          const r = record(captured, ["intentId"]);
          requireCondition(relayDispatchNotStarted !== undefined, "INVALID_INPUT");
          const result = await writes().compensation({ intentId: identifier(r.intentId), kind: "EXPIRED", reason: "deadline" }, relayHostCheck, selector);
          return { eventId: result.eventId };
        },
      });
    };
    return withHistoryCheck(Object.freeze({
      facts() { outsideInspection(); return lifecycle.runSync(() => facts); },
      inspectRelayLog(query: RelayLogQuery): RelayLogData {
        outsideInspection();
        return lifecycle.runSync(() => {
          const captured = captureData(query, 65_536, 4096, 16) as RelayLogQuery;
          return withValidationBoundary(store, "QUERY", () => sharedData(relayLogDataOf(currentState(store, config), captured, storageBinding), 1_048_576, 65_536, 24));
        });
      },
      recording() { outsideInspection(); return lifecycle.runSync(() => recording); },
      /** Evaluate with the captured session identity and host clock; return data only. */
      permission(input: SharedPermissionRequest, explain = false) {
        outsideInspection();
        return lifecycle.runSync(() => {
          const requested = sharedPermissionRequest(input); requireCondition(typeof explain === "boolean");
          return withValidationBoundary(store, "QUERY", () => permissionProjection(currentState(store, config), { ...requested, explain: explain || requested.explain === true }, config.now()));
        });
      },
      /** Fully validated data for an externally trusted status observation. */
      operationFacts(intent: string, anchorPositions: readonly number[] = [], packedItem?: PackedItemRequest) {
        outsideInspection();
        return lifecycle.runSync(() => {
          const intentId = identifier(intent), positions = sharedAnchorPositions(anchorPositions);
          let packed: PackedItemRequest | undefined;
          if (packedItem !== undefined) { try { packed = capturePackedItemRequest(packedItem); } catch { throw new IronTrellisError("INVALID_INPUT"); } }
          return withValidationBoundary(store, "QUERY", () => operationProjection(intentId, positions, true, packed));
        });
      },
      /** B2 barrier index (integration candidate integ-01, Astra-Sec AMEND 20261110T180747Z; shape agreed by Astra 181328Z and Astra-Sec
       * 181311Z): run trusted host `work` synchronously inside ONE complete validation boundary (the exclusive writer lock),
       * given only whether the CURRENT validated history is at version set 2.4 or later. Nothing crosses out: `work` returns
       * undefined and so does this method; no state, store or callable leaves the core. A native Promise result is retired
       * (its rejection observed) and refused; any other non-undefined result is refused without reading it (no `then`
       * accessor runs). `work` cannot call back into this core. This is trusted synchronous host work: a refusal cannot undo
       * its side effects or cancel async work it started; no dispatch, signing, network or await belongs in it. The gate is
       * never carried across an await, so a stale true can never authorize the legacy-name conversion. */
      withCurrentVersionGate(work: (atLeastVersionSet24: boolean) => void): void {
        outsideInspection();
        requireCondition(typeof work === "function", "INVALID_INPUT");
        lifecycle.runSync(() => withValidationBoundary(store, "QUERY", () => {
          const gate = versionSetAtLeast(currentState(store, config), "2.4");
          inspecting = true;
          try {
            const result: unknown = work(gate);
            if (types.isPromise(result)) void Promise.prototype.then.call(result, undefined, () => {});
            requireCondition(result === undefined, "INVALID_INPUT");
          } finally { inspecting = false; }
        }));
      },
      /** B3-S1-PACKCLOSE-01 (Astra-Review 131430Z, ruling 1; B3-E-03): the gateway's pack at close on its OWN open store,
       * after its own drain, instead of a second store that replays the whole history again. Any required witness read is
       * renewed on this store first (awaited, before the lock). Then trusted host `work` runs synchronously inside ONE
       * complete validation boundary (the exclusive writer lock) with the CURRENT validated state, read under that lock and
       * never captured outside it. `work` must assert its own lease first (a fresh assertion after the witness wait). Its
       * result must be plain data and is copied out (captureData); a native Promise result is retired and refused. `work`
       * cannot call back into this core. Like withCurrentVersionGate this is trusted synchronous host work: a refusal cannot
       * undo its side effects; no dispatch, signing, network or await belongs in it. Unlike the gate, the state itself is
       * lent to `work` for the call: the pack units need the admissions, consumptions and storage generations it holds.
       * PCQ-88E-04 (Astra-Review 222050Z): `work` also receives this store's canonical history path (`store.path`, captured
       * when the store opened), the one authority for which history the lent state belongs to. */
      async withPackState<R>(work: (state: ReplayState, historyPath: string) => R): Promise<R> {
        outsideInspection();
        requireCondition(typeof work === "function", "INVALID_INPUT");
        return lifecycle.run(async () => {
          const renewal = renewWitnessRead(store);
          if (renewal !== undefined) await renewal;
          // MR-413 site 7: the QUERY entry refused at its first read (the witness read expired after the renewal), before the state was
          // lent to `work` (never called twice): one renewal for the operation, then the query again, once (a call outside a run has no
          // shared budget, so the bound is also kept here). The query made again lends the state only within the operation's
          // deadline (checked immediately before `work`); past it, the first refusal is the answer.
          let renewed: Readonly<{ budget: WriterBudget; refusal: unknown }> | undefined;
          for (let retried = false; ; retried = true) {
            lent = false;
            try {
              return withValidationBoundary(store, "QUERY", () => {
                const state = currentState(store, config);
                if (renewed !== undefined && writerDeadlinePassed(renewed.budget)) throw renewed.refusal;
                inspecting = true;
                lent = true;
                try {
                  const result: unknown = work(state, store.path);
                  if (types.isPromise(result)) { void Promise.prototype.then.call(result, undefined, () => {}); requireCondition(false, "INVALID_INPUT"); }
                  return captureData(result, 1_048_576, 65_536, 24) as R;
                } finally { inspecting = false; }
              });
            } catch (error) {
              // Before the state was lent only the store ran (the QUERY entry and its read): a refusal then is the store's own.
              raisedByStore(error, !lent);
              // The deadline the query made again is held to: the operation's budget, or outside any operation one that starts
              // with this renewal, as the renewal's own does. Kept only on this path.
              renewed = lent || retried ? undefined : { budget: writerBudget(), refusal: error };
              if (lent || retried || !(await renewOnceAfterEntryExpiry(writerBudget(), error, () => renewWitnessRead(store)))) throw error;
            }
          }
        });
      },
      /** Cheap preparatory observation only; every permissive result still requires V1/V2. */
      inspectOperationLocked(intent: string, anchorPositions: readonly number[] = [], permissionRequests: readonly SharedPermissionRequest[] = [], packedItem?: PackedItemRequest) {
        return inspectUnderLock(intent, anchorPositions, permissionRequests, false, packedItem);
      },
      /** Fully validated permission and operation facts, captured atomically with side-file inspection. */
      inspectOperationStatus(intent: string, anchorPositions: readonly number[] = [], permissionRequests: readonly SharedPermissionRequest[] = [], packedItem?: PackedItemRequest) {
        return inspectUnderLock(intent, anchorPositions, permissionRequests, true, packedItem);
      },
      /** Return only the selected chain hash, not the live hash array. */
      historyHashAt(position: number) {
        outsideInspection();
        return lifecycle.runSync(() => {
          requireCondition(Number.isSafeInteger(position) && position >= 0, "INVALID_INPUT");
          return withValidationBoundary(store, "QUERY", () => currentState(store, config).eventHistoryHashes[position]);
        });
      },
      prepareWitness() { outsideInspection(); return lifecycle.run(() => enqueue(() => pool.prepareWitness())); },
      // Like synchronous inspection, this gate may run from a dispatch hook
      // already owned by the queue. Never enqueue it behind that same run.
      witnessReadRequired() { outsideInspection(); return lifecycle.runSync(() => { const status = store.witnessStatus(); return status !== undefined && (status.checkRequired || status.policy.requireOnOpen); }); },
      renewWitness() { outsideInspection(); return lifecycle.runSync(() => { const renewal = renewWitnessRead(store); return renewal === undefined ? undefined : lifecycle.run(() => renewal); }); },
      /** For the wait for an anchor report: what may be looked at when the witness's answer has run out. It permits nothing. */
      witnessExpiring() { outsideInspection(); return lifecycle.runSync(() => headOnceWitnessExpires(store, witnessSessionOf(store)?.answerTime())); },
      priorWitnessOutcome(error: unknown) { outsideInspection(); return lifecycle.runSync(() => priorWitnessOutcome(error)); },
      /** Renew, then capture the final witnessed answer under complete validation.
       * If coverage expires during a query that needed no initial renewal, spend
       * its one renewal there instead. No retry after a spent renewal. */
      inspectWitnessedOperation(intent: string, packedItem?: PackedItemRequest) {
        outsideInspection();
        const captured = identifier(intent);
        // B3-W0-WITNESS-02: the packed item a format-2 gateway names is captured here, before the lock, exactly as
        // inspectOperationStatus captures it, and answered inside the same final witnessed inspection.
        let packed: PackedItemRequest | undefined;
        if (packedItem !== undefined) { try { packed = capturePackedItemRequest(packedItem); } catch { throw new IronTrellisError("INVALID_INPUT"); } }
        return lifecycle.run(async () => {
          const renewal = renewWitnessRead(store);
          if (renewal !== undefined) await renewal;
          try { return inspectUnderLock(captured, [], [], true, packed); }
          catch (error) {
            const e = error as { code?: unknown; detail?: { reason?: unknown } };
            if (renewal !== undefined || e?.code !== "WITNESS_UNAVAILABLE" || e.detail?.reason !== "NOT_CHECKED") throw error;
            const retry = renewWitnessRead(store);
            if (retry === undefined) throw error;
            await retry;
            return inspectUnderLock(captured, [], [], true, packed);
          }
        });
      },
      run(operation: LocalOperation, adapter: SharedTransactionAdapter, hooks: SharedDispatchHooks) {
        outsideInspection();
        return lifecycle.run(() => {
          // Capture before queueing: a caller cannot change these inputs while
          // an earlier operation is in flight.
          const capturedAdapter = captureSharedOptions(adapter), capturedHooks = captureSharedOptions(hooks);
          const capturedOperation = captureData(operation) as LocalOperation;
          requireCondition(typeof capturedAdapter.submit === "function" && typeof capturedAdapter.reconcile === "function" && typeof capturedHooks.noDispatchStart === "function" && typeof capturedHooks.beforeInvoke === "function");
          requireCondition(capturedHooks.stageFirstAdmission === undefined || typeof capturedHooks.stageFirstAdmission === "boolean");
          requireCondition(capturedHooks.anchorPositions === undefined || typeof capturedHooks.anchorPositions === "function");
          requireCondition(capturedHooks.assertCurrent === undefined || typeof capturedHooks.assertCurrent === "function");
          const assertCurrent = () => {
            const result: unknown = capturedHooks.assertCurrent?.(operationProjection(intentId, positions()));
            // An async gate is not an approval. Retire a rejected native
            // promise without reading arbitrary thenables or awaiting it.
            if (types.isPromise(result)) void Promise.prototype.then.call(result, undefined, () => {});
            requireCondition(result === undefined, "INVALID_INPUT");
          };
          const checkedSign: SignHash = async (hash) => {
            { const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal; }
            assertCurrent();
            const signature = await h2Await("execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1", () => (signHash(hash)));
            { const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal; }
            assertCurrent();
            return signature;
          };
          const positions = () => sharedAnchorPositions(capturedHooks.anchorPositions?.() ?? []);
          const intentId = capturedOperation.intentId === undefined ? derivedId("intent", session.agentId, identifier(capturedOperation.id)) : identifier(capturedOperation.intentId);
          const projectedAdapter: TransactionAdapter = Object.freeze({
            adapterProfile: capturedAdapter.adapterProfile,
            submit(submission: Parameters<TransactionAdapter["submit"]>[0]) {
              // Core invokes this synchronously under V1; no nested lock,
              // no live replay objects, no validation-suppression capability.
              return capturedAdapter.submit(submission, operationProjection(intentId, positions()));
            },
            reconcile(submission: Parameters<TransactionAdapter["reconcile"]>[0]) {
              // The recovery path: a busy writer lock at the projection read is handed back to the coordinator
              // (WriterLockRefused), which waits ("reconcile-projection-lock-wait"), renews the witness read and queries the
              // fresh state again before deciding the adapter is still needed (r14b-5). The adapter is called only here, on a
              // projection read that was not refused, outside every retry.
              // MR-298: the projection read refused because the witness read expired (WITNESS_UNAVAILABLE, NOT_CHECKED) is also
              // handed back before the adapter is asked (ProjectionWitnessExpired): the coordinator renews once and queries again.
              let entry: WriterEntry<ReturnType<typeof operationProjection>>;
              try { entry = enterWriter((started) => store.withExclusiveWriter(() => { started(); return operationProjection(intentId, positions()); })); }
              catch (error) { if (isStoreWitnessNotChecked(error)) throw wrapperBrands.expired(error); throw error; }
              if ("refused" in entry) throw wrapperBrands.lockRefused(entry.refused);
              // MR-299: after a spent witness renewal, the deadline is checked here, immediately before the adapter call (after
              // the projection read and its anchor positions). MR-464: branded as the wrapper's deadline refusal, so the coordinator
              // answers OUTCOME_UNKNOWN naming the deadline (never retried).
              { const budget = writerBudget(); if (budget.witnessRetried === true && writerDeadlinePassed(budget)) throw wrapperBrands.deadlinePassed(); }
              return capturedAdapter.reconcile(submission, entry.value);
            },
          });
          const stepBodies = capturedHooks.beforeInvoke === undefined ? undefined : relayBodies();
          const projectedHooks: LocalExecutionDispatchHooks = Object.freeze({
            beforeInvoke: stepBodies === undefined ? capturedHooks.beforeInvoke : withStepWriter(capturedHooks.beforeInvoke!, intentId, stepBodies, capturedHooks.stageFirstAdmission === true),
            ...(capturedHooks.resumeUndispatched === undefined ? {} : { resumeUndispatched: capturedHooks.resumeUndispatched }),
            // Preliminary resume checks are preparatory. The dispatch check is
            // repeated under V1 with a fresh projection immediately before submit.
            noDispatchStart(id: string) { return capturedHooks.noDispatchStart(id, operationProjection(intentId, positions())); },
            ...(capturedHooks.recordVisibleStop === undefined ? {} : { recordVisibleStop(record: Parameters<NonNullable<LocalExecutionDispatchHooks["recordVisibleStop"]>>[0]) {
              capturedHooks.recordVisibleStop!(record, operationProjection(intentId, positions()));
            } }),
            ...(capturedHooks.recordAmbiguousStop === undefined ? {} : { recordAmbiguousStop(record: Parameters<NonNullable<LocalExecutionDispatchHooks["recordAmbiguousStop"]>>[0]) {
              capturedHooks.recordAmbiguousStop!(record, operationProjection(intentId, positions()));
            } }),
            ...(capturedHooks.clearRecordedStop === undefined ? {} : { clearRecordedStop(record: Parameters<NonNullable<LocalExecutionDispatchHooks["clearRecordedStop"]>>[0]) {
              capturedHooks.clearRecordedStop!(record, operationProjection(intentId, positions()));
            } }),
          });
          if (capturedHooks.stageFirstAdmission === true) stagedHooks.add(projectedHooks);
          return enqueue(() => {
            // MR-415 (the open entry, r14b-5): the open's first read can meet a witness read that expired since the caller's
            // prepareWitness (a run queued behind another, a slow machine): WITNESS_UNAVAILABLE NOT_CHECKED, before any effect.
            // Renewed once, as at sites 1-7 (renewOnceAfterEntryExpiry), and opened again; the run then shares that budget, so
            // the operation has no second renewal. The success path is the same open and run as before.
            let opened: HookedLocalExecution;
            try { opened = pool.open(checkedSign, projectedAdapter, "REMOTE_REPORT", projectedHooks); }
            catch (error) {
              // The open only takes the writer lock and constructs (no signer, host or adapter callback): a refusal is the store's.
              const budget = writerBudget();
              return renewOnceAfterEntryExpiry(budget, raisedByStore(error), () => renewWitnessRead(store)).then((renewed) => {
                if (!renewed) throw error;
                const reopened = pool.open(checkedSign, projectedAdapter, "REMOTE_REPORT", projectedHooks);
                return handOverThisWriterBudget(budget, () => reopened.run(capturedOperation));
              });
            }
            return opened.run(capturedOperation);
          });
        });
      },
      close() { outsideInspection(); return lifecycle.close(); },
    }), () => { outsideInspection(); return lifecycle.runSync(() => historyCheckOf(store)); });
  } catch (error) {
    try { await store.attestationsSettled(); } catch { /* retain the initialization failure */ }
    try { store.close(); } catch { /* retain the initialization failure */ }
    throw error;
  }
}
