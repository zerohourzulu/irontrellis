/**
 * Session-signed writes of the runtime handles (SPEC §10–§11; docs/API.md §2; G0 §2): `recordRefusal`,
 * `recordEffect`, `recordCounterpartyReceipt` and `recordObservation` (A-71), plus the read-only `headroom` and `exportView`. Shared by
 * `openLocalRuntime` and `openLocalExecution`.
 *
 * Every write is two-phase, like `signedTransition`: the event data is built against the store's cached state at the
 * current head (`expectedHistoryHead` / the challenge's head fields), the §6.2 challenge is signed by the session's
 * `signHash`, the head is re-checked after the asynchronous signature (`HISTORY_CONFLICT` when the history moved) and
 * the event is appended at exactly that head (the store checks it again under the writer lock). A refusal of source
 * CORE or BUDGET is re-derived through `authorizeState` with `consequential: false` before signing: a request the
 * state ALLOWs is refused with `REFUSAL_NOT_REPRODUCED` and nothing is signed or written. A-23 / A-56.3 (supersede
 * A-12.5): a refusal is coalesced against the actor's latest `refusal` record when the key `(actorId, action, resource,
 * code, budgetId ?? null, connector.refusalCode ?? null)` is identical and that record is younger than
 * `refusalPolicy.coalesceMs` (default 60 s), and rate-limited per actor (`refusalPolicy.maxPerMinute`, default 6, a token
 * bucket per history file and actor in this process, or, for a handle opened with `refusalLimiter: "history"`, the
 * history's bucket file shared by every such process, its token taken in the refusal's own locked append: refusal-counts.ts
 * `takeRefusalTokenLocked`); a skipped refusal reports `{recorded: false, reason: "COALESCED" |
 * "RATE_LIMITED"}` (A-11's one list of not-recorded reasons). The A-12.5 process-lifetime key is kept as a fast path and
 * reports `COALESCED`; `{deduplicated: true}` is withdrawn.
 * Idempotency: a write whose id (`refusalId`, `effectId`, the envelope digest) is already recorded with the same effect
 * returns the recorded event; a different effect under the same id is `OPERATION_CONFLICT`.
 */
import { randomBytes } from "node:crypto";
import { types } from "node:util";
import { sessionTimeHorizonFailure } from "./session-time.ts";
import { assertSessionWriteTime } from "./session-write-checks.ts";
import { assertSessionWritePrefix, assertSessionWriteUnchanged } from "./session-write-class.ts";
import { wireAmounts } from "./canonical.ts";
import { ROOT_RECOGNITION_POLICY, authorizeState } from "./authority.ts";
import { budgetConcernsActor, headroom as headroomState, type BudgetRecord } from "./budgets.ts";
import { MAX_RATE_COUNT_BATCHES, RATE_COUNT_BATCH_ID, OBSERVATION_UNSUPPLIABLE, TRELLIS2_FORMAT, validateEvent, relayAuthorizationHash, relayCommandRowId } from "./events.ts";
import { withProspectiveEvent } from "./replay.ts";
import { relayLogDataOf, type RelayLogData, type RelayRecord, type RelayRowSummary } from "./outbox-relay.ts";
import { noteHookRefusalAppend } from "./hook-account-settings.ts";
import { flushRateCounts, noteRateLimited, refusalTokensAt, takeRefusalTokenLocked, type LatestRefusal, type RateCountBatch, type RateCountFlush } from "./refusal-counts.ts";
import { exportViewState, type ExportView, type ExportViewInput } from "./export-view.ts";
import { inspectDutyPolicyOf, type DutyPolicyView } from "./duty-policy.ts";
import { hashCanonical } from "./hash.ts";
import { IronTrellisError, captureData, contentHash, identifier, record, requireCondition, time } from "./input.ts";
import { appendEvent, assertWritable, newEvent, newEventId, translate, type Config, type Headroom, type HeadroomInput, type WriteResult } from "./owner.ts";
import { counterpartyRecordChallenge, derivedObservationId, effectChallenge, envelopeDigest, rateCountChallenge, reconciliationChallenge, refusalChallenge, sessionExpiredAt } from "./session-auth.ts";
import { isIdentifier } from "./canonical.ts";
import { acceptsRateCounts, historyVersionSetOf, indexedLatestRefusal, versionSetAtLeast, observationEarliestOf, observationPositionOf, receiptByDigest, relayDispatchEvidence, relayStorageRecovered, storageGenerationView } from "./state.ts";
import { projectRelayHostFacts, recordReadSelectorFor, type RecordReadSelector, type RelayHostFacts } from "./record-read-facts.ts";
import type { HistoryStore } from "./store.ts";
import { assertFresh, snapshotOf, unchangedSince, type SignHash, type Snapshot } from "./execution.ts";
import type { ActionRequest, CanonicalEvent, ContentHash, HexSignature, HistoryHead, RelayCompensationKind, RelayStateRecord, ReplayState, RuntimeSessionRecord, U53 } from "./types.ts";
import { currentRerun, raisedByStore, writerDeadlinePassed } from "./writer-wait.ts";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

type Rec = Readonly<Record<string, unknown>>;
/** Internal relay contracts. These never become members of the public SessionWrites handle. */
export type RelayStorageBinding = Readonly<{ slot: string; id?: ContentHash }>;
export type { RelayHostFacts } from "./record-read-facts.ts";
/** The owning composite wraps its captured exact-boolean callback into this synchronous, no-value precondition. */
export type RelayHostCheck = (intentId: string, facts: RelayHostFacts) => void;
export type RelayIntentInput = Readonly<{ intentId: string; target: string; expiresAt: U53 }>;
export type RelayResultInput = Readonly<{ intentId: string; reportDigest: ContentHash; statementHead: Readonly<Pick<HistoryHead, "hash" | "position">> }>;
export type RelayCompensationInput = Readonly<{ intentId: string; reason: string }> & (
  | Readonly<{ kind: "EXPIRED"; commandId?: never; expiresAt?: never }>
  | Readonly<{ kind: "RESCHEDULED"; commandId: string; expiresAt: U53 }>
  | Readonly<{ kind: "CANCELLED" | "HELD" | "RELEASED"; commandId: string; expiresAt?: never }>
);
export type RelayRowReceipt = Readonly<{
  position: U53; seq: U53; timestamp: U53;
  row: RelayRowSummary & Readonly<{ eventId: string }>;
  /** Detached actual-snapshot chain, with this row's effect applied only when newly appended. */
  relay: RelayRecord;
  view: Pick<RelayLogData, "head" | "policy" | "storage" | "relays" | "admissions" | "events">;
  rowsSince: U53;
}>;
export type RelayRowWriteResult = WriteResult & Readonly<{ receipt: RelayRowReceipt }>;
export type RelayCompensationResult =
  | (RelayRowWriteResult & Readonly<{ alreadyRecorded?: false }>)
  | (RelayRowWriteResult & Readonly<{ alreadyRecorded: true; position: U53; seq: U53 }>);
export type RelayWrites = Readonly<{
  intent(input: RelayIntentInput): Promise<RelayRowWriteResult>;
  result(input: RelayResultInput): Promise<RelayRowWriteResult>;
  compensation(input: RelayCompensationInput, hostCheck: RelayHostCheck, selector?: RecordReadSelector): Promise<RelayCompensationResult>;
}>;
const committedRelayReceipts = new WeakMap<object, RelayRowReceipt>();
/** Only a receipt actually produced by this writer's known-committed error path is returned. */
export const relayCommittedReceiptOf = (error: unknown): RelayRowReceipt | undefined =>
  error !== null && typeof error === "object" ? committedRelayReceipts.get(error) : undefined;
export type RefusalInput = Readonly<{
  /** A raw id (the caller owns its collision risk); absent → derived (A-37.2) from `request.actorId` and `operationId`. */
  refusalId?: string;
  /** A-37.2: the caller's operation id the refusal id is derived from (absent → a fresh random value). */
  operationId?: string;
  /** The refused request (`amount` as a decimal string or a bigint). */
  request: Readonly<{ actorId: string; action: string; resource: string; claimedAt: U53; amount?: string | bigint; counterpartyId?: string; termsCommitment?: ContentHash; metric?: string }>;
  /** CORE or BUDGET: checked against the re-derived decision (the state decides the source; a disagreement is REFUSAL_NOT_REPRODUCED). */
  source?: "CORE" | "BUDGET";
  /** A CONNECTOR refusal (SPEC §10.1): attested, not re-derived; the signing session's agent must be `connectorId`. */
  connector?: Readonly<{ connectorId: string; refusalCode: string; detailDigest: ContentHash }>;
  /**
   * 1.0.0-rc.3 (format 2.3): the host hook event and the host's tool call id. Each is recorded only when it is a core
   * identifier and the history is at 2.3; otherwise it is left out, the refusal is still recorded, and the result's
   * `hostFieldsOmitted` names it (for a status/doctor notice). A host id never stops a refusal being recorded.
   */
  hookEvent?: string;
  hostCallId?: string;
}>;
/** 1.0.0-rc.3: a host field left out of a recorded refusal, and why. */
export type HostFieldOmitted = Readonly<{ field: "hookEvent" | "hostCallId"; reason: "NOT_AN_IDENTIFIER" | "HISTORY_BELOW_2_3" }>;
/**
 * A-11 / A-56.3: the ONE list of reasons a refusal (or an effect) was not recorded. The writer reports `COALESCED` and
 * `RATE_LIMITED` (A-23); the hooks and the gateway add `SPOOLED`, `RECORD_DEADLINE`, `NOT_REPRODUCED_AT_DRAIN` (A-38);
 * `run()` adds the code of a failed write (a capacity code, `HISTORY_CONFLICT`, a signer failure, `WRITE_UNCONFIRMED`, …).
 * A-179.4: `SESSION_TIME_HORIZON` when the refusal event would fail rule T3 (nothing is signed; a spooled entry stays spooled).
 */
export const REFUSAL_NOT_RECORDED_REASONS = Object.freeze(["COALESCED", "RATE_LIMITED", "SPOOLED", "RECORD_DEADLINE", "NOT_REPRODUCED_AT_DRAIN", "SESSION_TIME_HORIZON"] as const);
export type RefusalNotRecordedReason = (typeof REFUSAL_NOT_RECORDED_REASONS)[number];
export type RefusalNotRecorded = Readonly<{ recorded: false; reason: RefusalNotRecordedReason | string }>;
export type RefusalResult = (WriteResult & Readonly<{ hostFieldsOmitted?: readonly HostFieldOmitted[] }>) | RefusalNotRecorded;
/** A-23 defaults (`refusalPolicy` in the owner/runtime options). */
export const REFUSAL_POLICY_DEFAULTS = Object.freeze({ coalesceMs: 60_000, maxPerMinute: 6, recordBudgetMs: 250 });
export type RefusalPolicy = Readonly<{ coalesceMs: number; maxPerMinute: number; recordBudgetMs: number }>;

/** A-23.1: the coalescing key of a refusal (`budgetId ?? null`, `connector.refusalCode ?? null`). */
const coalescingKey = (actorId: unknown, action: unknown, resource: unknown, code: unknown, budgetId: unknown, connectorCode: unknown): string =>
  JSON.stringify([actorId, action, resource, code, budgetId ?? null, connectorCode ?? null]);
/** A-23.1: the actor's latest refusal record, rebuilt alongside accepted refusal records. */
export const latestRefusalOf = (state: ReplayState, actorId: string): Rec | undefined => indexedLatestRefusal(state, actorId);
/** A-23.2: per-actor token buckets, per history file, in this process. */
const buckets = new Map<string, { tokens: number; at: number }>();
const takeToken = (file: string, actorId: string, at: number, perMinute: number): boolean => {
  const key = `${file}\u0000${actorId}`;
  const bucket = buckets.get(key) ?? { tokens: perMinute, at };
  bucket.tokens = Math.min(perMinute, bucket.tokens + Math.max(0, at - bucket.at) * perMinute / 60_000);
  bucket.at = Math.max(bucket.at, at);
  if (bucket.tokens < 1) { buckets.set(key, bucket); return false; }
  bucket.tokens -= 1;
  buckets.set(key, bucket);
  return true;
};
/**
 * MR-418 (b): gives back the token `takeToken` took for a refusal whose append was refused before anything was written
 * (WITNESS_UNAVAILABLE, NOT_CHECKED): the write is made again once (MR-413), and one recorded refusal takes one token.
 */
const returnToken = (file: string, actorId: string, perMinute: number): void => {
  const bucket = buckets.get(`${file}\u0000${actorId}`);
  if (bucket !== undefined) bucket.tokens = Math.min(perMinute, bucket.tokens + 1);
};
/** The tokens `takeToken` would find at `at`, taking none. */
const tokensHeld = (file: string, actorId: string, at: number, perMinute: number): number => {
  const bucket = buckets.get(`${file}\u0000${actorId}`);
  return bucket === undefined ? perMinute : Math.min(perMinute, bucket.tokens + Math.max(0, at - bucket.at) * perMinute / 60_000);
};
/** Thrown by the append's locked precondition when the history's bucket has no token left (never leaves recordRefusal). */
const SHARED_BUCKET_EMPTY = Object.freeze({ code: "RATE_LIMITED" });
/** A-23.2's bucket: this process's own (`"process"`, the default), or the history's, shared across processes (`"history"`). */
export type RefusalLimiter = "process" | "history";
/** TEST ONLY: forget the A-23 rate-limit buckets of this process. */
const resetRefusalRateLimitsForTests = (): void => buckets.clear();
export type EffectInput = Readonly<{
  /** A raw id; absent → derived (A-37.2) from the signing agent and `operationId` (absent → random). */
  effectId?: string; operationId?: string;
  intentId: string; measurer: Readonly<{ kind: "SESSION" | "CONNECTOR" | "COUNTERPARTY"; id: string }>; metric: string; unit: string;
  amount: string | bigint; observedAt: U53; detailDigest?: ContentHash;
}>;
export type CounterpartyEnvelope = Readonly<{
  version: "irontrellis-counterparty-receipt/2"; historyId: ContentHash; counterpartyId: string; keyId: string; logicalId: string; intentDigest: ContentHash;
  payloadDigest: ContentHash; amount: string | bigint; outcome: "DELIVERED" | "REFUSED" | "UNKNOWN"; observedAt: U53; previousReceiptDigest: ContentHash | null; signature: HexSignature;
}>;
export type CounterpartyReceiptInput = Readonly<{ intentId: string; envelope: CounterpartyEnvelope }>;
/** A-71.6: one provider-stream event as a reconciler saw it. */
export type ObservationInput = Readonly<{
  /** A raw id; absent → derived (A-71.6) from the reconciler and `source`, so a re-emission after a crash gets the same id. */
  observationId?: string;
  /** Optional; when given it must be the handle session's agent (the reconciler). */
  reconcilerAgentId?: string;
  /** The stream, the provider's event reference and the adapter's `sha256` of the event as retrieved (only this digest enters the history). */
  source: Readonly<{ streamId: string; eventRef: string; eventDigest: ContentHash }>;
  /** The call as the provider reports it; an absent `action`, `resource` or `observedAt` is recorded as unsupplied. */
  call: Readonly<{ actorId: string; action?: string; resource?: string; observedAt?: U53; amount?: string | bigint }>;
  /** The decision the event answers to, looked up at the head appended to (absent, or not in the history yet → UNMATCHED). */
  decision?: Readonly<{ intentId: string }> | Readonly<{ refusalId: string }>;
}>;
/** `recordObservation`'s result: the write, the observation id and what was recorded (`equivocates`: the earliest observation of the key with another digest). */
export type ObservationResult = WriteResult & Readonly<{ observationId: string; match: Readonly<{ result: "MATCHED" | "UNMATCHED"; position?: U53 }>; equivocates: U53 | null }>;

/**
 * `countRateLimited` (default true) counts a RATE_LIMITED answer in this process's running batch. A caller that may
 * still spool the same refusal (a bounded write past its budget, a drain write past its deadline) passes false and
 * counts it itself only once the answer is final (`countIfRateLimited`), so a spooled refusal is never counted twice.
 */
export type RecordRefusalOptions = Readonly<{ countRateLimited?: boolean }>;
export type SessionWrites = Readonly<{
  recordRefusal(input: RefusalInput, options?: RecordRefusalOptions): Promise<RefusalResult>;
  recordEffect(input: EffectInput): Promise<WriteResult>;
  recordCounterpartyReceipt(input: CounterpartyReceiptInput): Promise<WriteResult>;
  /** A-71.6: a `RECONCILIATION_OBSERVED` signed by this session; `OBSERVATION_DUPLICATE` means "already recorded: advance the checkpoint". */
  recordObservation(input: ObservationInput): Promise<ObservationResult>;
  /**
   * Format 2.2: one signed `REFUSALS_RATE_LIMITED` for `actorId` holding `batches` (1–16), signed by this
   * session: the actor's own (SESSION) or another agent's, the hook's connector (CONNECTOR). Never itself rate-limited.
   * INVALID_INPUT {reason: VERSION_SET} on a 2.0/2.1 history (nothing written; the caller keeps the batches unsigned).
   */
  /** 1.0.0-rc.3: `cause` (default RATE_LIMITED) is signed in a 2.3 history; below 2.3 only RATE_LIMITED is allowed and it is not written. */
  recordRateCount(input: Readonly<{ actorId: string; batches: readonly RateCountBatch[]; cause?: "RATE_LIMITED" | "COALESCED" }>): Promise<WriteResult>;
  /**
   * Flushes `actorId`'s rate-limit counts (this process's running batch, the pending file, dead processes' claims)
   * into at most one `recordRateCount`, with the pending-file steps under this store's writer lock (refusal-counts.ts).
   */
  flushRateCounts(actorId: string, options?: Readonly<{ deadlineMs?: number }>): Promise<RateCountFlush>;
  headroom(input: HeadroomInput): Headroom | null;
  /** A-45.4 (read-only): a counterparty's chain state, or `null` when it was never registered. */
  counterpartyState(counterpartyId: string): CounterpartyState | null;
  /** SPEC §13.3 (read-only, synchronous): the `continuity-attempt-duty-view/1` record of a duty with an active policy, else `null`. */
  inspectDutyPolicy(input: Readonly<{ dutyId: string }>): DutyPolicyView | null;
}>;

const PLACEHOLDER_HASH = `0x${"0".repeat(64)}` as ContentHash;
const PLACEHOLDER_SIGNATURE = `0x${"0".repeat(128)}` as HexSignature;
/** The schema of the finished event, checked with a placeholder signature before anything is signed (INVALID_INPUT with the schema's reason). */
const schemaChecked = (type: CanonicalEvent["type"], data: Rec, what: string): void => {
  const validation = validateEvent({ id: "event:probe", type, timestamp: 0, data }, TRELLIS2_FORMAT, 1);
  if (!validation.ok) throw new IronTrellisError("INVALID_INPUT", false, `${what}: ${validation.reason}`, { code: validation.code });
};
const requestOf = (value: unknown): Rec => {
  const r = record(value, ["actorId", "action", "resource", "claimedAt"], ["amount", "counterpartyId", "termsCommitment", "metric"]);
  const out: Record<string, unknown> = { actorId: identifier(r.actorId), action: identifier(r.action), resource: identifier(r.resource), claimedAt: time(r.claimedAt) };
  if (Object.hasOwn(r, "amount")) out.amount = typeof r.amount === "bigint" ? r.amount.toString() : r.amount;
  for (const key of ["counterpartyId", "termsCommitment", "metric"]) if (Object.hasOwn(r, key)) out[key] = r[key];
  return Object.freeze(out);
};
/** The engine form of a wire request (amount as a bigint) for `authorizeState`. */
const engineRequest = (request: Rec): ActionRequest => Object.freeze({ ...request, ...(typeof request.amount === "string" ? { amount: BigInt(request.amount) } : {}) }) as unknown as ActionRequest;

/**
 * The session-signed writes of a runtime handle over `store` for `sessionId`, signing with `signHash` (already guarded).
 * `session` is the admitted session record the handle was opened with.
 */
/** A-45.4: `{counterpartyId, status, lastReceiptDigest, receiptCount, keyIds}` (minor, non-format). */
export type CounterpartyState = Readonly<{ counterpartyId: string; status: string; lastReceiptDigest: ContentHash | null; receiptCount: number; keyIds: readonly string[] }>;
export function counterpartyStateOf(state: ReplayState, counterpartyId: string): CounterpartyState | null {
  const c = state.counterparties.get(counterpartyId) as Rec | undefined;
  if (c === undefined) return null;
  return Object.freeze({ counterpartyId, status: c.status as string, lastReceiptDigest: (c.lastReceiptDigest ?? null) as ContentHash | null, receiptCount: c.receiptCount as number,
    keyIds: Object.freeze(((c.keys as readonly Rec[] | undefined) ?? []).map((k) => k.keyId as string)) });
}
/** A-37.2 / A-69: the kind literals of derived ids (shared with the Python port). */
export const DERIVED_ID_LITERALS = Object.freeze({ intent: "irontrellis-intent-id/2", effect: "irontrellis-effect-id/2", refusal: "irontrellis-refusal-id/2" } as const);
/**
 * A-37.2: `hashCanonical([<kind literal>, actorId, operationId])` — the id the API derives when the caller supplies none;
 * `operationId` absent → a fresh 128-bit random value. Actor-scoped, so one actor cannot take another's derived ids.
 */
export function derivedId(kind: keyof typeof DERIVED_ID_LITERALS, actorId: string, operationId?: string): string {
  return hashCanonical([DERIVED_ID_LITERALS[kind], actorId, operationId ?? randomBytes(16).toString("hex")], "sha256");
}

/**
 * The append of a rerun made after the operation's one witness renewal (writer-wait rerunWithinBudget) is held to the
 * operation's deadline: `check` runs under the writer lock immediately before the append (before any other locked step) and
 * refuses it once the deadline has passed; `answer` turns that refusal into the refusal the rerun was made for, unchanged.
 * Outside such a rerun there is no check (undefined).
 */
function rerunDeadline(): Readonly<{ check: () => void; answer: (error: unknown) => unknown }> | undefined {
  const rerun = currentRerun();
  if (rerun === undefined) return undefined;
  const late = new IronTrellisError("TRANSITION_REJECTED", false, "the rerun is past the operation's writer deadline; nothing was written");
  return Object.freeze({
    check: () => { if (writerDeadlinePassed(rerun.budget)) throw late; },
    answer: (error: unknown) => error === late ? rerun.refusal : error,
  });
}

export function sessionWrites(store: HistoryStore, config: Config, sessionId: string, session: RuntimeSessionRecord, sign: SignHash, ownPending?: <T>(attempt: Promise<T>) => Promise<T>,
  limiter: RefusalLimiter = "process"): SessionWrites {
  const binding = Object.freeze({ runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch });
  const requireFormat2 = (what: string): void => {
    assertWritable(store);
    if (store.format !== TRELLIS2_FORMAT) throw new IronTrellisError("INVALID_INPUT", false, `${what} needs a format-2 history; this file is ${store.format ?? "empty"} (migrate it)`);
  };
  /** The session must be usable at `at` on `state` (SPEC §6.2: agent active in the session's epoch, not expired). */
  const usable = (state: ReplayState, at: number): void => {
    const agent = state.agents.get(session.agentId);
    requireCondition(at >= state.head.canonicalTime, "CLOCK_INVALID");
    // A-149.0: in format 2 a session without expiresAt (a migrated prefix session) is expired after the prefix.
    requireCondition(agent !== undefined && !agent.terminated && agent.currentControlEpoch === session.controlEpoch && !sessionExpiredAt(state, session, at), "RUNTIME_NOT_CURRENT");
  };
  /**
   * Signs `hash`, re-checks the head after the signature and appends `event` at it. T1 and T3 run on the event's shape before
   * the signature is asked for (A-179.4: a writer of an event that would fail T3 does not sign; JOB75-03).
   */
  const signedAppendWork = async (snapshot: Snapshot, hash: ContentHash, build: (signature: HexSignature) => CanonicalEvent, lockedPrecondition?: () => void): Promise<WriteResult> => {
    assertSessionWriteTime(snapshot.state, build("0x" as HexSignature), snapshot.head.position + 1);
    const signature = await sign(hash);
    const latest = unchangedSince(store, config, snapshot);
    usable(latest.state, config.now());
    // A refusal of the append's entry is the store's own (the signer has returned; the precondition is this module's own).
    const deadline = rerunDeadline();
    const precondition = deadline === undefined ? lockedPrecondition : () => { deadline.check(); lockedPrecondition?.(); };
    try { return await appendEvent(store, config, latest.state, build(signature), snapshot.head, false, precondition); }
    catch (error) { throw raisedByStore(deadline === undefined ? error : deadline.answer(error)); }
  };
  // Internal shared-store ownership survives any caller's response deadline.
  // The callback is owner-supplied, never part of session/request configuration.
  const signedAppend = (...args: Parameters<typeof signedAppendWork>): Promise<WriteResult> => {
    const attempt = signedAppendWork(...args);
    return ownPending === undefined ? attempt : ownPending(attempt);
  };
  // A-12.5's per-handle fast path (A-23: coalescing against the history is the rule; the fast path reports COALESCED).
  let lastRefusalKey: string | undefined;
  const policy: RefusalPolicy = config.refusalPolicy ?? REFUSAL_POLICY_DEFAULTS;
  /**
   * A-23.2 with the history's bucket (`limiter` "history"; refusal-counts.ts): before signing, whether `actorId` has a
   * token at `at` (this process's own bucket is checked first, as a bound that needs no file: every token it gives up was
   * also taken from the history's, so when it is empty the history's is too); the token itself is taken by
   * `takeShared` (recordRefusal) in the append's own critical section.
   */
  const sharedTokenLeft = (actorId: string, at: number, latest: LatestRefusal, viewHead: number): boolean =>
    tokensHeld(config.historyFile, actorId, at, policy.maxPerMinute) >= 1 && refusalTokensAt(config.historyFile, actorId, at, policy.maxPerMinute, latest, viewHead) >= 1;

  const recordRefusal = async (input: RefusalInput, options: RecordRefusalOptions = {}): Promise<RefusalResult> => {
    requireFormat2("recordRefusal");
    const r = record(input, ["request"], ["refusalId", "operationId", "source", "connector", "hookEvent", "hostCallId"]);
    const request = requestOf(r.request);
    requireCondition(r.source === undefined || r.source === "CORE" || r.source === "BUDGET");
    const connector = Object.hasOwn(r, "connector") ? (() => {
      const c = record(r.connector, ["connectorId", "refusalCode", "detailDigest"]);
      return Object.freeze({ connectorId: identifier(c.connectorId), refusalCode: identifier(c.refusalCode), detailDigest: c.detailDigest });
    })() : undefined;
    requireCondition(connector === undefined || r.source === undefined, "INVALID_INPUT");
    const snapshot = snapshotOf(store, config), state = snapshot.state;
    const at = config.now();
    usable(state, at);
    let decision: "DENY" | "INDETERMINATE", code: string, budgetId: string | null = null, source: "CORE" | "BUDGET" | "CONNECTOR";
    if (connector !== undefined) {
      // SPEC §10.1: a CONNECTOR refusal is attested by the connector's own session, not re-derived.
      requireCondition(session.agentId === connector.connectorId, "TRANSITION_REJECTED");
      source = "CONNECTOR"; decision = "DENY"; code = "CONNECTOR_REFUSED";
    } else {
      requireCondition(session.agentId === request.actorId, "TRANSITION_REJECTED");
      const result = authorizeState(state, {
        expectedHistoryHead: snapshot.head, domain: config.domain, policyVersion: state.genesis.policyVersion, rootRecognitionPolicy: ROOT_RECOGNITION_POLICY,
        request: engineRequest(request), evaluationTime: at, consequential: false,
      });
      if (result.decision === "ALLOW") throw new IronTrellisError("REFUSAL_NOT_REPRODUCED", false, "the state ALLOWs this request; a refusal of it would not replay", { decision: "ALLOW" });
      decision = result.decision; code = result.code;
      budgetId = result.decision === "DENY" ? (result.budgetId ?? null) : null;
      source = budgetId === null ? "CORE" : "BUDGET";
      if (r.source !== undefined && r.source !== source) {
        throw new IronTrellisError("REFUSAL_NOT_REPRODUCED", false, `the state refuses with ${decision} ${code} from ${source}, not from ${String(r.source)}`, { decision, code, budgetId, source });
      }
    }
    const key = coalescingKey(request.actorId, request.action, request.resource, code, budgetId, connector?.refusalCode);
    // A-37.2: a caller-supplied raw id, else derived from the actor and the caller's operation id (or a fresh random value).
    const refusalId = Object.hasOwn(r, "refusalId") ? identifier(r.refusalId) : derivedId("refusal", request.actorId as string, Object.hasOwn(r, "operationId") ? identifier(r.operationId) : undefined);
    const existing = state.refusals.get(refusalId) as Rec | undefined;
    if (existing !== undefined) {
      requireCondition(existing.actorId === request.actorId && existing.action === request.action && existing.resource === request.resource && existing.code === code && existing.refusalSource === source, "OPERATION_CONFLICT");
      return Object.freeze({ eventId: existing.eventId as string, head: snapshot.head });
    }
    if (lastRefusalKey === key) return Object.freeze({ recorded: false as const, reason: "COALESCED" });
    // A-23.1: coalesce against the actor's latest refusal record in the history.
    const latest = latestRefusalOf(state, request.actorId as string);
    if (latest !== undefined && at - (latest.evaluationTime as number) < policy.coalesceMs) {
      const latestConnector = (state.events[latest.position as number]?.data as Rec | undefined)?.connector as Rec | undefined;
      if (coalescingKey(latest.actorId, latest.action, latest.resource, latest.code, latest.budgetId, latestConnector?.refusalCode) === key) return Object.freeze({ recorded: false as const, reason: "COALESCED" });
    }
    // A-23.2: the per-actor rate limit (this process's bucket, or the history's: checked here, taken under the append's lock).
    // The history's bucket is a cache bound to the actor's latest refusal record (refusal-counts.ts): its event id, position, time.
    const shared = limiter === "history";
    const latestBinding: LatestRefusal = latest !== undefined && typeof latest.eventId === "string" && typeof latest.position === "number" && typeof latest.evaluationTime === "number"
      ? Object.freeze({ eventId: latest.eventId, position: latest.position, evaluationTime: latest.evaluationTime }) : undefined;
    if (shared ? !sharedTokenLeft(request.actorId as string, at, latestBinding, snapshot.head.position) : !takeToken(config.historyFile, request.actorId as string, at, policy.maxPerMinute)) {
      // Counted in this process's running batch for the actor; a flush signs it (refusal-counts.ts).
      if (options.countRateLimited !== false) noteRateLimited(config.historyFile, request.actorId as string, at);
      return Object.freeze({ recorded: false as const, reason: "RATE_LIMITED" });
    }
    // A-179.4: a refusal event that would fail rule T3 is not signed; the decision is unaffected.
    if (sessionTimeHorizonFailure(state, { type: "REQUEST_REFUSED", timestamp: at }, snapshot.head.position + 1) !== undefined) return Object.freeze({ recorded: false as const, reason: "SESSION_TIME_HORIZON" });
    // 1.0.0-rc.3: keep a host field only if it is an identifier and the history is at 2.3; report each one left out.
    const hostFields: Record<string, string> = {}, hostFieldsOmitted: HostFieldOmitted[] = [];
    for (const field of ["hookEvent", "hostCallId"] as const) {
      if (!Object.hasOwn(r, field) || r[field] === undefined) continue;
      if (typeof r[field] !== "string" || !isIdentifier(r[field] as string)) hostFieldsOmitted.push(Object.freeze({ field, reason: "NOT_AN_IDENTIFIER" }));
      else if (!versionSetAtLeast(state, "2.3")) hostFieldsOmitted.push(Object.freeze({ field, reason: "HISTORY_BELOW_2_3" }));
      else hostFields[field] = r[field] as string;
    }
    const d: Rec = Object.freeze({
      refusalId, refusalSource: source, request, evaluationTime: at, expectedHistoryHead: snapshot.head, decision, code,
      ...(source === "BUDGET" ? { budgetId } : {}), ...(source === "CONNECTOR" ? { connector } : {}), ...hostFields, ...binding,
    });
    // A-54 / A-59: the final envelope (id, timestamp) is fixed before the signature.
    const id = newEventId(config);
    const hash = hashCanonical(refusalChallenge(config.domain, d, { id, timestamp: at }), "sha256");
    schemaChecked("REQUEST_REFUSED", { ...d, refusalAuthorization: { hash, signature: PLACEHOLDER_SIGNATURE } }, "recordRefusal");
    // The event's timestamp is its evaluation time (SPEC §10.1); the store refuses it if the head moved meanwhile. With the
    // history's bucket the token is taken in the append's critical section: none left there, RATE_LIMITED, nothing appended.
    let emptyAtAppend = false;
    const takeShared = !shared ? undefined : (): void => {
      if (!takeRefusalTokenLocked(config.historyFile, request.actorId as string, at, policy.maxPerMinute, latestBinding, { eventId: id, position: snapshot.head.position + 1 })) { emptyAtAppend = true; throw SHARED_BUCKET_EMPTY; }
      takeToken(config.historyFile, request.actorId as string, at, policy.maxPerMinute);
    };
    let result: WriteResult;
    try {
      result = await signedAppend(snapshot, hash, (signature) => Object.freeze({ id, type: "REQUEST_REFUSED" as const, timestamp: at, data: Object.freeze({ ...d, refusalAuthorization: { hash, signature } }) }), takeShared);
    } catch (error) {
      if (!emptyAtAppend) {
        const e = error as { code?: unknown; detail?: { reason?: unknown } } | null;
        // One recorded refusal takes one token: an attempt refused before its append ends unrecorded and takes none, rerun or not.
        if (!shared && e !== null && typeof e === "object" && e.code === "WITNESS_UNAVAILABLE" && e.detail?.reason === "NOT_CHECKED") returnToken(config.historyFile, request.actorId as string, policy.maxPerMinute);
        throw error;
      }
      if (options.countRateLimited !== false) noteRateLimited(config.historyFile, request.actorId as string, at);
      return Object.freeze({ recorded: false as const, reason: "RATE_LIMITED" });
    }
    lastRefusalKey = key;
    noteHookRefusalAppend(refusalId);
    return hostFieldsOmitted.length === 0 ? result : Object.freeze({ ...result, hostFieldsOmitted: Object.freeze(hostFieldsOmitted) });
  };

  const recordEffect = async (input: EffectInput): Promise<WriteResult> => {
    requireFormat2("recordEffect");
    const r = record(input, ["intentId", "measurer", "metric", "unit", "amount", "observedAt"], ["effectId", "operationId", "detailDigest"]);
    const measurer = record(r.measurer, ["kind", "id"]);
    // A-37.2: a caller-supplied raw effectId, else derived from the signing agent and the caller's operation id (or random).
    const effectId = Object.hasOwn(r, "effectId") ? identifier(r.effectId) : derivedId("effect", session.agentId, Object.hasOwn(r, "operationId") ? identifier(r.operationId) : undefined);
    const d: Rec = Object.freeze({
      effectId, intentId: identifier(r.intentId), measurer: { kind: measurer.kind, id: identifier(measurer.id) }, metric: identifier(r.metric), unit: identifier(r.unit),
      amount: typeof r.amount === "bigint" ? r.amount.toString() : r.amount, observedAt: time(r.observedAt), detailDigest: r.detailDigest ?? null, ...binding,
    });
    schemaChecked("EFFECT_RECORDED", { ...d, effectAuthorization: { hash: PLACEHOLDER_HASH, signature: PLACEHOLDER_SIGNATURE } }, "recordEffect");
    const snapshot = snapshotOf(store, config), state = snapshot.state;
    const at = config.now();
    usable(state, at);
    const existing = state.effects.get(d.effectId as string) as Rec | undefined;
    if (existing !== undefined) {
      const same = ["intentId", "metric", "unit", "amount", "observedAt"].every((k) => existing[k] === d[k]) && existing.measurerKind === measurer.kind && existing.measurerId === measurer.id;
      requireCondition(same, "OPERATION_CONFLICT");
      return Object.freeze({ eventId: existing.eventId as string, head: snapshot.head });
    }
    requireCondition((d.observedAt as number) <= at, "CLOCK_INVALID");
    const id = newEventId(config);
    const hash = hashCanonical(effectChallenge(config.domain, d, snapshot.head, { id, timestamp: at }), "sha256");
    return signedAppend(snapshot, hash, (signature) => Object.freeze({ id, type: "EFFECT_RECORDED" as const, timestamp: at, data: Object.freeze({ ...d, effectAuthorization: { hash, signature } }) }));
  };

  const recordCounterpartyReceipt = async (input: CounterpartyReceiptInput): Promise<WriteResult> => {
    requireFormat2("recordCounterpartyReceipt");
    const r = record(input, ["intentId", "envelope"]);
    const envelope = wireAmounts(captureData(r.envelope) as Rec) as Rec;
    const d: Rec = Object.freeze({ intentId: identifier(r.intentId), envelope, ...binding });
    schemaChecked("COUNTERPARTY_RECEIPT_RECORDED", { ...d, recordAuthorization: { hash: PLACEHOLDER_HASH, signature: PLACEHOLDER_SIGNATURE } }, "recordCounterpartyReceipt");
    const snapshot = snapshotOf(store, config), state = snapshot.state;
    const at = config.now();
    usable(state, at);
    const digest = envelopeDigest(envelope);
    // Idempotent re-record: the chain already holds this envelope (it is the counterparty's latest or an earlier one).
    const retained = receiptByDigest(state, digest);
    if (retained !== undefined) {
      requireCondition(retained.intentId === d.intentId, "OPERATION_CONFLICT");
      return Object.freeze({ eventId: retained.eventId, head: snapshot.head });
    }
    // A-45.2: the writer never advances its own time to admit an envelope observed later; the counterparty re-issues.
    if (typeof envelope.observedAt === "number" && envelope.observedAt > at) {
      throw new IronTrellisError("INVALID_INPUT", false, `the envelope was observed at ${envelope.observedAt}, after this writer's time ${at}; the counterparty re-issues it (A-45.2)`, { reason: "OBSERVED_AT_AHEAD" });
    }
    const id = newEventId(config);
    const hash = hashCanonical(counterpartyRecordChallenge(config.domain, d, snapshot.head, { id, timestamp: at }), "sha256");
    return signedAppend(snapshot, hash, (signature) => Object.freeze({ id, type: "COUNTERPARTY_RECEIPT_RECORDED" as const, timestamp: at, data: Object.freeze({ ...d, recordAuthorization: { hash, signature } }) }));
  };

  const recordObservation = async (input: ObservationInput): Promise<ObservationResult> => {
    requireFormat2("recordObservation");
    const r = record(input, ["source", "call"], ["observationId", "reconcilerAgentId", "decision"]);
    requireCondition(!Object.hasOwn(r, "reconcilerAgentId") || identifier(r.reconcilerAgentId) === session.agentId, "TRANSITION_REJECTED");
    const s = record(r.source, ["streamId", "eventRef", "eventDigest"]);
    const source = Object.freeze({ streamId: identifier(s.streamId), eventRef: identifier(s.eventRef), eventDigest: contentHash(s.eventDigest) });
    const c = record(r.call, ["actorId"], ["action", "resource", "observedAt", "amount"]);
    const call: Record<string, unknown> = { actorId: identifier(c.actorId) };
    if (Object.hasOwn(c, "action")) call.action = identifier(c.action);
    if (Object.hasOwn(c, "resource")) call.resource = c.resource;
    if (Object.hasOwn(c, "observedAt")) call.observedAt = time(c.observedAt);
    if (Object.hasOwn(c, "amount")) call.amount = typeof c.amount === "bigint" ? c.amount.toString() : c.amount;
    call.unsupplied = OBSERVATION_UNSUPPLIABLE.filter((name) => !Object.hasOwn(c, name));
    const decision = Object.hasOwn(r, "decision") ? record(r.decision, [], ["intentId", "refusalId"]) : undefined;
    requireCondition(decision === undefined || Object.keys(decision).length === 1);
    const observationId = Object.hasOwn(r, "observationId") ? identifier(r.observationId) : derivedObservationId(session.agentId, source);
    const snapshot = snapshotOf(store, config), state = snapshot.state;
    const at = config.now();
    usable(state, at);
    // A-86.2: an accepted observation of this (streamId, eventRef, eventDigest) — a re-emission — is OBSERVATION_DUPLICATE, before signing.
    const accepted = observationPositionOf(state, source.streamId, source.eventRef, source.eventDigest);
    if (accepted !== undefined) {
      const event = state.events[accepted]!;
      throw new IronTrellisError("OBSERVATION_DUPLICATE", false, `an observation of ${source.streamId}/${source.eventRef} with this digest is already recorded at position ${accepted}; advance the checkpoint (A-86)`,
        { position: accepted, eventId: event.id, observationId: event.data.observationId });
    }
    requireCondition(!state.reconciliationObservations.has(observationId), "OPERATION_CONFLICT");
    // The match, at the head appended to: the intent's admission or the refusal, when the history holds it (else UNMATCHED).
    const matched = decision === undefined ? undefined
      : Object.hasOwn(decision, "intentId") ? state.intentAdmissions.get(identifier(decision.intentId))?.admissionEventPosition
      : (state.refusals.get(identifier(decision.refusalId)) as Rec | undefined)?.position as U53 | undefined;
    if (matched !== undefined) {
      const cited = state.events[matched]!.data as Rec;
      const actor = cited.authorizationProof === undefined ? (cited.request as Rec).actorId : ((cited.authorizationProof as Rec).request as Rec).actorId;
      requireCondition(actor === call.actorId, "TRANSITION_REJECTED");
    }
    const match = Object.freeze(matched === undefined ? { result: "UNMATCHED" as const } : { result: "MATCHED" as const, position: matched });
    const d: Rec = Object.freeze({ observationId, reconcilerAgentId: session.agentId, source, call: Object.freeze(call), match, expectedHistoryHead: snapshot.head, ...binding });
    const id = newEventId(config);
    const hash = hashCanonical(reconciliationChallenge(config.domain, d, { id, timestamp: at }), "sha256");
    schemaChecked("RECONCILIATION_OBSERVED", { ...d, observationAuthorization: { hash, signature: PLACEHOLDER_SIGNATURE } }, "recordObservation");
    const equivocates = observationEarliestOf(state, source.streamId, source.eventRef) ?? null;
    const result = await signedAppend(snapshot, hash, (signature) => Object.freeze({ id, type: "RECONCILIATION_OBSERVED" as const, timestamp: at, data: Object.freeze({ ...d, observationAuthorization: { hash, signature } }) }));
    return Object.freeze({ ...result, observationId, match, equivocates });
  };

  const recordRateCount = async (input: Readonly<{ actorId: string; batches: readonly RateCountBatch[]; cause?: "RATE_LIMITED" | "COALESCED" }>): Promise<WriteResult> => {
    requireFormat2("recordRateCount");
    const r = record(input, ["actorId", "batches"], ["cause"]);
    const cause = r.cause ?? "RATE_LIMITED";
    requireCondition(cause === "RATE_LIMITED" || cause === "COALESCED", "INVALID_INPUT");
    const actorId = identifier(r.actorId);
    requireCondition(Array.isArray(r.batches) && r.batches.length >= 1 && r.batches.length <= MAX_RATE_COUNT_BATCHES);
    for (const b of r.batches as readonly RateCountBatch[]) requireCondition(typeof b?.batchId === "string" && RATE_COUNT_BATCH_ID.test(b.batchId), "INVALID_INPUT");
    const batches = (r.batches as readonly RateCountBatch[]).map((b) => Object.freeze({
      batchId: identifier(b.batchId), count: time(b.count), firstAttemptAt: time(b.firstAttemptAt), lastAttemptAt: time(b.lastAttemptAt), merged: b.merged === true, saturated: b.saturated === true,
    }));
    const snapshot = snapshotOf(store, config), state = snapshot.state;
    if (!acceptsRateCounts(state)) {
      throw new IronTrellisError("INVALID_INPUT", false, "this history's version set (2.0 or 2.1) cannot carry REFUSALS_RATE_LIMITED; the counts stay local and unsigned until it is upgraded to 2.2 (irontrellis upgrade --to 2.2)", { reason: "VERSION_SET" });
    }
    const at2_3 = versionSetAtLeast(state, "2.3");
    if (!at2_3 && cause !== "RATE_LIMITED") {
      throw new IronTrellisError("INVALID_INPUT", false, "a COALESCED count needs a history of format-2 version set 2.3 (irontrellis upgrade --to 2.3); the counts stay pending", { reason: "VERSION_SET" });
    }
    const at = config.now();
    usable(state, at);
    // A-179.4: a count that would fail rule T3 is not signed (the caller keeps the batches).
    if (sessionTimeHorizonFailure(state, { type: "REFUSALS_RATE_LIMITED", timestamp: at }, snapshot.head.position + 1) !== undefined) {
      throw new IronTrellisError("TRANSITION_REJECTED", false, "the session time horizon refuses a count now; the batches stay pending", { reason: "SESSION_TIME_HORIZON" });
    }
    const signedBy = session.agentId === actorId ? "SESSION" as const : "CONNECTOR" as const;
    const d: Rec = Object.freeze({
      actorId, signedBy, ...(signedBy === "CONNECTOR" ? { connectorId: session.agentId } : {}), batches: Object.freeze(batches), evaluationTime: at, expectedHistoryHead: snapshot.head, ...(at2_3 ? { cause } : {}), ...binding,
    });
    const id = newEventId(config);
    const hash = hashCanonical(rateCountChallenge(config.domain, d, { id, timestamp: at }), "sha256");
    schemaChecked("REFUSALS_RATE_LIMITED", { ...d, countAuthorization: { hash, signature: PLACEHOLDER_SIGNATURE } }, "recordRateCount");
    return signedAppend(snapshot, hash, (signature) => Object.freeze({ id, type: "REFUSALS_RATE_LIMITED" as const, timestamp: at, data: Object.freeze({ ...d, countAuthorization: { hash, signature } }) }));
  };

  /** The writer lock for the pending-file steps: waits up to 2 s for another writer (then STORE_BUSY). Never awaits. */
  const rateCountLocked = <T>(critical: () => T): T => {
    const deadline = Date.now() + 2000;
    for (let delay = 1; ; delay = Math.min(delay * 2, 50)) {
      try { return store.withExclusiveWriter(() => critical()); } catch (error) {
        // The entry and the flush's own steps under it (no signer or host callback): a refusal is the store's own.
        if ((error as { code?: unknown } | null)?.code !== "STORE_BUSY" || Date.now() > deadline) throw raisedByStore(error);
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);
    }
  };
  const flushRateCountsOf = async (actorId: string, options: Readonly<{ deadlineMs?: number }> = {}): Promise<RateCountFlush> => {
    const access = { locked: rateCountLocked, counted: (batchId: string) => snapshotOf(store, config).state.rateCountBatches.has(batchId) };
    // A 2.0/2.1 history cannot carry a count: the batch is only made durable (unsigned, capped), never claimed.
    if (!acceptsRateCounts(snapshotOf(store, config).state)) {
      const kept = await flushRateCounts(config.historyFile, identifier(actorId), { recordRateCount }, access, { deadlineMs: 0 }, ownPending);
      return Object.freeze({ ...kept, ...(kept.pendingReason === "DEADLINE" ? { pendingReason: "VERSION_SET" as const } : {}) });
    }
    return flushRateCounts(config.historyFile, identifier(actorId), { recordRateCount }, access, options, ownPending);
  };

  return Object.freeze({
    recordRefusal, recordEffect, recordCounterpartyReceipt, recordObservation, recordRateCount, flushRateCounts: flushRateCountsOf,
    /** A-45.4: the counterparty's chain state, or `null` when it was never registered. */
    counterpartyState(counterpartyId: string): CounterpartyState | null { return counterpartyStateOf(snapshotOf(store, config).state, identifier(counterpartyId)); },
    /**
     * A-43.2: a runtime handle's headroom answers only for budgets a request by its own actor at `at` could match
     * (other ids are `null`, as if unknown). A-43.1: a runtime handle has no `exportView` (owner and auditor handles only).
     */
    headroom(input: HeadroomInput): Headroom | null {
      const r = record(input, ["budgetId"], ["at"]);
      const snapshot = snapshotOf(store, config);
      assertFresh(snapshot);
      const budgetId = identifier(r.budgetId), at = Object.hasOwn(r, "at") ? time(r.at) : config.now();
      const budget = snapshot.state.budgets.get(budgetId) as BudgetRecord | undefined;
      if (budget === undefined || !budgetConcernsActor(snapshot.state, budget, session.agentId, at)) return null;
      return headroomState(snapshot.state, budgetId, at) as Headroom | null;
    },
    inspectDutyPolicy(input) { return inspectDutyPolicyOf(snapshotOf(store, config).state, input); },
  });
}

type ParsedRelayInput = (RelayIntentInput & Readonly<{ kind: "intent" }>) | (RelayResultInput & Readonly<{ kind: "result" }>) | RelayCompensationInput;
/** Internal only: three relay writers, separate from the public session handle. */
export function relayWrites(store: HistoryStore, config: Config, sessionId: string, session: RuntimeSessionRecord, sign: SignHash,
  ownPending?: <T>(work: Promise<T>) => Promise<T>, storageBinding?: RelayStorageBinding, expectedAdmissionEventId?: string): RelayWrites {
  const binding = Object.freeze({ runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch });
  const runAdmission = expectedAdmissionEventId === undefined ? undefined : identifier(expectedAdmissionEventId);
  const supplied = storageBinding === undefined ? undefined : record(storageBinding, ["slot"], ["id"]);
  const storage = supplied === undefined ? undefined : Object.freeze({ slot: identifier(supplied.slot),
    id: supplied.id === undefined ? undefined : contentHash(supplied.id) });
  const refuse: (reason: string, invalid?: boolean, detail?: Rec) => never = (reason, invalid = false, detail = {}) => {
    throw new IronTrellisError(invalid ? "INVALID_INPUT" : "TRANSITION_REJECTED", false,
      `relay write refused: ${reason}`, { reason, ...detail });
  };
  const unavailableHost = (): never => {
    throw new IronTrellisError("TRANSITION_REJECTED", false, "relay host check refused",
      { reason: "HOST_PRECONDITION_REFUSED", hostCode: "STORAGE_UNAVAILABLE" });
  };
  const usable = (state: ReplayState, at: number): void => {
    const selected = state.runtimeSessions.get(sessionId), agent = selected === undefined ? undefined : state.agents.get(selected.agentId);
    requireCondition(at >= state.head.canonicalTime, "CLOCK_INVALID");
    requireCondition(selected !== undefined && selected.credentialKeyId === binding.credentialKeyId &&
      selected.controlEpoch === binding.controlEpoch && agent !== undefined && !agent.terminated &&
      agent.currentControlEpoch === selected.controlEpoch && !sessionExpiredAt(state, selected, at), "RUNTIME_NOT_CURRENT");
  };
  const receipt = (state: ReplayState, event: CanonicalEvent, position: U53): RelayRowReceipt => {
    const intentId = identifier(event.data.intentId);
    const queryBinding = storage === undefined ? undefined : { slot: storage.slot, ...(storage.id === undefined ? {} : { id: storage.id }) };
    const full = relayLogDataOf(state, { now: time(config.now()), intents: [intentId], eventIds: [event.id], pageSize: 1 }, queryBinding);
    const relay = full.relays[0];
    requireCondition(relay !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
    requireCondition(event.type === "RELAY_INTENT_RECORDED" || event.type === "RELAY_RESULT_RECORDED" || event.type === "RELAY_COMPENSATION_RECORDED", "INVALID_HISTORY", { reason: "INTERNAL_INVARIANT" });
    const seq = event.type === "RELAY_INTENT_RECORDED" ? 0 : time(event.data.seq);
    const summary = full.events.find((entry) => entry.eventId === event.id)?.row;
    requireCondition(summary !== undefined && summary !== null, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
    return Object.freeze({ position, seq, timestamp: event.timestamp,
      row: Object.freeze({ ...summary, eventId: event.id }),
      relay: Object.freeze({ ...relay }), rowsSince: relay.seq - seq,
      view: Object.freeze({ head: full.head, policy: full.policy, storage: full.storage,
        relays: full.relays, admissions: full.admissions, events: full.events }) });
  };
  const work = async (input: ParsedRelayInput, hostCheck?: RelayHostCheck, selector?: RecordReadSelector): Promise<RelayCompensationResult> => {
    const snapshot = snapshotOf(store, config); assertFresh(snapshot); assertWritable(store);
    const state = snapshot.state, head = snapshot.head, at = time(config.now());
    if (!versionSetAtLeast(state, "2.4")) refuse("VERSION_SET", true);
    const compensation = input.kind !== "intent" && input.kind !== "result";
    if (compensation && typeof hostCheck !== "function") refuse("PRECONDITION_REQUIRED", true);
    if (storage?.id === undefined) refuse("RELAY_STORAGE_REQUIRED", true);
    const selectedStorage = storageGenerationView(state, storage);
    const commandId = "commandId" in input ? input.commandId : undefined;
    const operator = compensation && input.kind !== "EXPIRED";
    if (compensation && (operator ? commandId === undefined : commandId !== undefined)) refuse("COMMAND_ID_REQUIRED", true);
    const eventId = operator ? relayCommandRowId(input.intentId, identifier(commandId)) : newEventId(config);
    if (operator) {
      let position = state.eventPositionsById.get(eventId);
      // A resumed prefix must not make a partial index an idempotency escape.
      if (position === undefined && state.eventPositionsById.size < state.events.length) {
        const found = state.events.findIndex((event) => event.id === eventId); if (found >= 0) position = found;
      }
      if (position !== undefined) {
        const event = state.events[position];
        if (event?.type !== "RELAY_COMPENSATION_RECORDED" || event.data.intentId !== input.intentId ||
          event.data.kind !== input.kind || event.data.reason !== ("reason" in input ? input.reason : undefined) ||
          event.data.expiresAt !== ("expiresAt" in input ? input.expiresAt : undefined)) {
          refuse("RELAY_COMMAND_ID_REUSED", false, { eventId, position });
        }
        const data = receipt(state, event, position);
        return Object.freeze({ eventId, head: Object.freeze({ ...head }), alreadyRecorded: true, position, seq: data.seq, receipt: data });
      }
    }
    const policy = state.relayPolicy;
    if (policy === undefined) refuse("RELAY_POLICY_REQUIRED");
    const expectedSession = operator ? policy.operatorSessionId : policy.connectorSessionId;
    if (expectedSession === null || expectedSession !== sessionId) refuse("RELAY_SIGNER");
    usable(state, at);
    const chain = state.relays.get(input.intentId), admission = state.intentAdmissions.get(input.intentId);
    // The run's durable admission is checked against THIS writer snapshot, not
    // a preparatory projection taken before the writer read the current head.
    if ((input.kind === "intent" || input.kind === "result") && runAdmission !== undefined && admission?.admissionEventId !== runAdmission)
      refuse("RELAY_ADMISSION");
    if (input.kind === "intent") {
      if (admission === undefined) refuse("RELAY_ADMISSION");
      if (chain !== undefined) refuse("RELAY_CHAIN_EXISTS");
      if (selectedStorage.record === null || selectedStorage.record.retired || selectedStorage.record.slot !== storage.slot) refuse("RELAY_STORAGE");
      if (admission.admissionHead.position <= selectedStorage.record.recoveryHeadPosition) refuse("RELAY_STORAGE_RECOVERED");
      if (input.expiresAt <= at) refuse("RELAY_DEADLINE");
    } else {
      if (relayDispatchEvidence(state, input.intentId)) refuse("RELAY_DISPATCHED");
      if (chain === undefined) refuse("RELAY_CHAIN");
      if (chain.status === "EXPIRED" || chain.status === "CANCELLED") refuse("RELAY_CLOSED");
      const chainGeneration = storageGenerationView(state, { slot: storage.slot, id: chain.storageId }).record;
      if (relayStorageRecovered(chain, chainGeneration)) refuse("RELAY_STORAGE_RECOVERED");
      if (chain.storageId !== storage.id) refuse("RELAY_STORAGE_MISMATCH");
      if ((input.kind === "result" || input.kind === "EXPIRED" || input.kind === "RESCHEDULED") && chain.status !== "PENDING") refuse("RELAY_NOT_PENDING");
      if ((input.kind === "HELD" && chain.held) || (input.kind === "RELEASED" && !chain.held)) refuse("RELAY_HOLD");
      if ((input.kind === "result" && at >= chain.expiresAt) || (input.kind === "EXPIRED" && at < chain.expiresAt) ||
        (input.kind === "RESCHEDULED" && (input.expiresAt <= at || input.expiresAt === chain.expiresAt))) refuse("RELAY_DEADLINE");
      if ((input.kind === "RESCHEDULED" || input.kind === "HELD" || input.kind === "RELEASED") && chain.seq + 1 > 250) refuse("RELAY_CHAIN_FULL");
      if (input.kind === "result") {
        if (state.eventHistoryHashes[chain.anchoredPosition] !== chain.anchoredHash) refuse("RELAY_ADMISSION");
        if (input.statementHead.position < chain.anchoredPosition || input.statementHead.position > head.position ||
          state.eventHistoryHashes[input.statementHead.position] !== input.statementHead.hash) refuse("RELAY_REPORT");
      }
    }
    const eventType = input.kind === "intent" ? "RELAY_INTENT_RECORDED" : input.kind === "result" ? "RELAY_RESULT_RECORDED" : "RELAY_COMPENSATION_RECORDED";
    const data: Record<string, unknown> = { intentId: input.intentId, expectedHistoryHead: head, ...binding };
    if (input.kind === "intent") {
      requireCondition(admission !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
      Object.assign(data, { admissionEventId: admission.admissionEventId,
        durableAdmissionHead: { hash: admission.admissionHead.hash, position: admission.admissionHead.position },
        target: input.target, expiresAt: input.expiresAt, storageId: storage.id });
    } else {
      requireCondition(chain !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
      data.seq = chain.seq + 1;
      if (input.kind === "result") Object.assign(data, { kind: "ANCHORED", reportDigest: input.reportDigest, statementHead: input.statementHead });
      else Object.assign(data, { kind: input.kind, reason: input.reason,
        ...(input.kind === "RESCHEDULED" ? { expiresAt: input.expiresAt } : {}), ...(commandId === undefined ? {} : { commandId }) });
    }
    schemaChecked(eventType, { ...data, relayAuthorization: { hash: PLACEHOLDER_HASH, signature: PLACEHOLDER_SIGNATURE } }, "relay write");
    const unsigned: CanonicalEvent = { id: eventId, type: eventType, timestamp: at, data };
    assertSessionWriteTime(state, unsigned, head.position + 1);
    const hash = relayAuthorizationHash(config.domain, unsigned, head);
    const signature = await sign(hash);
    const latest = snapshotOf(store, config);
    // Judge the captured prefix before classifying an ordinary forward head
    // conflict, so a command cannot retry itself onto an accepted rollback.
    assertSessionWriteUnchanged(latest.state, head, true);
    usable(latest.state, time(config.now()));
    const event = Object.freeze({ ...unsigned, data: Object.freeze({ ...data, relayAuthorization: Object.freeze({ hash, signature }) }) });
    const projection = withProspectiveEvent(latest.state, event);
    if (!projection.ok) throw new IronTrellisError("TRANSITION_REJECTED", false, projection.reason, { reason: projection.code });
    const dataReceipt = receipt(projection.state, event, head.position + 1);
    // Set when the host's check threw: its error is the host's, never the store's refusal (it is not marked as one).
    let hostThrew = false;
    const deadline = rerunDeadline();
    const locked = compensation ? () => {
      deadline?.check();
      const current = store.state(), currentChain = current.relays.get(input.intentId);
      requireCondition(currentChain !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
      const currentStorage = (() => {
        try { return storageGenerationView(current, storage); }
        catch { return unavailableHost(); }
      })();
      if (relayStorageRecovered(currentChain, currentStorage.record)) refuse("RELAY_STORAGE_RECOVERED");
      if (currentChain.storageId !== storage.id) refuse("RELAY_STORAGE_MISMATCH");
      const facts: RelayHostFacts = (() => {
        try {
          requireCondition(selector !== undefined, "INVALID_INPUT");
          return projectRelayHostFacts(current, config.historyId, storage, selector);
        } catch {
          // The current prefix and storage-recovery guards above retain priority.
          // A compact projection or its complete-envelope capture cannot turn an
          // unavailable host observation into an absent request or a raw error.
          return unavailableHost();
        }
      })();
      let returned: unknown;
      try { returned = hostCheck!(input.intentId, facts); }
      catch (error) { hostThrew = true; throw error; }
      if (returned !== undefined) {
        if (types.isPromise(returned)) void Promise.prototype.then.call(returned, undefined, () => {});
        refuse("HOST_PRECONDITION_RETURN", true);
      }
    } : deadline?.check;
    try {
      const written = await appendEvent(store, config, latest.state, event, head, false, locked);
      return Object.freeze({ ...written, receipt: dataReceipt });
    } catch (error) {
      if (deadline !== undefined && deadline.answer(error) !== error) throw deadline.answer(error);
      // The append's entry and its locked checks are the store's and this module's own; an error the host's check threw (as it
      // is, or as the append's wrapping of it) is not marked, whatever its shape.
      raisedByStore(error, !hostThrew);
      if (error instanceof IronTrellisError && error.mayHaveCommitted) {
        const wrapped = new IronTrellisError(error.code, true, error.message,
          { ...(error.detail !== null && typeof error.detail === "object" ? error.detail : {}), eventId,
            ...(error.code === "COMMITTED_WITH_FINDING" ? { receipt: dataReceipt } : {}) });
        Object.defineProperty(wrapped, "cause", { value: error });
        if (error.code === "COMMITTED_WITH_FINDING") committedRelayReceipts.set(wrapped, dataReceipt);
        throw wrapped;
      }
      if (error instanceof IronTrellisError && error.code === "HISTORY_CONFLICT" && !error.mayHaveCommitted) {
        // A host clock, witness step or another process may change the history
        // after the post-SIGN check. Only a freshly validated retained prefix
        // lets this definite append conflict remain a retryable MOVED outcome.
        let current: Snapshot;
        try { current = snapshotOf(store, config); }
        catch (validationError) {
          if (validationError instanceof IronTrellisError && validationError.code === "HISTORY_CONFLICT" && !validationError.mayHaveCommitted)
            throw new IronTrellisError("READ_UNAVAILABLE", false, "the signed relay prefix could not be checked after an append conflict", {
              reason: "SIGNED_PREFIX_UNAVAILABLE", cause: validationError.code,
            });
          throw validationError;
        }
        assertSessionWritePrefix(current.state, head);
      }
      throw error;
    }
  };
  const start = (input: ParsedRelayInput, hostCheck?: RelayHostCheck, suppliedSelector?: RecordReadSelector): Promise<RelayCompensationResult> => {
    // Capture before work can reach its first asynchronous signature. Neither a
    // queued caller nor a signer can change this prospective row's selector.
    const selector = input.kind === "intent" || input.kind === "result" ? undefined : recordReadSelectorFor(input.intentId, suppliedSelector);
    const pending = work(input, hostCheck, selector); return ownPending === undefined ? pending : ownPending(pending);
  };
  return Object.freeze({
    async intent(input) {
      const r = record(input, ["intentId", "target", "expiresAt"]);
      return start({ kind: "intent", intentId: identifier(r.intentId), target: identifier(r.target), expiresAt: time(r.expiresAt) });
    },
    async result(input) {
      const r = record(input, ["intentId", "reportDigest", "statementHead"]), statement = record(r.statementHead, ["hash", "position"]);
      return start({ kind: "result", intentId: identifier(r.intentId), reportDigest: contentHash(r.reportDigest),
        statementHead: Object.freeze({ hash: contentHash(statement.hash), position: time(statement.position) }) });
    },
    async compensation(input, hostCheck, selector) {
      const r = record(input, ["intentId", "kind", "reason"], ["expiresAt", "commandId"]);
      // Invalid calls still honor the ordered writer prerequisites before the
      // command-id presence check; valid calls take only the work snapshot.
      if (typeof hostCheck !== "function" || storage?.id === undefined ||
        (r.kind === "EXPIRED" ? Object.hasOwn(r, "commandId") : !Object.hasOwn(r, "commandId"))) {
        const before = snapshotOf(store, config); assertFresh(before); assertWritable(store);
        if (!versionSetAtLeast(before.state, "2.4")) refuse("VERSION_SET", true);
        if (typeof hostCheck !== "function") refuse("PRECONDITION_REQUIRED", true);
        if (storage?.id === undefined) refuse("RELAY_STORAGE_REQUIRED", true);
        refuse("COMMAND_ID_REQUIRED", true);
      }
      const common = { intentId: identifier(r.intentId), reason: identifier(r.reason) };
      if (r.kind === "EXPIRED") {
        if (Object.hasOwn(r, "commandId")) refuse("COMMAND_ID_REQUIRED", true);
        requireCondition(!Object.hasOwn(r, "expiresAt"), "INVALID_INPUT");
        return start({ ...common, kind: "EXPIRED" }, hostCheck, selector);
      }
      if (r.commandId === undefined) refuse("COMMAND_ID_REQUIRED", true);
      const commandId = identifier(r.commandId);
      if (r.kind === "RESCHEDULED") return start({ ...common, kind: "RESCHEDULED", commandId, expiresAt: time(r.expiresAt) }, hostCheck, selector);
      requireCondition(!Object.hasOwn(r, "expiresAt"), "INVALID_INPUT");
      requireCondition(r.kind === "CANCELLED" || r.kind === "HELD" || r.kind === "RELEASED", "INVALID_INPUT");
      return start({ ...common, kind: r.kind, commandId }, hostCheck, selector);
    },
  });
}

// TEST-SEAMS-01 commit 2: test-only setters are module-private; they are handed to the live `#test-seams` (tests run with
// --conditions=irontrellis-test). Published, the seams are inert: nothing is registered and nothing outside can call them.
ownSeam(TEST_HOOKS, "register")?.("resetRefusalRateLimitsForTests", resetRefusalRateLimitsForTests);
