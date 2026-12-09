import {withOwnedStateRead} from "./owned-state-read.ts";
import { isWitnessRenewalFailure } from "./witness-renewal.ts";
/**
 * Durable coordinators (spec 03 §J): the only components that turn a proposal
 * into an appended event. Every step re-reads the store under its writer lock
 * and re-derives its facts from replay: the store's cached `state()` when it
 * has one (a `HistoryStore`), otherwise one replay of `readAll()` per step;
 * prospective events are checked on a private fork (`withProspectiveEvent`),
 * never by replaying the history again. The only process-local state is the
 * WeakMap-held preparation and invocation capability objects, which cannot be
 * re-minted after a restart (crash recovery goes through `reconcile`).
 */
import { captureValue } from "./canonical.ts";
import { AsyncLocalStorage } from "node:async_hooks";
import { types } from "node:util";
import { withValidationBoundary } from "./h2-boundaries.ts";
import { h2Await, h2BeforeAwait, h2Mark } from "./h2-trace.ts";
import { enterWriter, inWriterBudget, isStoreWitnessNotChecked, isWrapperDeadlinePassed, isWrapperLockRefused, isWrapperProjectionWitnessExpired, raisedByStore, renewOnceAfterEntryExpiry, waitForWriterTurn, withWriterBudget, writerBudget, writerBudgetSpent, writerDeadlinePassed } from "./writer-wait.ts";
import type { WriterEntry } from "./writer-wait.ts";
import type { WriterBudget } from "./writer-wait.ts";
import { admissionControlIsCurrent, currentAdmittedDenial, hasAdmissionDispatchEvidence, visibleAdmissionLapses, type VisibleAdmissionLapse } from "./state.ts";
import { hashCanonical } from "./hash.ts";
import { replay as replayEvents, withPrivateProspectiveEvent } from "./replay.ts";
import { EngineError } from "./errors.ts";
import {
  ADAPTER_NO_EFFECT_VERSION, ADAPTER_SUBMISSION_VERSION, SIMULATED_ADAPTER_ID, adapterAcknowledgmentEvidence, adapterAcknowledgmentTransactionReference, adapterNoEffectEvidence,
  hashAlgorithmForDomain, knownAdapterAcknowledgmentVersion, knownAdapterProfile, knownAdapterProfileTuple, validateAdapterAcknowledgment, validateAdapterNoEffect,
  type AdapterAcknowledgment, type AdapterExternalEvidence, type AdapterNoEffect,
} from "./adapter-editions.ts";
import {
  deriveAdapterIdentity, deriveAdapterIdentityState, inspectAdmittedIntentState, portableSubmission, proposeIntentAdmission, proposeIntentAdmissionState, sameHead, INTENT_ADMISSION_VERSION,
  type AdapterIdentityInput, type AdapterIdentityResult, type AdmittedIntentInspection, type IntentAdmissionEvent, type IntentAdmissionResult, type ReplayFn,
} from "./admission.ts";
import { proposeReceiptRecord, proposeReceiptRecordState, RECEIPT_RECORD_ADMISSION_VERSION, type ReceiptRecordAdmissionResult, type ReceiptRecordProposal } from "./receipts.ts";
import type { AdapterProfile, AuthorizationDomain, AuthorizationProof, CanonicalEvent, ContentHash, DenialCode, HexSignature, HistoryHead, ReplayState } from "./types.ts";
import { TRELLIS2_FORMAT } from "./events.ts";
import { lifecycleAuthorizationHash, type SessionBinding } from "./session-auth.ts";
import { assertSessionWriteTime, isSessionWriteTimeRefusal } from "./session-write-checks.ts";

/** SESSION-WITNESS-GATE: the store's refusal of a new initiation under a failing witness head refusal; passed through as it is. */
const isWitnessHeadRefusal = (error: unknown): boolean =>
  error instanceof EngineError && error.code === "WITNESS_REJECTED" && (error.detail as { reason?: unknown } | undefined)?.reason === "HEAD_REFUSED";

// ---------------------------------------------------------------- store contract (spec 03 §J.1)
export interface EventStoreWriter {
  readAll(): readonly CanonicalEvent[];
  /** Appends iff the store's head equals `expectedHead`; otherwise throws a `StoreConflictError`. Returns the new head. */
  appendAtExpectedHead(event: CanonicalEvent, expectedHead: HistoryHead): HistoryHead;
  /**
   * Optional (the file store has it): several events in ONE append, iff the head equals `expectedHead`. Writers that
   * need an override and its OVERRIDE_DISPOSITION_RECORDED in one append (version set 2.3) refuse a store without it.
   */
  appendAllAtExpectedHead?(events: readonly CanonicalEvent[], expectedHead: HistoryHead): HistoryHead;
  /**
   * Optional (the file store has it): refuses, under the writer lock, a step that can begin a new external effect without
   * appending (a dispatch start), while the store's remote witnesses hold a failing head refusal (SESSION-WITNESS-GATE).
   * A store without remote witnesses has nothing to check.
   */
  guardInitiation?(): void;
}
export interface EventStore extends EventStoreWriter {
  /** Runs `callback` under the store's cooperative writer lock; writer methods expire with the callback. */
  withExclusiveWriter<T>(callback: (writer: EventStoreWriter) => T): T;
  /**
   * Optional: the store's current replayed state (a `HistoryStore` keeps it
   * cached and extends it on append). When present — and no custom `replay`
   * is configured — the coordinators read it instead of `readAll()` + replay.
   */
  state?(): ReplayState;
}
/** Thrown by a store when the expected head is not the observed one (`observedHead` absent for an empty store). */
export class StoreConflictError extends EngineError {
  readonly observedHead: HistoryHead | undefined;
  constructor(observedHead?: HistoryHead) {
    super("STORE_CONFLICT", "The durable history head differs from the expected head.");
    this.name = "StoreConflictError";
    this.observedHead = observedHead;
  }
}
const isStoreConflict = (error: unknown): error is Readonly<{ observedHead?: unknown }> =>
  error instanceof Error && (error as { code?: unknown }).code === "STORE_CONFLICT";

// ---------------------------------------------------------------- adapter contract (spec 03 §J.2)
/**
 * What an adapter's `submit` / `reconcile` receives: the portable submission
 * (spec 03 §J.2). `admittedSubmissionIdentity` resolves a live coordinator
 * envelope using privately captured identity, without exposing replay state.
 * Portable adapters may instead derive from `admittedHistory`.
 */
export type AdmittedTransactionSubmission = AdapterIdentityInput;
/** The portable fields an adapter needs besides the identity (`admittedHistory` is left out). */
export type AdmittedSubmissionFields = Omit<AdapterIdentityInput, "admittedHistory">;
export type AdapterSubmissionResult =
  | Readonly<{ status: "SUBMITTED"; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; evidence: AdapterExternalEvidence; acknowledgment: AdapterAcknowledgment }>
  | Readonly<{ status: "RETRY"; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; retainedEvidence: AdapterExternalEvidence; acknowledgment: AdapterAcknowledgment }>
  | Readonly<{ status: "RETRY"; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; retainedEvidence: AdapterExternalEvidence; noEffect: AdapterNoEffect }>
  | Readonly<{ status: "FAILED"; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; evidence: AdapterExternalEvidence; noEffect: AdapterNoEffect }>
  | Readonly<{ status: "OUTCOME_UNKNOWN"; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; latestEvidence?: AdapterExternalEvidence }>
  | Readonly<{ status: "IDEMPOTENCY_FINGERPRINT_CONFLICT"; idempotencyKey: ContentHash; retainedFingerprint: ContentHash; suppliedFingerprint: ContentHash }>;
export interface TransactionAdapter {
  /** MUST be an own data property (no getter). */
  readonly adapterProfile: AdapterProfile;
  submit(input: AdmittedTransactionSubmission): Promise<AdapterSubmissionResult>;
  reconcile(input: AdmittedTransactionSubmission): AdapterSubmissionResult | Promise<AdapterSubmissionResult>;
}

// ---------------------------------------------------------------- results (spec 03 §J.3)
export type PreparedDurableAdmission = Readonly<{ proposal: IntentAdmissionResult }>;
export type AdmittedInvocationCapability = Readonly<{ intentId: string; admissionEventId: string; admissionHead: HistoryHead }>;
/** Builder G66-B1: recover only the process-local right to try an existing admission. */
export type ResumeInvocationRequest = Readonly<{
  intentId: string; admissionEventId: string; admissionHead: HistoryHead;
  submissionIdentity: Readonly<{ idempotencyKey: ContentHash; submissionFingerprint: ContentHash }>;
  /** Synchronous, read-only attempt-absence check; evaluated under the writer lock. */
  noDispatchStart: () => boolean;
}>;
export type ResumeInvocationResult =
  | Readonly<{ status: "RESUMABLE"; capability: AdmittedInvocationCapability }>
  | Readonly<{ status: "NOT_RESUMABLE"; reason: "ADMISSION_MISMATCH" | "HISTORY_DIVERGED" | "INTENT_NOT_OPEN" | "ADAPTER_PROFILE_CHANGED" | "DISPATCH_STARTED" | "UNAVAILABLE" | "WRITER_BUSY" }>;
export type AdmittedResult = Readonly<{ operationVersion: typeof INTENT_ADMISSION_VERSION; status: "ADMITTED"; authorization: AuthorizationProof; admissionEvent: IntentAdmissionEvent; newHead: HistoryHead }>;
export type DurableAdmissionCommitResult =
  | Readonly<{ status: "INVALID_PREPARATION"; reason: string }>
  /** `code`: the replay code when the admission event itself was refused before the append (e.g. a format-2 capacity verdict, SPEC §5.2). */
  | Readonly<{ status: "UNAVAILABLE"; reason: string; admissionMayHavePersisted: boolean; code?: string }>
  | Readonly<{ status: "NOT_ADMITTED"; result: Exclude<IntentAdmissionResult, { status: "PROPOSED" }> }>
  | Readonly<{ status: "ADMITTED"; result: AdmittedResult; capability: AdmittedInvocationCapability }>;
export type InvocationResult =
  | Readonly<{ status: "NOT_INVOKED"; reason: string }>
  | Readonly<{ status: "OUTCOME_UNKNOWN"; reason: string; idempotencyKey?: string; submissionFingerprint?: string;
      /** Set when the disposition record was refused before signing (r5.2 §10.1.1 item 7's not-recorded form, as run()'s refusal report). */
      recorded?: false; notRecorded?: Readonly<{ reason: string; message?: string }>;
      /** MR-303: what stopped the record step, as identifiers only (no message text, no path): the step, the error's class name,
       * its code and errno when present. Set on the record step's OUTCOME_UNKNOWN returns. */
      cause?: OutcomeCause }>
  | Readonly<{ status: "TERMINAL"; head: HistoryHead; evidence: Readonly<Record<string, unknown>> }>
  | Readonly<{ status: "IDEMPOTENCY_FINGERPRINT_CONFLICT"; disposition: Extract<AdapterSubmissionResult, { status: "IDEMPOTENCY_FINGERPRINT_CONFLICT" }> }>
  | Readonly<{ status: "SUBMITTED" | "FAILED" | "RETRY"; disposition: Extract<AdapterSubmissionResult, { status: "SUBMITTED" | "FAILED" | "RETRY" }>; recorded: true; head: HistoryHead }>;
export type DurableAdmissionResult = Readonly<{ admission: DurableAdmissionCommitResult; invocation?: InvocationResult }>;
type StagedAdmissionResult = Readonly<{ admission: Exclude<DurableAdmissionCommitResult, { status: "ADMITTED" }> |
  Readonly<{ status: "ADMITTED"; result: AdmittedResult }>; invocation?: InvocationResult }>;

type Admitted = Extract<AdmittedIntentInspection, { status: "ADMITTED" }>;
type InvocationRecord = Readonly<{ submission: AdmittedTransactionSubmission; identity: AdapterIdentityResult; admissionHead: HistoryHead }>;
type StopRecord = Readonly<{ intentId: string; admissionEventId: string; admissionHead: HistoryHead }>;
const stopRecord = (record: InvocationRecord): StopRecord => ({ intentId: record.submission.intentId, admissionEventId: record.submission.admissionEvent.id, admissionHead: record.admissionHead });
type Rec = Record<string, unknown>;
/** Observed effects or receipts require reconciliation, never another dispatch. */
const PREPARATION_REQUIRED = "An unused preparation from this coordinator is required.";
const CAPABILITY_REQUIRED = "An unused invocation capability is required.";
const isRecord = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const exactKeys = (v: Rec, required: readonly string[], optional: readonly string[] = []): boolean =>
  required.every((k) => Object.hasOwn(v, k)) && Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
const hashOf = (value: unknown): ContentHash => hashCanonical(value, "sha256");
/** Phase-local provenance contains only detached data; it never retains a replay state. */
const minted = new WeakMap<object, Readonly<{ value: Readonly<{ submission: AdmittedSubmissionFields; identity: AdapterIdentityResult }>; phase: object }>>();
const expired = new WeakSet<object>();
const adapterPhase = new AsyncLocalStorage<object>();
const immutableEvents = new WeakSet<object>();
/** Reuse deeply frozen replay events; custom stores/replayers may return mutable ones. */
const deeplyImmutable = (value: unknown, seen = new WeakSet<object>()): boolean => {
  if (value === null || typeof value !== "object") return typeof value !== "function";
  if (types.isProxy(value) || seen.has(value)) return false;
  if (immutableEvents.has(value)) return true;
  if (!Object.isFrozen(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (Array.isArray(value) ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) return false;
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== "string" || descriptor === undefined || !Object.hasOwn(descriptor, "value") || !deeplyImmutable(descriptor.value, seen)) return false;
  }
  seen.delete(value);
  immutableEvents.add(value);
  return true;
};
const retire = (submission: object): void => { if (minted.delete(submission)) expired.add(submission); };
const withinPhase = <T>(submission: object, work: () => T): T => {
  const entry = minted.get(submission);
  if (entry === undefined) throw new TypeError("Coordinator submission phase is unavailable.");
  return adapterPhase.run(entry.phase, work);
};
/** The portable submission of an observed admission; with `state`, the attested form handed to the adapter. */
const submissionFor = (events: readonly CanonicalEvent[], observed: Admitted, state?: ReplayState): AdmittedTransactionSubmission => {
  const submission = {
    operationVersion: ADAPTER_SUBMISSION_VERSION, domain: observed.admissionEvent.data.authorizationProof.domain, intentId: observed.admissionEvent.data.intentId,
    admissionEvent: observed.admissionEvent, admittedHistory: events.slice(0, observed.admissionHead.position + 1),
  } as const;
  return state === undefined ? Object.freeze(submission) : attested(submission, state);
};
/** Create a fresh phase envelope and detach its identity while the caller holds the writer lock. */
const attested = (submission: AdapterIdentityInput, state: ReplayState): AdmittedTransactionSubmission => {
  const fields = captureValue({ operationVersion: submission.operationVersion, domain: submission.domain, intentId: submission.intentId, admissionEvent: submission.admissionEvent }) as AdmittedSubmissionFields;
  const identity = captureValue(deriveAdapterIdentityState(state, fields)) as AdapterIdentityResult;
  // Canonical replay events are deeply immutable and can be reused. A custom
  // store/replayer may supply mutable events, so capture those separately.
  const history = submission.admittedHistory.map((event) => deeplyImmutable(event) ? event : captureValue(event) as CanonicalEvent);
  const copy = Object.freeze({ ...fields, admittedHistory: Object.freeze(history) });
  minted.set(copy, Object.freeze({ value: Object.freeze({ submission: fields, identity }), phase: Object.freeze({}) }));
  return copy;
};
/**
 * The admitted identity of `input` and its captured portable fields. A live
 * coordinator envelope resolves from private detached provenance (no replay);
 * any other input (including a caller-made `state`, which is never trusted)
 * takes the portable path, one replay of `admittedHistory`
 * (`deriveAdapterIdentity`). Throws TypeError like `deriveAdapterIdentity`.
 */
export const admittedSubmissionIdentity = (input: unknown): Readonly<{ submission: AdmittedSubmissionFields; identity: AdapterIdentityResult }> => {
  if (input !== null && typeof input === "object") {
    const known = minted.get(input);
    if (known !== undefined) {
      if (adapterPhase.getStore() !== known.phase) throw new TypeError("Coordinator submission is outside its adapter phase.");
      return known.value;
    }
    if (expired.has(input)) throw new TypeError("Coordinator submission phase has ended.");
  }
  let stable: AdapterIdentityInput;
  try { stable = captureValue(portableSubmission(input)) as AdapterIdentityInput; } catch { throw new TypeError("Adapter identity input must be a closed record."); }
  return Object.freeze({ submission: stable, identity: deriveAdapterIdentity(stable) });
};
/** The adapter identity of an observed admission, read from the state that contains it (never a replay of its prefix). */
const identityFor = (state: ReplayState, observed: Admitted): AdapterIdentityResult => deriveAdapterIdentityState(state, {
  operationVersion: ADAPTER_SUBMISSION_VERSION, domain: observed.admissionEvent.data.authorizationProof.domain, intentId: observed.admissionEvent.data.intentId, admissionEvent: observed.admissionEvent,
});
/**
 * The durable history as a replayed state: the store's own cached `state()`
 * when it has one and no custom replay is configured, otherwise one replay of
 * `readAll()`. Throws when the history is empty or not replay-authoritative.
 */
const currentState = (store: EventStore, writer: EventStoreWriter, replayFn: ReplayFn | undefined): ReplayState => {
  if (replayFn === undefined && typeof store.state === "function") return store.state();
  const events = writer.readAll();
  const replayed = events.length === 0 ? undefined : (replayFn ?? replayEvents)(events);
  if (replayed?.status !== "ACCEPTED") throw new Error("Durable history is unavailable.");
  return replayed.state;
};
// MR-464 (race297 (c)): reconcile's OUTCOME_UNKNOWN names its real cause, with the next step. "Retained adapter evidence is
// unavailable or invalid." stays only for the adapter's own error or an invalid answer from it.
const RECONCILE_SECOND_EXPIRY = "The witness read expired again after this operation's one renewal was spent; the adapter was not asked and the recovery was not decided. Run the command again: a later reconcile answers.";
const RECONCILE_DEADLINE = "The operation's deadline passed before the adapter was asked; the recovery was not decided. Run the command again: a later reconcile answers.";
const RECONCILE_PROJECTION_LOCK = "The history's writer lock stayed busy past the wait bound before the adapter was asked; the recovery was not decided. Run the command again: a later reconcile answers.";
const unknownOutcome = (reason: string, identity?: AdapterIdentityResult, cause?: OutcomeCause): InvocationResult =>
  Object.freeze({ status: "OUTCOME_UNKNOWN", reason, ...(identity === undefined ? {} : { idempotencyKey: identity.idempotencyKey, submissionFingerprint: identity.submissionFingerprint }), ...(cause === undefined ? {} : { cause }) });
/** MR-303: the record step's stopping cause, identifiers only. */
export type OutcomeCause = Readonly<{ stage: "record-prepare" | "record-validate" | "record-sign" | "record-append"; name: string; code?: string; errno?: number }>;
// MR-308 (audit M8): the cause carries only identifiers the PRODUCT chose: an EngineError's class and code, or a Node system
// error's code and errno (all three own data properties, with a syscall). Any other error, from a custom store or an adapter, is
// named by its kind only ("Error", or the typeof), since its own name and code can carry operator data. Properties are read as own
// data descriptors (a getter is never called) and the extractor never throws, so a post-effect failure still returns its
// reconciliation result.
const ENGINE_CODE = /^[A-Z][A-Z0-9_]{1,63}$/, SYSTEM_CODE = /^E[A-Z0-9]{1,23}$/;
const ownData = (target: object, key: string): unknown => {
  try { const d = Object.getOwnPropertyDescriptor(target, key); return d !== undefined && "value" in d ? d.value : undefined; } catch { return undefined; }
};
export const causeOf = (stage: OutcomeCause["stage"], error: unknown): OutcomeCause => {
  try {
    if (error === null || typeof error !== "object") return Object.freeze({ stage, name: typeof error });
    let isError = false, isEngine = false;
    try { isError = error instanceof Error; isEngine = error instanceof EngineError; } catch { /* a hostile prototype chain: neither */ }
    const code = ownData(error, "code"), errno = ownData(error, "errno"), syscall = ownData(error, "syscall");
    if (isEngine) return Object.freeze({ stage, name: "EngineError", ...(typeof code === "string" && ENGINE_CODE.test(code) ? { code } : {}) });
    if (isError && typeof code === "string" && SYSTEM_CODE.test(code) && typeof errno === "number" && Number.isSafeInteger(errno) && typeof syscall === "string")
      return Object.freeze({ stage, name: "Error", code, errno });
    return Object.freeze({ stage, name: isError ? "Error" : "object" });
  } catch { return Object.freeze({ stage, name: "unknown" }); }
};
const budgetSpent = (stage: OutcomeCause["stage"]): OutcomeCause => Object.freeze({ stage, name: "WriterBudget", code: "WRITER_BUDGET_SPENT" });

/**
 * The coordinator's writer entries on the gateway's shared-core path (Coordinator rulings 20261127T004846Z, 20261127T012942Z
 * and r14's findings; inventory in the commits). Each entry is made with enterWriter(): a lock refused at entry (the
 * callback never started, so nothing it does can run twice) is waited for with waitForWriterTurn() within the run's one
 * budget, at the entry's own named await, and the entry then restarts from its prepare step after the required witness
 * read is renewed: after a wait nothing prepared or signed before it is reused. A free lock runs synchronously.
 */
/** admit()'s answer when its writer lock was refused at entry (another writer held it): nothing was read or written, so the
 * same call can be made again; the run waits for the lock ("admit-lock-wait") and prepares its admission again.
 * resumeInvocation() answers NOT_RESUMABLE WRITER_BUSY in the same case. */
export const ADMISSION_WRITER_BUSY = "Another writer held the history's writer lock, so nothing was admitted; the run can be retried.";
const isBusyLock = (error: unknown): boolean => error instanceof EngineError && error.code === "STORE_BUSY";

/** Adapter data is captured once, from own data descriptors, bounded to 16 KiB; arrays and accessors are refused (spec 03 §J.4). */
const captureAdapterData = (input: unknown, maxTotalBytes = 16_384): unknown => {
  let nodes = 0;
  const active = new WeakSet<object>();
  const copy = (value: unknown, depth: number): unknown => {
    if (++nodes > 256 || depth > 12) throw new TypeError("Adapter data exceeds structural limits.");
    if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") return value;
    if (typeof value === "string") { if (value.length > 4096) throw new TypeError("Adapter string exceeds finite limits."); return value; }
    if (typeof value !== "object" || Array.isArray(value) || active.has(value)) throw new TypeError("Adapter data must be acyclic non-proxy records.");
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== null && prototype !== Object.prototype) throw new TypeError("Adapter record prototype is unsupported.");
    const keys = Reflect.ownKeys(value);
    if (keys.length > 32 || keys.some((k) => typeof k !== "string")) throw new TypeError("Adapter record keys are unsupported.");
    active.add(value);
    const result: Rec = {};
    for (const key of keys as string[]) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) throw new TypeError("Adapter accessors are not data.");
      const captured = copy(descriptor.value, depth + 1);
      // An own "__proto__" key is an ordinary field: defined, not assigned (assignment runs the legacy setter and drops it).
      if (key === "__proto__") Object.defineProperty(result, key, { value: captured, enumerable: true, writable: true, configurable: true });
      else result[key] = captured;
    }
    active.delete(value);
    return Object.freeze(result);
  };
  const captured = copy(input, 0);
  captureValue(captured, { maxTotalBytes });
  return captured;
};
const configuredProfile = (adapter: TransactionAdapter): AdapterProfile => {
  const descriptor = Object.getOwnPropertyDescriptor(adapter, "adapterProfile");
  if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) throw new TypeError("Adapter requires an own data profile.");
  const profile = captureAdapterData(descriptor.value, 1024);
  if (!isRecord(profile) || !exactKeys(profile, ["profileId", "profileVersion", "descriptorHash"]) || typeof profile.profileId !== "string") throw new TypeError("Adapter profile is malformed.");
  // Either remote-report descriptor is approved configuration; the genesis edition decides which one a history admits.
  let approved: AdapterProfile;
  try { approved = knownAdapterProfileTuple(profile); } catch { approved = knownAdapterProfile(profile.profileId); }
  if (hashOf(profile) !== hashOf(approved)) throw new TypeError("Adapter profile is not approved.");
  return approved;
};
const evidenceEquals = (value: unknown, expected: AdapterExternalEvidence): boolean =>
  isRecord(value) && exactKeys(value, ["kind", "evidenceType", "reference", "attesterId"]) && hashOf(value) === hashOf(expected);
const acknowledgmentMatches = (v: Rec, evidence: unknown, identity: AdapterIdentityResult): boolean =>
  validateAdapterAcknowledgment(v.acknowledgment, identity) && evidenceEquals(evidence, adapterAcknowledgmentEvidence(identity, v.acknowledgment));
const noEffectMatches = (v: Rec, evidence: unknown, identity: AdapterIdentityResult): boolean =>
  validateAdapterNoEffect(v.noEffect, identity) && evidenceEquals(evidence, adapterNoEffectEvidence(identity, v.noEffect));
const validLatestEvidence = (value: unknown, identity: AdapterIdentityResult): boolean =>
  isRecord(value) && exactKeys(value, ["kind", "evidenceType", "reference", "attesterId"]) && value.kind === "EXTERNAL" && value.attesterId === identity.adapterProfile.profileId &&
  typeof value.reference === "string" && /^0x[0-9a-f]{64}$/.test(value.reference) &&
  (value.evidenceType === knownAdapterAcknowledgmentVersion(identity.adapterProfile) || (identity.adapterProfile.profileId === SIMULATED_ADAPTER_ID && value.evidenceType === ADAPTER_NO_EFFECT_VERSION));
/** Validates an adapter response against the admitted identity; throws on any deviation. */
export const captureDisposition = (input: unknown, identity: AdapterIdentityResult): AdapterSubmissionResult => {
  const v = captureAdapterData(input);
  if (!isRecord(v)) throw new TypeError("Malformed adapter response.");
  if (v.idempotencyKey !== identity.idempotencyKey) throw new TypeError("Adapter key mismatch.");
  if (v.status === "IDEMPOTENCY_FINGERPRINT_CONFLICT") {
    if (!exactKeys(v, ["status", "idempotencyKey", "retainedFingerprint", "suppliedFingerprint"]) || v.suppliedFingerprint !== identity.submissionFingerprint ||
        typeof v.retainedFingerprint !== "string" || !/^0x[0-9a-f]{64}$/.test(v.retainedFingerprint) || v.retainedFingerprint === v.suppliedFingerprint) throw new TypeError("Malformed fingerprint conflict.");
    return v as unknown as AdapterSubmissionResult;
  }
  if (v.submissionFingerprint !== identity.submissionFingerprint) throw new TypeError("Adapter fingerprint mismatch.");
  const common = ["status", "idempotencyKey", "submissionFingerprint"];
  switch (v.status) {
    case "SUBMITTED": if (!exactKeys(v, [...common, "evidence", "acknowledgment"]) || !acknowledgmentMatches(v, v.evidence, identity)) throw new TypeError("Malformed adapter acknowledgment."); break;
    case "FAILED": if (!exactKeys(v, [...common, "evidence", "noEffect"]) || !noEffectMatches(v, v.evidence, identity)) throw new TypeError("Malformed simulator no-effect evidence."); break;
    case "RETRY": {
      const ack = exactKeys(v, [...common, "retainedEvidence", "acknowledgment"]) && acknowledgmentMatches(v, v.retainedEvidence, identity);
      const noEffect = exactKeys(v, [...common, "retainedEvidence", "noEffect"]) && noEffectMatches(v, v.retainedEvidence, identity);
      if (!ack && !noEffect) throw new TypeError("Malformed retained typed evidence.");
      break;
    }
    case "OUTCOME_UNKNOWN":
      if (!exactKeys(v, common, ["latestEvidence"]) || (Object.hasOwn(v, "latestEvidence") && !validLatestEvidence(v.latestEvidence, identity))) throw new TypeError("Malformed uncertain outcome.");
      break;
    default: throw new TypeError("Unknown adapter disposition.");
  }
  return v as unknown as AdapterSubmissionResult;
};

/**
 * The reference integration: store, adapter and clock are approved
 * configuration; only data and identity tokens enter the public methods, and
 * replay facts alone never issue a first-invocation capability.
 */
/** A-51: a session that signs format-2 lifecycle records (consumption, outcome) over `irontrellis-lifecycle-authorization/2`. */
export type RecordSigner = Readonly<{ binding: SessionBinding; signHash: (hash: ContentHash) => Promise<HexSignature> }>;
/** Trusted host callback: invoked synchronously under the same writer lock as dispatch. */
export type RecordVisibleStop = (record: Readonly<{ intentId: string; historyId: ContentHash; admissionEventId: string;
  admissionHead: HistoryHead; lapses: readonly (VisibleAdmissionLapse | Readonly<{ cause: "OTHER"; code: DenialCode }>)[] }>) => void;
export type RecordAmbiguousStop = (record: Readonly<{ intentId: string; historyId: ContentHash; admissionEventId: string; admissionHead: HistoryHead }>) => void;
export { currentAdmittedDenial } from "./state.ts";

export class DurableAdmissionCoordinator {
  readonly store: EventStore;
  readonly adapter: TransactionAdapter;
  readonly #now: () => number;
  /** A configured replay function; `undefined` means the engine's own (and permits the store's cached state). */
  readonly #replay: ReplayFn | undefined;
  readonly #adapterProfile: AdapterProfile;
  readonly #prepared = new WeakMap<object, IntentAdmissionResult>();
  readonly #invocations = new WeakMap<object, InvocationRecord>();
  // Exact signed records and bounded identity only. Never retain a speculative
  // ReplayState across an await; reconstruct it under V1 before either append.
  readonly #staged = new WeakMap<object, Readonly<{ baseHead: HistoryHead; declaration?: CanonicalEvent; record: InvocationRecord }>>();

  /** A-51 (format 2): the session that signs the consumption / no-effect outcome this coordinator records (the intent's actor). */
  readonly #recordSigner: RecordSigner | undefined;
  readonly #recordVisibleStop: RecordVisibleStop | undefined;
  readonly #recordAmbiguousStop: RecordAmbiguousStop | undefined;
  readonly #clearRecordedStop: RecordVisibleStop | undefined;
  readonly #durableStopCleanup: boolean;
  readonly #renewWitness: (() => Promise<void> | undefined) | undefined;

  constructor(store: EventStore, adapter: TransactionAdapter, options: Readonly<{ authoritativeNow: () => number; replay?: ReplayFn; recordSigner?: RecordSigner; recordVisibleStop?: RecordVisibleStop; recordAmbiguousStop?: RecordAmbiguousStop; clearRecordedStop?: RecordVisibleStop; durableStopCleanup?: boolean; renewWitness?: () => Promise<void> | undefined }>) {
    this.store = store;
    this.adapter = adapter;
    this.#adapterProfile = configuredProfile(adapter);
    Object.defineProperty(this, "adapter", { value: adapter, writable: false, configurable: false, enumerable: true });
    this.#now = options.authoritativeNow;
    this.#replay = options.replay;
    this.#recordSigner = options.recordSigner;
    this.#recordVisibleStop = options.recordVisibleStop;
    this.#recordAmbiguousStop = options.recordAmbiguousStop;
    this.#clearRecordedStop = options.clearRecordedStop;
    // A generic EventStore promises an append, not fsync. Only trusted host
    // configuration may attest that a successful append is durable.
    this.#durableStopCleanup = options.durableStopCleanup === true;
    this.#renewWitness = options.renewWitness;
  }

  #state(writer: EventStoreWriter): ReplayState {
    // A refusal of this read is the store's own (marked in the catch only; the read itself is unchanged).
    try { return currentState(this.store, writer, this.#replay); } catch (error) { throw raisedByStore(error); }
  }
  /** A successful return means only that the configured host recorded a local stop, not that a provider did nothing. */
  #writeVisibleStop(state: ReplayState, intentId: string, now: number, other?: DenialCode): boolean {
    if (this.#recordVisibleStop === undefined) return false;
    const admission = state.intentAdmissions.get(intentId), lapses = visibleAdmissionLapses(state, intentId, now);
    if (admission === undefined || lapses === undefined || (lapses.length === 0 && other === undefined) || state.admissionLapses.has(intentId) ||
        state.intentConsumptions.has(intentId) || state.intentOutcomeStates.get(intentId)?.terminal !== undefined ||
        hasAdmissionDispatchEvidence(state, intentId)) return false;
    const historyId = state.eventHistoryHashes[0];
    if (historyId === undefined) return false;
    const reasons = lapses.length > 0 ? lapses : Object.freeze([Object.freeze({ cause: "OTHER" as const, code: other! })]);
    this.#recordVisibleStop(Object.freeze({ intentId, historyId, admissionEventId: admission.admissionEventId,
      admissionHead: Object.freeze({ ...admission.admissionHead }), lapses: reasons }));
    return true;
  }
  /** Called after an interrupted host wait; re-reads history and records any visible stop under the writer lock. */
  async stopIfVisibleLapse(intentId: string, admissionEventId: string, admissionHead: HistoryHead): Promise<boolean> {
    // Called outside any operation (a recovery command): the stop and its closure are one operation with one budget, so the
    // closure (#recordStopped) shares the stop's one witness renewal instead of taking a fresh budget of its own.
    if (!inWriterBudget()) return withWriterBudget(() => this.stopIfVisibleLapse(intentId, admissionEventId, admissionHead));
    try {
      const budget = writerBudget();
      for (let waits = 0; ; waits += 1) {
        // MR-413 site 2: the entry refused at its first read (the witness read expired after the renewal; nothing was read or
        // written, the host marker included): one renewal for the operation, then the whole entry again.
        let entry: WriterEntry<Readonly<{ stopped: true }> | Readonly<{ stopped: true; record: StopRecord }> | undefined>;
        try {
        entry = enterWriter((started) => this.store.withExclusiveWriter((writer) => { started();
      const state = this.#state(writer), admission = state.intentAdmissions.get(intentId);
      if (admission === undefined || admission.admissionEventId !== admissionEventId || !sameHead(admission.admissionHead, admissionHead) ||
          state.eventHistoryHashes[admissionHead.position] !== admissionHead.hash || !this.#writeVisibleStop(state, intentId, this.#now())) return undefined;
      try {
        const current = inspectAdmittedIntentState(state, intentId, state.head.canonicalTime);
        if (current.status !== "ADMITTED") return { stopped: true as const };
        // Validate the same admitted identity; closure signing needs only its IDs and head, not a portable history copy.
        identityFor(state, current);
        return { stopped: true as const, record: Object.freeze({ intentId, admissionEventId: current.admissionEvent.id, admissionHead: current.admissionHead }) };
      } catch {
        // The durable marker was already written; failure to rebuild signing context must not hide that stop.
        return { stopped: true as const };
      }
      }));
        } catch (error) { if (await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.())) continue; throw error; }
        if ("refused" in entry) {
          // A busy lock (refused at entry, nothing read or written): wait within the run's budget, renew the witness read,
          // and make the whole entry again.
          if (!(await waitForWriterTurn(budget, this.store, "stop-visible-lock-wait", waits))) throw entry.refused;
          await this.#renewBeforeRetry();
          continue;
        }
        const record = entry.value;
        if (record === undefined) return false;
        if ("record" in record && record.record !== undefined) await h2Await("coordinators/stopIfVisibleLapse/this.#recordStopped:1", () => (this.#recordStopped(record.record)));
        return true;
      }
    }
    catch { return false; }
  }

  /** Before a retried writer entry: renew the required witness read, since a wait may outlive its coverage. */
  async #renewBeforeRetry(): Promise<void> {
    const renewal = this.#renewWitness?.();
    if (renewal !== undefined) await renewal;
  }

  /** MR-299: the expiry-triggered renewal in #reconcile, bounded by the operation's remaining writer budget (the witness
   * client's own per-request timeout, 10 s by default, is longer than the 5 s budget). True when the renewal finished in
   * time; false when the budget ran out first (the renewal's late outcome is dropped). Renewal failures still throw. */
  async #renewWithinBudget(budget: WriterBudget): Promise<boolean> {
    // The operation's one renewal (shared with renewOnceAfterEntryExpiry); the caller checks the adapter call it makes again.
    budget.witnessRetried = true;
    const renewal = this.#renewWitness?.();
    if (renewal === undefined) return !writerDeadlinePassed(budget);
    const left = budget.deadline - performance.now();
    if (left <= 0) { void renewal.catch(() => {}); return false; }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<"timeout">((resolve) => { timer = setTimeout(() => resolve("timeout"), Math.ceil(left)); });
    try {
      const first = await Promise.race([renewal.then(() => "renewed" as const), timedOut]);
      if (first === "timeout") { void renewal.catch(() => {}); return false; }
      return !writerDeadlinePassed(budget);
    } finally { clearTimeout(timer); }
  }

  /**
   * Try the session-signed closure after a host stop is durable. A failed
   * signature, moving history, or changed marker leaves STOPPING in place.
   * The host must remove that marker only after observing the durable closure.
   * A moved head, changed lapse facts or a writer-lock wait each restart from the prepare step: after a wait nothing
   * prepared or signed before it is reused (time, control and lapses are read again and the closure is signed again).
   */
  async #recordStopped(record: StopRecord, other?: DenialCode): Promise<boolean> {
    const signer = this.#recordSigner;
    if (signer === undefined || this.#recordVisibleStop === undefined) return false;
    const budget = writerBudget();
    // Set once this closure spent the operation's witness renewal: its restart's append and cleanup are deadline-checked.
    let rerun = false;
    for (let moves = 0, waits = 0; moves < 4; ) {
      try {
        const preparing = enterWriter((started) => this.store.withExclusiveWriter((writer) => { started();
          const state = this.#state(writer), now = this.#now(), intentId = record.intentId;
          const admission = state.intentAdmissions.get(intentId);
          if (admission === undefined || admission.admissionEventId !== record.admissionEventId ||
              !sameHead(admission.admissionHead, record.admissionHead) || !admissionControlIsCurrent(state, admission, now) ||
              !this.#writeVisibleStop(state, intentId, now, other)) return undefined;
          const visible = visibleAdmissionLapses(state, intentId, now);
          if (visible === undefined || (visible.length === 0 && (other === undefined || currentAdmittedDenial(state, intentId, now) !== other))) return undefined;
          const lapses = visible.length > 0 ? visible : [{ cause: "OTHER" as const, code: other! }];
          const recordHash = state.eventHistoryHashes[admission.admissionEventPosition], historyId = state.eventHistoryHashes[0];
          if (recordHash === undefined || historyId === undefined) return undefined;
          const event: CanonicalEvent = { id: `event:local:lapse:${hashCanonical([intentId, admission.admissionEventId], hashAlgorithmForDomain(state.genesis.domain)).slice(2)}`,
            type: "TRANSACTION_OUTCOME_RECORDED", timestamp: now, data: { intentId, status: "NOT_DISPATCHED_AUTHORITY_LAPSED",
              attesterId: admission.actorId, evidenceReference: { eventId: admission.admissionEventId, type: "TRANSACTION_INTENT_ADMITTED",
                position: admission.admissionEventPosition, recordHash }, lapses, observation: "NOT_DISPATCHED_BY_THIS_HOST" } };
          assertSessionWriteTime(state, event, state.head.position + 1);
          const marker = Object.freeze({ intentId, historyId, admissionEventId: admission.admissionEventId,
            admissionHead: Object.freeze({ ...admission.admissionHead }), lapses });
          return { event, head: state.head, domain: state.genesis.domain, marker };
        }));
        if ("refused" in preparing) {
          if (!(await waitForWriterTurn(budget, this.store, "stop-prepare-lock-wait", waits++))) return false;
          await this.#renewBeforeRetry();
          continue;
        }
        const prepared = preparing.value;
        if (prepared === undefined) return false;
        const hash = lifecycleAuthorizationHash(prepared.domain, prepared.event, prepared.head, signer.binding);
        const signature = await h2Await("coordinators/#recordStopped/signer.signHash:1", () => (signer.signHash(hash)));
        const signed: CanonicalEvent = Object.freeze({ ...prepared.event, data: Object.freeze({ ...prepared.event.data,
          recordAuthorization: Object.freeze({ ...signer.binding, hash, signature }) }) });
        const appending = enterWriter((started) => this.store.withExclusiveWriter((writer): boolean | "spent" => { started();
          const state = this.#state(writer);
          if (!sameHead(state.head, prepared.head)) return false;
          // The record's rule (H10; Coordinator 20261127T024134Z C): the session's control and the exact lapses that were signed
          // are checked at the closure's prepared timestamp, as replay checks them (at an unchanged head they are the
          // prepare's own). Then, as before, the lapse is still visible now and the marker is written again under the
          // dispatch lock. Any change restarts from the prepare step.
          const at = prepared.event.timestamp as number, admission = state.intentAdmissions.get(record.intentId);
          if (admission === undefined || !admissionControlIsCurrent(state, admission, at)) return false;
          const signedAt = visibleAdmissionLapses(state, record.intentId, at);
          if (signedAt === undefined || hashOf(signedAt.length > 0 ? signedAt : [{ cause: "OTHER" as const, code: other! }]) !== hashOf(prepared.marker.lapses)) return false;
          const now = this.#now(), visible = visibleAdmissionLapses(state, record.intentId, now);
          if (visible === undefined || (visible.length === 0 && (other === undefined || currentAdmittedDenial(state, record.intentId, now) !== other)) ||
              !this.#writeVisibleStop(state, record.intentId, now, other)) return false;
          // r14b-2: once the operation has waited, its deadline is checked again immediately before the append and the cleanup.
          if (writerBudgetSpent(budget, rerun)) return "spent";
          writer.appendAtExpectedHead(signed, prepared.head);
          // A failed cleanup leaves an extra stop, never an unprotected open admission.
          try { if (this.#durableStopCleanup && !writerBudgetSpent(budget, rerun)) this.#clearRecordedStop?.(prepared.marker); } catch { /* preserve the closure even if cleanup fails */ }
          return true;
        }));
        if ("refused" in appending) {
          if (!(await waitForWriterTurn(budget, this.store, "stop-append-lock-wait", waits++))) return false;
          await this.#renewBeforeRetry();
          continue;
        }
        if (appending.value === "spent") return false;
        if (appending.value) return true;
        moves += 1;
      } catch (error) {
        // MR-413 site 3: the prepare or the append entry refused at its first read (the witness read expired after the renewal;
        // nothing written, the host marker included): one renewal for the operation, then the restart from the prepare step
        // that a moved head takes (the closure is signed again; the first signature was never appended).
        if (await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.())) { rerun = true; continue; }
        return false;
      }
    }
    return false;
  }
  #assertAdapterProfile(identity?: AdapterIdentityResult): void {
    const actual = configuredProfile(this.adapter);
    if (hashOf(actual) !== hashOf(this.#adapterProfile) || (identity !== undefined && hashOf(identity.adapterProfile) !== hashOf(this.#adapterProfile))) {
      throw new TypeError("Configured adapter profile differs from the original admitted selection.");
    }
  }

  /** The proposal is computed from `input.events`, never from the store (spec 03 trap 16). */
  prepare(input: unknown): PreparedDurableAdmission {
    return this.#register(proposeIntentAdmission(input, this.#replay ?? replayEvents));
  }
  /**
   * `prepare` over a caller-supplied replayed `state` (typically the store's
   * `state()`) and the admission input without `events`; never replays.
   */
  prepareState(state: ReplayState, input: unknown): PreparedDurableAdmission {
    return this.#register(proposeIntentAdmissionState(state, input));
  }
  #register(proposal: IntentAdmissionResult): PreparedDurableAdmission {
    const prepared = Object.freeze({ proposal });
    this.#prepared.set(prepared, proposal);
    return prepared;
  }

  /** Internal shared-owner preparation. No writes and no live replay state escapes. */
  prepareStagedState(base: ReplayState, input: unknown, declaration?: CanonicalEvent): PreparedDurableAdmission {
    const baseHead = Object.freeze({ ...base.head });
    let state = base;
    if (declaration !== undefined) {
      const next = withPrivateProspectiveEvent(state, declaration);
      if (!next.ok) throw new EngineError(next.code, next.reason);
      state = next.state;
    }
    const prepared = this.prepareState(state, input), proposal = this.#prepared.get(prepared)!;
    if (proposal.status === "PROPOSED") {
      const next = withPrivateProspectiveEvent(state, proposal.admissionEvent);
      if (!next.ok) throw new EngineError(next.code, next.reason);
      const observed = inspectAdmittedIntentState(next.state, proposal.admissionEvent.data.intentId, proposal.admissionEvent.timestamp);
      if (observed.status !== "ADMITTED") throw new Error("Staged admission is unavailable.");
      // The shared adapter resolves the bounded, phase-attested identity. Do
      // not copy the full historical prefix into a preparatory submission.
      const submission = Object.freeze({ operationVersion: ADAPTER_SUBMISSION_VERSION,
        domain: observed.admissionEvent.data.authorizationProof.domain, intentId: observed.admissionEvent.data.intentId,
        admissionEvent: observed.admissionEvent, admittedHistory: Object.freeze([]) });
      this.#staged.set(prepared, Object.freeze({ baseHead, ...(declaration === undefined ? {} : { declaration }),
        record: Object.freeze({ submission, identity: identityFor(next.state, observed), admissionHead: observed.admissionHead }) }));
    }
    return prepared;
  }

  /** Commit two separately durable records and enter the adapter in one V1 tenure. */
  async invokeStaged(prepared: unknown, noDispatchStart?: () => boolean): Promise<StagedAdmissionResult> {
    const key = prepared !== null && typeof prepared === "object" ? prepared : undefined;
    const proposal = key === undefined ? undefined : this.#prepared.get(key);
    const staged = key === undefined ? undefined : this.#staged.get(key);
    if (key !== undefined) { this.#prepared.delete(key); this.#staged.delete(key); }
    if (proposal === undefined) return Object.freeze({ admission: Object.freeze({ status: "INVALID_PREPARATION", reason: PREPARATION_REQUIRED }) });
    if (proposal.status !== "PROPOSED") return Object.freeze({ admission: Object.freeze({ status: "NOT_ADMITTED", result: proposal }) });
    if (staged === undefined) return Object.freeze({ admission: Object.freeze({ status: "INVALID_PREPARATION", reason: PREPARATION_REQUIRED }) });
    const commit: { appendStarted: boolean; head?: HistoryHead } = { appendStarted: false };
    const invocation = await h2Await("coordinators/invokeStaged/invoke", () => this.#invoke(staged.record, noDispatchStart, { ...staged, proposal, commit }));
    if (commit.head === undefined) return Object.freeze({ admission: Object.freeze({ status: "UNAVAILABLE",
      reason: "Staged durable admission could not be established; reconcile before retry.", admissionMayHavePersisted: commit.appendStarted }) });
    // This path consumes the first-invocation right immediately; no portable
    // capability is returned or minted after dispatch.
    return Object.freeze({ admission: Object.freeze({ status: "ADMITTED", result: Object.freeze({
      operationVersion: INTENT_ADMISSION_VERSION, status: "ADMITTED", authorization: proposal.authorization,
      admissionEvent: proposal.admissionEvent, newHead: commit.head }) }), invocation });
  }

  admit(prepared: unknown): DurableAdmissionCommitResult {
    const proposal = prepared !== null && typeof prepared === "object" ? this.#prepared.get(prepared) : undefined;
    if (proposal === undefined) return Object.freeze({ status: "INVALID_PREPARATION", reason: PREPARATION_REQUIRED });
    this.#prepared.delete(prepared as object);
    try { this.#assertAdapterProfile(); } catch { return Object.freeze({ status: "UNAVAILABLE", reason: "The configured adapter profile changed.", admissionMayHavePersisted: false }); }
    if (proposal.status !== "PROPOSED") {
      if (proposal.status === "RETRY") {
        let matching = false;
        try {
          const matches = this.store.withExclusiveWriter((writer) => { matching = true;
            const state = this.#state(writer);
            const current = inspectAdmittedIntentState(state, proposal.intentId, state.head.canonicalTime);
            if (current.status === "ADMITTED") this.#assertAdapterProfile(identityFor(state, current));
            return current.status === "ADMITTED" && current.admissionEvent.id === proposal.existingAdmissionEventId && sameHead(current.admissionHead, proposal.existingAdmissionHead);
          });
          if (!matches) throw new Error("Supplied retry is absent from this durable history.");
        } catch (error) {
          // Refused at the lock's entry: nothing was read or written. The preparation is used up (r14b-4); a retry prepares again.
          if (!matching && isBusyLock(error)) return Object.freeze({ status: "UNAVAILABLE", reason: ADMISSION_WRITER_BUSY, admissionMayHavePersisted: false });
          return Object.freeze({ status: "UNAVAILABLE", reason: "The supplied retry does not establish this store's original admission.", admissionMayHavePersisted: false });
        }
      }
      return Object.freeze({ status: "NOT_ADMITTED", result: proposal });
    }
    let appendStarted = false, entered = false;
    try {
      const record = this.store.withExclusiveWriter((writer) => { entered = true;
        // An empty or unreplayable history throws here, before any append (UNAVAILABLE, nothing persisted).
        const state = this.#state(writer), observedHead = state.head;
        if (!sameHead(observedHead, proposal.expectedHead)) throw new StoreConflictError(observedHead);
        // The admission applied to a private fork of the durable state: nothing is replayed, the store is untouched.
        const prospective = withPrivateProspectiveEvent(state, proposal.admissionEvent);
        if (!prospective.ok) throw Object.assign(new Error(`Proposed admission could not be reconstructed (${prospective.code}: ${prospective.reason}).`), { replayCode: prospective.code });
        const observed = inspectAdmittedIntentState(prospective.state, proposal.admissionEvent.data.intentId, proposal.admissionEvent.timestamp);
        if (observed.status !== "ADMITTED") throw new Error("Proposed admission could not be reconstructed.");
        const submission = submissionFor(prospective.state.events, observed), identity = identityFor(prospective.state, observed);
        this.#assertAdapterProfile(identity);
        appendStarted = true;
        const newHead = writer.appendAtExpectedHead(proposal.admissionEvent as unknown as CanonicalEvent, proposal.expectedHead);
        if (!sameHead(newHead, proposal.prospectiveHead)) throw new Error("Durable append returned a different head.");
        this.#assertAdapterProfile(identity);
        return Object.freeze({ submission, identity, admissionHead: newHead });
      });
      const capability: AdmittedInvocationCapability = Object.freeze({ intentId: proposal.admissionEvent.data.intentId, admissionEventId: proposal.admissionEvent.id, admissionHead: record.admissionHead });
      this.#invocations.set(capability, record);
      return Object.freeze({ status: "ADMITTED", capability, result: Object.freeze({
        operationVersion: INTENT_ADMISSION_VERSION, status: "ADMITTED", authorization: proposal.authorization, admissionEvent: proposal.admissionEvent, newHead: record.admissionHead }) });
    } catch (error) {
      // Refused at the lock's entry: nothing was read or written. The preparation is used up (r14b-4: a later admit() cannot
      // admit a preparation made before an expiry); run() prepares again from a fresh snapshot.
      if (!entered && isBusyLock(error)) return Object.freeze({ status: "UNAVAILABLE", reason: ADMISSION_WRITER_BUSY, admissionMayHavePersisted: false });
      if (!appendStarted && isStoreConflict(error) && error.observedHead !== undefined) {
        return Object.freeze({ status: "NOT_ADMITTED", result: Object.freeze({ operationVersion: INTENT_ADMISSION_VERSION, status: "CONFLICT", expectedHead: proposal.expectedHead, observedHead: error.observedHead as HistoryHead }) });
      }
      const replayCode = (error as { replayCode?: unknown } | null)?.replayCode ?? (error instanceof EngineError ? error.code : undefined);
      return Object.freeze({ status: "UNAVAILABLE", reason: "Durable admission could not be established; reconcile before any retry.", admissionMayHavePersisted: appendStarted, ...(typeof replayCode === "string" ? { code: replayCode } : {}) });
    }
  }

  /**
   * Builder G66-B1 / A-163: restore an unused invocation capability after a
   * restart without appending, submitting or changing the original admission.
   * The gateway still owns the durable attempt fence and current-access checks.
   */
  resumeInvocation(request: ResumeInvocationRequest): ResumeInvocationResult {
    const refused = (reason: Extract<ResumeInvocationResult, { status: "NOT_RESUMABLE" }>['reason']): ResumeInvocationResult =>
      Object.freeze({ status: "NOT_RESUMABLE", reason });
    let resuming = false;
    try {
      return this.store.withExclusiveWriter((writer): ResumeInvocationResult => { resuming = true;
        // 1. Profile, then the current replay-authoritative state, under one lock.
        try { this.#assertAdapterProfile(); } catch { return refused("ADAPTER_PROFILE_CHANGED"); }
        const state = this.#state(writer);
        // Capture own data once; do not invoke accessors or retain mutable caller data.
        let stable: Omit<ResumeInvocationRequest, "noDispatchStart">, noDispatchStart: () => boolean;
        try {
          if (!isRecord(request) || ![Object.prototype, null].includes(Object.getPrototypeOf(request))) return refused("ADMISSION_MISMATCH");
          const names = ["intentId", "admissionEventId", "admissionHead", "submissionIdentity", "noDispatchStart"];
          const keys = Reflect.ownKeys(request);
          if (keys.length !== names.length || keys.some((key) => typeof key !== "string" || !names.includes(key))) return refused("ADMISSION_MISMATCH");
          const data: Rec = {};
          for (const key of names) {
            const descriptor = Object.getOwnPropertyDescriptor(request, key);
            if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) return refused("ADMISSION_MISMATCH");
            data[key] = descriptor.value;
          }
          if (typeof data.noDispatchStart !== "function") return refused("ADMISSION_MISMATCH");
          noDispatchStart = data.noDispatchStart as () => boolean;
          delete data.noDispatchStart;
          const captured = captureAdapterData(data) as Rec;
          if (typeof captured.intentId !== "string" || typeof captured.admissionEventId !== "string" ||
              !isRecord(captured.admissionHead) || !exactKeys(captured.admissionHead, ["hash", "position", "canonicalTime"]) ||
              !isRecord(captured.submissionIdentity) || !exactKeys(captured.submissionIdentity, ["idempotencyKey", "submissionFingerprint"])) return refused("ADMISSION_MISMATCH");
          stable = captured as unknown as typeof stable;
        } catch { return refused("ADMISSION_MISMATCH"); }
        // 2. Resolve the original admission and compare all three head fields.
        let current: AdmittedIntentInspection;
        try { current = inspectAdmittedIntentState(state, stable.intentId, state.head.canonicalTime); }
        catch { return refused("ADMISSION_MISMATCH"); }
        if (current.status !== "ADMITTED" || current.admissionEvent.id !== stable.admissionEventId ||
            !sameHead(current.admissionHead, stable.admissionHead)) return refused("ADMISSION_MISMATCH");
        // 3. Replay's stored prefix hash, not a caller-supplied reconstruction.
        if (state.head.position < current.admissionHead.position ||
            state.eventHistoryHashes[current.admissionHead.position] !== current.admissionHead.hash) return refused("HISTORY_DIVERGED");
        // 4. Any outcome closes this resume path, including a nonterminal one.
        const obligationId = state.obligationIdsBySourceIntent.get(stable.intentId);
        if (state.admissionLapses.has(stable.intentId) || current.consumption !== undefined || current.latestOutcome !== undefined || current.terminal !== undefined ||
            hasAdmissionDispatchEvidence(state, stable.intentId) ||
            (obligationId !== undefined && state.obligations.get(obligationId)?.status === "CANCELLED")) return refused("INTENT_NOT_OPEN");
        // 5. Recompute exactly as admit does; caller identity is only a comparison.
        const submission = submissionFor(state.events, current), identity = identityFor(state, current);
        try { this.#assertAdapterProfile(identity); } catch { return refused("ADAPTER_PROFILE_CHANGED"); }
        if (identity.idempotencyKey !== stable.submissionIdentity.idempotencyKey ||
            identity.submissionFingerprint !== stable.submissionIdentity.submissionFingerprint) return refused("ADMISSION_MISMATCH");
        // SESSION-WITNESS-GATE: a resumed dispatch is a new initiation: refused under a failing witness head refusal.
        writer.guardInitiation?.();
        // 6. Only exact true proves the gateway's observed attempt absence.
        if (noDispatchStart() !== true) return refused("DISPATCH_STARTED");
        // 7. Retain only derived facts; invoke consumes this fresh WeakMap key.
        const record = Object.freeze({ submission, identity, admissionHead: current.admissionHead });
        const capability: AdmittedInvocationCapability = Object.freeze({ intentId: current.admissionEvent.data.intentId,
          admissionEventId: current.admissionEvent.id, admissionHead: current.admissionHead });
        this.#invocations.set(capability, record);
        return Object.freeze({ status: "RESUMABLE", capability });
      });
    } catch (error) {
      if (isWitnessHeadRefusal(error)) throw error;
      if (!resuming && isBusyLock(error)) return refused("WRITER_BUSY");
      return refused("UNAVAILABLE");
    }
  }

  invoke(capability: unknown, noDispatchStart?: () => boolean): Promise<InvocationResult> {
    const record = capability !== null && typeof capability === "object" ? this.#invocations.get(capability) : undefined;
    if (record === undefined) return Promise.resolve(Object.freeze({ status: "NOT_INVOKED", reason: CAPABILITY_REQUIRED }));
    // A failed or stale use cannot turn the same object into another attempt.
    this.#invocations.delete(capability as object);
    // The operation's own budget; the budget scope's promise is returned as it is (r14b-8: no microtask added).
    return withWriterBudget(() => this.#invoke(record, noDispatchStart));
  }

  async #invoke(record: InvocationRecord, noDispatchStart?: () => boolean, staged?: Readonly<{
    baseHead: HistoryHead; declaration?: CanonicalEvent;
    proposal: Extract<IntentAdmissionResult, { status: "PROPOSED" }>;
    commit: { appendStarted: boolean; head?: HistoryHead };
  }>): Promise<InvocationResult> {
    // rerun: the V1 entry made again after the operation's witness renewal; its appends and adapter call are deadline-checked.
    let called = false, rerun = false, pending: Promise<AdapterSubmissionResult>;
    try {
      const budget = writerBudget();
      const enterV1 = () => enterWriter((started) => withValidationBoundary(this.store, "V1", (writer) => { started();
        let state = this.#state(writer);
        if (staged !== undefined) {
          if (!sameHead(state.head, staged.baseHead)) throw new StoreConflictError(state.head);
          let prospective = state;
          if (staged.declaration !== undefined) {
            const declared = withPrivateProspectiveEvent(prospective, staged.declaration);
            if (!declared.ok) throw new EngineError(declared.code, declared.reason);
            prospective = declared.state;
          }
          if (!sameHead(prospective.head, staged.proposal.expectedHead)) throw new StoreConflictError(prospective.head);
          const admitted = withPrivateProspectiveEvent(prospective, staged.proposal.admissionEvent);
          if (!admitted.ok) throw new EngineError(admitted.code, admitted.reason);
          const now = this.#now(), fresh = inspectAdmittedIntentState(admitted.state, record.submission.intentId, now);
          if (fresh.status !== "ADMITTED" || !sameHead(fresh.admissionHead, record.admissionHead) ||
              !fresh.currentControl || currentAdmittedDenial(admitted.state, record.submission.intentId, now) !== null ||
              hasAdmissionDispatchEvidence(admitted.state, record.submission.intentId)) throw new Error("Staged authority is no longer current.");
          this.#assertAdapterProfile(identityFor(admitted.state, fresh));
          writer.guardInitiation?.();
          // r14b-2: once the operation has waited, its deadline is checked again immediately before these appends.
          if (writerBudgetSpent(budget, rerun)) return { budgetSpent: true as const };
          // No await or host callback between V1 and these separately fsynced
          // appends. A crash may still leave declaration-only or admission-only.
          staged.commit.appendStarted = true;
          if (staged.declaration !== undefined) writer.appendAtExpectedHead(staged.declaration, staged.baseHead);
          const head = writer.appendAtExpectedHead(staged.proposal.admissionEvent, staged.proposal.expectedHead);
          if (!sameHead(head, staged.proposal.prospectiveHead)) throw new Error("Staged admission head changed.");
          staged.commit.head = head;
          state = this.#state(writer);
        }
        let now = this.#now(), current = inspectAdmittedIntentState(state, record.submission.intentId, now);
        if (current.status !== "ADMITTED" || !sameHead(current.admissionHead, record.admissionHead) || current.admissionEvent.id !== record.submission.admissionEvent.id ||
            state.admissionLapses.has(record.submission.intentId) || current.consumption !== undefined || current.latestOutcome !== undefined || current.terminal !== undefined) return undefined;
        // A host attempt may have appeared while the caller was waiting, or since
        // a resumed capability was minted. Check before any no-dispatch closure
        // and submit under the lock used by cooperating host attempt writers.
        if (noDispatchStart !== undefined) {
          try { if (noDispatchStart() !== true) return { uncertainDispatch: true as const }; }
          catch { return { uncertainDispatch: true as const }; }
          // r14b-1 (Coordinator 20261127T024134Z, B): the host's check may span the session's expiry. The authoritative time is
          // read again and the admission, its control and lapses are checked at it, synchronously; only Core's synchronous
          // checks run between here and the submit. Past expiry the start is NOT_INVOKED, as at any other expired V1 entry.
          now = this.#now(); current = inspectAdmittedIntentState(state, record.submission.intentId, now);
          if (current.status !== "ADMITTED" || !sameHead(current.admissionHead, record.admissionHead) || current.admissionEvent.id !== record.submission.admissionEvent.id ||
              state.admissionLapses.has(record.submission.intentId) || current.consumption !== undefined || current.latestOutcome !== undefined || current.terminal !== undefined) return undefined;
        }
        if (hasAdmissionDispatchEvidence(state, record.submission.intentId)) return { blockedEvidence: true as const };
        const visibleLapses = visibleAdmissionLapses(state, record.submission.intentId, now);
        if (!current.currentControl || (visibleLapses !== undefined && visibleLapses.length > 0)) {
          const stopped = this.#writeVisibleStop(state, record.submission.intentId, now);
          return { visibleLapse: true as const, stopped };
        }
        // Recheck the original path and its already-charged accounting, without minting another admission.
        const denial = visibleLapses === undefined ? undefined : currentAdmittedDenial(state, record.submission.intentId, now);
        if (denial === undefined) {
          const admission = state.intentAdmissions.get(record.submission.intentId), historyId = state.eventHistoryHashes[0];
          const stopped = this.#recordAmbiguousStop !== undefined && admission !== undefined && historyId !== undefined;
          if (stopped) this.#recordAmbiguousStop!(Object.freeze({ intentId: record.submission.intentId, historyId,
            admissionEventId: admission.admissionEventId, admissionHead: Object.freeze({ ...admission.admissionHead }) }));
          return { unavailableAccounting: true as const, stopped };
        }
        if (denial !== null) return { deniedAccounting: denial, stopped: this.#writeVisibleStop(state, record.submission.intentId, now, denial) };
        this.#assertAdapterProfile(record.identity);
        // SESSION-WITNESS-GATE: checked again at the dispatch start even when admission or resume passed it earlier.
        writer.guardInitiation?.();
        // r14b-2: once the operation has waited (a renewal, a second signature or a host callback may follow the wait), its
        // deadline is checked again immediately before the adapter call.
        if (writerBudgetSpent(budget, rerun)) return { budgetSpent: true as const };
        // MR-299: the gap between this entry's witness check and the adapter wrapper's projection read is synchronous (no
        // await between check and use). An await added here would open the witness-expiry window race297 closed in #reconcile.
        called = true;
        // The synchronous call entry is protected by the lock; its await is not. The adapter gets the durable state that contains the admission.
        const submission = attested(record.submission, state);
        try {
          return { pending: Promise.resolve(withinPhase(submission, () => this.adapter.submit(submission))).finally(() => retire(submission)) };
        } catch (error) { retire(submission); throw error; }
      }));
      // A busy lock at the dispatch start is waited for within the run's budget; the whole V1 entry is made again (time,
      // control, admission and dispatch evidence are read afresh) after the required witness read is renewed.
      // MR-413 site 1: the V1 entry refused at its first read (the witness read expired after the renewal) dispatched nothing and
      // appended nothing (called and appendStarted are still false): one renewal for the operation, then the whole entry again.
      let entry: ReturnType<typeof enterV1>;
      try { entry = enterV1(); }
      catch (error) { if (called || staged?.commit.appendStarted === true || !(await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.()))) throw error; rerun = true; entry = enterV1(); }
      for (let waits = 0; "refused" in entry; waits += 1) {
        if (!(await waitForWriterTurn(budget, this.store, "dispatch-lock-wait", waits))) throw entry.refused;
        await this.#renewBeforeRetry();
        try { entry = enterV1(); }
        catch (error) { if (called || staged?.commit.appendStarted === true || !(await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.()))) throw error; rerun = true; entry = enterV1(); }
      }
      const start = entry.value;
      if (start === undefined) return Object.freeze({ status: "NOT_INVOKED", reason: "The original admission is consumed, terminal, replaced or no longer under its admitted control tuple." });
      if ("budgetSpent" in start) return Object.freeze({ status: "NOT_INVOKED", reason: "Current durable history, time or serialized control could not be established." });
      if ("blockedEvidence" in start) return Object.freeze({ status: "NOT_INVOKED", reason: "Recorded evidence for the admission prevents dispatch; reconcile the existing attempt." });
      if ("uncertainDispatch" in start) return unknownOutcome("Dispatch-start state is present or unavailable; reconcile the existing attempt.", record.identity);
      if ("visibleLapse" in start) {
        const closed = start.stopped && await h2Await("coordinators/invoke/this.#recordStopped:1", () => (this.#recordStopped(stopRecord(record))));
        return Object.freeze({ status: "NOT_INVOKED", reason: closed ? "A signed admission-lapse closure was recorded."
          : start.stopped ? "A local stop was recorded; the admission requires reconciliation." : "The admitted authority or control is no longer current; the admission requires reconciliation." });
      }
      if ("unavailableAccounting" in start) return Object.freeze({ status: "NOT_INVOKED", reason: `Current accounting or authority identity could not be established; no dispatch started and the admission stays open. ${start.stopped ? "An ambiguous local stop was recorded." : "A local stop could not be recorded."} Run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>.` });
      if ("deniedAccounting" in start) {
        const closed = start.stopped && await h2Await("coordinators/invoke/this.#recordStopped:2", () => (this.#recordStopped(stopRecord(record), start.deniedAccounting)));
        return Object.freeze({ status: "NOT_INVOKED", reason: closed ? `A signed admission-lapse closure was recorded (${start.deniedAccounting}).`
          : `The admitted request is no longer authorized (${start.deniedAccounting}); owner reconciliation is required.` });
      }
      pending = start.pending;
    } catch (error) {
      // Nothing was dispatched (the refusal comes before the adapter call): the witness refusal, as it is; likewise a failed
      // renewal of the witness read before a retried entry.
      if (!called && (isWitnessHeadRefusal(error) || isWitnessRenewalFailure(error))) throw error;
      return called ? unknownOutcome("Adapter invocation may have started.", record.identity)
        : Object.freeze({ status: "NOT_INVOKED", reason: "Current durable history, time or serialized control could not be established." });
    }
    let disposition: AdapterSubmissionResult;
    try {
      { const hook = h2BeforeAwait("upstream"); if (hook !== undefined) await hook; }
      disposition = captureDisposition(await pending, record.identity);
      h2Mark("UPSTREAM_RETURN");
    } catch { return unknownOutcome("The adapter response is missing, invalid or exceptional.", record.identity); }
    { const renewal = this.#renewWitness?.(); if (renewal !== undefined) await renewal; }
    return this.#recordDisposition(record, disposition);
  }

  /**
   * Records the acknowledgment (consumption) or the simulator's no-effect outcome. Format 2 (A-51): the event is built
   * under the writer lock at the current head, signed by the record signer over the lifecycle challenge outside the lock
   * (the signer may be asynchronous), and appended under the lock only if the head is unchanged; a moved head rebuilds and
   * re-signs (bounded), never alters a signed event.
   */
  async #recordDisposition(record: InvocationRecord, disposition: AdapterSubmissionResult): Promise<InvocationResult> {
    try { this.#assertAdapterProfile(record.identity); } catch { return unknownOutcome("The configured adapter profile changed before recording.", record.identity); }
    if (disposition.status === "OUTCOME_UNKNOWN") return unknownOutcome("The adapter cannot establish a definitive outcome.", record.identity);
    if (disposition.status === "IDEMPOTENCY_FINGERPRINT_CONFLICT") return Object.freeze({ status: disposition.status, disposition });
    const evidence = disposition.status === "RETRY" ? disposition.retainedEvidence : disposition.evidence;
    const acknowledgment = "acknowledgment" in disposition ? disposition.acknowledgment : undefined;
    const noEffect = "noEffect" in disposition ? disposition.noEffect : undefined;
    // A moved head or a writer-lock wait restarts from the prepare step: after a wait nothing prepared or signed before it is
    // reused (time, control, the session's write horizon and the witness read are all taken again); only the adapter's
    // answer carries over.
    const budget = writerBudget();
    // Set once this record step spent the operation's witness renewal: its restart's appends are deadline-checked. A renewal
    // spent earlier in the operation (the open, the dispatch start) does not check them.
    let rerun = false;
    // MR-411 #7, MR-413: an entry below refused at its first read because the witness read expired after the renewal (the
    // gate69 red at h2-shared-witness-staged :618) is renewed once for the operation and restarted from the prepare step, the
    // restart a moved head takes: nothing was written, and a record another writer made meanwhile is found by the prepare.
    for (let moves = 0, waits = 0; moves < 4; ) {
      let prepared: Readonly<{ head: HistoryHead }> | Readonly<{ event: CanonicalEvent; head: HistoryHead; domain: AuthorizationDomain }> | Readonly<{ spent: true }>;
      // MR-308 (audit M8): a legacy-format history appends inside this step; its cause then names the append, not the prepare.
      let prepareStage: OutcomeCause["stage"] = "record-prepare";
      try {
        // MR-299: each record entry is reached with no await after its renewal (before #recordDisposition, #renewBeforeRetry,
        // checkedSign after signHash): the gap between check and use is synchronous. An await added before an entry here
        // would open the witness-expiry window race297 closed in #reconcile.
        const preparing = enterWriter((started) => this.store.withExclusiveWriter((writer) => { started();
          const state = this.#state(writer), now = this.#now();
          const current = inspectAdmittedIntentState(state, record.submission.intentId, now);
          if (current.status !== "ADMITTED" || !sameHead(current.admissionHead, record.admissionHead)) throw new Error("Original durable admission changed.");
          this.#assertAdapterProfile(record.identity);
          if (acknowledgment !== undefined && current.consumption !== undefined) {
            if (hashOf(current.consumption.evidenceReference) !== hashOf(evidence) || hashOf(current.consumption.acknowledgment) !== hashOf(acknowledgment)) throw new Error("Different acknowledgment already recorded.");
            return { head: current.head };
          }
          if (noEffect !== undefined && current.terminal?.status === "FAILED") {
            if (hashOf(current.terminal.evidenceReference) !== hashOf(evidence) || hashOf(current.terminal.noEffect) !== hashOf(noEffect)) throw new Error("Different no-effect record already retained.");
            return { head: current.head };
          }
          if (!current.currentControl) throw new Error("Original admitted control is no longer current.");
          const algorithm = hashAlgorithmForDomain(record.identity.domain);
          const id = `event:local:${acknowledgment !== undefined ? "consumption" : "failure"}:${hashCanonical([record.submission.intentId, record.submission.admissionEvent.id], algorithm).slice(2)}`;
          const event: CanonicalEvent = acknowledgment !== undefined
            ? { id, type: "TRANSACTION_INTENT_CONSUMED", timestamp: now, data: {
                intentId: record.submission.intentId, adapterId: record.identity.adapterProfile.profileId, idempotencyKey: record.identity.idempotencyKey,
                submissionFingerprint: record.identity.submissionFingerprint, status: "SUBMITTED", evidenceReference: evidence,
                transactionReference: adapterAcknowledgmentTransactionReference(acknowledgment, record.identity), acknowledgment } }
            : { id, type: "TRANSACTION_OUTCOME_RECORDED", timestamp: now, data: { intentId: record.submission.intentId, status: "FAILED", attesterId: SIMULATED_ADAPTER_ID, evidenceReference: evidence, noEffect } };
          // Replay rechecks current control and terminal order; no stale tuple by backdating.
          // r14b-2: once the operation has waited, its deadline is checked again immediately before an append.
          if (state.format !== TRELLIS2_FORMAT) { if (writerBudgetSpent(budget, rerun)) return { spent: true as const }; prepareStage = "record-append"; return { head: writer.appendAtExpectedHead(event, current.head) }; }
          if (this.#recordSigner === undefined) throw new Error("A format-2 consumption or outcome needs a record signer (A-51).");
          // Independent review step 5b P1-a: T1 and T3 on the record's shape before the session signs it (A-109.1, A-179.4).
          assertSessionWriteTime(state, event, current.head.position + 1);
          return { event, head: current.head, domain: state.genesis.domain };
        }));
        if ("refused" in preparing) {
          if (!(await waitForWriterTurn(budget, this.store, "record-prepare-lock-wait", waits++))) throw preparing.refused;
          await this.#renewBeforeRetry();
          continue;
        }
        prepared = preparing.value;
        if ("spent" in prepared) return unknownOutcome("The acknowledgment or simulator no-effect outcome could not be durably recorded.", record.identity, budgetSpent("record-prepare"));
      } catch (error) {
        if (isWitnessRenewalFailure(error)) throw error;
        if (await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.())) { rerun = true; continue; }
        if (isSessionWriteTimeRefusal(error)) {
          // r5.2 §6.5.6 (A-179.4) and §10.1.1 item 7: a record rule T3 refuses is not recorded, reason SESSION_TIME_HORIZON. A T1
          // refusal keeps the import's mapping of a refused recording write, its error code (as run()'s refusal report does).
          const rule = (error as { detail?: { reason?: string } }).detail?.reason, message = (error as Error).message;
          const reason = rule === "SESSION_TIME_HORIZON" ? "SESSION_TIME_HORIZON" : (error as { code: string }).code;
          return Object.freeze({ status: "OUTCOME_UNKNOWN" as const, reason: `The acknowledgment or no-effect outcome was not recorded: ${message}`, idempotencyKey: record.identity.idempotencyKey,
            submissionFingerprint: record.identity.submissionFingerprint, recorded: false as const, notRecorded: Object.freeze({ reason, message }) });
        }
        return unknownOutcome("The acknowledgment or simulator no-effect outcome could not be durably recorded.", record.identity, causeOf(prepareStage, error));
      }
      if (!("event" in prepared)) {
        // A matching outcome recorded by another writer is still a trusted
        // return: validate after upstream awaits, just as on the append path.
        try {
          const validating = enterWriter((started) => withValidationBoundary(this.store, "V2", (writer) => { started();
            const current = inspectAdmittedIntentState(this.#state(writer), record.submission.intentId, this.#now());
            if (current.status !== "ADMITTED" || !sameHead(current.admissionHead, record.admissionHead)) throw new Error("Original durable admission changed.");
            this.#assertAdapterProfile(record.identity);
            const matches = acknowledgment !== undefined
              ? current.consumption !== undefined && hashOf(current.consumption.evidenceReference) === hashOf(evidence) && hashOf(current.consumption.acknowledgment) === hashOf(acknowledgment)
              : noEffect !== undefined && current.terminal?.status === "FAILED" && hashOf(current.terminal.evidenceReference) === hashOf(evidence) && hashOf(current.terminal.noEffect) === hashOf(noEffect);
            if (!matches) throw new Error("Matching durable outcome changed before trusted return.");
            return Object.freeze({ status: disposition.status, disposition, recorded: true, head: current.head });
          }));
          if ("refused" in validating) {
            if (!(await waitForWriterTurn(budget, this.store, "record-check-lock-wait", waits++))) throw validating.refused;
            await this.#renewBeforeRetry();
            continue;
          }
          return validating.value;
        } catch (error) { if (isWitnessRenewalFailure(error)) throw error; if (await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.())) { rerun = true; continue; } return unknownOutcome("The matching durable outcome could not be validated.", record.identity, causeOf("record-validate", error)); }
      }
      let signed: CanonicalEvent;
      try {
        const signer = this.#recordSigner!;
        const hash = lifecycleAuthorizationHash(prepared.domain, prepared.event, prepared.head, signer.binding);
        { const hook = h2BeforeAwait("settlement-sign"); if (hook !== undefined) await hook; }
        const signature = await signer.signHash(hash);
        signed = Object.freeze({ ...prepared.event, data: Object.freeze({ ...prepared.event.data, recordAuthorization: Object.freeze({ ...signer.binding, hash, signature }) }) });
      } catch (error) { if (isWitnessRenewalFailure(error)) throw error; return unknownOutcome("The record signer failed; the acknowledgment or no-effect outcome is not recorded yet.", record.identity, causeOf("record-sign", error)); }
      { const renewal = this.#renewWitness?.(); if (renewal !== undefined) await renewal; }
      try {
        const appending = enterWriter((started) => withValidationBoundary(this.store, "V2", (writer) => { started();
          const state = this.#state(writer);
          if (!sameHead(state.head, prepared.head)) return undefined;
          // r14b-2: once the operation has waited, its deadline is checked again immediately before the append.
          if (writerBudgetSpent(budget, rerun)) return "spent" as const;
          const appended = writer.appendAtExpectedHead(signed, prepared.head);
          h2Mark("OUTCOME_APPEND");
          return appended;
        }));
        if ("refused" in appending) {
          // Restart from the prepare step: re-prepared at the fresh time, signed again and the witness read renewed.
          if (!(await waitForWriterTurn(budget, this.store, "record-append-lock-wait", waits++))) throw appending.refused;
          await this.#renewBeforeRetry();
          continue;
        }
        const head = appending.value;
        if (head === "spent") return unknownOutcome("The acknowledgment or simulator no-effect outcome could not be durably recorded.", record.identity, budgetSpent("record-append"));
        if (head !== undefined) return Object.freeze({ status: disposition.status, disposition, recorded: true, head });
      } catch (error) { if (isWitnessRenewalFailure(error)) throw error; if (await renewOnceAfterEntryExpiry(budget, error, () => this.#renewWitness?.())) { rerun = true; continue; } return unknownOutcome("The acknowledgment or simulator no-effect outcome could not be durably recorded.", record.identity, causeOf("record-append", error)); }
      moves += 1;
    }
    return unknownOutcome("The history kept moving while the record was being signed.", record.identity);
  }

  /** Read-only recovery: retained evidence is re-recorded from replay facts; the adapter is asked to reconcile, never to submit. */
  reconcile(intentId: string): Promise<InvocationResult> {
    // The operation's own budget; the budget scope's promise is returned as it is (r14b-8: no microtask added).
    return withWriterBudget(() => this.#reconcile(intentId));
  }
  async #reconcile(intentId: string): Promise<InvocationResult> {
    // QUERY's entry and the adapter wrapper's projection read share the operation's budget. A projection read refused at entry
    // (WriterLockRefused, execution.ts) is waited for here ("reconcile-projection-lock-wait"), the witness read renewed, and
    // QUERY run again on the fresh state before the adapter is asked (r14b-5): an outcome another handle recorded meanwhile is
    // answered as recorded. The adapter is called outside every retry.
    const budget = writerBudget();
    // MR-298: at most one renewal for a witness read that expired before the adapter projection read (bounded; no new loop).
    // It is the operation's one renewal (budget.witnessRetried, set by #renewWithinBudget): an operation that already renewed at
    // another entry (the open, a recording) does not renew here again.
    for (let projectionWaits = 0; ; ) {
      let record: InvocationRecord;
      try {
        // Retained terminal/consumption answers may return without asking the
        // adapter. They are trusted observations, never cheap preparation.
        const query = () => enterWriter((started) => withValidationBoundary(this.store, "QUERY", (writer) => { started();
          const state = this.#state(writer);
          // An owner-signed closure is terminal even though it is not an adapter outcome.
          // Never ask the adapter to reconcile an admission already closed this way.
          const lapse = state.admissionLapses.get(intentId);
          if (lapse !== undefined) {
            if (!isRecord(lapse.evidenceReference)) throw new Error("The admission-lapse evidence is unavailable.");
            return { closed: true as const, head: state.head, evidence: lapse.evidenceReference };
          }
          const current = inspectAdmittedIntentState(state, intentId, state.head.canonicalTime);
          if (current.status !== "ADMITTED") throw new Error("No original admission.");
          const identity = identityFor(state, current);
          this.#assertAdapterProfile(identity);
          // A terminal or retained result needs no portable history or adapter call.
          const retained = current.terminal !== undefined || current.consumption !== undefined;
          const submission = retained ? undefined : submissionFor(state.events, current, state);
          return { current, identity, submission };
        }));
        // MR-298: a QUERY refused because the witness read expired (WITNESS_UNAVAILABLE, NOT_CHECKED; before the adapter is
        // asked) is renewed once and run again; the same single renewal as the projection read's, inside the deadline. The
        // success path stays synchronous (no added microtask); only the expired path awaits the renewal.
        const tryQuery = (): { entry: ReturnType<typeof query> } | { expired: unknown } => {
          try { return { entry: query() }; }
          catch (error) {
            if (budget.witnessRetried === true || !isStoreWitnessNotChecked(error) || writerDeadlinePassed(budget)) throw error;
            return { expired: error };
          }
        };
        let tried = tryQuery();
        if ("expired" in tried) {
          // pre97: false means the deadline timer won (the renewal's own result), named as that; a clock check made afterwards can
          // still read just short of the deadline (a timer and performance.now() are separate clocks), as at the adapter call below.
          if (!(await this.#renewWithinBudget(budget))) return unknownOutcome(RECONCILE_DEADLINE);
          tried = { entry: query() };
        }
        let entry = tried.entry;
        for (let waits = 0; "refused" in entry; waits += 1) {
          // MR-298 (3): the bound spent at a busy lock is named as that, not as a missing admission.
          if (!(await waitForWriterTurn(budget, this.store, "reconcile-lock-wait", waits))) return unknownOutcome("The history's writer lock stayed busy past the wait bound; the recovery was not decided.");
          await this.#renewBeforeRetry();
          let again = tryQuery();
          if ("expired" in again) {
            if (!(await this.#renewWithinBudget(budget))) return unknownOutcome(RECONCILE_DEADLINE);
            again = { entry: query() };
          }
          entry = again.entry;
        }
        const observed = entry.value;
        if (observed.closed === true) return Object.freeze({ status: "TERMINAL", head: observed.head, evidence: observed.evidence });
        const { current, identity } = observed;
        if (current.terminal !== undefined && current.terminal.status !== "FAILED") return Object.freeze({ status: "TERMINAL", head: current.head, evidence: current.terminal.evidenceReference });
        const retained = current.terminal?.status === "FAILED" ? current.terminal : current.consumption;
        if (retained !== undefined) {
          const typed = current.terminal?.status === "FAILED" ? { noEffect: current.terminal.noEffect } : { acknowledgment: current.consumption?.acknowledgment };
          const disposition = captureDisposition({ status: "RETRY", idempotencyKey: identity.idempotencyKey, submissionFingerprint: identity.submissionFingerprint, retainedEvidence: retained.evidenceReference, ...typed }, identity);
          if (disposition.status !== "RETRY") throw new Error("Retained evidence is not a retry.");
          return Object.freeze({ status: "RETRY", recorded: true, head: current.head, disposition });
        }
        if (observed.submission === undefined) throw new Error("The original submission is unavailable.");
        record = Object.freeze({ submission: observed.submission, identity, admissionHead: current.admissionHead });
      } catch (error) {
        if (isWitnessRenewalFailure(error)) throw error;
        // MR-464: QUERY refused because the witness read expired, and not renewed (the deadline passed, or the operation's one
        // renewal was already spent), is named as that, not as a missing admission.
        if (isStoreWitnessNotChecked(error) && writerDeadlinePassed(budget)) return unknownOutcome(RECONCILE_DEADLINE);
        if (isStoreWitnessNotChecked(error) && budget.witnessRetried === true) return unknownOutcome(RECONCILE_SECOND_EXPIRY);
        return unknownOutcome("The original durable admission is unavailable.");
      }
      let disposition!: AdapterSubmissionResult, refused = false, expired = false;
      try {
        this.#assertAdapterProfile(record.identity);
        // r14b-2: once the operation has waited, its deadline is checked again immediately before the adapter call.
        // MR-299: after a spent witness renewal the deadline is checked here (for every caller) and again inside the gateway
        // wrapper, immediately before the adapter call.
        // The renewal is the operation's (budget.witnessRetried: this reconcile's own, or one spent earlier in the operation).
        if (writerBudgetSpent(budget, budget.witnessRetried === true)) return unknownOutcome(RECONCILE_DEADLINE, record.identity);
        disposition = captureDisposition(await h2Await("coordinators/reconcile/withinPhase:1", () => (withinPhase(record.submission, () => this.adapter.reconcile(record.submission)))), record.identity);
        if (disposition.status === "SUBMITTED" || disposition.status === "FAILED") throw new Error("Reconciliation returned a new-submission disposition.");
      } catch (error) {
        // MR-298: only a refusal raised before the adapter was asked is retried; an error from the adapter itself (any effect
        // possible) stays OUTCOME_UNKNOWN.
        if (isWrapperProjectionWitnessExpired(error)) expired = true;
        else if (isWrapperDeadlinePassed(error)) return unknownOutcome(RECONCILE_DEADLINE, record.identity);
        else if (!isWrapperLockRefused(error)) return unknownOutcome("Retained adapter evidence is unavailable or invalid.", record.identity);
        else refused = true;
      }
      finally { retire(record.submission); }
      if (expired) {
        if (writerDeadlinePassed(budget)) return unknownOutcome(RECONCILE_DEADLINE, record.identity);
        if (budget.witnessRetried === true) return unknownOutcome(RECONCILE_SECOND_EXPIRY, record.identity);
        if (!(await this.#renewWithinBudget(budget))) return unknownOutcome(RECONCILE_DEADLINE, record.identity);
        continue;
      }
      if (refused) {
        if (!(await waitForWriterTurn(budget, this.store, "reconcile-projection-lock-wait", projectionWaits++))) return unknownOutcome(RECONCILE_PROJECTION_LOCK, record.identity);
        await this.#renewBeforeRetry();
        continue;
      }
      { const renewal = this.#renewWitness?.(); if (renewal !== undefined) await renewal; }
      return this.#recordDisposition(record, disposition);
    }
  }

  async commit(prepared: unknown): Promise<DurableAdmissionResult> {
    const admission = this.admit(prepared);
    if (admission.status === "ADMITTED") return Object.freeze({ admission, invocation: await h2Await("coordinators/commit/this.invoke:1", () => (this.invoke(admission.capability))) });
    if (admission.status === "NOT_ADMITTED" && admission.result.status === "RETRY") {
      const intentId = admission.result.intentId;
      return Object.freeze({ admission, invocation: await h2Await("coordinators/commit/this.reconcile:1", () => (this.reconcile(intentId))) });
    }
    return Object.freeze({ admission });
  }

  async execute(input: unknown): Promise<DurableAdmissionResult> { return this.commit(this.prepare(input)); }
}

// ---------------------------------------------------------------- receipts (spec 03 §J.5)
export type DurableReceiptRecordResult = ReceiptRecordAdmissionResult | Readonly<{ status: "UNAVAILABLE"; recordMayHavePersisted: boolean; reason: string }>;
const unavailable = (recordMayHavePersisted: boolean): DurableReceiptRecordResult =>
  Object.freeze({ status: "UNAVAILABLE", recordMayHavePersisted, reason: "Receipt persistence could not be established; inspect the durable history before another attempt." });
const capturedHead = (value: unknown): HistoryHead | undefined => {
  if (!isRecord(value) || !exactKeys(value, ["hash", "position", "canonicalTime"]) || typeof value.hash !== "string" || !/^0x[0-9a-f]{64}$/.test(value.hash)) return undefined;
  const u53 = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && !Object.is(n, -0);
  return u53(value.position) && u53(value.canonicalTime) ? Object.freeze({ hash: value.hash as ContentHash, position: value.position, canonicalTime: value.canonicalTime }) : undefined;
};

/** Artifact-aware local producer; the configured store supplies conditional persistence. */
export class DurableReceiptCoordinator {
  readonly store: EventStore;
  readonly #replay: ReplayFn;
  constructor(store: EventStore, options: Readonly<{ replay?: ReplayFn }> = {}) { this.store = store; this.#replay = options.replay ?? replayEvents; }

  /** The proposal is computed from `input.events` (replayed once); the store only persists it. */
  record(input: unknown): DurableReceiptRecordResult {
    let proposal: ReceiptRecordProposal;
    try { proposal = proposeReceiptRecord(input, this.#replay); } catch { return unavailable(false); }
    return this.#persist(proposal);
  }
  /**
   * `record` over a caller-supplied replayed `state` (typically the store's
   * `state()`) and the record input without `events`; never replays the history.
   */
  recordState(state: ReplayState, input: unknown): DurableReceiptRecordResult {
    let proposal: ReceiptRecordProposal;
    try { proposal = withOwnedStateRead(state,()=>proposeReceiptRecordState(state, input, this.#replay)); } catch { return unavailable(false); }
    return this.#persist(proposal);
  }

  #persist(proposal: ReceiptRecordProposal): DurableReceiptRecordResult {
    if (proposal.status !== "PROPOSED") return proposal;
    try {
      const acknowledged = capturedHead(this.store.appendAtExpectedHead(proposal.recordEvent, proposal.expectedHead));
      if (acknowledged === undefined || !sameHead(acknowledged, proposal.newHead)) return unavailable(true);
      return Object.freeze({ operationVersion: RECEIPT_RECORD_ADMISSION_VERSION, status: "ADMITTED", recordEvent: proposal.recordEvent, newHead: acknowledged, verification: proposal.verification });
    } catch (error) {
      if (isStoreConflict(error)) {
        const observedHead = capturedHead(error.observedHead);
        return observedHead === undefined ? unavailable(false) : Object.freeze({ operationVersion: RECEIPT_RECORD_ADMISSION_VERSION, status: "CONFLICT", expectedHead: proposal.expectedHead, observedHead });
      }
      // An append can fail before writing or after fsync but before acknowledging; neither proves non-persistence.
      return unavailable(true);
    }
  }
}
