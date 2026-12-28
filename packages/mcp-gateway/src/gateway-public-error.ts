import type { InvocationResult } from "@ramex-labs/irontrellis";
import type { UpstreamResult } from "./upstream.ts";
import { GatewayError, codeOf, innerOf } from "./data.ts";
import { CLIENT_STEPS, CORE_REFUSAL_ROWS } from "./refusal-rows.ts";
import { UpstreamRateLimited } from "./stdio.ts";
import { STORAGE_REMEDIES } from "./storage-generation.ts";
import { historyReaderText, LINE_REFUSAL_TEMPLATES } from "./history-reader-text.ts";

export type GatewayResult = Readonly<{ status: string; reason?: string; operationId?: string; upstreamResult?: UpstreamResult; [key: string]: unknown }>;

/** Core's results of a call (canonicalDisposition), and whether each says that the history holds the call's outcome. Each one is named, so
 * a new result in Core does not compile until it is judged here. */
const OUTCOME_RECORDED: Readonly<Record<InvocationResult["status"], boolean>> = {
  SUBMITTED: true, FAILED: true, RETRY: true, TERMINAL: true,
  NOT_INVOKED: false, OUTCOME_UNKNOWN: false, IDEMPOTENCY_FINGERPRINT_CONFLICT: false,
};
/** False for everything else too: an answer without a result of Core's claims no recorded outcome. */
export const outcomeRecorded = (disposition: unknown): boolean =>
  typeof disposition === "string" && Object.hasOwn(OUTCOME_RECORDED, disposition) && OUTCOME_RECORDED[disposition as InvocationResult["status"]];

/** GATEWAY-RATE-01: a call refused before anything was recorded or sent. */
export const RATE_LIMIT_BEFORE_DISPATCH = "Refused before dispatch: the upstream frame rate (GATEWAY-RATE-01: 1,024 frames in any 60 s) is used up. Nothing was recorded or sent; make the call again after retryAfterSeconds.";

const SAFE_CODES: ReadonlySet<string> = new Set([
  "CAPACITY_CONTROL_ONLY", "CAPACITY_EVENT_LIMIT", "CAPACITY_RESERVED", "CAPACITY_INCOMPATIBLE", "INVALID_INPUT", "TOOL_CHANGED", "CATALOG_LIMIT", "CATALOG_CONFLICT",
  "RUNTIME_NOT_CURRENT", "OPERATION_CONFLICT", "HISTORY_CONFLICT", "HISTORY_LIMIT", "HISTORY_FILE_LIMIT", "ROLLBACK_DETECTED", "SIGNER_FAILED", "STORAGE_UNAVAILABLE",
  "INSPECTION_DENIED", "UNKNOWN_TOOL", "INVALID_ARGUMENTS", "PROFILE_MISMATCH", "CLOCK_INVALID", "ACCESS_NOT_CURRENT", "NOT_A_JOB", "RESPONSE_LIMIT", "UNSUPPORTED_RESULT",
  "UPSTREAM_UNAVAILABLE", "HOST_NOT_OWNED", "KEY_UNAVAILABLE", "WRITE_UNCONFIRMED", "TRANSITION_REJECTED", "CLOCK_AHEAD_OF_READER", "FORMAT_READ_ONLY", "HISTORY_IDENTITY_MISMATCH", "WITNESS_UNAVAILABLE",
  "CHALLENGE_PROFILE_READ_ONLY", "INVALID_HISTORY", "UPSTREAM_RATE_LIMIT",
]);
function isSafeCode(code: string): boolean { return SAFE_CODES.has(code); }
/**
 * Item 5 of the H2 findings (Astra 20261110T022257Z): EVERY core error code has an explicit public form, so a core refusal
 * met on the pooled path is never flattened into GATEWAY_UNAVAILABLE. Each entry is the core code and one fixed, path-free
 * sentence (never the error's own message, which may hold a path or record content). INVALID_HISTORY also carries the
 * core's plain reason and record position (historyRefusal). COMMITTED_WITH_FINDING is not a refusal and is handled first.
 * refusal-codes.test.mjs reads the core's IronTrellisErrorCode list and fails on any code missing here.
 */
export const CORE_REFUSALS: Readonly<Record<string, string>> = Object.freeze({
  CAPACITY_RESERVED: "the history's control-event reserve is reached; only control events can be written",
  CAPACITY_INCOMPATIBLE: "the capacity settings are incompatible with this history",
  CAPACITY_EVENT_LIMIT: "the event is larger than this history's per-event bound allows",
  CAPACITY_BATCH_UNSUPPORTED: "batched writes are not supported for this history",
  CAPACITY_EXPECTED_HEAD_REQUIRED: "this write needs an expected head",
  INVALID_INPUT: "the request was not valid",
  OUTPUT_LIMIT_EXCEEDED: "The evidence for this permission check is too large to return. The call was refused.",
  INVALID_HISTORY: "the history failed verification",
  HISTORY_LIMIT: "the history has reached a limit",
  HISTORY_EXISTS: "a history already exists at the configured location",
  PROFILE_MISMATCH: "the history does not match the gateway's configured profile",
  CLOCK_INVALID: "the clock reading was not valid",
  HISTORY_CONFLICT: "another writer changed the history; retry the call",
  POLICY_EVIDENCE_UNAVAILABLE: "the policy evidence needed for this call is unavailable",
  RUNTIME_NOT_CURRENT: "the runtime admission is not current",
  OPERATION_CONFLICT: "this operation conflicts with one already recorded",
  SIGNER_FAILED: "the signer did not sign",
  RECEIPT_UNAVAILABLE: "the receipt is unavailable",
  TRANSITION_REJECTED: "the history's rules decline this transition",
  READ_UNAVAILABLE: "the history could not be read",
  WRITE_UNCONFIRMED: "the write could not be confirmed",
  ROLLBACK_DETECTED: "the history is behind a head already seen (rollback)",
  CONTROL_AUTHORIZATION_INVALID: "the control authorization is not valid",
  KEY_UNAVAILABLE: "a required key is unavailable",
  KEY_MISMATCH: "the supplied key does not match the required key",
  CAPACITY_CONTROL_ONLY: "only control events can be written now",
  HISTORY_FILE_LIMIT: "the history file has reached its size limit",
  MIGRATION_UNSUPPORTED: "this migration is not supported",
  KEY_EXISTS: "a key already exists at the configured location",
  ANCHOR_LOG_UNREADABLE: "the anchor log could not be read",
  WITNESS_UNREADABLE: "the witness state could not be read",
  WITNESS_STATE_CONFLICT: "The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again.",
  WITNESS_UNAVAILABLE: "a required witness is unavailable",
  WITNESS_SPLIT_VIEW: "the witnesses report different heads (split view)",
  WITNESS_REJECTED: "a witness rejected the head",
  FORMAT_READ_ONLY: "the history's format is read-only for writes",
  CHALLENGE_PROFILE_READ_ONLY: "the process runs a verify-only profile; nothing is written",
  MIGRATION_MARKER_INVALID: "the migration marker is not valid",
  SNAPSHOT_STALE: "the snapshot was stale and is rebuilt from the history",
  HISTORY_IDENTITY_MISMATCH: "the file is not the history this gateway is configured for",
  ATTESTED_STATE_ROOT_MISMATCH: "an owner attestation names a state root this history does not have",
  ATTESTED_HEAD_COMMITMENT_MISMATCH: "an owner attestation names a head this history does not have",
  CHECKPOINT_MISMATCH: "a checkpoint disagrees with the history's own state",
  DISPOSITION_NOT_RECORDED: "an override's disposition was not recorded",
  COMMITTED_WITH_FINDING: "the write was committed and a later check found a problem",
  DUTY_WRITER_REQUIRED: "this write needs the duty writer",
  CAPACITY_EXCEEDED: "a hard capacity limit is reached",
  EFFECT_LIMIT: "the intent has reached its effect limit",
  COUNTERPARTY_SIGNATURE_INVALID: "the counterparty signature does not verify",
  REFUSAL_NOT_REPRODUCED: "the recorded refusal could not be reproduced",
  CLOCK_AHEAD_OF_READER: "the history's clock is ahead of this reader",
  SESSION_FENCED: "the session is fenced",
  OBSERVATION_DUPLICATE: "this observation is already recorded",
  TRANSITION_INVALID: "the transition is not valid",
});
/** f22 step 2 (route C; MR-173): CORE_REFUSALS gains {nextStep, effect} per code in CORE_REFUSAL_ROWS (refusal-rows.ts), the same key set. */
export { CORE_REFUSAL_ROWS } from "./refusal-rows.ts";
/** f22 G7 (Q1): the codes whose innermost closed subreason may reach an MCP client as errorReason. Default closed; each
 * promotion is reviewed by Astra-Sec. STORAGE_UNAVAILABLE's subreasons are closed tokens it already names in storageReason;
 * in session it gives the loader's pair, as inspect does (§6). */
const CLIENT_ERROR_REASON: ReadonlySet<string> = new Set(["STORAGE_UNAVAILABLE"]);
/** MR-175: the effect sentence an MCP client reads (the effect token never leaves). */
const RECORDED_CODES: ReadonlySet<string> = new Set(["COMMITTED_WITH_FINDING", "DISPOSITION_NOT_RECORDED", "WRITTEN_UNATTESTED", "WRITTEN_PENDING"]);
/**
 * H2 (FABLE-REVIEW-01, MR-212): what the call site knows about this call's dispatch to the upstream tool. publicError cannot
 * know it, so it never assumes it: "Nothing was dispatched." is said only for NOT_DISPATCHED, which a call site passes only
 * where the request was not written (and, for a recorded execution, no attempt file is present). DISPATCHED: the request
 * was written to the upstream tool (it may have acted on it). UNKNOWN (the default): neither is proven.
 */
export type DispatchState = "NOT_DISPATCHED" | "DISPATCHED" | "UNKNOWN";
const NOTHING_DISPATCHED = "Nothing was dispatched.";
/** TWO-GATEWAYS-1: what a client and an operator read when another writer kept the history's writer lock past the wait. */
/**
 * TWO-GATEWAYS-5: what a client reads when Core did not admit a recorded call (NOT_ADMITTED). The words speak of this run only:
 * a declaration may be in the history, so nothing is said about what the history holds, and no mayHaveCommitted. `first`: the
 * gateway found no admission of this operation before the run and none after it. Without that (a retry, where an earlier
 * admission may exist), where the admission may have been written, and for every other cause: no words and no advice, as before.
 */
export function notAdmittedWords(admission: unknown, first: boolean, mode: "exactly-once" | "per-call"): Readonly<Record<string, unknown>> {
  if (!first) return {};
  const a = admission as { status?: unknown; admissionMayHavePersisted?: unknown; result?: { status?: unknown } } | null | undefined;
  const job = "Check the status of this job. If it is safe to retry, run the same job again. Do not create another job.";
  // A conflict that Core names is the one cause after which a per-call client is told to make the call again.
  if (a?.status === "NOT_ADMITTED" && a.result?.status === "CONFLICT") return { reason: "HISTORY_CONFLICT", detail: "The history changed before admission. This run did not dispatch the call.", nextStep: mode === "per-call" ? "Make the call again." : job };
  // Cause not known here (a busy writer lock, a history that moved, storage that failed all arrive alike): a per-call client gets no advice.
  if (a?.status === "UNAVAILABLE" && a.admissionMayHavePersisted === false) return { reason: "GATEWAY_UNAVAILABLE", detail: "This run did not dispatch the call. A declaration may already be recorded.", ...(mode === "per-call" ? {} : { nextStep: job }) };
  return {};
}
export const WRITER_BUSY_DETAIL = "another program was writing to this gateway's history and did not finish within the time the gateway waits";
const DISPATCHED_OUTCOME = "This call reached the upstream tool, which may have acted on it: do not repeat it before the operator of this gateway has checked what it did.";
const POSSIBLE_OUTCOME = "This call may have been committed: do not repeat it before the operator of this gateway has checked the history.";
/** The client step wherever the call may have taken effect: never one that invites the same call again (FABLE-REVIEW-01 H2). */
const NO_REPEAT_STEP = "Do not repeat this call. Ask the operator of this gateway to check what it did first.";
/** An owner key change of the history is under way: the witnesses may be well, and only the owner can finish it (witness-operations.md §7.1). No command here: the agent reads this. */
const KEY_CHANGE_DETAIL = "an owner key change of this gateway's history is not finished";
const KEY_CHANGE_STEP = "Ask the operator of this gateway to have the owner finish that key change, then make the call again.", KEY_CHANGE_NO_REPEAT = "Do not repeat this call. Ask the operator of this gateway to check what it did, and to have the owner finish that key change.";
const clientOutcome = (code: string | undefined, mayHaveCommitted: boolean, dispatch: DispatchState): string => code !== undefined && RECORDED_CODES.has(code) ? "The change was recorded."
  : dispatch === "DISPATCHED" ? DISPATCHED_OUTCOME
  // Astra 20261213T041451Z section C: a witness side-file conflict may have replaced the side file, whatever its reason: possible.
  : mayHaveCommitted || code === "WRITE_UNCONFIRMED" || code === "WITNESS_STATE_CONFLICT" || dispatch === "UNKNOWN" ? POSSIBLE_OUTCOME : NOTHING_DISPATCHED;
/** H2: a step that invites the call again is replaced where the call may have taken effect; a "do not repeat" step stays. */
const clientStepFor = (step: string, outcome: string): string => outcome === NOTHING_DISPATCHED || /^Do not repeat/.test(step) ? step : NO_REPEAT_STEP;
/**
 * H2 bar G5 (refusal parity; the Coordinator, 10 Nov 2026): a history the core finds invalid DURING a session is refused with the
 * core's own code and reason, as a fresh open reports it, not as GATEWAY_UNAVAILABLE. Only one of Core's fixed reader texts is
 * passed ("record 1643: record integrity check failed", "history file has an incomplete record"; MR-318: Core's allow-list,
 * historyReaderText, replacing the lower-case shape check, which let a history's own identifiers through); anything else keeps
 * the code and drops the text.
 */
function historyRefusal(error: unknown): Readonly<{ detail?: string; position?: number }> {
  const e = error as { message?: unknown; detail?: unknown } | null;
  const message = typeof e?.message === "string" ? e.message : "";
  const position = (e?.detail as { position?: unknown } | null | undefined)?.position;
  const at = typeof position === "number" && Number.isSafeInteger(position) && position >= 0 ? position : undefined;
  // MR-346 (a): a line Core refuses as rewritten by another tool: Core's short finding and its closed code, with no command and no
  // restore advice (the agent stops and reports the code to its operator; the operator's surfaces name the command).
  const line = lineRefusalOf(error);
  return {
    ...(line !== undefined ? { detail: `The history file is not as IronTrellis wrote it: ${at === undefined ? "" : `record ${at}: `}${line.finding} Code: ${line.code}.` }
      : historyReaderText(message) !== undefined ? { detail: historyReaderText(message)! } : {}),
    ...(at === undefined ? {} : { position: at }),
  };
}
/** MR-346 (a): the line refusal (DUPLICATE_KEY, NOT_CANONICAL, LINE_ENDING) Core's detail.reason names, with its short finding. */
function lineRefusalOf(error: unknown): Readonly<{ code: string; finding: string }> | undefined {
  // Own data properties only (no getter runs), as the other surfaces read Core's detail.
  const own = (o: unknown, k: string): unknown => { if (o === null || typeof o !== "object") return undefined; const d = Object.getOwnPropertyDescriptor(o, k); return d !== undefined && Object.hasOwn(d, "value") ? d.value : undefined; };
  const reason = own(own(error, "detail"), "reason");
  if (typeof reason !== "string" || !Object.hasOwn(LINE_REFUSAL_TEMPLATES, reason)) return undefined;
  return { code: reason, finding: (LINE_REFUSAL_TEMPLATES as Readonly<Record<string, Readonly<{ finding: string }>>>)[reason]!.finding };
}
/** The bounded public form of any failure; unknown codes become GATEWAY_UNAVAILABLE. `dispatch`: what the call site knows of
 * this call's dispatch (FABLE-REVIEW-01 H2); a caller that does not know passes nothing, and the outcome then never says nothing was dispatched. */
export function publicError(error: unknown, dispatch: DispatchState = "UNKNOWN"): GatewayResult {
  const code = codeOf(error);
  // CHECKPOINT-OUTCOME-01: the record IS committed and a step after it found a problem (rollback or tamper evidence). Never
  // a refusal and never "unknown": its own status, so no client re-submits it (a re-submission would duplicate the record).
  if (code === "COMMITTED_WITH_FINDING") {
    const detail = (error as { detail?: { finding?: { code?: unknown } } } | null)?.detail;
    const finding = typeof detail?.finding?.code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(detail.finding.code) ? detail.finding.code : "UNKNOWN";
    // f22 G7 (MR-175): keys added only; the client is told the call is recorded and must not be repeated.
    return { status: "COMMITTED_WITH_FINDING", reason: finding, committed: true, mayHaveCommitted: true, nextStep: CORE_REFUSAL_ROWS.COMMITTED_WITH_FINDING.clientStep, outcome: "The change was recorded." };
  }
  const mayHaveCommitted = (code === "OPERATION_CONFLICT" && dispatch === "UNKNOWN") || (error !== null && typeof error === "object" && (error as { mayHaveCommitted?: unknown }).mayHaveCommitted === true);
  // A-185.3 (fail closed): the read-only refusal on an opted-in older file names its remedy (a fixed sentence, no path).
  // Version set 2.4 (design 02 §2.4, §2.6): a storage refusal names its reason and the fixed remedy for it.
  const storageReason = error instanceof GatewayError && error.reason !== undefined && Object.hasOwn(STORAGE_REMEDIES, error.reason)
    && (error.code === "STORAGE_UNAVAILABLE" || (error.code === "FORMAT_READ_ONLY" && error.reason === "STORAGE_GENERATION_REQUIRED"))
    ? error.reason as keyof typeof STORAGE_REMEDIES : undefined;
  const remedy = storageReason !== undefined ? { storageReason, remedy: STORAGE_REMEDIES[storageReason] }
    : error instanceof GatewayError && error.code === "FORMAT_READ_ONLY" && error.detail !== undefined ? { remedy: READ_ONLY_REMEDY } : {};
  if (error instanceof UpstreamRateLimited && error.reason === "BEFORE_DISPATCH") {
    return { status: "REFUSED", reason: "UPSTREAM_RATE_LIMIT", mayHaveCommitted: false, dispatchPerformed: false, retryAfterSeconds: error.retryAfterSeconds, notice: RATE_LIMIT_BEFORE_DISPATCH };
  }
  // f22 G7 (MR-173, MR-175): every refusal gains a next step addressed to the operator (naming no command the agent could run)
  // and its effect sentence; errorReason only for the opt-in codes (Q1).
  const outcome = clientOutcome(code, mayHaveCommitted, dispatch);
  // H2: a call whose request was written says so (keys added only); its outcome at the upstream tool is not proven.
  const dispatched = dispatch === "DISPATCHED" ? { dispatchPerformed: true, externalOutcome: "NOT_PROVEN" } : {};
  if (code !== undefined && Object.hasOwn(CORE_REFUSALS, code)) {
    const history = code === "INVALID_HISTORY" ? historyRefusal(error) : {};
    // MR-346 (a): for a line refusal the agent's step is to stop and report the code to its operator (no command it could run).
    const line = code === "INVALID_HISTORY" ? lineRefusalOf(error) : undefined;
    const keyChange = code === "WITNESS_UNAVAILABLE" && (error as { detail?: { reason?: unknown } }).detail?.reason === "ROTATION_PENDING";
    const step = line !== undefined ? `Stop, and report ${line.code} to the operator of this gateway.` : keyChange ? outcome === NOTHING_DISPATCHED ? KEY_CHANGE_STEP : KEY_CHANGE_NO_REPEAT : (CORE_REFUSAL_ROWS as Readonly<Record<string, { clientStep: string }>>)[code]!.clientStep;
    // H2: HISTORY_CONFLICT's fixed sentence ends "retry the call"; where the call may have taken effect that clause is dropped.
    const detail = code === "OUTPUT_LIMIT_EXCEEDED" && outcome === NOTHING_DISPATCHED
      ? "The evidence for this permission check is too large to return. The call was refused and nothing was sent."
      : keyChange ? KEY_CHANGE_DETAIL
      : outcome === NOTHING_DISPATCHED ? CORE_REFUSALS[code]! : CORE_REFUSALS[code]!.replace(/; retry the call$/, "");
    // A side-file conflict names its closed subreason (OUTSIDE_CHANGE, WITNESS_LOCK_LOST, POLICY_CHANGED, ...) as errorReason.
    const conflictReason = code === "WITNESS_STATE_CONFLICT" ? (error as { detail?: { reason?: unknown } } | null)?.detail?.reason : undefined;
    const errorReason = typeof conflictReason === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(conflictReason) ? { errorReason: conflictReason } : {};
    return { status: "REFUSED", reason: code, mayHaveCommitted, ...dispatched, detail, ...errorReason, ...remedy, ...history, nextStep: clientStepFor(step, outcome), outcome };
  }
  // TWO-GATEWAYS-1: a busy writer lock (STORE_BUSY) with nothing sent keeps the reason GATEWAY_UNAVAILABLE and names its cause in
  // fixed words (never the error's own message, which holds a path and a process). Where the call may have been sent, nothing changes.
  if (code === "STORE_BUSY" && outcome === NOTHING_DISPATCHED) return { status: "REFUSED", reason: "GATEWAY_UNAVAILABLE", mayHaveCommitted, detail: WRITER_BUSY_DETAIL + "; make the call again", nextStep: "Make the call again.", outcome };
  const reason = code !== undefined && SAFE_CODES.has(code) ? code : "GATEWAY_UNAVAILABLE";
  const inner = innerOf(error);
  const sub = CLIENT_ERROR_REASON.has(reason) && error instanceof GatewayError
    ? (inner?.lift === "transparent" ? inner.reason ?? inner.code : error.reason) : undefined;
  return { status: "REFUSED", reason, mayHaveCommitted, ...dispatched, ...remedy, ...(sub !== undefined && /^[A-Z][A-Z0-9_]{0,63}$/.test(sub) ? { errorReason: sub } : {}),
    nextStep: clientStepFor(CLIENT_STEPS[reason] ?? CLIENT_STEPS.GATEWAY_UNAVAILABLE!, outcome), outcome };
}
/** A-185.3: what an opted-in deployment on a legacy or format-1 file is told when a call must be recorded. */
export const READ_ONLY_REMEDY = "the history is legacy/format-1 and read-only (SPEC §16.1): calls that must be recorded are refused and nothing is dispatched; run `irontrellis migrate` to write";

export { isSafeCode, historyRefusal };
