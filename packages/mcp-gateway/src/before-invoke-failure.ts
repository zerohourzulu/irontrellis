import { codeOf } from "./data.ts";
import { operatorLine } from "./operator-output.ts";
import { H2_TRACE } from "#test-seams";
import { refusalShape } from "@ramex-labs/irontrellis/internal-memory/gateway";

const STAGES = ["dispatch-state", "stopping", "barrier-chain", "authority", "relay-begin", "connect", "verify",
  "post-verify", "reserve", "barrier-wait", "relay-after-wait"] as const;
export type GatewayFailureStage = typeof STAGES[number];
const CODES = ["ACCESS_NOT_CURRENT", "CLOCK_AHEAD_OF_READER", "CLOCK_INVALID", "RUNTIME_NOT_CURRENT",
  "UPSTREAM_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "WITNESS_UNAVAILABLE"] as const;

// A policy error is reported before wrapping. Only the new local wrapper is marked.
const reported = new WeakSet<object>();
const EXTRA = ["policy", "submit", "submit-stop", "anchored", "after-error"] as const;
type NoticeStage = GatewayFailureStage | typeof EXTRA[number];

function diagnostic(stage: NoticeStage, error: unknown, code?: string): void {
  const shape = refusalShape;
  const raw = stage === "policy" ? shape.ownData(error, "code") : code;
  try {
    if (!(error !== null && typeof error === "object" && reported.has(error))) {
      const at = STAGES.find(item => item === stage) ?? EXTRA.find(item => item === stage) ?? "unknown";
      operatorLine(shape.accessNotice("gateway", at, raw, error));
    }
  } catch { /* Operator output is best effort. */ }
  if (stage === "submit" || stage === "submit-stop" || stage === "anchored" || stage === "after-error") return;
  try {
    const record = Object.getOwnPropertyDescriptor(H2_TRACE, "record");
    if (record === undefined || !Object.hasOwn(record, "value") || typeof record.value !== "function") return;
    const label = CODES.find(item => item === raw) ?? "unknown";
    const at = stage === "policy" ? "policy" : STAGES.find(item => item === stage) ?? "unknown";
    record.value({ kind: "ACCESS_FAILURE", name: `gateway/${at}/${label}` });
  } catch { /* A diagnostic cannot change the public refusal. */ }
}

export function recordAnchoredFailure(error: unknown, code: string | undefined): void {
  diagnostic("anchored", error, code);
}

const ALARMS = ["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT", "WITNESS_SPLIT_VIEW"] as const;
/** The code when it says that this history and what a witness or the owner's own record knows do not fit together. */
export const historyAlarm = (code: string | undefined): string | undefined => ALARMS.find(item => item === code);
/** An alarm found by the look into the history after a call met an error. */
export function recordHistoryAlarm(error: unknown, code: string): void {
  diagnostic("after-error", error, code);
}

const ranOut = new WeakSet<object>();
/** Whether a call ended because the witness's answer had run out: as that error itself, or as the refusal of the access check that met it. */
export const answerRanOut = (error: unknown): boolean =>
  codeOf(error) === "WITNESS_UNAVAILABLE" || error !== null && typeof error === "object" && ranOut.has(error);
export function recordPolicyFailure(error: unknown, wrapper?: object): void {
  if (wrapper !== undefined && codeOf(error) === "WITNESS_UNAVAILABLE") ranOut.add(wrapper);
  try {
    if (wrapper !== undefined) reported.add(wrapper);
    diagnostic("policy", error);
  } catch { /* Preserve the refusal even if classification fails. */ }
}

const byServer = new WeakSet<object>();
/** An error of the tool server itself: it could not be started, or gave no usable answer to the question for its tool list. Nothing of the call was written by then. */
export function serverFailure<E>(error: E): E { if (error !== null && typeof error === "object") byServer.add(error); return error; }
export const isServerFailure = (error: unknown): boolean => error !== null && typeof error === "object" && byServer.has(error);

export const closedReason = (error: unknown, stage?: GatewayFailureStage | "submit" | "submit-stop"): string => {
  // upstream.ts and the pool have told the operator which server it was, and why.
  if (isServerFailure(error)) return "UPSTREAM_UNAVAILABLE";
  const code = codeOf(error);
  if (code !== undefined && (code.startsWith("RELAY_") || ["ANCHOR_EXPIRED", "ANCHORED_ADMISSION_MISSING", "REPORT_HEAD_BEFORE_ADMISSION", "REPORT_HEAD_MISMATCH", "COMMITTED_WITH_FINDING", "WRITE_UNCONFIRMED", "STORAGE_RECOVERED"].includes(code))) return code;
  if (["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(code ?? "")) return "HISTORY_DIVERGED";
  const reason = ["STOPPED", "ADMISSION_MISMATCH", "HISTORY_DIVERGED", "INTENT_NOT_OPEN", "RESUME_HORIZON", "DELAYED", "STORAGE_UNAVAILABLE", "TOOL_CHANGED", "CATALOG_LIMIT", "CATALOG_CONFLICT", "DISPATCH_STARTED", "UPSTREAM_RATE_LIMIT"].includes(code ?? "") ? code! : "ACCESS_NOT_CURRENT";
  if (stage !== undefined && reason === "ACCESS_NOT_CURRENT") diagnostic(stage, error, code);
  return reason;
};

export function gatewayBeforeInvokeFailure(error: unknown, stage: GatewayFailureStage) {
  return { status: "NOT_DISPATCHED" as const, reason: closedReason(error, stage) };
}
