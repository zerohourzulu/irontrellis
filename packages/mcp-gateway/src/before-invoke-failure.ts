import { codeOf } from "./data.ts";
import { H2_TRACE } from "#test-seams";
import { refusalShape } from "@ramex-labs/irontrellis/internal-memory/gateway";

const STAGES = ["dispatch-state", "stopping", "barrier-chain", "authority", "relay-begin", "connect", "verify",
  "post-verify", "reserve", "barrier-wait", "relay-after-wait"] as const;
export type GatewayFailureStage = typeof STAGES[number];
const CODES = ["ACCESS_NOT_CURRENT", "CLOCK_AHEAD_OF_READER", "CLOCK_INVALID", "RUNTIME_NOT_CURRENT",
  "UPSTREAM_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "WITNESS_UNAVAILABLE"] as const;

function diagnostic(stage: GatewayFailureStage | "policy", value: unknown): void {
  try {
    const record = Object.getOwnPropertyDescriptor(H2_TRACE, "record");
    if (record === undefined || !Object.hasOwn(record, "value") || typeof record.value !== "function") return;
    // The policy catch discards its error before closedReason sees the wrapper. Only that catch has no existing code lookup.
    const raw = stage === "policy" ? refusalShape.ownData(value, "code") : value;
    const code = CODES.find(item => item === raw) ?? "unknown";
    const at = stage === "policy" ? "policy" : STAGES.find(item => item === stage) ?? "unknown";
    record.value({ kind: "ACCESS_FAILURE", name: `gateway/${at}/${code}` });
  } catch { /* A diagnostic cannot change the public refusal. */ }
}

export function recordPolicyFailure(error: unknown): void {
  diagnostic("policy", error);
}

export const closedReason = (error: unknown, stage?: GatewayFailureStage): string => {
  const code = codeOf(error);
  if (code !== undefined && (code.startsWith("RELAY_") || ["ANCHOR_EXPIRED", "ANCHORED_ADMISSION_MISSING", "REPORT_HEAD_BEFORE_ADMISSION", "REPORT_HEAD_MISMATCH", "COMMITTED_WITH_FINDING", "WRITE_UNCONFIRMED", "STORAGE_RECOVERED"].includes(code))) return code;
  if (["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(code ?? "")) return "HISTORY_DIVERGED";
  const reason = ["STOPPED", "ADMISSION_MISMATCH", "HISTORY_DIVERGED", "INTENT_NOT_OPEN", "RESUME_HORIZON", "DELAYED", "STORAGE_UNAVAILABLE", "TOOL_CHANGED", "DISPATCH_STARTED", "UPSTREAM_RATE_LIMIT"].includes(code ?? "") ? code! : "ACCESS_NOT_CURRENT";
  if (stage !== undefined && reason === "ACCESS_NOT_CURRENT") diagnostic(stage, code);
  return reason;
};

export function gatewayBeforeInvokeFailure(error: unknown, stage: GatewayFailureStage) {
  return { status: "NOT_DISPATCHED" as const, reason: closedReason(error, stage) };
}
