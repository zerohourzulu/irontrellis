import type { ExecutionDispatchDecision } from "./execution.ts";
import { H2_TRACE } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { refusalShape } from "./refusal-shape.ts";
import { tellOperator } from "./operator-output.ts";

// Keep these labels closed at runtime too. The trace is shared only by the test packages.
const STAGES = ["wait", "callback", "renewal", "answer"] as const;
export type CoreFailureStage = typeof STAGES[number];
const CODES = ["ACCESS_NOT_CURRENT", "CLOCK_AHEAD_OF_READER", "CLOCK_INVALID", "RUNTIME_NOT_CURRENT",
  "UPSTREAM_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "WITNESS_UNAVAILABLE"] as const;

export function coreBeforeInvokeReason(answer: ExecutionDispatchDecision | undefined, stage: CoreFailureStage = "answer", error?: unknown): string {
  if (answer?.status === "NOT_DISPATCHED" && typeof answer.reason === "string") return answer.reason;
  try {
    const at = STAGES.find(item => item === stage) ?? "unknown";
    tellOperator(refusalShape.accessNotice("core", at, refusalShape.ownData(error, "code"), error));
  } catch { /* Operator output is best effort. */ }
  try {
    const record = ownSeam(H2_TRACE, "record");
    if (record !== undefined) {
      const value = refusalShape.ownData(error, "code");
      const code = CODES.find(item => item === value) ?? "unknown";
      const at = STAGES.find(item => item === stage) ?? "unknown";
      record({ kind: "ACCESS_FAILURE", name: `core/${at}/${code}` });
    }
  } catch { /* A diagnostic cannot change the public refusal. */ }
  return "ACCESS_NOT_CURRENT";
}
