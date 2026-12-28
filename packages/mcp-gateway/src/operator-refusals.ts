/**
 * f25 (SPEC-F25-02 section 6, P1, P2, P7, P9, P10): where this package's refusals are SENT, one operator-record line per
 * refusal, written through Core's one writer (recordRefusal) after the refusal's own bytes are final, never instead of them.
 *
 * - irontrellis-mcp-ops: writeOpsRefusal (ops-refusal-output.ts) and the relay commands' own refused results (ops-main.ts);
 * - irontrellis-mcp-gateway start and setup: writeGatewayStartRefusal (start-refusal-output.ts);
 * - an MCP client: where a tool call's result is handed to the client (server.ts, http-server.mjs, tasks.mjs), never in
 *   publicError, which only builds the value and can run more than once for one failure. The operation is the
 *   tool-call route only, never the tool's name or its arguments;
 * - the HTTP transport's refusals (http-common.mjs listener), which anyone who can reach the port can cause, are only counted
 *   (P7): one refusal-count line per hour in which there were any, and at exit.
 *
 * A line carries closed values only: the code, the innermost closed subreason the refusal showed, its effect, the surface and
 * the operation, and the history path only when a file exists there (P10). No output byte, exit code or MCP result changes
 * because of a line, written or not (M3, MR-214): every call here is wrapped so it can never throw into the caller.
 */
import { HourlyRefusalCounter, appendOperatorLine, recordRefusal, scopeFor, type Effect, type RefusalFields } from "@ramex-labs/irontrellis/internal-operator";
import { OWNER_WORDS } from "./maybe-sent.ts";
import { refusalShape } from "@ramex-labs/irontrellis/internal-memory/gateway";

const CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
/** A closed code token, or undefined (a value that is not one is never written). */
export const closedToken = (value: unknown): string | undefined => typeof value === "string" && CODE.test(value) ? value : undefined;
/** The refusal's own fields, as it showed them. */
export type ShownRefusal = Readonly<{ code: string; errorReason?: string | undefined; effect: Effect; stage?: string | undefined }>;
/** The one append; P9: it never throws and never retries, and the refusal it follows stays as it was. */
function line(fields: RefusalFields): void {
  try { recordRefusal(fields); } catch { /* P9: the refusal is primary */ }
}
const shownFields = (shown: ShownRefusal): Pick<RefusalFields, "code" | "errorReason" | "effect" | "stage"> => ({
  code: closedToken(shown.code) ?? "OPERATION_UNAVAILABLE", effect: shown.effect,
  ...(closedToken(shown.errorReason) === undefined ? {} : { errorReason: shown.errorReason! }), ...(shown.stage === undefined ? {} : { stage: shown.stage }),
});
/**
 * The effect a refusal's text states (MR-175: the sentence is what the operator reads): a "possible" sentence first, then
 * "The change was recorded.", then a "nothing happened" sentence; else the effect the caller already knows.
 */
export function statedEffect(text: string, fallback: Effect): Effect {
  try {
    if (refusalShape.statesEffect(text, "possible")) return "possible";
    if (/\bthe change was recorded\b/i.test(text)) return "recorded";
    if (refusalShape.statesEffect(text, "none")) return "none";
  } catch { /* the caller's own effect */ }
  return fallback;
}
/** irontrellis-mcp-ops: operation = the ops command; the history named by --history, recorded only if a file exists there. */
export function recordOpsRefusal(operation: string, shown: ShownRefusal, historyPath?: string): void {
  line({ surface: "irontrellis-mcp-ops", operation: operation === "" ? "unknown" : operation, ...shownFields(shown), ...(historyPath === undefined ? {} : { historyPath }) });
}
/** irontrellis-mcp-gateway start, setup, create and renew. */
export function recordGatewayStartRefusal(operation: "start" | "setup" | "create" | "renew", shown: ShownRefusal): void {
  line({ surface: "irontrellis-mcp-gateway", operation, ...shownFields(shown) });
}
/** The relay commands' own refused results (status REFUSED or HALTED, and relay-queue's HALTED view), as ops-main.ts prints them. */
export function recordRelayResult(operation: string, result: unknown, historyPath?: string): void {
  try {
    if (result === null || typeof result !== "object") return;
    const r = result as Readonly<{ status?: unknown; reason?: unknown; health?: unknown; halt?: Readonly<{ code?: unknown }> }>;
    const code = r.status === "REFUSED" || r.status === "HALTED" ? closedToken(r.reason) : r.health === "HALTED" ? closedToken(r.halt?.code) : undefined;
    if (code === undefined) return;
    recordOpsRefusal(operation, { code, effect: "none" }, historyPath);
  } catch { /* P9 */ }
}
const ownerLine = (option: string, operationId: string, result: string, historyPath: string): boolean =>
  appendOperatorLine("owner-statement", scopeFor({ historyPath }).scope, { operation: "reconcile-fenced", option, operationId, result }, { surface: "irontrellis-mcp-ops" }).written;
/** Right before a permit is written or a job is closed on the owner's word: either may follow this line, and neither exists without it. The line with the result comes after. */
export const recordBeforeOwnerAct = (act: "permit" | "close", operationId: string, historyPath: string): boolean =>
  ownerLine(OWNER_WORDS[act], operationId, act === "permit" ? "PERMIT_FOLLOWS" : "CLOSURE_FOLLOWS", historyPath);
/**
 * What the owner permitted or stated with an option of reconcile-fenced, once the command did it: which option, for which job, with which
 * result, and when (the line's own time). The history has no field for it. Not written: the result says so, and what was done stays.
 */
export function recordOwnerWord(switches: ReadonlySet<string>, result: unknown, operationId: string, historyPath: () => string): Readonly<{ operatorRecord?: "WRITTEN" | "NOT_WRITTEN" }> {
  const option = [OWNER_WORDS.permit, OWNER_WORDS.close].find((one) => switches.has(one));
  if (option === undefined) return {};
  let written = false;
  try {
    written = ownerLine(option, operationId, closedToken((result as { status?: unknown } | null)?.status) ?? "UNKNOWN", historyPath());
  } catch { /* the result says NOT_WRITTEN */ }
  return { operatorRecord: written ? "WRITTEN" : "NOT_WRITTEN" };
}
/** The outcome sentences of a client result (gateway.ts clientOutcome), read as the effect the client was told. */
const clientEffect = (value: Readonly<{ outcome?: unknown; mayHaveCommitted?: unknown }>): Effect =>
  value.outcome === "Nothing was dispatched." ? "none" : value.outcome === "The change was recorded." || (typeof value.outcome === "string" && /^The change was recorded\b/.test(value.outcome)) ? "recorded"
    : typeof value.outcome === "string" || value.mayHaveCommitted === true ? "possible" : "none";
/** Whether a tool's result itself says that this call sent nothing on: a refusal that states no possible effect, or a denial. */
export const nothingDispatched = (value: unknown): boolean => {
  const v = value as Readonly<{ status?: unknown; outcome?: unknown; mayHaveCommitted?: unknown }> | null;
  return v?.status === "DENIED" || (v?.status === "REFUSED" && clientEffect(v) === "none");
};
/** The MCP route a client's tool call arrives on: the only operation a client line names (never the tool or its arguments). */
export const TOOL_CALL_ROUTE = "tools/call";
/**
 * An MCP client's tool result, at the point it is handed to the client: a REFUSED result, or a DENIED one whose signed refusal
 * is not known to be in the history (P1), leaves one line; any other result none. Never throws; never changes the value.
 */
export function recordClientResult(value: unknown, scope: Readonly<{ historyPath?: string | undefined }> = {}, route: string = TOOL_CALL_ROUTE): void {
  try {
    if (value === null || typeof value !== "object") return;
    const v = value as Readonly<{ status?: unknown; reason?: unknown; errorReason?: unknown; storageReason?: unknown; outcome?: unknown; mayHaveCommitted?: unknown; refusal?: Readonly<{ recorded?: unknown }> }>;
    let code: string | undefined;
    if (v.status === "REFUSED") code = closedToken(v.reason) ?? "GATEWAY_UNAVAILABLE";
    else if (v.status === "DENIED" && v.refusal?.recorded !== true) code = closedToken(v.reason) ?? "CORE_POLICY";
    if (code === undefined) return;
    const errorReason = closedToken(v.errorReason) ?? closedToken(v.storageReason);
    line({ surface: "mcp-client", operation: route, code, effect: v.status === "DENIED" ? "none" : clientEffect(v), ...(errorReason === undefined ? {} : { errorReason }),
      ...(scope.historyPath === undefined ? {} : { historyPath: scope.historyPath }) });
  } catch { /* P9 */ }
}
/** P7: the counter for refusals a stranger can cause; flushed at each hour's end and at exit by the caller. */
export function strangerCounter(service: string, dataDir?: string): HourlyRefusalCounter {
  return new HourlyRefusalCounter("irontrellis-mcp-gateway", service, dataDir);
}
/** Counts one refusal on a P7 counter; never throws. */
export function countStrangerRefusal(counter: HourlyRefusalCounter | undefined, code: string): void {
  try { counter?.add(closedToken(code) ?? "INVALID_REQUEST"); } catch { /* P9 */ }
}
/** Writes a P7 counter's line now (exit, or an hour's end); never throws. */
export function flushStrangerCount(counter: HourlyRefusalCounter | undefined): void {
  try { counter?.flush(); } catch { /* P9 */ }
}
/** P7: flushes the counter at the end of each hour while the process runs (an unreferenced timer); returns its stop. */
export function flushEachHour(counter: HourlyRefusalCounter): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const arm = (): void => {
    const now = Date.now(), next = Math.floor(now / 3_600_000) * 3_600_000 + 3_600_000;
    timer = setTimeout(() => { flushStrangerCount(counter); arm(); }, next - now + 1_000);
    timer.unref?.();
  };
  arm();
  return () => { if (timer !== undefined) clearTimeout(timer); };
}
