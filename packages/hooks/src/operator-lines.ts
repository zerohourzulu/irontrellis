/**
 * f25 (SPEC-F25-02 sections 6 and 10, with ERRATUM-01): the hook's side of the operator-record store.
 *
 * Section 6 (P2, P3): every deny and failure reply of the guard (runHook, answer) and every denial decideTool makes leaves one
 * `refusal` line, or one `fail-open` line where failOpen lets a tool call through, through Core's one refusal writer
 * (recordRefusal). The reply is built first and the line written after it; the writer never throws, and nothing it does
 * changes a byte of any reply (MR-214 M3). Verified account entries keep a diagnostic for each refusal, including grant
 * denials with a signed record. Legacy entries skip the diagnostic for grant denials recorded in the history.
 *
 * Section 10 (G1 to G7): the agent's SessionStart gets one more paragraph after the opening context, built from the history
 * the hook already has open, at most 1,500 characters, within 500 ms; every failure is caught and said in one fixed
 * sentence. Its `briefing-shown` line (trigger agent-session) is the next session's base.
 *
 * Nothing here is ever an input of a decision, and no line holds a tool's name or input, a path other than the configured
 * history, or a host session id (only the first 16 hex digits of its sha256).
 */
import { EngineError, IronTrellisError, type LocalOwner } from "@ramex-labs/irontrellis";
import { appendOperatorLine, countNotRecorded, effectiveAccount, loadBriefingModule, operatorHome, ownerHistoryView, recordRefusal, scopeFor, type Effect } from "@ramex-labs/irontrellis/internal-operator";
import type { HistoryView } from "@ramex-labs/irontrellis/internal-operator";
import { HookConfigError, type HookConfig } from "./config.ts";
// M6 (FABLE-REVIEW-BUILD-01): the briefing module and the rows data are loaded at a SessionStart only, never on a tool call.
import { AccountInputError } from "./hook-error.ts";
import { hookFailure } from "./failure-text.ts";
import { stopRequested } from "./handover.ts";
import type { Protocol, ToolDecision } from "./protocols/types.ts";

/**
 * P3's classes (KNOWN-ISSUES 103's list), plus two this build adds for the failure replies P3 does not name: a history that
 * cannot be opened or read (not a tamper finding: those are "integrity"), and any other failure.
 */
export type HookRefusalClass = "protective" | "protection-failed" | "malformed-input" | "config-route" | "read-only-history" | "session" | "reader-clock"
  | "unmapped" | "integrity" | "grant" | "history-unavailable" | "failure";
export type DenialFacts = Readonly<{ class: HookRefusalClass; code: string; errorReason?: string }>;
/** The configuration and host session a line is attributed to; absent before a configuration was loaded (P3). */
export type LineContext = Readonly<{ operation: string; config?: HookConfig; hostSessionId?: string }>;
type HistoryRecord = "none" | "spooled" | "lost-to-conflict";

/** section 5: the first 16 hex digits of sha256 of the host session id: the one hash (protocols/types.ts). */
import { hostSessionKey } from "./protocols/types.ts";
export { hostSessionKey };

/** The protocol-independent kind of a host event name (the line's operation when the event itself could not be read). */
export function eventKindOf(protocol: Protocol, eventName: string): string {
  if (protocol.toolEvents.includes(eventName)) return "tool";
  if (/^session ?start$/i.test(eventName)) return "session-start";
  if (/^(stop|session ?end)$/i.test(eventName)) return "session-end";
  return "other";
}

// ---------------------------------------------------------------- denials decideTool makes (P3), by the decision object
const DENIALS = new WeakMap<object, DenialFacts>();
/** Marks a decision decideTool returns with its class and code; the decision object itself is unchanged. */
export function classed<T extends ToolDecision>(decision: T, facts: DenialFacts): T {
  if (decision.verdict === "deny") DENIALS.set(decision, Object.freeze({ ...facts }));
  return decision;
}
export const denialFacts = (decision: ToolDecision): DenialFacts | undefined => DENIALS.get(decision);

/** One line; never throws, never retries (P9). Item 17 L6: a worker asked to stop begins no further line. */
function write(context: LineContext, facts: Readonly<{ code: string; errorReason?: string; effect: Effect; class: HookRefusalClass; refusalId?: string; historyRecord?: HistoryRecord }>, kind: "refusal" | "fail-open"): void {
  if (stopRequested()) return;
  try {
    const config = context.config, hostSession = config === undefined ? undefined : hostSessionKey(context.hostSessionId);
    recordRefusal({
      surface: "irontrellis-hook", operation: context.operation, code: facts.code, effect: facts.effect, class: facts.class,
      ...(facts.errorReason === undefined ? {} : { errorReason: facts.errorReason }),
      ...(config === undefined ? {} : { agentId: config.agentId, historyPath: config.history, ...(config.historyId === undefined ? {} : { historyId: config.historyId }) }),
      ...(hostSession === undefined ? {} : { hostSession }),
      ...(facts.refusalId === undefined ? {} : { refusalId: facts.refusalId }),
      ...(facts.historyRecord === undefined ? {} : { historyRecord: facts.historyRecord }),
    }, kind);
  } catch { /* the reply is already final: nothing here may change it */ }
}

/**
 * Item 17 L10: the line of a refusal by the front, written by its helper: one attempt, best effort. Only fields known to
 * describe this call: the agent and the history of the route's own configuration (or none), and the hashed host session from
 * the call's own slot (or none). Never anything of another call's slot, and no text of the worker.
 */
export function persistFrontRefusal(code: "HOOK_TIME_LIMIT" | "HOOK_STILL_WORKING" | "HOOK_NO_ANSWER", config: HookConfig | undefined, hostSession: string | undefined, budgetUnavailable = false): void {
  try {
    recordRefusal({
      surface: "irontrellis-hook", operation: "tool", code, effect: "none", class: code === "HOOK_NO_ANSWER" ? "failure" : "history-unavailable",
      ...(budgetUnavailable && code === "HOOK_TIME_LIMIT" ? { errorReason: "time budget could not be established" } : {}),
      ...(config === undefined ? {} : { agentId: config.agentId, historyPath: config.history, ...(config.historyId === undefined ? {} : { historyId: config.historyId }) }),
      ...(hostSession === undefined ? {} : { hostSession }),
    }, "refusal");
  } catch { /* one attempt; the answer is already final */ }
}

/** A denial the hook decided (protective, session, read-only, reader-clock, unmapped fallback): the call did not run. */
export function persistDenial(context: LineContext, facts: DenialFacts): void {
  write(context, { ...facts, effect: "none" }, "refusal");
}

/**
 * Only denials get a line here, after delivery. Link to a recorded or spooled refusal by ID so a briefing can
 * recognize the corresponding signed event in its range. A diagnostic never triggers a second history write.
 */
export function persistToolDecision(context: LineContext, decision: ToolDecision, recording: Readonly<{ attempted: boolean; result?: unknown; threw?: true; thrown?: unknown; refusalId?: string }>, source: "account" | "legacy"): void {
  const facts = denialFacts(decision);
  if (decision.verdict !== "deny" || facts === undefined) return;
  let historyRecord: HistoryRecord | undefined, recorded = false;
  if (recording.attempted) {
    const code = (recording.thrown as { code?: unknown } | null | undefined)?.code;
    const result = recording.result as { eventId?: unknown; reason?: unknown } | null | undefined;
    if (recording.threw === true) historyRecord = code === "HISTORY_CONFLICT" ? "lost-to-conflict" : "none";
    else if (result === undefined || result === null) historyRecord = "none";
    else if (typeof result.eventId === "string") recorded = true;
    else historyRecord = result.reason === "SPOOLED" ? "spooled" : "none";
  }
  if (source === "legacy" && facts.class === "grant" && recorded) return;
  const refusalId = recorded || historyRecord === "spooled" ? recording.refusalId : undefined;
  write(context, { ...facts, effect: "none", ...(refusalId === undefined ? {} : { refusalId }), ...(historyRecord === undefined ? {} : { historyRecord }) }, "refusal");
}

const UNAVAILABLE: ReadonlySet<string> = new Set(["READ_UNAVAILABLE", "HISTORY_EMPTY", "INVALID_HISTORY", "FILE_UNAVAILABLE", "STORE_BUSY", "HISTORY_CONFLICT", "KEY_UNAVAILABLE",
  "WITNESS_UNAVAILABLE", "PRIVATE_FILE_REFUSED", "CAPACITY_CONTROL_ONLY", "RUNTIME_NOT_CURRENT", "SESSION_FENCED", "WRITE_UNCONFIRMED"]);
/** The class of a failure reply (P3): a tamper finding is integrity; a refusal before or of the configuration is config-route. */
export function failureClass(error: unknown, tamper: boolean): HookRefusalClass {
  if (tamper) return "integrity";
  const code = hookFailure(error).code;
  if (code === "FORMAT_READ_ONLY") return "read-only-history";
  if (code === "HOOK_INPUT_INVALID") return "malformed-input";
  if (error instanceof HookConfigError || code === "CONFIG_INVALID") return "config-route";
  if (UNAVAILABLE.has(code) || ((error instanceof IronTrellisError || error instanceof EngineError) && UNAVAILABLE.has(error.code))) return "history-unavailable";
  return "failure";
}
/**
 * A failure reply (replyFailure, or replyError for a configuration that cannot be loaded): one `refusal` line, or a
 * `fail-open` line when failOpen let the tool call through. The code and effect follow the reply. Account input details stay local.
 */
export function persistFailure(context: LineContext, error: unknown, klass: HookRefusalClass, failedOpen: boolean): void {
  let facts: { code: string; errorReason?: string; effect: Effect };
  try {
    const f = hookFailure(error);
    const errorReason = error instanceof AccountInputError ? error.operatorReason : f.subreason;
    facts = { code: f.code, ...(errorReason === undefined ? {} : { errorReason }), effect: f.effect };
  }
  catch { facts = { code: "INTERNAL_ERROR", effect: "possible" }; }
  write(context, { ...facts, class: klass }, failedOpen ? "fail-open" : "refusal");
}

/** The hook's own commands (hookFailureLine): the command's failure line, written after its text is built. */
export function persistCommandFailure(error: unknown, command: string): void {
  persistFailure({ operation: command }, error, failureClass(error, false), false);
}

// ---------------------------------------------------------------- section 10: the agent's paragraph
/** G5. */
export const SESSION_BRIEFING_LIMIT_MS = 500;
type BuildFailure = "TIMEOUT" | "BUILD_FAILED";
const FAILURE_WORDS: Readonly<Record<BuildFailure, string>> = Object.freeze({ TIMEOUT: "it took longer than 500 ms", BUILD_FAILED: "its build failed" });
/** G5's sentence. */
export const briefingFailureSentence = (cause: BuildFailure): string => "IronTrellis: the session briefing could not be built (" + FAILURE_WORDS[cause] + ").";

/** G3: the codes the paragraph may print, the refusal registry this release ships (P8's rows); any other is "an unknown code". */
let registry: ReadonlySet<string> | undefined;
export const agentRegistryCodes = async (): Promise<ReadonlySet<string>> => registry ??= new Set((await (await loadBriefingModule()).loadRefusalRows()).REFUSAL_CODES);

/**
 * The history the hook has open, as the briefing reads it: its events, the history hash at each position and its head,
 * taken from the owner handle's own open state through Core's internal owner-state accessor (nothing is hashed again).
 */
function historyViewOf(owner: LocalOwner, started: number): HistoryView | BuildFailure {
  const view = ownerHistoryView(owner);
  if (view === undefined) return "BUILD_FAILED";
  if (performance.now() - started > SESSION_BRIEFING_LIMIT_MS) return "TIMEOUT";
  return view as unknown as HistoryView;
}

export type AgentBriefing = Readonly<{ paragraph: string; built: boolean; record: () => void }>;
/**
 * G1 to G6: the paragraph for this agent's SessionStart (after the admission's writes and the witness statements), and the
 * `briefing-shown` line to append once the reply is final. Never throws; a failure or an overrun gives G5's sentence and no line.
 */
export async function agentBriefing(owner: LocalOwner, config: HookConfig): Promise<AgentBriefing> {
  const started = performance.now();
  const failed = (cause: BuildFailure): AgentBriefing => Object.freeze({ paragraph: briefingFailureSentence(cause), built: false, record: () => undefined });
  try {
    const view = historyViewOf(owner, started);
    if (typeof view === "string") return failed(view);
    const historyId = view.eventHistoryHashes[0]!;
    const home = operatorHome(false);
    const { agentParagraph, buildBriefing } = await loadBriefingModule();
    const codes = await agentRegistryCodes();
    // M5: the build stops at the 500 ms limit (a deadline checked while it reads), not after it.
    const built = buildBriefing({ historyPath: config.history, historyId, view, trigger: "agent-session", home, me: effectiveAccount(), agentId: config.agentId, deadline: Date.now() - (performance.now() - started) + SESSION_BRIEFING_LIMIT_MS });
    const paragraph = agentParagraph(built.briefing, config.agentId, codes);
    if (performance.now() - started > SESSION_BRIEFING_LIMIT_MS) return failed("TIMEOUT");
    const b = built.briefing;
    const body = {
      trigger: "agent-session", sessionKey: "agent", through: { position: b.through.position, hash: b.through.hash },
      items: { attention: b.attention.length, open: b.open.length, decisions: b.decisions.length, rotations: b.rotations.length, refusals: b.refusals.length },
      digest: built.hash, subject: "agent:" + config.agentId,
    };
    const scope = scopeFor({ historyPath: config.history, historyId }).scope;
    return Object.freeze({ paragraph, built: true, record: () => { try { const r = appendOperatorLine("briefing-shown", scope, body, { surface: "irontrellis-hook", home }); if (!r.written) countNotRecorded(home, r.cause ?? "STORE_NOT_WRITABLE"); } catch { /* G6: never changes the reply */ } } });
  } catch (error) { return failed(error === "the briefing took too long to build" ? "TIMEOUT" : "BUILD_FAILED"); }
}
