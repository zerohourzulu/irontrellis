#!/usr/bin/env node
/**
 * `irontrellis-evidence --config /absolute/private/gateway.json` (also
 * installed as `irontrellis-mcp`): a stdio MCP server with one tool,
 * `irontrellis_collect_evidence`, that copies the operator-selected files
 * into a protected packet when the configured agent still holds the
 * authority. One operation id is one operation: a repeat reconciles the
 * original attempt and never copies again.
 *
 * Built on the SDK's low-level `Server` so an unknown tool or invalid
 * arguments keep their structured REFUSED replies; `serveStdio` serves both
 * 2026-07-28 and 2025-era (`initialize`) clients.
 */
import { readFileSync } from "node:fs";
import { refusalShape } from "./refusal-shape.ts";
import type { Readable, Writable } from "node:stream";
import { Server, type CallToolResult, type Tool } from "@modelcontextprotocol/server";
import { serveStdio, StdioServerTransport, type StdioServerHandle } from "@modelcontextprotocol/server/stdio";
import { Ajv, AjvJsonSchemaValidator, addFormats } from "@modelcontextprotocol/server/validators/ajv";
import type { LocalEvidenceTool } from "@ramex-labs/irontrellis";
import { ConfigError, describeConfigError, loadWitnessedEvidenceTool } from "./config.ts";
import { guardedInput, type GuardOptions } from "./guard.ts";
import { isEntryPoint } from "./entry.ts";
import { isRefusedBeforeOperation, recordRefusal } from "@ramex-labs/irontrellis/internal-operator";

const packageVersion = (): string => {
  try { return (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version; } catch { return "0.0.0"; }
};
export const SERVER_INFO = Object.freeze({ name: "irontrellis-evidence", version: packageVersion() });
export const TOOL_NAME = "irontrellis_collect_evidence";
/** Copies selected files into a new packet directory: not read-only, never destructive, idempotent per operation id, no open-world interaction. */
export const TOOL_ANNOTATIONS = Object.freeze({ readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false });
const SAFE_CODES: ReadonlySet<string> = new Set([
  "INVALID_INPUT", "OPERATION_CONFLICT", "RUNTIME_NOT_CURRENT", "HISTORY_CONFLICT", "HISTORY_LIMIT", "HISTORY_FILE_LIMIT", "CAPACITY_CONTROL_ONLY", "CAPACITY_EVENT_LIMIT",
  "SIGNER_FAILED", "WRITE_UNCONFIRMED", "POLICY_EVIDENCE_UNAVAILABLE", "ROLLBACK_DETECTED", "READ_UNAVAILABLE", "PROFILE_MISMATCH", "CLOCK_INVALID",
]);
/**
 * f22 step 5 (LAYER-DESIGN-02 §2 route D, §3, §4; INVENTORY G7, G12; MR-173, MR-175): the evidence tool's local
 * code -> {nextStep, effect} map at its catch-alls. The tool refusal keeps {operationId, status, reason, mayHaveCommitted}
 * and adds nextStep and outcome (the effect sentence); the start refusal keeps {status, reason, code, detail} and adds
 * errorReason (a system file error's closed errno), nextStep and outcome. Keys are added only. A code outside the map
 * takes GATEWAY_UNAVAILABLE's row.
 */
type EvidenceEffect = "none" | "possible";
const EVIDENCE_ROWS: Readonly<Record<string, Readonly<{ nextStep: string; effect: EvidenceEffect }>>> = Object.freeze({
  INVALID_INPUT: { effect: "none", nextStep: "Correct the tool's arguments, then call it again with a new operationId." },
  OPERATION_CONFLICT: { effect: "none", nextStep: "Use a new operationId, or repeat the recorded call with its original arguments." },
  RUNTIME_NOT_CURRENT: { effect: "none", nextStep: "The owner must admit a new session and put its name and key file in gateway.json (session, keyFile); then restart the evidence server and call the tool again." },
  HISTORY_CONFLICT: { effect: "none", nextStep: "Call the tool again with the same operationId and arguments." },
  HISTORY_LIMIT: { effect: "none", nextStep: "Keep this history as a read-only archive: it has reached a hard limit. Start a new history at a fresh path. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one." },
  HISTORY_FILE_LIMIT: { effect: "none", nextStep: "Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive." },
  CAPACITY_CONTROL_ONLY: { effect: "none", nextStep: "Keep this history: it admits only control events now. Start a new history at a fresh path for new work. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one." },
  CAPACITY_EVENT_LIMIT: { effect: "none", nextStep: "Call the tool with smaller arguments: one event of this history cannot hold them." },
  SIGNER_FAILED: { effect: "none", nextStep: "Check that the server's signing key is available, then call the tool again with the same operationId." },
  WRITE_UNCONFIRMED: { effect: "possible", nextStep: "Repeat the same operationId and arguments to learn whether the call was recorded." },
  POLICY_EVIDENCE_UNAVAILABLE: { effect: "none", nextStep: "Supply the policy evidence this call needs, then call the tool again." },
  WITNESS_UNAVAILABLE: { effect: "none", nextStep: "Check that the server's computer can reach the witness, then call the tool again with the same operationId and arguments. If it is refused again while the witness can be reached, tell the owner of the history: irontrellis witness status shows what the witness answers." },
  ROLLBACK_DETECTED: { effect: "none", nextStep: "Stop using the server; an operator checks the history with irontrellis verify before restarting it." },
  READ_UNAVAILABLE: { effect: "none", nextStep: "Check that the server's history and key files are present and readable, then restart it." },
  PROFILE_MISMATCH: { effect: "none", nextStep: "Check that gateway.json names the history this server serves, then restart it." },
  CLOCK_INVALID: { effect: "none", nextStep: "Correct this host's clock, then call the tool again." },
  GATEWAY_UNAVAILABLE: { effect: "none", nextStep: "Call the tool again later; if it repeats, the server's operator checks its log and the history with irontrellis verify." },
  USAGE: { effect: "none", nextStep: "Run irontrellis-evidence --config /absolute/private/gateway.json (irontrellis-evidence --help shows the usage)." },
  CONFIG_UNAVAILABLE: { effect: "none", nextStep: "Fix the configuration file or field the detail names (irontrellis-evidence-setup <new-directory> writes a fresh one), then start the server again." },
  GATEWAY_CONFIGURATION_UNAVAILABLE: { effect: "none", nextStep: "Fix the configuration the detail names (irontrellis-evidence-setup <new-directory> writes a fresh one), then start the server again." },
});
/** f22 step 6 (LAYER-DESIGN-02 §10): the table, read by scripts/generate-refusals.mjs for docs/reference/REFUSALS.md. */
export const EVIDENCE_REFUSAL_ROWS = EVIDENCE_ROWS;
const evidenceRow = (code: string) => EVIDENCE_ROWS[code] ?? EVIDENCE_ROWS.GATEWAY_UNAVAILABLE!;
/** Whether a core-policy denial left a REQUEST_REFUSED in the history (the gateway's shape): coalesced, rate-limited or failed ones say why not. */
export type RefusalRecord = Readonly<{ recorded: true; eventId?: string } | { recorded: false; reason?: string }>;
export type EvidenceSummary = Readonly<{ operationId: string; status: string; reason?: string; refusal?: RefusalRecord; disposition?: string; packetVerified: boolean; mayHaveCommitted?: true; acknowledgment?: unknown; externalOutcome?: "NOT_PROVEN" }>;

/** The agent-facing summary of a collection result: status, disposition and whether the packet verified. */
export function summary(output: Awaited<ReturnType<LocalEvidenceTool["collect"]>>, operationId: string): EvidenceSummary {
  const result = output.result as Readonly<{ status: string; admission?: Readonly<{ status: string; admissionMayHavePersisted?: boolean }>; invocation?: Readonly<{ status: string }>; result?: Readonly<{ status: string }>;
    refusalRecorded?: boolean; refusal?: Readonly<{ eventId: string }>; refusalNotRecorded?: Readonly<{ reason: string }> }>;
  const packetVerified = output.packet.status === "PACKET_VERIFIED";
  if (result.status === "POLICY_REFUSED") return { operationId, status: "DENIED", reason: "ADDITIONAL_POLICY", packetVerified };
  if (result.status === "NOT_AUTHORIZED") {
    const refusal: RefusalRecord | undefined = result.refusalRecorded === true ? { recorded: true, ...(result.refusal?.eventId === undefined ? {} : { eventId: result.refusal.eventId }) }
      : result.refusalRecorded === false ? { recorded: false, ...(result.refusalNotRecorded?.reason === undefined ? {} : { reason: result.refusalNotRecorded.reason }) } : undefined;
    return { operationId, status: "DENIED", reason: "CORE_POLICY", ...(refusal === undefined ? {} : { refusal }), packetVerified };
  }
  if (result.status === "NOT_ADMITTED") {
    const refused = { operationId, status: "REFUSED", reason: result.admission?.status ?? "NOT_ADMITTED", packetVerified };
    return result.admission?.admissionMayHavePersisted === true ? { ...refused, mayHaveCommitted: true } : refused;
  }
  const disposition = result.invocation ?? result.result;
  return {
    operationId,
    status: result.status === "RECONCILIATION_ONLY" ? "RECONCILIATION_ONLY" : disposition?.status === "SUBMITTED" ? "RECORDED" : "OUTCOME_UNKNOWN",
    disposition: disposition?.status ?? "OUTCOME_UNKNOWN", packetVerified,
    ...(packetVerified ? { acknowledgment: (output.packet as Readonly<{ acknowledgment?: unknown }>).acknowledgment } : {}),
    externalOutcome: "NOT_PROVEN",
  };
}
const reply = (value: unknown, isError = false): CallToolResult => ({ isError, content: [{ type: "text", text: JSON.stringify(value) }], structuredContent: value as Record<string, unknown> });

/** The tool definition as published (schema pinned to the configured resource). */
export function toolDefinition(resource: string): Tool {
  return {
    name: TOOL_NAME,
    title: "Collect the selected evidence packet",
    description: "Copy the operator-selected files into a protected evidence packet if the launch-bound runtime still has permission. Keep one operationId for retries; uncertain results are reconciled, never resubmitted. This does not prove the contents true.",
    inputSchema: {
      type: "object",
      properties: {
        operationId: { type: "string", minLength: 1, maxLength: 128, pattern: "^[^\\u0000-\\u001f\\u007f]+$", description: "Stable application-owned id; repeating it reconciles the original attempt." },
        resource: { type: "string", enum: [resource] },
      },
      required: ["operationId", "resource"], additionalProperties: false,
    },
    annotations: { ...TOOL_ANNOTATIONS },
  };
}

export function createEvidenceServer(tool: LocalEvidenceTool): Server {
  const server = new Server(SERVER_INFO, { capabilities: { tools: {} } });
  const definition = toolDefinition(tool.resource);
  // The SDK 1.x engine (draft-07 Ajv with formats), as before; 2.x would default to 2020-12.
  const ajv = new Ajv({ strict: false, validateFormats: true, validateSchema: false, allErrors: true });
  addFormats(ajv);
  const validate = new AjvJsonSchemaValidator(ajv).getValidator<Readonly<{ operationId: string; resource: string }>>(definition.inputSchema as never);
  let busy = false;
  server.setRequestHandler("tools/list", () => ({ tools: [definition] }));
  const answer = async (name: string, raw: Record<string, unknown>): Promise<CallToolResult> => {
    if (name !== TOOL_NAME) return reply({ status: "REFUSED", reason: "UNKNOWN_TOOL" }, true);
    const checked = validate(raw);
    if (!checked.valid) return reply({ status: "REFUSED", reason: "INVALID_ARGUMENTS" }, true);
    const args = checked.data;
    if (busy) return reply({ status: "BUSY", retry: "Repeat the same operationId and arguments." }, true);
    busy = true;
    try {
      const value = summary(await tool.collect(args), args.operationId);
      // KNOWN-ISSUES 85: a repeat of an attempt whose outcome is still unknown is a tool error too, so an agent that
      // branches on isError does not take it for success; its status and disposition are unchanged.
      const unresolved = value.status === "RECONCILIATION_ONLY" && value.disposition === "OUTCOME_UNKNOWN";
      return reply(value, unresolved || ["DENIED", "REFUSED", "OUTCOME_UNKNOWN"].includes(value.status));
    } catch (error) {
      return reply(evidenceToolRefusal(error, args.operationId), true);
    } finally {
      busy = false;
    }
  };
  // The era codec projection is the identity for these object-shaped results; it is applied as the SDK requires of low-level handlers.
  // f25 P2: the result is handed to the client here, once; a refused result leaves its one operator-record line
  // after it is final (evidenceToolRefusal only builds the value and is never the writer).
  server.setRequestHandler("tools/call", async (request) => {
    const result = server.projectCallToolResult(await answer(request.params.name, request.params.arguments ?? {}), undefined);
    recordEvidenceToolResult(result.structuredContent);
    return result;
  });
  return server;
}

/** The route a client's tool call arrives on: the only operation an evidence tool line names (never the tool's arguments). */
export const EVIDENCE_TOOL_ROUTE = "tools/call";
/**
 * f25 P1, P2: an evidence tool result as it is handed to the client. A REFUSED result, or a DENIED one whose signed refusal is
 * not known to be in the history, leaves one operator-record line with its code and effect; any other result none. Never throws.
 */
export function recordEvidenceToolResult(value: unknown): void {
  try {
    if (value === null || typeof value !== "object") return;
    const v = value as Readonly<{ status?: unknown; reason?: unknown; outcome?: unknown; mayHaveCommitted?: unknown; refusal?: Readonly<{ recorded?: unknown }> }>;
    const code = typeof v.reason === "string" && /^[A-Z][A-Z0-9_]{2,63}$/.test(v.reason) ? v.reason : undefined;
    if (v.status === "REFUSED") {
      const effect = typeof v.outcome === "string" && /^The change was recorded\b/.test(v.outcome) ? "recorded" as const
        : v.mayHaveCommitted === true || (typeof v.outcome === "string" && /\bmay have been recorded\b/.test(v.outcome)) ? "possible" as const : "none" as const;
      recordRefusal({ surface: "irontrellis-evidence", operation: EVIDENCE_TOOL_ROUTE, code: code ?? "GATEWAY_UNAVAILABLE", effect });
    } else if (v.status === "DENIED" && v.refusal?.recorded !== true) {
      recordRefusal({ surface: "irontrellis-evidence", operation: EVIDENCE_TOOL_ROUTE, code: code ?? "CORE_POLICY", effect: "none" });
    }
  } catch { /* P9: the result is primary */ }
}
/** f25 P2: a refusal of the evidence server's start or of its setup and demo commands, after it is written (never throws). */
export function recordEvidenceCommandRefusal(operation: "start" | "setup" | "demo", code: string | undefined, errorReason?: string): void {
  try {
    recordRefusal({ surface: "irontrellis-evidence", operation, code: code !== undefined && /^[A-Z][A-Z0-9_]{2,63}$/.test(code) ? code : "GATEWAY_CONFIGURATION_UNAVAILABLE",
      ...(errorReason === undefined ? {} : { errorReason }), effect: "none" });
  } catch { /* P9 */ }
}

let watched: Writable | undefined;
/** Without a listener, Node ends the process on the first write after the client closed the error output (EPIPE). */
function operatorOutput(): Writable {
  const stream: Writable = process.stderr;
  if (watched !== stream) { stream.on("error", () => {}); watched = stream; }
  return stream;
}
/** A line of the running server for its operator is best effort: it never throws, never waits and never ends the server. With more than
 * 64 KiB waiting for a reader it is dropped. A start that is refused doesn't use this: there the text has to arrive. */
function operatorLine(line: string): void {
  try { const stream = operatorOutput(); if (stream.writableLength + Buffer.byteLength(line) <= 64 * 1024) stream.write(line); } catch { /* best effort */ }
}

export type ServeOptions = Readonly<{ input?: Readable; output?: Writable; guard?: GuardOptions }>;
/** Serve the tool on stdio behind the strict-JSON input guard, for 2026-07-28 and 2025-era clients alike (no subscriptions). */
export async function serveEvidence(tool: LocalEvidenceTool, options: ServeOptions = {}): Promise<StdioServerHandle> {
  try { operatorOutput(); } catch { /* best effort */ }
  const transport = new StdioServerTransport(guardedInput(options.input ?? process.stdin, options.guard), options.output ?? process.stdout,
    { maxBufferSize: (options.guard?.maxFrameBytes ?? 16384) + 1 });
  return serveStdio(() => createEvidenceServer(tool), { legacy: "serve", maxSubscriptions: 0, transport, onerror: () => operatorLine("MCP_TRANSPORT_ERROR\n") });
}

const USAGE = `◆ IronTrellis evidence MCP server

Usage: irontrellis-evidence --config /absolute/private/gateway.json
       irontrellis-evidence --version

Serves one tool, ${TOOL_NAME}, on stdio. Create a configuration with
irontrellis-evidence-setup <new-directory> and try it with irontrellis-evidence-demo <config>.
`;
/** The `irontrellis-evidence` command line. Called without `await` below, so this module (and the package index) has no top-level await and `require()` of the package works. */
export async function cli(args: readonly string[]): Promise<void> {
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h" || args[0] === "help")) {
    process.stdout.write(USAGE);
    process.exit(0);
  }
  if (args.length === 1 && args[0] === "--version") {
    process.stdout.write(`${SERVER_INFO.name} ${SERVER_INFO.version}\n`);
    return;
  }
  try {
    if (args.length !== 2 || args[0] !== "--config") throw new ConfigError("USAGE", args.length === 0 ? "missing --config <gateway.json>" : "expected exactly --config <gateway.json>");
    await serveEvidence(await loadWitnessedEvidenceTool(args[1]!));
  } catch (error) {
    writeEvidenceStartRefusal(error, (text) => process.stderr.write(text));
    process.exitCode = 2;
  }
}

/** The tool's public refusal for a failed collect (f22 step 1: moved out of the handler unchanged, so a test runs the same code). */
export function evidenceToolRefusal(error: unknown, operationId: string): Readonly<Record<string, unknown>> {
  const code = (error as { code?: unknown }).code;
  // The witness could not be asked, or the history not be opened, before the call: nothing of it was done. The same code later in a call proves nothing.
  const early = isRefusedBeforeOperation(error), reason = typeof code === "string" && (SAFE_CODES.has(code) || (early && code === "WITNESS_UNAVAILABLE")) ? code : "GATEWAY_UNAVAILABLE";
  const mayHaveCommitted = (error as { mayHaveCommitted?: unknown }).mayHaveCommitted === true;
  const row = evidenceRow(reason);
  const recorded = typeof code === "string" && ["WRITTEN_UNATTESTED", "COMMITTED_WITH_FINDING", "DISPOSITION_NOT_RECORDED", "WRITTEN_PENDING"].includes(code);
  // M3 (FABLE-REVIEW-01, MR-212): an error flattened to GATEWAY_UNAVAILABLE (no client-safe code: a raw file error, a plain
  // Error) proves nothing about the step it stopped, and collecting writes the packet and the history: "possible", never
  // "Nothing was dispatched.".
  // (USAGE, the command line's own refusal, is raised before anything is done.)
  // Admitted before, under another session, policy or selection (core says so): a repeat gets this answer again and a new id would do the work twice.
  const before = reason === "OPERATION_CONFLICT" && mayHaveCommitted;
  const possible = !recorded && (mayHaveCommitted || row.effect === "possible" || (reason === "GATEWAY_UNAVAILABLE" && code !== "USAGE" && !early));
  return {
    operationId, status: "REFUSED", reason, mayHaveCommitted,
    nextStep: before ? "Do not use a new operationId for this work: it may be done already. Ask the operator to look in the output folder. The same operationId may also have been used for other work: have the operator compare the recorded operation with this request before a new operationId is used." : possible || recorded ? EVIDENCE_ROWS.WRITE_UNCONFIRMED!.nextStep : row.nextStep,
    outcome: before ? "An earlier call with this operationId was admitted under another session, policy or selection, and may have been recorded. This call did nothing." : recorded ? "The change was recorded; repeat the same operationId to read its outcome." : possible ? "The call may have been recorded; repeat the same operationId and arguments to learn its outcome." : "Nothing was dispatched.",
  };
}

/** Whoever starts the server need not have the owner key, and neither the configuration nor a new case is at fault. */
const WITNESS_START_STEP = "Check that this computer can reach the witness, then start the server again. If it is refused again while the witness can be reached, give this line to the owner of the history: irontrellis witness status shows what the witness answers.";
/** The command's start-up refusal output (f22 step 1: moved out of cli() unchanged, so a test runs the same code). */
export function writeEvidenceStartRefusal(error: unknown, stderr: (text: string) => void): void {
  // f22 step 6: a guard or JSON error whose message is only its closed code (guard.ts: throw new Error("INPUT_LIMIT")) is that code.
  const tokenMessage = error instanceof Error && !(error instanceof ConfigError) && (error as { code?: unknown }).code === undefined && /^[A-Z][A-Z0-9_]{2,59}$/.test(error.message) ? error.message : undefined;
  const code = error instanceof ConfigError ? error.code : typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : tokenMessage;
  if (code === "USAGE") stderr(USAGE);
  // One JSON line: a stable code and a detail naming the file, field or limit at fault (never configuration values or keys).
  // f22 step 5: a system file error names its closed errno (errorReason); an error that is neither a configuration refusal nor a
  // file error is internal, and its own message is not shown (LAYER-DESIGN-02 §5).
  // §7 through the Route D copy of Core's refusal-shape.ts (MR-190).
  const errno = error instanceof ConfigError ? (code !== undefined && /^E[A-Z0-9]{2,15}$/.test(code) ? refusalShape.errnoReason(code) : undefined) : refusalShape.fileErrno(error)?.errno;
  const internal = !(error instanceof ConfigError) && errno === undefined;
  const row = evidenceRow(code !== undefined && Object.hasOwn(EVIDENCE_ROWS, code) ? code : "GATEWAY_CONFIGURATION_UNAVAILABLE");
  const shownCode = errno !== undefined ? "FILE_UNAVAILABLE" : code !== undefined && /^[A-Z_]{3,60}$/.test(code) ? code : internal ? "INTERNAL_ERROR" : undefined;
  stderr(JSON.stringify({
    // A system file error is FILE_UNAVAILABLE with its errno as errorReason (§7): an errno is never the public code.
    status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", ...(shownCode === undefined ? {} : { code: shownCode }),
    // f22 step 6: a raw system file error is named by its closed errno and plain words, never its system text or path.
    detail: internal ? "an internal error stopped the start; its details are not shown"
      : errno !== undefined && !(error instanceof ConfigError) ? `a file the server reads could not be used: ${(refusalShape.ERRNO_TEXT as Readonly<Record<string, string>>)[errno] ?? "an unexpected file system error"} (${errno})` : describeConfigError(error),
    ...(errno === undefined ? {} : { errorReason: errno }),
    nextStep: internal ? "Report this to the maintainers with the command you ran." : code === "WITNESS_UNAVAILABLE" ? WITNESS_START_STEP : row.nextStep, outcome: "Nothing was started.",
  }) + "\n");
  // f25 P2: one operator-record line, after the refusal is written; USAGE is not persisted (P4).
  recordEvidenceCommandRefusal("start", shownCode, errno);
}
if (isEntryPoint(import.meta.url)) void cli(process.argv.slice(2));
