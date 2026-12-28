import { openGatewaySharedCore, confirmRelay, relayCodeMessage, type SharedCore, type SharedOperationFacts, type SharedPermissionRequest, type SharedDispatchHooks, type SharedTransactionAdapter } from "@ramex-labs/irontrellis/adapter";
/**
 * The IronTrellis MCP gateway (privileged host factory; never hand the handle
 * or its options to an agent).
 *
 * Two modes over the same core and the same upstream servers:
 *
 * - `exactly-once` (default): each operator-defined job is one durable
 *   business operation. The first admitted call is forwarded once; a repeat,
 *   a retry after a lost reply or a restart reconciles the original attempt
 *   and never forwards again. Changed arguments are refused.
 * - `per-call`: upstream tools are exposed as ordinary MCP tools. Every call
 *   is authorized (actor = the configured agent, action = the tool name,
 *   resource = the configured template) and forwarded on ALLOW; a DENY is
 *   answered with the WHY summary. Nothing is written to the history unless
 *   `recordCalls: true`, which declares and admits each call as its own
 *   intent through the execution API.
 */
import { randomUUID } from "node:crypto";
import { types } from "node:util";
import type { JsonSchemaValidator } from "@modelcontextprotocol/server";
import { Ajv, AjvJsonSchemaValidator, addFormats } from "@modelcontextprotocol/server/validators/ajv";
import {
  historyIdOfGenesis, eventHash, policyEnablesAttemptDuties, ADAPTER_SUBMISSION_VERSION, REMOTE_SERVICE_REPORT_ADAPTER_ID,
  adapterAcknowledgmentEvidence, approvedAdapterProfileForPolicy, admittedSubmissionIdentity, createRemoteServiceReportAcknowledgment,
  clockAheadOfReader, enforcementWarning, REFUSAL_POLICY_DEFAULTS, observeState, openHistoryStore,
  type AdapterSubmissionResult, type AuthorizationDomain, type ContentHash, type ExecutionDispatchContext, type HistoryStore, type LocalExecutionOptions, type ReplayState, type RuntimeSessionRecord,
  type WhyQueryResult, versionSetAtLeast,
} from "@ramex-labs/irontrellis";
import { GatewayError, algorithmFor, check, codeOf, data, PROFILE_DOMAIN, PROFILE_STEPS, withOperatorStep, defineField, durableCreate, exact, hash, id, privateDirectory, readPrivate, same, type Json } from "./data.ts";
import { captureUpstream, causeOfCall, checkApproval, connectUpstream, type ToolApproval, type UpstreamConfig, type UpstreamConnection, type UpstreamResult } from "./upstream.ts";
import { UpstreamFrameWindow, UpstreamRateLimited } from "./stdio.ts";
import { readUpstreamEnvironment, type UpstreamEnvironment } from "./upstream-environment.ts";
import { DescriptionWatch, checkDescription, describedTool } from "./tool-description.ts";
import { RefusedToolWatch } from "./tool-refused.ts";
import { UPSTREAM_RATE } from "#test-seams";
/** A seam field only as the seam object's own data property (never from a prototype), as dispatch-files reads its seam. */
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(seams, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as T[K]) : undefined;
}
import { openAnchorBarrierFromIdentity, type BoundedAnchorBarrier as AnchorBarrier, type LiveAnchoringOptions, type SelectedAnchorReport, type AnchorHistoryIdentity, type AnchorHistoryProgress } from "./anchor-barrier.ts";
import { appendBarrier, assertNotStopped, dispatchPaths, dispatchRequestLost, openBarrierIndex, readBarrierChain, readDispatchRequest, retainDispatchRequest, replyPresent } from "./dispatch-files.ts";
import { openRecordLookup } from "./record-lookup.ts";
import { clearRecordedStopping, createStopping, createAmbiguousStop, readAnyStop, stoppingExists, stoppingPath } from "./stopping-files.ts";
import { PERMIT_VALID_MS, readRecoveryPermit, recoveryPermitPresent, tracePresent as traceInFolder, usedRecoveryPermitPresent, consumeRecoveryPermit, type RecoveryPermit } from "./recovery-permit.ts";
import { DEFAULT_STORAGE_SLOT, STORAGE_REMEDIES, inspectStorageGeneration, inspectStorageGenerationView, checkStorageGeneration, predatesStorageRecovery, requireStorageGeneration, type StorageBinding } from "./storage-generation.ts";
import { createGatewayStorageInspector, type GatewayStorageSnapshot } from "./shared-snapshot.ts";
import type { PackedItemRequest } from "@ramex-labs/irontrellis/adapter";
import { beginRecordReadOperation, openRetainedRequestReader, recordReadBudget, type RecordReadBudget, type RetainedRequestReader } from "./retained-request.ts";
import { markDispatchStart, h2Await } from "./h2-trace.ts";
import { answerRanOut, closedReason, gatewayBeforeInvokeFailure, historyAlarm, isServerFailure, recordAnchoredFailure, recordHistoryAlarm, recordPolicyFailure, type GatewayFailureStage } from "./before-invoke-failure.ts";
import { hasHistoryDispatchEvidence } from "./dispatch-evidence.ts";
import { judgeSent, mustSayMaybeSent, type Sent } from "./maybe-sent.ts";
import { awaitingWitnessCheck } from "./operations-case.ts";
import { operatorLine, startOperatorOutput } from "./operator-output.ts";
import { RECORD_KINDS, createRecorder, upstreamReport, type ConnectorIdentity, type RecordKind, type Recorder } from "./records.ts";
import { captureRelayOptions, checkRelayOpening, confirmRelayFolder, createRelayBinding, relayDispatchNotStarted, type RelayOptions, type RelayBinding, type RelayStepWriter, type RelayStop, type RelayHostFacts } from "./outbox-relay.ts";
export type { RelayOptions } from "./outbox-relay.ts";
import { buildRelayQueue, type RelayQueueQuery, type RelayQueueResult } from "./relay-queue.ts";
import { CORE_REFUSALS, historyRefusal, isSafeCode, notAdmittedWords, outcomeRecorded, publicError, READ_ONLY_REMEDY, type DispatchState, type GatewayResult } from "./gateway-public-error.ts";
export { CORE_REFUSALS, CORE_REFUSAL_ROWS, publicError, RATE_LIMIT_BEFORE_DISPATCH, READ_ONLY_REMEDY, type DispatchState, type GatewayResult } from "./gateway-public-error.ts";
import { computedCode } from "./gateway-codes.ts";
import { APPROVAL_CHANGED_MAYBE_SENT, APPROVAL_CHANGED_WAITING, APPROVAL_NEXT_MAYBE_SENT, APPROVAL_NEXT_WAITING, ENTRY_CHANGED_MAYBE_SENT, ENTRY_CHANGED_WAITING, ENTRY_NEXT_MAYBE_SENT, ENTRY_NEXT_WAITING, entryBeforeAdditions, onlyEntryDiffers, termsChanges } from "./server-entry-change.ts";

// ---------------------------------------------------------------- types

export type GatewayMode = "exactly-once" | "per-call";
/** MCP tool annotations the gateway publishes for a tool. */
export type ToolAnnotations = Readonly<{ title?: string; readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint?: boolean }>;
/** One exactly-once job: a fixed upstream tool, business key and the authority the call needs. */
export type Job = Readonly<{
  name: string; upstream: string; tool: string; businessKey: string; action: string; resource: string; role: string; tenure: string; approval: ToolApproval;
  /** Published annotations; default derives from `approval.annotations`, else a non-read-only, idempotent, open-world tool. */
  annotations?: ToolAnnotations;
  /** The text the agent reads about this job after the gateway's fixed sentence (tool-description.ts); absent: the fixed sentence only. */
  description?: string;
  /** The digest of the server's own text when the operator approved the tool; a later text that differs from it is reported. */
  descriptionDigest?: string;
  /** What the upstream's `structuredContent.irontrellis` reports are recorded for this job (format 2; needs the connector session). */
  records?: readonly RecordKind[];
}>;
/** One per-call tool: forwarded on every ALLOW. `resource` may embed `{argument}` placeholders resolved from the call. */
export type PerCallTool = Readonly<{
  name: string; upstream: string; tool: string; resource: string; approval: ToolApproval;
  /** Core action checked for each call; default: the upstream tool name. */
  action?: string;
  annotations?: ToolAnnotations;
  /** As for jobs. */
  description?: string;
  /** The digest of the server's own text when the operator approved the tool; a later text that differs from it is reported. */
  descriptionDigest?: string;
  /** As for jobs; `effect` and `receipt` need `recordCalls` (an admitted intent to bind to). */
  records?: readonly RecordKind[];
}>;
type CommonOptions = Readonly<{
  local: LocalExecutionOptions; upstreams: readonly UpstreamConfig[]; timeoutMs?: number;
  /** The gateway's own owner-admitted session and its signer: it signs CONNECTOR refusals, effects and receipt wrappers (SPEC §10, §11). */
  connectorSigner?: ConnectorIdentity;
  /** Privileged live-anchoring integration; node qualification is a separate deployment gate. */
  anchoring?: LiveAnchoringOptions;
  /** Record the anchor wait in signed history. Operator signing stays outside the gateway. */
  relay?: RelayOptions;
  /**
   * Version set 2.4 (design 02 §2.1): the trusted storage id and slot of `storage`, as gateway.json names them. Without an
   * id, every effect path refuses STORAGE_UNAVAILABLE {GENERATION_UNRECORDED} until `recover-storage` records one.
   */
  storageId?: string; storageSlot?: string;
}>;
export type ExactlyOnceOptions = CommonOptions & Readonly<{ mode?: "exactly-once"; storage: string; operations: readonly Job[] }>;
export type PerCallOptions = CommonOptions & Readonly<{
  mode: "per-call"; tools: readonly PerCallTool[];
  /** Declare and admit every call as its own intent (needs `storage`, `role` and `tenure`). Default false: no history write per call. */
  recordCalls?: boolean; storage?: string; role?: string; tenure?: string;
}>;
export type GatewayOptions = ExactlyOnceOptions | PerCallOptions;
export type ToolListing = Readonly<{ name: string; description: string; inputSchema: Json; annotations: ToolAnnotations }>;
/**
 * `assertCurrent` stops a call only by throwing, and at once: it is asked again and again up to the send. It returns nothing (or
 * `true`). Any other answer, `false` or a promise for example, refuses the call, and standard error says why.
 */
export type RunOptions = Readonly<{ assertCurrent?: () => void }>;
const synchronousGuard = (guard: () => unknown): (() => void) => {
  let told = false;
  return () => {
    const answer = guard();
    if (answer === undefined || answer === true) return;
    const promise = answer !== null && typeof answer === "object" && typeof (answer as { then?: unknown }).then === "function";
    if (types.isPromise(answer)) void Promise.prototype.then.call(answer, undefined, () => undefined);
    if (!told) operatorLine(`irontrellis: a call was refused, because assertCurrent answered ${promise ? "a promise" : "something other than undefined or true"}. It must check synchronously, throw to stop the call, and otherwise return nothing.\n`);
    told = true;
    check(false, "ACCESS_NOT_CURRENT");
  };
};
export interface Gateway {
  readonly mode: GatewayMode;
  tools(): readonly ToolListing[];
  run(name: string, input: unknown, options?: RunOptions): Promise<GatewayResult>;
  /** Exactly-once only: the original attempt without contacting the upstream. */
  status(name: string): GatewayResult;
  /** Current permission for a job or tool (per-call: with the arguments that select the resource). This is an explanation, not permission to execute. */
  why(name: string, args?: unknown): GatewayResult;
  relayQueue(query?: Readonly<{ after?: string; recovered?: boolean }>): RelayQueueResult | GatewayResult;
  /** Close after draining. Exactly-once: `packAtClose`, when given, runs after the drain and before the history store closes
   * (B3-S1-PACKCLOSE-01, Astra-Review 131430Z ruling 1), with this gateway's own store's writer-locked state, or with
   * undefined when this gateway has no shared store (a legacy store; the caller then packs as before, after the close). */
  close(options?: CloseOptions): Promise<void>;
  /** Exactly-once with a shared store only (B3-E-03 ruling 3): trusted synchronous host work on this gateway's own store,
   * under its exclusive writer, with its current state (the CLI proves the committed pairs once at open). */
  readonly packState?: WithPackState;
}
/** Runs trusted synchronous host work on the gateway's own open store, under its exclusive writer, with its current state. */
/** `historyPath`: the canonical path of the open store whose state is lent (PCQ-88E-04). */
export type WithPackState = <R>(work: (state: ReplayState, historyPath: string) => R) => Promise<R>;
export type CloseOptions = Readonly<{ packAtClose?: (withPackState: WithPackState | undefined) => Promise<void> }>;

// ---------------------------------------------------------------- shared helpers

/**
 * The gateway's own tool names, which no upstream tool may take. A frozen read-only view over a module-private Set (KNOWN-ISSUES
 * r2.2 59; the gateway cannot import Core's internal readonly-collections): `has`, `size`, `forEach` and iteration, no `add` or
 * `delete`, so a caller in the same process cannot free a reserved name.
 */
const reservedToolNames = new Set(["irontrellis_status", "irontrellis_why"]);
/**
 * The per-call path's notice where an attempt makes the outcome uncertain: a per-call gateway never repeats a call (each
 * call has a fresh operation id), so its remedy is to inspect and resolve with the provider, not to repeat a job.
 */
export const PER_CALL_UNKNOWN_NOTICE = "An attempt may have reached the provider. Resolve the outcome with the provider before making another call. Each new call starts a new operation.";
/** BUSY: nothing was sent and nothing recorded for this call. */
const BUSY_STEP = "Another call is running, and this gateway takes one at a time. Nothing was sent for this call. Make it again when the other one has ended.";
/** The unrecorded per-call path's notice where the outcome is uncertain: nothing was recorded, so nothing can be inspected. */
export const UNRECORDED_UNKNOWN_NOTICE = "The request reached the provider and its outcome is unknown; this call was not recorded and the gateway never sends it again. Resolve the outcome with the provider before making a new call.";
/** GATEWAY-RATE-01, prefixed to the path's notice when the upstream connection closed on the frame rate with a call in flight. */
export const RATE_LIMIT_AFTER_DISPATCH = "The upstream connection closed because the upstream sent more frames than the rate allows (GATEWAY-RATE-01: 1,024 in any 60 s) while this call was in flight. ";
export const ATTEMPT_PRESENT_NOTICE = "An attempt may have reached the provider and cannot be closed as not dispatched. Check the original job with irontrellis_status from a session with inspection permission. If the outcome is unclear, check with the provider before doing the work another way.";
/** With live anchoring no run sends a job whose kept request is gone, and no permit changes that; so the notice names the two ways that do work. The look
 * at the provider comes before both: with the file back, and no other trace of a sending, a run sends the job without a permit. */
const REQUEST_LOST_NOTICE = "The kept request of this job is gone or can't be read, so this gateway can't send it, and a recovery permit doesn't change that. Whether the call was sent before is not known, so the owner looks at the provider first, once the provider has had its usual time to show a call. If the call is there, or there is any doubt, put nothing back and leave the job as it is; its outcome stays unknown here. Only if the provider shows that the call isn't there, the owner can put the request file back, or end this agent session and close the job with `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`.";
const PERMIT_INVALID_NOTICE = "The recovery permit is missing, expired, used or no longer matches the current history or storage. Run `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`.";
/** The answer about a job whose call may have been sent by an earlier run: never "not dispatched". A stop keeps its own status. */
const outcomeUnknown = (reason: string, operationId: string) => ({ status: reason === "STOPPED" ? "STOPPED" : "OUTCOME_UNKNOWN", reason, operationId, mayHaveCommitted: true, externalOutcome: "NOT_PROVEN" }) satisfies GatewayResult;
/** Jobs that a gateway of this process sent, by storage directory and operation. A second gateway on that directory can still be in the run that admitted
 * the job when all files of the sending are lost: then that run must not count it as unsent. `runs` holds the runs under way, whose call may
 * still wait for its reply; `sentHere` holds the last send: its time, and the permits that this process had seen for the job by then. Both say
 * "sent" only, never "not sent". Such a job is not sent again by this process, unless the owner gave a permit after that. */
type LastSend = Readonly<{ at: number; permits: ReadonlySet<ContentHash> }>;
const sentHere = new Map<string, LastSend>(), runs = new Set<Readonly<{ key: string; sent: () => boolean }>>(), permitsSeen = new Map<string, ReadonlySet<ContentHash>>();
const beingSent = (key: string): boolean => [...runs].some((run) => run.key === key && run.sent());
const sentInThisProcess = (key: string): boolean => sentHere.has(key) || beingSent(key);
// The path alone is enough: before every send a gateway finds the storage record of its folder by the path as text, and compares the path in it too
// (storage-generation.ts). So on the same folder under another spelling it sends nothing. Row AG63 (attempt-gone.test.mjs) turns red if both are
// ever loosened; then this key has to change too.
const sendKey = (storage: string, operationId: string): string => `${storage}\0${operationId}`;
/** Whether the owner gave this permit after the last send: an unused one from before can come back with an older copy of the folder. Both have to
 * hold, because a clock can be wrong: this process had not seen it by then, and its time is later. In doubt the answer is no. */
const givenAfterSend = (key: string, permit: RecoveryPermit): boolean => {
  const last = sentHere.get(key);
  return !beingSent(key) && (last === undefined || !last.permits.has(hash(permit)) && permit.expiresAt - PERMIT_VALID_MS > last.at);
};
/** What an earlier call leaves beside the file of the attempt: its barrier record, or the owner's permit that it used; and what this process knows. */
const tracePresent = (storage: string, operationId: string): boolean => sentInThisProcess(sendKey(storage, operationId)) || traceInFolder(storage, operationId);
/** For a job that the history does not show (an older one was put back), the owner's unused permit is a trace too: it is given only when the call may have been sent. */
const olderTrace = (storage: string, operationId: string): boolean => tracePresent(storage, operationId) || recoveryPermitPresent(storage, operationId);
// Names the command only. An agent may read this; what a second send needs is said by the command, to the owner who runs it.
const PERMIT_REQUIRED_NOTICE = "This call did not dispatch. The host has no attempt or recovery permit, but an earlier external outcome is not proven. Run `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>` for owner review.";
// No command helps once a permit was used, so none is named.
const PERMIT_SPENT_NOTICE = "The owner's permit for one more send was used, so this call may have been sent. No second permit is given. The owner looks at the provider: if the work is there, this job stays as it is; if it is not there and is still wanted, the owner starts it as a new operation.";
const PERMIT_KEPT_NOTICE = "This run stopped before the call, for the reason named here, and did not use the owner's permit. When the cause is gone, the same call uses the permit, as long as it still fits (15 minutes at most, and nothing else added to the history). Whether an earlier run sent the job is not known.";
const permitNotice = (storage: string, operationId: string): string => usedRecoveryPermitPresent(storage, operationId) ? PERMIT_SPENT_NOTICE : PERMIT_INVALID_NOTICE;
const PERMIT_READY_NOTICE = "The owner permitted one more send. The next run of this job uses the permit if it still fits. Whether the call was sent earlier is not known.";
const STOPPING_NOTICE = "No dispatch-start record is present on this host. Owner review is required; the external outcome is not established. After checking the local attempt and external outcome, use `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>` if the reconciliation conditions are met.";
const AMBIGUOUS_NOTICE = "Current accounting or authority identity could not be established. No dispatch was started by this check and the admission stays open. Run `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>` to recheck it. This local stop does not establish an external outcome.";
function stopInfo(storage: string, operationId: string): Readonly<{ reason: "STOPPING" | "AMBIGUOUS_STOP"; notice: string }> {
  try { if (readAnyStop(storage, operationId).version === "irontrellis-mcp-ambiguous/1") return { reason: "AMBIGUOUS_STOP", notice: AMBIGUOUS_NOTICE }; }
  catch { /* An unreadable marker remains a generic stop. */ }
  return { reason: "STOPPING", notice: STOPPING_NOTICE };
}
export const RESERVED_TOOL_NAMES: ReadonlySet<string> = Object.freeze({
  has: (name: string) => reservedToolNames.has(name),
  get size() { return reservedToolNames.size; },
  forEach(callback: (value: string, value2: string, set: ReadonlySet<string>) => void, thisArg?: unknown) { for (const name of reservedToolNames) callback.call(thisArg, name, name, RESERVED_TOOL_NAMES); },
  entries: () => reservedToolNames.entries(),
  keys: () => reservedToolNames.keys(),
  values: () => reservedToolNames.values(),
  [Symbol.iterator]: () => reservedToolNames.values(),
});
const TOOL_NAME = /^[A-Za-z][A-Za-z0-9_]{0,47}$/;

/** Until inspection succeeds, an admission says only that an earlier
 * attempt is possible. After inspection, use the same answer when the
 * execution path still cannot rule out dispatch. */
export function priorJobRefusal(error: unknown, admitted: boolean): GatewayResult {
  const answer = publicError(error, admitted ? "UNKNOWN" : "NOT_DISPATCHED");
  // A before-dispatch rate limit has a wait notice and no uncertain outcome.
  if (!admitted || answer.status !== "REFUSED" || answer.outcome === undefined) return answer;
  return { ...answer, mayHaveCommitted: true, ...(answer.remedy === READ_ONLY_REMEDY
    ? { remedy: READ_ONLY_REMEDY.replace(" and nothing is dispatched", "") } : {}) };
}

/** The durable operation id of a business job: derived from the domain and business key, never chosen by a caller. */
export function operationIdentity(domain: AuthorizationDomain, businessKey: string): string {
  return "mcp:" + hash({ version: "irontrellis-mcp-job/1", domain, businessKey: id(businessKey) }, algorithmFor(domain)).slice(2);
}
const DEFAULT_ANNOTATIONS: ToolAnnotations = Object.freeze({ readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true });
/** Published annotations: explicit configuration, else the approved upstream annotations, else the conservative default. Jobs are always idempotent (a repeat reconciles). */
export function toolAnnotations(explicit: unknown, approved: unknown, options: Readonly<{ idempotent: boolean }>): ToolAnnotations {
  const source = explicit ?? approved;
  if (source === undefined) return options.idempotent ? DEFAULT_ANNOTATIONS : { ...DEFAULT_ANNOTATIONS, idempotentHint: false };
  const a = exact(data(source), [], ["title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]);
  for (const key of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) check(a[key] === undefined || typeof a[key] === "boolean");
  check(a.title === undefined || (typeof a.title === "string" && a.title.length <= 128));
  const readOnly = a.readOnlyHint === true;
  return Object.freeze({
    ...(a.title === undefined ? {} : { title: a.title as string }),
    readOnlyHint: readOnly,
    destructiveHint: readOnly ? false : (a.destructiveHint as boolean | undefined) ?? true,
    idempotentHint: options.idempotent ? true : (a.idempotentHint as boolean | undefined) ?? readOnly,
    openWorldHint: (a.openWorldHint as boolean | undefined) ?? true,
  });
}
const publishedSchema = (approved: ToolApproval): Json => ({ ...approved.inputSchema, additionalProperties: false });
/** What an agent is given about a per-call tool, all of it. The gateway serves this, and `create` shows the owner this. */
export const perCallListing = (t: Readonly<{ name: string; tool: string; description?: string; inputSchema: Json; published: ToolAnnotations }>): ToolListing => ({
  name: t.name, inputSchema: data<Json>(t.inputSchema), annotations: t.published,
  description: describedTool(`Call the operator-approved ${t.tool} tool. Every call is checked against the agent's current recorded authority before it is forwarded.`, t.description),
});
/** The same for a tool that is still to be written into gateway.json. */
export const listingOf = (t: Readonly<{ name: string; tool: string; description?: string; approval: ToolApproval }>): ToolListing =>
  perCallListing({ ...t, inputSchema: publishedSchema(t.approval), published: toolAnnotations(undefined, t.approval.annotations, { idempotent: false }) });
/** The bounded, agent-readable summary of a WHY answer. */
export function whySummary(why: WhyQueryResult): Json {
  if (why.epistemicStatus !== "ESTABLISHED") return { decision: "INDETERMINATE", epistemicStatus: why.epistemicStatus, code: why.code };
  const a = why.answer.authorization;
  if (a.decision === "ALLOW") return { decision: "ALLOW", recognizedRoots: why.scope.recognizedRootIds };
  return {
    decision: "DENY", code: a.code,
    failures: a.failures.slice(0, 8).map((f) => ({ code: f.code, ...(f.subjectId === undefined ? {} : { subjectId: f.subjectId }), ...(f.failingAuthorityId === undefined ? {} : { failingAuthorityId: f.failingAuthorityId }) })),
  };
}
// The SDK 1.x engine (draft-07 Ajv with formats): 2.x defaults schemas without `$schema` to 2020-12, which would change what an approved schema accepts.
const ajv = new Ajv({ strict: false, validateFormats: true, validateSchema: false, allErrors: true });
addFormats(ajv);
const schemaValidator = new AjvJsonSchemaValidator(ajv);
/** Refuses an argument schema the gateway could not serve (`create` asks before it writes one down). */
export const checkToolSchema = (schema: Json): void => { compileSchema({ ...schema, additionalProperties: false }); };
function compileSchema(schema: Json): JsonSchemaValidator<Json> {
  try { return schemaValidator.getValidator<Json>(schema as never); } catch { return check(false, "INVALID_INPUT") as never; }
}
/** `{name}` placeholders in a resource template are filled from string/number/boolean arguments; the result must be an identifier. */
export function resolveResource(template: string, args: Json): string {
  const resolved = template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, key: string) => {
    const value = args[key];
    check(typeof value === "string" || typeof value === "number" || typeof value === "boolean", "INVALID_ARGUMENTS");
    return String(value);
  });
  check(!/[{}]/.test(resolved), "INVALID_ARGUMENTS");
  try { return id(resolved); } catch { return check(false, "INVALID_ARGUMENTS") as never; }
}

type Runtime = Readonly<{ store?: HistoryStore; shared?: SharedCore; inspector?: ReturnType<typeof createGatewayStorageInspector>; retained?: RetainedRequestReader; session: RuntimeSessionRecord; local: LocalExecutionOptions; algorithm: "keccak256" | "sha256"; recorder: Recorder; readOnly?: string }>;
async function openRuntime(options: CommonOptions & Readonly<{ storage?: string }>): Promise<Runtime> {
  check(options !== null && typeof options === "object" && options.local !== null && typeof options.local === "object");
  const local: LocalExecutionOptions = { ...options.local, domain: data<AuthorizationDomain>(options.local.domain) };
  check(typeof local.now === "function" && typeof local.signHash === "function");
  // An explicit older-format hint also routes only to a fully replayed older
  // file. This preserves test tooling's symbol without admitting symbols to
  // the modern composite's closed options. The actual file is rechecked below.
  let classifiedOlder = local.format === "irontrellis-event/1" || local.format === "continuity-event/0.2";
  if (!classifiedOlder) {
    let inspector: ReturnType<typeof createGatewayStorageInspector> | undefined;
    let retained: RetainedRequestReader | undefined;
    let openedShared: SharedCore | undefined;
    try {
      const created = createGatewayStorageInspector({ historyFile: local.historyFile,
        ...(options.storage === undefined ? {} : { storage: options.storage }),
        ...(options.storageId === undefined ? {} : { storageId: options.storageId }),
        ...(options.storageSlot === undefined ? {} : { storageSlot: options.storageSlot }),
        ...(options.anchoring === undefined ? {} : { anchored: true }), algorithm: algorithmFor(local.domain),
      });
      inspector = created;
      const relayHost = options.storage === undefined ? undefined : Object.freeze({ historyFile: local.historyFile,
        storage: privateDirectory(options.storage), binding: Object.freeze({ id: options.storageId, slot: options.storageSlot ?? DEFAULT_STORAGE_SLOT }),
        algorithm: algorithmFor(local.domain) });
      const openShared = () => h2Await("gateway/await-001", () => (openGatewaySharedCore({ ...local,
        ...(options.connectorSigner === undefined ? {} : { connectorSigner: options.connectorSigner }),
        ...(options.storage === undefined ? {} : { storageBinding: { id: options.storageId, slot: options.storageSlot ?? DEFAULT_STORAGE_SLOT } }),
        inspectOperation: created.inspect,
        ...(relayHost === undefined ? {} : { relayDispatchNotStarted: (intentId: string, facts: RelayHostFacts) => {
          check(retained !== undefined, "STORAGE_UNAVAILABLE");
          return relayDispatchNotStarted({ ...relayHost, records: retained }, intentId, facts);
        } }),
      })));
      // The witnesses' answer the start has already may run out while this opens (a large history): then they are asked once more.
      const shared = await openShared().catch((error: unknown) => { if (!awaitingWitnessCheck(error)) throw error; return openShared(); });
      openedShared = shared;
      const opened = created;
      const facts = shared.facts();
      if (relayHost !== undefined) retained = openRetainedRequestReader({ ...relayHost, historyId: facts.historyId });
      const selected: LocalExecutionOptions = { ...local, format: facts.format,
        ...(local.refusalPolicy === undefined ? { refusalPolicy: REFUSAL_POLICY_DEFAULTS } : {}) };
      return { shared, inspector: opened, ...(retained === undefined ? {} : { retained }), session: facts.session, local: selected, algorithm: algorithmFor(local.domain),
        // The Coordinator's ruling 20261122T160143Z item 2: the grants' decision without a role tenure (as the hook decides),
        // for a call refused for a closed tenure while the session is current (records.ts withoutSession).
        recorder: createRecorder(selected, options.connectorSigner, shared.recording(), (request) => {
          const d = shared.permission({ action: request.action, resource: request.resource });
          return d.decision === "DENY" ? denialCode(d.evidence as never) : undefined;
        }) };
    } catch (error) {
      // H2-STAGE1-01: a construction that fails after the inspector exists releases its registry hold.
      // Construction retains ownership until the Runtime is returned. Preserve the original failure if drain also fails.
      try { await openedShared?.close(); } catch { /* keep original construction failure */ }
      finally { try { retained?.close(); } finally { inspector?.dispose(); } }
      const reason = (error as { detail?: { reason?: unknown } } | null)?.detail?.reason;
      if (codeOf(error) !== "FORMAT_READ_ONLY" || (reason !== "LEGACY" && reason !== "FORMAT_1")) throw error;
      classifiedOlder = true;
    }
  }
  // Only an older-format classification reaches this full replay. Never
  // silently open a modern raw store after a composite initialization error.
  const store = openHistoryStore(local.historyFile, { trust: "FULL_REPLAY", ...(local.historyId === undefined ? {} : { historyId: local.historyId }) });
  try {
  await h2Await("gateway/await-002", () => (witnessCheck(store)));
  const state = store.state();
  check(classifiedOlder && state.format !== "irontrellis-event/2", "HISTORY_CONFLICT");
  // A-41 / A-85 (1): the gateway is an enforcement caller. A fenced history is refused; a legacy or format-1 history only
  // with `enforceFromReadOnlyHistory` from its configuration (gateway.json, or that field of the options), warned on every
  // open; naming the file's format (the core API's A-30 writer path) is not the opt-in here. An older file remains
  // read-only; the modern path above always uses the one Core-owned store.
  const warning = enforcementWarning(local.historyFile, state.format, local.enforceFromReadOnlyHistory === true);
  if (warning !== undefined) operatorLine(`${warning}\n`);
  // A-38.1: on a format-2 history the gateway's refusal writes are bounded by recordBudgetMs (spooled past it, drained on the next call).
  // A-185.3: an opted-in older file is read-only for the gateway too: its format is not named (no older writer), and every
  // call that must be recorded is refused before dispatch (`readOnly`, fail closed); decisions still read the file.
  const localWithFormat: LocalExecutionOptions = local;
  check(same(state.genesis.domain, local.domain), "PROFILE_MISMATCH", PROFILE_DOMAIN);
  // E5/E6, or their format-2.1 editions E8/E9 (SPEC §5.1.1): read through the edition predicate, never a fixed hash.
  if (!policyEnablesAttemptDuties(state.genesis.adapterPolicyHash)) throw withOperatorStep(new GatewayError("PROFILE_MISMATCH", false, "the history was not created for a gateway: its adapter edition has no attempt duties"), PROFILE_STEPS.ADAPTER_EDITION);
  const session = state.runtimeSessions.get(id(local.session));
  check(session !== undefined && session.controllerId === local.controller, "RUNTIME_NOT_CURRENT");
  const own = options.connectorSigner;
  check(own === undefined || (typeof own.signHash === "function" && state.runtimeSessions.has(id(own.session))), "RUNTIME_NOT_CURRENT");
  const readOnly = `the history ${local.historyFile} is ${state.format === "continuity-event/0.2" ? "legacy" : "format-1"} and read-only (SPEC §16.1): a call that must be recorded is refused and nothing is dispatched; run \`irontrellis migrate\` to write`;
  return { store, session, local: localWithFormat, algorithm: algorithmFor(local.domain), recorder: createRecorder(localWithFormat, own), readOnly };
  } catch (error) { store.close(); throw error; }
}
/**
 * A history whose witness policy says `requireOnOpen` is read only once the
 * remote witnesses confirmed it (ROLLBACK_DETECTED when they hold a head the
 * file lacks). Answers are reused for the policy's `cacheMs`, so this asks the
 * network at most once per `cacheMs`; the handles the core opens per call start
 * from what this process verified.
 */
async function witnessCheck(store: HistoryStore | undefined): Promise<void> {
  if (store === undefined) return;
  const status = store.witnessStatus();
  if (status !== undefined && (status.checkRequired || status.policy.requireOnOpen)) await h2Await("gateway/await-003", () => (store.checkWitnesses()));
}
/** The live state; a mismatch between the file and the configured domain is a profile error, never a silent switch. */
function readState(rt: Runtime): ReplayState {
  const state = legacyStore(rt).state();
  check(same(state.genesis.domain, rt.local.domain), "PROFILE_MISMATCH", PROFILE_DOMAIN);
  return state;
}
/** Raw store access exists only while a path has not migrated or for an
 * explicitly opted-in older file. Shared-owner paths never fall through. */
function legacyStore(rt: Runtime): HistoryStore {
  check(rt.store !== undefined && rt.shared === undefined, "GATEWAY_UNAVAILABLE");
  return rt.store;
}
/** Drain gateway calls before closing their borrowed Core owner or upstreams.
 * Keeping the owner open until then lets an admitted call finish its queries
 * and enqueue late recorder writes; Core close drains those writes itself. */
/** Admitted runs also own their relay waits and steps, so this drain tracks that pending work. */
function gatewayDrain() {
  let active = 0, closing = false, drained: (() => void) | undefined;
  let closePromise: Promise<void> | undefined;
  return {
    enter(): () => void {
      check(!closing, "GATEWAY_UNAVAILABLE"); active++;
      let left = false;
      return () => { if (!left) { left = true; if (--active === 0 && closing) drained?.(); } };
    },
    close(dispose: () => Promise<void>): Promise<void> {
      if (closePromise !== undefined) return closePromise;
      closing = true;
      closePromise = (active === 0 ? Promise.resolve() : new Promise<void>((resolve) => { drained = resolve; })).then(dispose);
      return closePromise;
    },
  };
}
async function closeRuntime(rt: Runtime): Promise<void> {
  // H2-STAGE1-01: the inspector's registry hold is released once the shared core has drained and closed (also if close fails).
  if (rt.shared !== undefined) {
    // A-38.4 write bound: late side-log lines, and the rate-limit counts kept in this process, before the owner closes.
    await rt.recorder.drain();
    try { await h2Await("gateway/await-004", () => (rt.shared!.close())); } finally { try { rt.retained?.close(); } finally { rt.inspector?.dispose(); } }
  }
  else { const store = legacyStore(rt); try { await h2Await("gateway/await-005", () => (store.flush())); } finally { store.close(); } }
}
/** Preparatory reads never grant dispatch authority. V1 supplies its own fresh
 * facts to the adapter; trusted answers use the full-query form instead. */
function readOperation(rt: Runtime, intentId: string, positions: readonly number[] = [], validated = false): SharedOperationFacts {
  check(rt.shared !== undefined, "GATEWAY_UNAVAILABLE");
  return ((validated ? rt.shared.inspectOperationStatus(intentId, positions) : rt.shared.inspectOperationLocked(intentId, positions)) as GatewayStorageSnapshot).facts;
}
/** The bound of the waits below: Core's bound on a wait for the writer lock (writer-wait.ts WRITER_LOCK_WAIT_MS; writer-busy.test.mjs compares the two). */
export const WRITER_BUSY_WAIT_MS = 5_000;
const writerBusyPause = (waits: number): Promise<void> => h2Await("gateway/writer-busy-wait", () => new Promise<void>((resolve) => { setTimeout(resolve, Math.min(2 * 2 ** Math.min(waits, 5), 50)); }));
/**
 * TWO-GATEWAYS-1 (the Coordinator's ruling of 25 December 2026): a call's first checks wait for a writer lock that another
 * writer holds for a moment (an owner command, a second gateway), as the later steps of the call do in Core. Only STORE_BUSY
 * is waited for. `checks` only reads, nothing is recorded or sent before it ends, and every try runs all of it again: each
 * check is made on the state that is read once the lock was free. `wanted` throws when the gateway closes or the call is no
 * longer wanted; it is asked after every pause. A free lock gives the value at once, with no wait. Past the bound: STORE_BUSY.
 */
function whenWriterFree<T>(checks: () => T, wanted: () => void, budget: WriterWaitBudget = writerWaitBudget()): T | Promise<T> {
  try { return checks(); } catch (error) { if (codeOf(error) !== "STORE_BUSY" || budget.left <= 0) throw error; }
  const start = performance.now(), deadline = start + budget.left;
  return (async () => {
    try {
      for (let waits = 0; ; waits++) {
        await writerBusyPause(waits);
        wanted();
        try { return checks(); } catch (error) { if (codeOf(error) !== "STORE_BUSY" || performance.now() >= deadline) throw error; }
      }
    } finally { budget.left -= performance.now() - start; }
  })();
}
/** What one call may still wait for the writer lock in the gateway's own reads, all of them together (WRITER_BUSY_WAIT_MS at first). Core's waits are its own. */
type WriterWaitBudget = { left: number };
const writerWaitBudget = (): WriterWaitBudget => ({ left: WRITER_BUSY_WAIT_MS });
/** The least that the read after a recorded call's run may wait for the writer lock, whatever the call waited before. */
const WRITER_BUSY_AFTER_RUN_MS = 2_000;
function generationFor(rt: Runtime, storage: string, binding: StorageBinding, intentId: string, supplied?: SharedOperationFacts) {
  if (rt.shared === undefined) return requireStorageGeneration(rt.local.historyFile, storage, binding, readState(rt));
  const read = (facts: SharedOperationFacts) => {
    check(facts.storageGeneration !== undefined, "STORAGE_UNAVAILABLE");
    const publication = facts.storagePublication;
    return checkStorageGeneration(rt.local.historyFile, storage, binding, facts.storageGeneration,
      publication === undefined ? undefined : (position) => { check(position === publication.eventPosition, "STORAGE_UNAVAILABLE"); return publication.admittedSince; });
  };
  if (supplied !== undefined) return read(supplied);
  try { return read(readOperation(rt, intentId)); }
  catch { return read(readOperation(rt, intentId, [], true)); }
}
function sharedPolicy(rt: Runtime, intentId: string, request: SharedPermissionRequest, validated = false): Readonly<{ decision: string; code: string; head: ContentHash; at: number; hasRelay: boolean; why: () => Json }> {
  check(rt.shared !== undefined, "GATEWAY_UNAVAILABLE");
  const snapshot = (validated ? rt.shared.inspectOperationStatus(intentId, [], [request]) : rt.shared.inspectOperationLocked(intentId, [], [request])) as GatewayStorageSnapshot;
  const answer = snapshot.facts.permissions[0]!;
  // A denial sent to a caller is a trusted observation too. Re-read it with a
  // full validation; a cheap preparatory answer alone is never returned.
  if (!validated && answer.decision !== "ALLOW") return sharedPolicy(rt, intentId, request, true);
  return { decision: answer.decision, code: denialCode(answer.evidence as never), head: answer.head.hash, at: answer.at,
    hasRelay: snapshot.facts.relay !== undefined, why: () => whySummary(answer.why!) };
}
function snapshotStorageError(snapshot: GatewayStorageSnapshot): GatewayError {
  const side = snapshot.storage;
  if (side.status === "UNAVAILABLE" && side.storageReason !== undefined) return new GatewayError("STORAGE_UNAVAILABLE", false, STORAGE_REMEDIES[side.storageReason], side.storageReason);
  return new GatewayError("STORAGE_UNAVAILABLE");
}
/** Modern static identity comes from the opaque owner. The separately
 * verified older read-only path retains its own genesis identity. */
function anchorIdentity(rt: Runtime): AnchorHistoryIdentity {
  if (rt.shared !== undefined) { const facts = rt.shared.facts(); return Object.freeze({ format: facts.format, domain: facts.domain, historyId: facts.historyId, genesisEventHash: facts.genesisEventHash }); }
  const state = readState(rt);
  return Object.freeze({ format: state.format, domain: state.genesis.domain, historyId: historyIdOfGenesis(state.events[0]!), genesisEventHash: eventHash(state.events[0]!) });
}
/** The session must be current (agent live, epoch current, not expired) and, when given, hold the role tenure. */
function assertRuntimeCurrent(rt: Runtime, state: ReplayState, at: number, tenure?: Readonly<{ role: string; tenure: string }>): void {
  // A-22.4: a head dated more than MAX_CLOCK_SKEW_MS past this reader's clock is CLOCK_AHEAD_OF_READER (deny); a smaller lag is CLOCK_INVALID.
  check(Number.isSafeInteger(at) && !clockAheadOfReader(state.head, at), "CLOCK_AHEAD_OF_READER");
  check(at >= state.head.canonicalTime, "CLOCK_INVALID");
  const agent = state.agents.get(rt.session.agentId), s = rt.session;
  check(agent !== undefined && !agent.terminated && agent.currentControlEpoch === s.controlEpoch && (s.expiresAt === undefined || at < s.expiresAt), "RUNTIME_NOT_CURRENT");
  if (tenure !== undefined) {
    const t = state.tenures.get(tenure.tenure);
    check(state.roles.get(tenure.role)?.currentTenureId === tenure.tenure && t !== undefined && !t.closed && t.agentId === s.agentId, "RUNTIME_NOT_CURRENT");
  }
}
/**
 * Why an approved upstream could not be reached, for the gateway's own stderr only: the client keeps its fixed answer, which
 * names nothing of the operator's side. The line holds the upstream's id from gateway.json and a closed errno or code, never a
 * path, an argument or anything the program printed.
 */
function upstreamNotConnected(upstream: string, error: unknown): Readonly<{ cause: string; line: string }> {
  const code = codeOf(error), cause = code !== undefined && /^[A-Z][A-Z0-9_]{1,59}$/.test(code) ? code : "UNKNOWN";
  const detail = cause === "ENOENT" ? 'its program was not found: "command" or "cwd" of this upstream names something that does not exist'
    : cause === "EACCES" || cause === "EPERM" ? "this user may not run its program"
      : "its program was started or tried, and did not complete the MCP handshake";
  return { cause, line: JSON.stringify({ notice: "UPSTREAM_NOT_CONNECTED", upstream, cause, detail, nextStep: "Check this upstream's \"command\", \"args\" and \"cwd\" in gateway.json (after a Node update the path of Node may be another one), and run that command by hand." }) + "\n" };
}
function upstreamPool(configs: readonly UpstreamConfig[], timeout: number) {
  const servers = new Map<string, UpstreamConfig>();
  // Each server's own variables, read once here: a missing one refuses the start, and a reconnect uses the same values.
  const environments = new Map<string, UpstreamEnvironment>();
  for (const c of configs) { check(!servers.has(c.id)); servers.set(c.id, c); environments.set(c.id, readUpstreamEnvironment(c)); }
  const connections = new Map<string, Promise<UpstreamConnection>>();
  // The operator's one line per upstream and cause (upstreamNotConnected), said again only after a connection or for another cause.
  const told = new Map<string, string>();
  // GATEWAY-RATE-01: one frame window per upstream id for the gateway's life, so a reconnect does not reset the rate.
  const windows = new Map<string, UpstreamFrameWindow>();
  let descriptions = new DescriptionWatch([]);
  const refusedTools = new RefusedToolWatch();
  return {
    servers,
    /** The configured tools whose approved description is compared with the server's own at each check. */
    describe(tools: Iterable<Readonly<{ name: string; upstream: string; tool: string; description?: string; descriptionDigest?: string }>>): void { descriptions = new DescriptionWatch(tools); },
    connection(serverId: string): Promise<UpstreamConnection> {
      let pending = connections.get(serverId);
      if (pending === undefined) {
        let window = windows.get(serverId);
        if (window === undefined) {
          // Only the seam values a test set are passed, so the window's own defaults hold otherwise.
          const rate: { maxFrames?: number; windowMs?: number; now?: () => number } = {};
          const maxFrames = ownSeam(UPSTREAM_RATE, "maxFrames"), windowMs = ownSeam(UPSTREAM_RATE, "windowMs"), frameClock = ownSeam(UPSTREAM_RATE, "frameClock");
          if (maxFrames !== undefined) rate.maxFrames = maxFrames;
          if (windowMs !== undefined) rate.windowMs = windowMs;
          if (frameClock !== undefined) rate.now = frameClock;
          window = new UpstreamFrameWindow(rate);
          windows.set(serverId, window);
        }
        const p = connectUpstream(servers.get(serverId)!, timeout, { window }, environments.get(serverId)!,
          (listed) => { for (const line of descriptions.lines(serverId, listed)) operatorLine(line); },
          (code, expected, now) => { const line = refusedTools.line(serverId, code, expected, now); if (line !== undefined) operatorLine(line); });
        p.then(() => told.delete(serverId), (error: unknown) => {
          const { cause, line } = upstreamNotConnected(serverId, error);
          if (told.get(serverId) !== cause) { told.set(serverId, cause); operatorLine(line); }
        });
        // GATEWAY-RATE-01: a connection that fails or later closes is evicted, so the next governed call reconnects and is
        // verified again before dispatch. A call whose reply was lost stays OUTCOME_UNKNOWN; nothing is re-dispatched.
        const evict = (): void => { if (connections.get(serverId) === p) connections.delete(serverId); };
        p.then((c) => c.onClose(evict), evict);
        connections.set(serverId, p);
        pending = p;
      }
      return pending;
    },
    async close(): Promise<void> {
      await h2Await("gateway/await-006", () => (Promise.allSettled([...connections.values()].map((p) => p.then((c) => c.close())))));
    },
  };
}
const unknownOutcome = (i: Readonly<{ idempotencyKey: ContentHash; submissionFingerprint: ContentHash }>): AdapterSubmissionResult =>
  ({ status: "OUTCOME_UNKNOWN", idempotencyKey: i.idempotencyKey, submissionFingerprint: i.submissionFingerprint });
type Retained = Readonly<{ version: "irontrellis-mcp-response/1"; attemptDigest: ContentHash; identity: Json; result: UpstreamResult }>;
/** Pure validation of bytes captured under the writer lock for status; also
 * used by the dispatch/reconciliation path's private file reads. */
function retainedReport(attempt: Json, report: Retained, identity: Json, terms: Json, consumption: SharedOperationFacts["consumption"]): Retained {
  const expectedIdentity = { operationVersion: ADAPTER_SUBMISSION_VERSION, ...identity };
  check(same(attempt.identity, expectedIdentity) && same(attempt.terms, terms) && report.attemptDigest === hash(attempt) && same(report.identity, expectedIdentity), "STORAGE_UNAVAILABLE");
  check(report.version === "irontrellis-mcp-response/1" && Buffer.byteLength(JSON.stringify(report.result)) <= 16384, "STORAGE_UNAVAILABLE");
  if (consumption !== undefined) {
    const result = consumption.acknowledgment.result as Readonly<{ kind?: unknown; reportDigest?: Readonly<{ value?: unknown }> }>;
    check(result.kind === "REMOTE_SERVICE_REPORTED" && result.reportDigest?.value === hash(report), "STORAGE_UNAVAILABLE");
  }
  return report;
}
const reportedOutcome = (report: Retained, i: Json, status: "SUBMITTED" | "RETRY"): AdapterSubmissionResult => {
  const acknowledgment = createRemoteServiceReportAcknowledgment(i, hash(report)), evidence = adapterAcknowledgmentEvidence(i, acknowledgment);
  const base = { idempotencyKey: i.idempotencyKey as ContentHash, submissionFingerprint: i.submissionFingerprint as ContentHash, acknowledgment };
  return status === "RETRY" ? { status, ...base, retainedEvidence: evidence } : { status, ...base, evidence };
};

/** A `run()` refusal report (A-11) as the gateway passes it on. */
const refusalOf = (result: Readonly<{ refusalRecorded?: boolean; refusal?: Readonly<{ eventId: string }>; refusalNotRecorded?: Readonly<{ reason: string }> }>): Record<string, unknown> =>
  result.refusalRecorded === true ? { refusal: { recorded: true, eventId: result.refusal?.eventId } } : result.refusalRecorded === false ? { refusal: { recorded: false, reason: result.refusalNotRecorded?.reason } } : {};
/**
 * The upstream's `structuredContent.irontrellis` reports that the job or tool is configured to record: a refusal (the
 * reply is an error naming a refusal code) as a CONNECTOR refusal; with an admitted intent (`admitted`), a measurement
 * as an effect and a counterparty receipt envelope as its wrapper. Returns what was recorded, by kind.
 */
async function upstreamRecords(rt: Runtime, op: Readonly<{ operationId?: string; action: string; resource: string; records?: readonly RecordKind[] }>, reply: UpstreamResult, admitted: boolean): Promise<Record<string, unknown>> {
  const kinds = op.records ?? [];
  if (kinds.length === 0) return {};
  const said = upstreamReport(reply.structuredContent), out: Record<string, unknown> = {};
  if (kinds.includes("refusal") && reply.isError && said.refusal !== undefined) {
    const r = await h2Await("gateway/await-007", () => (rt.recorder.upstreamRefusal({ actorId: rt.session.agentId, action: op.action, resource: op.resource }, said.refusal!.code, reply)));
    if (r !== undefined) defineField(out, "upstreamRefusal", r);
  }
  if (admitted && op.operationId !== undefined) {
    if (kinds.includes("effect") && said.effect !== undefined) { const r = await h2Await("gateway/await-008", () => (rt.recorder.effect(op.operationId!, said.effect!, reply))); if (r !== undefined) defineField(out, "effect", r); }
    if (kinds.includes("receipt") && said.counterpartyReceipt !== undefined) { const r = await h2Await("gateway/await-009", () => (rt.recorder.receipt(op.operationId!, said.counterpartyReceipt!))); if (r !== undefined) defineField(out, "counterpartyReceipt", r); }
  }
  return out;
}
const recordsOf = (value: unknown): readonly RecordKind[] | undefined => {
  if (value === undefined) return undefined;
  check(Array.isArray(value) && value.length <= RECORD_KINDS.length && value.every((k) => RECORD_KINDS.includes(k as RecordKind)) && new Set(value).size === value.length, "INVALID_INPUT");
  return value as RecordKind[];
};
/** For the operator: what the server reported with a reply that is kept, and the history does not show as recorded. A repeat of the job does not record it. */
function tellReportsMissing(op: RecordedCall, reply: UpstreamResult, recorded: Readonly<Record<string, unknown>>): void {
  const kinds = op.records ?? [], said = kinds.length === 0 ? {} : upstreamReport(reply.structuredContent);
  const how = (field: "effect" | "counterpartyReceipt") => recorded[field] as Readonly<{ recorded: boolean; reason?: string }> | undefined;
  const missing = ([["effect", "effect"], ["receipt", "counterpartyReceipt"]] as const).filter(([kind, field]) => kinds.includes(kind) && said[field] !== undefined && how(field)?.recorded !== true);
  if (missing.length === 0) return;
  operatorLine(JSON.stringify({ notice: "UPSTREAM_REPORT_NOT_RECORDED", job: op.name, operationId: op.operationId,
    reports: missing.map(([kind, field]) => ({ kind, reason: how(field)?.reason ?? "NOT_WRITTEN" })),
    detail: "the server's reply is kept, but the history does not show what the server reported with it (effect: a measurement; receipt: its signed receipt)",
    nextStep: "Keep the record folder: the reply there holds the report. Running the job again does not record it. With the reason RECORD_DEADLINE the write may still have finished; look in the history for this operation id." }) + "\n");
}
/** The denial code of an authorization answer (`DENY`), else the decision itself. */
const denialCode = (evidence: Readonly<{ decision: string; code?: string }>): string => evidence.code ?? evidence.decision;

/**
 * One forwarded, recorded operation: the attempt is retained before the
 * upstream call and the reply after it; the core admits the intent, invokes
 * the adapter once and records the acknowledgment. Shared by exactly-once jobs
 * and per-call `recordCalls`.
 */
type RecordedCall = Readonly<{ name: string; operationId: string; action: string; resource: string; role: string; tenure: string; upstream: string; approval: ToolApproval; args: Json; terms: Json; records?: readonly RecordKind[] }>;
function recordedExecution(rt: Runtime, storage: string, binding: StorageBinding, pool: ReturnType<typeof upstreamPool>, mode: "exactly-once" | "per-call", barrier?: AnchorBarrier, relay?: RelayBinding) {
  // B3 §9.4: one record lookup per execution. "Attempt present" is the attempt file OR a packed entry (look, then list).
  // The listing is bounded by the history's admission count (§14 until the high-water record exists): the full state on the
  // legacy path; on the shared core the count Core returns with packedItemFacts, refreshed outside any lock (a stale,
  // smaller count can only refuse, never allow a dispatch).
  const admissionsNow = (): number => {
    if (rt.shared === undefined) return readState(rt).intentAdmissions.size;
    // With no answer (no storage binding on the core, or the query refused) the allowance is 0: any packed/ listing with an
    // index then refuses, which can only stop a call, never let one through.
    try { const facts = (rt.shared.inspectOperationStatus("gateway:records", [], [], { finalPosition: 0 }) as GatewayStorageSnapshot).facts; return facts.storageAdmissions ?? facts.packedItemFacts?.admissions ?? 0; }
    catch { return 0; }
  };
  let knownAdmissions = 0;
  // A runtime that reads the full state (legacy, pooled) gives it to the loader for §10.1; a format-2 gateway does not, so its loader refuses those records.
  const records = openRecordLookup({ storage, historyId: anchorIdentity(rt).historyId, lease: false, tell: operatorLine,
    allowance: () => (rt.shared === undefined ? readState(rt).intentAdmissions.size : knownAdmissions),
    // B3-W0-BOUND-01: a long-lived reader whose count predates a legitimate pack asks once more, outside any lock.
    ...(rt.shared === undefined ? { state: () => readState(rt) } : {}) });
  // H2-STAGE1-CONSTRUCTION-01: from here until the execution is returned, any failure releases exactly this hold.
  try {
  // The count is asked for only when packed/ exists: a gateway that never packs makes exactly the queries it always made
  // (its H2 trace is unchanged: V1, V2), and the count is only ever needed to list packed/.
  if (rt.shared !== undefined && records.packedPresent()) knownAdmissions = admissionsNow();
  const present = (operationId: string): boolean => records.attemptPresent(operationId);
  /**
   * B3 §9.2, format 2: the storage snapshot for one call, with Core's facts for its packed item. The item is named before the
   * query (or, with packed/ present, only the admission count is asked for); a call packed while the query ran is asked
   * again once, by its item. A second RETRY is unavailable storage.
   */
  /**
   * The request to name before a format-2 query: the call's packed item, or with packed/ present only the admission count.
   * If the record directory cannot even be read here, nothing is named: the inspection itself then reports the storage
   * failure, inside its own validated query, as it always has.
   */
  const requestFor = (operationId: string): PackedItemRequest | undefined => {
    try { return records.requestFor(operationId) ?? (records.packedPresent() ? { finalPosition: 0 } : undefined); } catch { return undefined; }
  };
  const snapshotFor = (operationId: string, positions: readonly number[] = [], permissions: Parameters<NonNullable<Runtime["shared"]>["inspectOperationStatus"]>[2] = [], budget = recordReadBudget()): GatewayStorageSnapshot => {
    check(rt.shared !== undefined, "GATEWAY_UNAVAILABLE");
    const ask = (request: PackedItemRequest | undefined) => {
      const snapshot = rt.shared!.inspectOperationStatus(operationId, positions, permissions, request) as GatewayStorageSnapshot;
      knownAdmissions = snapshot.facts.storageAdmissions ?? 0;
      return snapshot;
    };
    let snapshot = ask(requestFor(operationId));
    if (snapshot.storage.status === "RETRY") { budget.use(); snapshot = ask(snapshot.storage.request); }
    return snapshot;
  };
  const uncertainNotice = mode === "per-call" ? PER_CALL_UNKNOWN_NOTICE : ATTEMPT_PRESENT_NOTICE;
  const profile = approvedAdapterProfileForPolicy(rt.shared?.facts().adapterPolicyHash ?? readState(rt).genesis.adapterPolicyHash, REMOTE_SERVICE_REPORT_ADAPTER_ID);
  let phaseFacts: SharedOperationFacts | undefined;
  /** B3-W0-WITNESS-02: the final witnessed snapshot (resolver evidence included) installed with its facts. */
  let phaseSnapshot: GatewayStorageSnapshot | undefined;
  const withFacts = <T>(facts: SharedOperationFacts, work: () => T): T => {
    check(phaseFacts === undefined, "GATEWAY_UNAVAILABLE"); phaseFacts = facts;
    knownAdmissions = facts.storageAdmissions ?? 0;
    try { return work(); } finally { phaseFacts = undefined; }
  };
  const current = (operationId: string) => {
    if (phaseFacts !== undefined) { check(phaseFacts.intentId === operationId, "ADMISSION_MISMATCH"); return phaseFacts; }
    return readOperation(rt, operationId, barrier?.requestedPositions() ?? []);
  };
  const generation = (operationId: string) => generationFor(rt, storage, binding, operationId, phaseFacts);
  const progress = (operationId: string, positions: readonly number[]): AnchorHistoryProgress => {
    const facts = phaseFacts ?? readOperation(rt, operationId, positions);
    return { historyId: facts.historyId, head: facts.head, anchorHashes: facts.anchorHashes };
  };
  const paths = (operationId: string) => dispatchPaths(storage, operationId);
  const getReport = (operationId: string, identity: Json, terms: Json, budget: RecordReadBudget = recordReadBudget()): Retained => {
    // A packed call's attempt and report are its item's members (B3 §9.4: "getReport: attempt and report from resolve()").
    if (rt.shared !== undefined && records.hasEntry(operationId)) {
      // Under final witness facts the item comes from that same witnessed inspection (B3-W0-WITNESS-02); a packed call is
      // never answered from loose names.
      const snapshot = phaseFacts === undefined ? snapshotFor(operationId, [], [], budget) : phaseSnapshot;
      check(snapshot !== undefined && snapshot.facts.intentId === operationId, "STORAGE_UNAVAILABLE");
      const side = snapshot.storage;
      check(side.status === "AVAILABLE" && side.evidence.source === "PACKED" && side.attempt.status === "PRESENT" && side.attempt.contents.status === "AVAILABLE" &&
        side.report.status === "PRESENT" && side.report.contents.status === "AVAILABLE", "STORAGE_UNAVAILABLE");
      return retainedReport(side.attempt.contents.value, side.report.contents.value as Retained, identity, terms, snapshot.facts.consumption);
    }
    const p = paths(operationId), attempt = readPrivate<Json>(p.attempt), report = readPrivate<Retained>(p.report);
    const consumption = rt.shared === undefined ? readState(rt).intentConsumptions.get(operationId) : current(operationId).consumption;
    return retainedReport(attempt, report, identity, terms, consumption);
  };
  /** The owner's unused permit for this job, when a run accepts it as it is now. Status asks the same question. */
  const fittingPermit = (operationId: string, facts = current(operationId)): RecoveryPermit => {
    const admission = facts.admission, selectedGeneration = generationFor(rt, storage, binding, operationId, facts);
    const permit = readRecoveryPermit(storage, operationId), now = rt.local.now();
    check(admission !== undefined && permit.historyId === facts.historyId && permit.admissionEventId === admission.admissionEventId &&
      same(permit.admissionHead, admission.admissionHead) && same(permit.approvedHead, facts.head) && permit.generation === selectedGeneration.generationId &&
      Number.isSafeInteger(now) && now < permit.expiresAt && permit.expiresAt - PERMIT_VALID_MS <= now && givenAfterSend(sendKey(storage, operationId), permit), "ADMISSION_MISMATCH");
    return permit;
  };
  /** Jobs whose admission the run that is under way made itself, and which it has not sent. */
  const unsent = new Set<string>();
  return {
    getReport, paths, records, present, snapshotFor, requestFor, fittingPermit,
    admittedHere: (operationId: string): boolean => unsent.has(operationId) && !sentInThisProcess(sendKey(storage, operationId)),
    /** Borrowed execution: the gateway alone closes its owner; the record lookup is this execution's own. */
    close() { records.release(); },
    async execute(op: RecordedCall, assertCurrent: () => void, wasAdmitted: boolean, alreadyDenied?: () => Promise<GatewayResult | undefined>, writerWait: WriterWaitBudget = writerWaitBudget()) {
      if (rt.readOnly !== undefined) throw new GatewayError("FORMAT_READ_ONLY", false, rt.readOnly);
      // One budget across movement/witness retries and before/after-anchor callbacks of this enclosing operation.
      const recordBudget = recordReadBudget();
      const retainedOperation = rt.shared === undefined || rt.retained === undefined ? undefined
        : beginRecordReadOperation(rt.retained, op.operationId, selector => rt.shared!.operationFacts(op.operationId, [], selector.packedItem ?? undefined), recordBudget);
      // Outside any lock: the current admission count bounds this call's listings of packed/.
      if (rt.shared !== undefined && records.packedPresent()) knownAdmissions = admissionsNow();
      const awaitCurrent = async <T>(name: string, work: () => T | PromiseLike<T>): Promise<T> => {
        const value = await h2Await(name, work);
        const renewal = rt.shared?.renewWitness(); if (renewal !== undefined) await renewal;
        return value;
      };
      // TWO-GATEWAYS-1: a call that this run does not find admitted has recorded and sent nothing, so its reads up to the admission
      // wait for a busy writer lock too (whenWriterFree). Core checks the permission again when it admits the call. Not with
      // live anchoring: there the request is kept in the record folder before these reads.
      const stillWanted = assertCurrent;
      const beforeAdmission = <T>(read: () => T): T | Promise<T> => wasAdmitted || barrier !== undefined ? read() : whenWriterFree(read, stillWanted, writerWait);
      const entry = beforeAdmission(() => [current(op.operationId), generation(op.operationId)] as const);
      const [initialFacts, initialGeneration] = entry instanceof Promise ? await entry : entry;
      const previousAdmission = initialFacts.admission;
      if (previousAdmission !== undefined && predatesStorageRecovery(initialGeneration, previousAdmission.admissionHead.position)) return {
        status: "OUTCOME_UNKNOWN", operationId: op.operationId, externalOutcome: "NOT_PROVEN", reason: "STORAGE_RECOVERED",
      };
      // A-185.3, fail closed: on an opted-in older file nothing that must be recorded is dispatched.
      if (rt.readOnly !== undefined) throw new GatewayError("FORMAT_READ_ONLY", false, rt.readOnly);
      const userAssertCurrent = assertCurrent;
      assertCurrent = () => {
        if (callIsNext && !forwardedThisRun) lookBeforeCall();
        barrier?.assertRunning();
        userAssertCurrent();
        // Revalidate before and after every asynchronous signature and poll.
        // Lost attempt storage must stop new history writes as well as dispatch.
        generation(op.operationId);
        // The historical path retains its existing timing; live anchoring adds current Core control on every poll and fsync guard.
        if (barrier !== undefined) {
          // Core checks the live session/authority again under V1. Unlocked
          // polling checks permission through the same owned store. A callback
          // already inside V1 uses only the facts supplied by that boundary.
          if (phaseFacts === undefined) {
            try {
              const permission = sharedPolicy(rt, op.operationId, { action: op.action, resource: op.resource, role: op.role, tenure: op.tenure });
              // Ordinary admitted accounting reaches Core's durable stop path.
              // Relay work, including a persisted chain opened without relay options,
              // still requires fresh ALLOW from this same permission snapshot.
              if (relay !== undefined || permission.hasRelay) check(permission.decision === "ALLOW", "ACCESS_NOT_CURRENT");
            }
            catch (error) { const wrapper = new GatewayError("ACCESS_NOT_CURRENT"); recordPolicyFailure(error, wrapper); throw wrapper; }
          }
          barrier.assertRunning();
        }
      };
      const absent = () => !present(op.operationId), sentKey = sendKey(storage, op.operationId);
      /** The unused permit that lies there now counts as seen by this process, whoever put it there and whether or not a run uses it. */
      const seePermit = (): void => {
        try { const permit = readRecoveryPermit(storage, op.operationId); permitsSeen.set(sentKey, new Set([...permitsSeen.get(sentKey) ?? [], hash(permit)])); }
        catch { /* none there, or used, or not readable: none that a run could accept */ }
      };
      if (wasAdmitted) seePermit();
      // callIsNext: Core asks noDispatchStart directly before every call, with no wait from there to the call. It asks at other moments too; after a
      // yes there no call follows, and the look comes earlier than needed. It then refuses only a job that this process has sent.
      let accepted: RecoveryPermit | undefined, lastLook: LastSend | undefined, callIsNext = false;
      /** Before the barrier record and again as the last step before the call, with no wait up to the call: this process has not sent the job. */
      const lookBeforeCall = (): void => {
        check(!sentInThisProcess(sentKey) || accepted !== undefined && givenAfterSend(sentKey, accepted), "DISPATCH_STARTED");
        seePermit(); // the owner can give or renew one while this run waits
        const at = rt.local.now();
        lastLook = { at: Number.isSafeInteger(at) ? Math.max(at, sentHere.get(sentKey)?.at ?? 0) : Infinity, permits: permitsSeen.get(sentKey) ?? new Set() };
      };
      const checkedPermit = (): RecoveryPermit => (accepted = fittingPermit(op.operationId));
      /** The operation's barrier records while no attempt file exists. A barrier is written right before the attempt and the call, so
       * with one and no attempt this host cannot say that nothing was sent: the attempt file may have been lost. */
      const barrierWithoutAttempt = (): "NONE" | "PRESENT" | "UNREADABLE" => {
        if (barrier === undefined || !absent()) return "NONE";
        const admission = current(op.operationId).admission;
        if (admission === undefined) return "NONE";
        try { return readBarrierChain(storage, { operationId: op.operationId, admissionHead: admission.admissionHead } as ExecutionDispatchContext, barrier.profile).length > 0 ? "PRESENT" : "NONE"; }
        catch { return "UNREADABLE"; } // beforeInvoke refuses it as ADMISSION_MISMATCH
      };
      /** With live anchoring: this job is sent only with the owner's permit. A barrier record is there, or this process sent it and all files of the sending are gone. */
      const needsOwner = (): boolean => barrierWithoutAttempt() === "PRESENT" || absent() && sentInThisProcess(sentKey);
      const maybeSentBefore = wasAdmitted && needsOwner();
      const permitInvalid = (): GatewayResult => ({ ...outcomeUnknown("RECOVERY_PERMIT_INVALID", op.operationId), notice: permitNotice(storage, op.operationId) });
      // A missing local permit stops this call. Establish the local no-attempt
      // and no-recorded-dispatch facts under the writer lock; neither proves a
      // historical external outcome if an individual attempt file was lost.
      const permitRequired = (coreStatus: string): GatewayResult | undefined => {
        if (!wasAdmitted || permitResume || forwardedThisRun || coreStatus !== "RECONCILIATION_ONLY") return undefined;
        try {
          const snapshot = rt.shared!.inspectOperationLocked(op.operationId) as GatewayStorageSnapshot;
          const facts = snapshot.facts, side = snapshot.storage;
          const missingPermit = side.status === "AVAILABLE" && side.generation !== null && facts.admission !== undefined &&
            !predatesStorageRecovery(side.generation, facts.admission.admissionHead.position) && facts.lapse === undefined &&
            !facts.dispatchEvidence && side.attempt.status === "ABSENT" && side.stop.status === "ABSENT" && side.permit.status === "ABSENT";
          if (missingPermit) return { ...outcomeUnknown("RECOVERY_PERMIT_REQUIRED", op.operationId), notice: PERMIT_REQUIRED_NOTICE };
        } catch { /* Any uncertainty keeps the original unknown outcome. */ }
        return undefined;
      };
      let permitResume = false, permitLapsed = false, requestLostAtStart = false;
      /** Why a run with a permit stopped before the call, when it did: this run sent nothing. */
      let permitStop: string | undefined;
      // A used permit without an attempt: a send had begun. checkedPermit refuses it, with live anchoring too.
      if ((barrier === undefined || maybeSentBefore || usedRecoveryPermitPresent(storage, op.operationId)) && wasAdmitted && absent() && recoveryPermitPresent(storage, op.operationId)) {
        try { checkedPermit(); permitResume = true; }
        catch { return permitInvalid(); }
      }
      const safelyAbsent = () => {
        const facts = current(op.operationId), selectedGeneration = generation(op.operationId), admission = facts.admission;
        if (facts.relay?.status === "PENDING") {
          // E-07's EXPIRED compensation relies on the retained request as
          // well as the generation. ANCHORED proceeds to submit's folder check.
          try { confirmRelayFolder({ historyFile: rt.local.historyFile, storage, binding, algorithm: rt.algorithm, ...(rt.retained === undefined ? {} : { records: rt.retained }) }, op.operationId, facts); }
          catch { return false; }
        }
        return (admission === undefined || !predatesStorageRecovery(selectedGeneration, admission.admissionHead.position)) && absent();
      };
      let forwardedThisRun = false;
      const thisRun = { key: sentKey, sent: () => forwardedThisRun };
      /** Core's own fact, established with the admission: it resumed one that was there already, whatever this gateway had read before. */
      let coreResumed = false;
      const admittedThisRun = (): boolean => !wasAdmitted && !coreResumed && !sentInThisProcess(thisRun.key);
      /** Whether this job's call may have been sent, by the one judgement of maybe-sent.ts. What can't be read proves nothing. */
      const judged = (): Sent => {
        try {
          const facts = current(op.operationId);
          return judgeSent({ attempt: forwardedThisRun || !absent(), evidence: facts.dispatchEvidence, admittedNow: admittedThisRun() });
        } catch { return !admittedThisRun() || forwardedThisRun ? "MAYBE" : "NOT_SENT"; }
      };
      /** With live anchoring: this job is admitted and not closed, and its kept request is gone. What the history can't show now is left to the other answers. */
      const requestLost = (): boolean => {
        if (barrier === undefined) return false;
        let facts: ReturnType<typeof current>; try { facts = current(op.operationId); } catch { return false; }
        return facts.admission !== undefined && facts.lapse === undefined && dispatchRequestLost(storage, op.operationId, facts.declaration?.data.termsCommitment, rt.algorithm);
      };
      const maySay = (): boolean => mustSayMaybeSent(judged(), () => barrier === undefined || tracePresent(storage, op.operationId) || requestLost());
      const noDispatch = (reason: string): GatewayResult => {
        barrier?.remember(op.operationId, reason);
        // A job that only waits for its anchor report leaves no trace: it keeps DELAYED, and is sent when the report comes.
        if (maySay()) return { ...outcomeUnknown(reason, op.operationId), ...(requestLost() ? { notice: REQUEST_LOST_NOTICE } : {}) };
        return { status: relay !== undefined && reason === "DELAYED" ? "NOT_DISPATCHED" : reason === "DELAYED" || reason === "STOPPED" ? reason : "NOT_DISPATCHED", reason, operationId: op.operationId, dispatchPerformed: false, externalOutcome: "NOT_PROVEN" };
      };
      // An orphan or malformed stop is still a stop: do not create a fresh
      // admission or start upstream discovery while that local entry exists.
      // B3 §9.3: a call the history does not show as admitted, with an attempt file or a packed entry, is never sent again.
      if (!wasAdmitted && present(op.operationId)) return {
        status: "RECONCILIATION_ONLY", reason: records.hasEntry(op.operationId) ? "RECORD_PRESENT" : "ATTEMPT_PRESENT", operationId: op.operationId, externalOutcome: "NOT_PROVEN", notice: uncertainNotice,
      };
      if (!wasAdmitted && stoppingExists(storage, op.operationId)) return {
        status: "STOPPED", ...stopInfo(storage, op.operationId), operationId: op.operationId, externalOutcome: "NOT_PROVEN",
      };
      // The folder knows of a sending, and its attempt is gone: a kept reply, or any trace of a job that this history does not show as
      // admitted (an older history was put back). Asked before this run writes a trace of its own. Such a job is not admitted again: nothing is signed or sent.
      if (absent() && (replyPresent(storage, op.operationId) || !wasAdmitted && olderTrace(storage, op.operationId)))
        return { ...outcomeUnknown(wasAdmitted ? "DISPATCH_STATE_UNCERTAIN" : "ADMISSION_MISMATCH", op.operationId), notice: uncertainNotice };
      let upstream: UpstreamConnection | undefined;
      let dispatchContext: ExecutionDispatchContext | undefined, selected: SelectedAnchorReport | undefined, blockedReason: string | undefined;
      let relayStop: RelayStop | undefined;
      let relayConfirmRefusal: string | undefined;
      const clearRelayProvenance = (): void => { relayStop = undefined; relayConfirmRefusal = undefined; };
      const deadline = barrier?.deadline();
      const assertDispatchState = (context: ExecutionDispatchContext): void => {
        const facts = current(context.intentId), admission = facts.admission;
        check(admission !== undefined && admission.admissionEventId === context.admissionEventId && same(admission.admissionHead, context.admissionHead) &&
          admission.adapterIdentity.idempotencyKey === context.submissionIdentity.idempotencyKey && admission.adapterIdentity.submissionFingerprint === context.submissionIdentity.submissionFingerprint, "ADMISSION_MISMATCH");
        check(facts.admissionPrefixHash === context.admissionHead.hash, "HISTORY_DIVERGED");
        check(facts.lapse === undefined && facts.consumption === undefined && facts.outcome === undefined &&
          !facts.recordedEffect && facts.obligationStatus !== "CANCELLED", "INTENT_NOT_OPEN");
      };
      if (barrier !== undefined && (!wasAdmitted || absent())) {
        barrier.assertReportRoom(wasAdmitted); // before anything is kept or signed: no call is admitted that could not be sent
        try {
          if (wasAdmitted) {
            const facts = current(op.operationId), declaration = facts.declaration;
            check(declaration !== undefined && declaration.data.termsCommitment !== undefined, "ADMISSION_MISMATCH");
            let retained: ReturnType<typeof readDispatchRequest>;
            try { retained = readDispatchRequest(storage, op.operationId, declaration.data.termsCommitment, rt.algorithm); }
            catch (error) {
              if (facts.relay?.status === "PENDING") return { status: "OUTCOME_UNKNOWN", operationId: op.operationId, externalOutcome: "NOT_PROVEN",
                reason: codeOf(error) === "STORAGE_UNAVAILABLE" ? "STORAGE_UNAVAILABLE" : "RELAY_STORAGE_MISMATCH" };
              throw error;
            }
            check(same(retained.terms, op.terms) && retained.role === op.role && retained.tenure === op.tenure && retained.upstream === op.upstream, "ADMISSION_MISMATCH");
            // Use the originally retained application arguments, never a freshly rendered request.
            op = { ...op, terms: retained.terms, args: data<Json>(retained.terms.arguments) };
          } else retainDispatchRequest(storage, { operationId: op.operationId, role: op.role, tenure: op.tenure, upstream: op.upstream, terms: op.terms }, rt.algorithm);
        } catch (error) {
          // The history shows the job as closed: that stands, whatever became of its files. Status says the same.
          let closed = false; try { closed = wasAdmitted && current(op.operationId).lapse !== undefined; } catch { /* the answer below */ }
          if (closed) return { status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: op.operationId, externalOutcome: "NOT_PROVEN" };
          return noDispatch(codeOf(error) === "STORAGE_UNAVAILABLE" ? "STORAGE_UNAVAILABLE" : "ADMISSION_MISMATCH");
        }
      }
      if (!wasAdmitted) {
        // Denied work must not launch an upstream process; discovery precedes the signed admission.
        const denied = await awaitCurrent("gateway/await-010", () => (alreadyDenied?.()));
        if (denied !== undefined) return denied;
        { const checked = beforeAdmission(assertCurrent); if (checked instanceof Promise) await checked; }
        upstream = await awaitCurrent("gateway/await-011", () => (pool.connection(op.upstream)));
        await awaitCurrent("gateway/await-012", () => (upstream!.verify(op.approval)));
        // GATEWAY-RATE-01: the call's reply slot is taken before the admission, so a call over the rate is refused with
        // nothing recorded or sent (UPSTREAM_RATE_LIMIT, BEFORE_DISPATCH).
        upstream.reserveCall();
        { const checked = beforeAdmission(assertCurrent); if (checked instanceof Promise) await checked; }
      }
      let report: Retained | undefined, submitEntered = false;
      let recorded: Record<string, unknown> = {};
      let durablyRecordedBefore: Readonly<{ operationId: string; head: unknown }> | undefined;
      const localUnavailable = (error: unknown) => {
        const code = codeOf(error);
        const witness = code === "WITNESS_UNAVAILABLE";
        const precise = ["WITNESS_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "ROLLBACK_DETECTED", "WITNESS_SPLIT_VIEW"].includes(code ?? "");
        const prior = rt.shared?.priorWitnessOutcome(error);
        if (prior !== undefined) durablyRecordedBefore ??= { operationId: op.operationId, head: prior.head };
        const known = (error as { detail?: { reason?: unknown } } | undefined)?.detail?.reason;
        const why = known === "ROTATION_PENDING" ? "UNREACHABLE" : known; // an owner key change under way is the operator's matter: to the client, no usable answer
        return { status: "OUTCOME_UNKNOWN" as const, canonicalDisposition: "OUTCOME_UNKNOWN",
          reason: precise ? code! : "LOCAL_RESULT_UNAVAILABLE",
          ...(witness && typeof why === "string" && ["NOT_CHECKED", "UNREACHABLE", "INVALID_ANSWER"].includes(why) ? { detail: { reason: why } } : {}),
          ...(durablyRecordedBefore === undefined ? {} : { durablyRecordedBefore }),
          ...(relayStop?.relayWrite === undefined ? {} : { relayWrite: relayStop.relayWrite }),
          operationId: op.operationId, externalOutcome: "NOT_PROVEN" };
      };
      // Earlier owned admission/evidence is not a new dispatch. A failed
      // witness read on its reconciliation still needs the exact unknown result.
      const ownedWitnessFailure = (error: unknown) =>
        (wasAdmitted || previousAdmission !== undefined || dispatchContext !== undefined || durablyRecordedBefore !== undefined) &&
        ["WITNESS_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW"].includes(codeOf(error) ?? "");
      const adapter: SharedTransactionAdapter = {
        adapterProfile: profile,
        submit(submission, facts) { return withFacts(facts, () => {
          submitEntered = true;
          const i = admittedSubmissionIdentity(submission).identity as unknown as Json, p = paths(op.operationId);
          // R4: every handle passes this pure check, including relay-off and unanchored permit resumes.
          try {
            const refusal = confirmRelay(facts, relay !== undefined);
            if (refusal !== undefined) throw new GatewayError(computedCode(refusal));
            if (facts.relay !== undefined) confirmRelayFolder({ historyFile: rt.local.historyFile, storage, binding, algorithm: rt.algorithm, ...(rt.retained === undefined ? {} : { records: rt.retained }) }, op.operationId, facts);
          } catch (error) { relayConfirmRefusal = blockedReason = codeOf(error) ?? "RELAY_NOT_ANCHORED"; return Promise.resolve(unknownOutcome(i as never)); }
          if (barrier !== undefined) {
            try {
              check(absent(), "DISPATCH_STARTED");
              check(dispatchContext !== undefined && selected !== undefined, "DELAYED");
              const current = progress(op.operationId, barrier.requestedPositions()), context = dispatchContext;
              assertDispatchState(context);
              barrier.horizon(context, current, rt.local.now());
              // Exact report selected by the wait is re-read under invoke's writer lock.
              check(barrier.eligible(context, current, selected.evidence.reportDigest) !== undefined, "DELAYED");
              assertCurrent();
              appendBarrier(storage, context, selected.evidence, barrier.profile, present);
            } catch (error) { blockedReason = closedReason(error, "submit"); return Promise.resolve(unknownOutcome(i as never)); }
          } else assertCurrent();
          // A recovery can occur while waiting. Re-check generation and its boundary
          // under the same writer lock immediately before creating the attempt.
          try {
            const selectedGeneration = generation(op.operationId), admission = current(op.operationId).admission;
            check(admission !== undefined && !predatesStorageRecovery(selectedGeneration, admission.admissionHead.position), "STORAGE_UNAVAILABLE");
          } catch { blockedReason = "STORAGE_UNAVAILABLE"; return Promise.resolve(unknownOutcome(i as never)); }
          // invoke calls submit while holding the history writer lock. STOPPING
          // creation must use that same lock; presence alone blocks dispatch.
          try { assertNotStopped(stoppingPath(storage, op.operationId)); } catch (error) { blockedReason = closedReason(error, "submit-stop"); return Promise.resolve(unknownOutcome(i as never)); }
          let permit: RecoveryPermit | undefined;
          if (permitResume) {
            try { permit = checkedPermit(); }
            catch { blockedReason = "RECOVERY_PERMIT_INVALID"; return Promise.resolve(unknownOutcome(i as never)); }
          }
          try { durableCreate(p.attempt, { version: "irontrellis-mcp-attempt/1", identity: i, terms: op.terms }); relay?.live.forget(op.operationId); } catch { blockedReason = "STORAGE_UNAVAILABLE"; return Promise.resolve(unknownOutcome(i as never)); }
          if (permit !== undefined) {
            try { consumeRecoveryPermit(storage, permit); }
            catch { blockedReason = "RECOVERY_PERMIT_INVALID"; return Promise.resolve(unknownOutcome(i as never)); }
          }
          // All current-authority/report checks precede the durable start.
          // A later revocation cannot recall an already-started dispatch, and
          // any interruption here leaves the attempt as restart evidence.
          if (barrier !== undefined) check(barrier.eligible(dispatchContext!, progress(op.operationId, barrier.requestedPositions()), selected!.evidence.reportDigest) !== undefined, "DELAYED");
          assertCurrent();
          markDispatchStart();
          forwardedThisRun = true;
          return upstream!.call(op.approval, op.args).then((result) => {
            const attempt = readPrivate(p.attempt);
            const retained: Retained = { version: "irontrellis-mcp-response/1", attemptDigest: hash(attempt), identity: i, result };
            durableCreate(p.report, retained);
            report = retained;
            return reportedOutcome(retained, i, "SUBMITTED");
          }).catch(() => unknownOutcome(i as never));
        }); },
        reconcile(submission, facts) { return withFacts(facts, () => {
          const i = admittedSubmissionIdentity(submission).identity as unknown as Json;
          try { report = getReport(op.operationId, i, op.terms, recordBudget); return reportedOutcome(report, i, "RETRY"); } catch { return unknownOutcome(i as never); }
        }); },
      };
      if (barrier !== undefined && wasAdmitted && !absent()) userAssertCurrent();
      else { const checked = beforeAdmission(assertCurrent); if (checked instanceof Promise) await checked; }
      await awaitCurrent("gateway/await-013", () => (rt.shared!.prepareWitness()));
      // The operation id is the intent id (a raw id, A-37.2): derived from the domain and business key (or a fresh value per
      // recorded call), so a repeat finds its admission under the same id in every format.
      const recordVisibleStop = (record: Omit<Parameters<typeof createStopping>[1], "version" | "operationId"> & { intentId: string }) => {
        check(record.intentId === op.operationId, "ADMISSION_MISMATCH");
        const selectedGeneration = generation(op.operationId);
        check(current(op.operationId).historyId === record.historyId, "ADMISSION_MISMATCH");
        check(!predatesStorageRecovery(selectedGeneration, record.admissionHead.position), "STORAGE_UNAVAILABLE");
        // This stop lets the session sign that nothing was dispatched. The missing file alone never says that.
        check(judged() === "NOT_SENT", "OUTCOME_UNKNOWN");
        createStopping(storage, { version: "irontrellis-mcp-stopping/2", operationId: op.operationId, historyId: record.historyId,
          admissionEventId: record.admissionEventId, admissionHead: record.admissionHead, lapses: record.lapses }, present);
      };
      const clearRecordedStop = (record: Omit<Parameters<typeof createStopping>[1], "version" | "operationId"> & { intentId: string }) => {
        check(record.intentId === op.operationId, "ADMISSION_MISMATCH");
        generation(op.operationId); check(current(op.operationId).historyId === record.historyId, "ADMISSION_MISMATCH");
        clearRecordedStopping(storage, { version: "irontrellis-mcp-stopping/2", operationId: op.operationId, historyId: record.historyId,
          admissionEventId: record.admissionEventId, admissionHead: record.admissionHead, lapses: record.lapses }, present);
      };
      const recordAmbiguousStop = (record: Omit<Parameters<typeof createAmbiguousStop>[1], "version" | "operationId" | "reason"> & { intentId: string }) => {
        check(record.intentId === op.operationId, "ADMISSION_MISMATCH");
        const selectedGeneration = generation(op.operationId);
        check(current(op.operationId).historyId === record.historyId, "ADMISSION_MISMATCH");
        check(!predatesStorageRecovery(selectedGeneration, record.admissionHead.position), "STORAGE_UNAVAILABLE");
        createAmbiguousStop(storage, { version: "irontrellis-mcp-ambiguous/1", operationId: op.operationId, historyId: record.historyId,
          admissionEventId: record.admissionEventId, admissionHead: record.admissionHead, reason: "ACCOUNTING_OR_AUTHORITY_UNAVAILABLE" }, present);
      };
      const hooks = barrier === undefined ? {
        resumeUndispatched: permitResume,
        noDispatchStart: () => safelyAbsent() && (!permitResume || !!checkedPermit()),
        recordVisibleStop,
        recordAmbiguousStop,
        clearRecordedStop,
        async beforeInvoke(context: ExecutionDispatchContext) {
          callIsNext = false; // this step can wait; Core asks again after it
          coreResumed ||= context.resumed;
          // The server ended while the session signed. Nothing is recorded or sent yet, and nothing can be written to it: the next run sends the call.
          check(permitResume || upstream?.closed() !== true, "UPSTREAM_UNAVAILABLE");
          let atServer = false; // the permit fits, and the tool server is asked
          try {
            if (permitResume) {
              checkedPermit(); assertNotStopped(stoppingPath(storage, op.operationId));
              dispatchContext ??= context;
              atServer = true;
              if (upstream === undefined) { upstream = await awaitCurrent("gateway/await-014", () => (pool.connection(op.upstream))); await awaitCurrent("gateway/await-015", () => (upstream!.verify(op.approval))); assertCurrent(); }
              upstream.reserveCall();
            }
            return { status: "READY" as const };
          } catch (error) {
            const code = codeOf(error);
            permitStop = !atServer ? "RECOVERY_PERMIT_INVALID" : isServerFailure(error) ? "UPSTREAM_UNAVAILABLE" : code !== undefined && isSafeCode(code) ? code : "GATEWAY_UNAVAILABLE";
            return { status: "NOT_DISPATCHED" as const, reason: permitStop };
          }
        },
      } : {
        resumeUndispatched: barrier.resumeUndispatched,
        noDispatchStart: () => {
          if (!safelyAbsent()) return false;
          // Asked under the writer lock right before submit too, with no await between: so a stop or a missing permit is seen
          // before submit appends a barrier record, and costs the owner no permit.
          if (dispatchContext !== undefined && stoppingExists(storage, op.operationId)) return false;
          // With a relay its own check right before the call refuses this, with its own reason (RELAY_STORAGE_MISMATCH).
          if (relay === undefined && requestLost()) { requestLostAtStart = true; return false; }
          if (!needsOwner()) return true; // unreadable: submit refuses it as ADMISSION_MISMATCH when it appends its own record
          if (!permitResume) return false;
          try { checkedPermit(); return true; } catch { permitLapsed = true; return false; }
        },
        recordVisibleStop,
        recordAmbiguousStop,
        clearRecordedStop,
        async beforeInvoke(context: ExecutionDispatchContext, writer?: RelayStepWriter) {
          let stage: GatewayFailureStage = "dispatch-state";
          callIsNext = false; // the wait for the report begins; Core asks again after it
          coreResumed ||= context.resumed;
          try {
            check(absent(), "DISPATCH_STARTED");
            stage = "stopping";
            assertNotStopped(stoppingPath(storage, op.operationId));
            stage = "barrier-chain";
            readBarrierChain(storage, context, barrier.profile);
            // Retain whether this run appended the admission even if eligibility forces another unlocked wait.
            dispatchContext ??= context;
            stage = "authority";
            assertCurrent();
            if (relay !== undefined) {
              stage = "relay-begin";
              check(writer !== undefined, "RELAY_WRITER_REQUIRED");
              relayStop = await relay.begin(context, writer, assertCurrent, retainedOperation);
              if (relayStop !== undefined) return { status: "NOT_DISPATCHED" as const, reason: relayStop.reason };
            }
            if (upstream === undefined) {
              stage = "connect";
              upstream = await awaitCurrent("gateway/await-016", () => (pool.connection(op.upstream)));
              stage = "verify";
              await awaitCurrent("gateway/await-017", () => (upstream!.verify(op.approval)));
              stage = "post-verify";
              assertCurrent();
            }
            stage = "reserve";
            upstream.reserveCall();
            stage = "barrier-wait";
            selected = await awaitCurrent("gateway/await-018", () => (barrier.wait(context, (positions) => progress(op.operationId, positions), () => { assertCurrent(); assertDispatchState(context); }, deadline!, rt.local.now, relay === undefined ? undefined : reason => relay.live.remember(context.intentId, reason),
              rt.shared === undefined ? undefined : { expiring: () => rt.shared!.witnessExpiring(), ask: () => rt.shared!.renewWitness() })));
            // The server ended during the wait. No barrier record and no attempt exists yet, and nothing can be written to it: a later run sends the call.
            if (selected !== undefined && upstream.closed()) return { status: "NOT_DISPATCHED" as const, reason: "UPSTREAM_UNAVAILABLE" };
            if (relay !== undefined) {
              stage = "relay-after-wait";
              check(writer !== undefined, "RELAY_WRITER_REQUIRED");
              relayStop = await relay.afterWait(context, writer, selected === undefined ? undefined : {
                target: `anchor:${barrier.profile.chainId}`, reportDigest: selected.evidence.reportDigest, statementHead: selected.evidence.statementHead,
              }, assertCurrent, retainedOperation);
              if (relayStop !== undefined) return { status: "NOT_DISPATCHED" as const, reason: relayStop.reason };
            }
            return selected === undefined ? { status: "NOT_DISPATCHED" as const, reason: "DELAYED" } : { status: "READY" as const };
          } catch (error) { return gatewayBeforeInvokeFailure(error, stage); }
        },
      };
      const sharedHooks: SharedDispatchHooks = {
        ...hooks,
        stageFirstAdmission: barrier === undefined,
        anchorPositions: () => barrier?.requestedPositions() ?? [],
        assertCurrent: (facts) => withFacts(facts, assertCurrent),
        noDispatchStart: (_id, facts) => (callIsNext = withFacts(facts, () => hooks.noDispatchStart())),
        recordVisibleStop: (record, facts) => withFacts(facts, () => recordVisibleStop(record)),
        recordAmbiguousStop: (record, facts) => withFacts(facts, () => recordAmbiguousStop(record)),
        clearRecordedStop: (record, facts) => withFacts(facts, () => clearRecordedStop(record)),
      };
      let result: Readonly<{ status: string; reason?: string; admission?: Readonly<{ status: string; admissionMayHavePersisted?: boolean }>; invocation?: Readonly<{ status: string }>; result?: Readonly<{ status: string }>; refusalRecorded?: boolean; refusal?: Readonly<{ eventId: string }>; refusalNotRecorded?: Readonly<{ reason: string }> }>;
      let coreDispatchUncertain = false;
      let finalWitnessFacts: SharedOperationFacts | undefined, finalWitnessSnapshot: GatewayStorageSnapshot | undefined;
      try {
      if (!wasAdmitted) unsent.add(op.operationId);
      if (mode === "exactly-once") runs.add(thisRun);
      do {
        blockedReason = undefined;
        // A later Base refusal must not inherit relay provenance from a prior wait.
        clearRelayProvenance();
        try {
          result = await h2Await("gateway/await-019", () => (rt.shared!.run({ id: op.operationId, intentId: op.operationId, action: op.action, resource: op.resource, role: op.role, tenure: op.tenure, termsCommitment: hash(op.terms, rt.algorithm) }, adapter, sharedHooks)));
          coreDispatchUncertain = result.reason === "DISPATCH_STATE_UNCERTAIN";
          const completed = result.invocation ?? result.result;
          if (completed !== undefined && "recorded" in completed && completed.recorded === true && "head" in completed)
            durablyRecordedBefore = { operationId: op.operationId, head: completed.head };
          if (rt.shared!.witnessReadRequired()) {
            // B3-W0-WITNESS-02: the final witnessed inspection names the call's packed item (as status does), once more by
            // its item if it was packed meanwhile; its resolver evidence answers getReport under these facts.
            const witnessed = (request: PackedItemRequest | undefined) => h2Await("gateway/witness-final-query", () => rt.shared!.inspectWitnessedOperation(op.operationId, request)) as Promise<GatewayStorageSnapshot>;
            let inspected = await witnessed(requestFor(op.operationId));
            if (inspected.storage.status === "RETRY") { recordBudget.use(); inspected = await witnessed(inspected.storage.request); }
            finalWitnessFacts = inspected.facts;
            finalWitnessSnapshot = inspected;
            withFacts(inspected.facts, () => generation(op.operationId));
          } else {
            // TWO-GATEWAYS-2: the read after the run waits for a busy writer lock (STORE_BUSY only), so that a call whose outcome
            // the history holds is answered with it, and not as an unknown outcome. It reads; the answer is made from what it finds.
            // It always has WRITER_BUSY_AFTER_RUN_MS to wait with, also when the waits before the admission used the call's bound:
            // a refusal here would lose a real reply.
            writerWait.left = Math.max(writerWait.left, WRITER_BUSY_AFTER_RUN_MS);
            const read = whenWriterFree(() => generation(op.operationId), stillWanted, writerWait);
            if (read instanceof Promise) await read;
          }
        } catch (error) {
          // Once transmission starts, local failures cannot establish that the
          // service did nothing. Keep the outcome unknown, never a refusal.
          if (forwardedThisRun || ownedWitnessFailure(error)) return localUnavailable(error);
          throw error;
        }
        // A report can become ineligible between the wait and the locked check. Continue waiting only while no start exists.
      } while (barrier !== undefined && blockedReason === "DELAYED" && absent() && barrier.timeRemaining(deadline!));
      const previousFacts = phaseFacts, previousSnapshot = phaseSnapshot;
      if (finalWitnessFacts !== undefined) { phaseFacts = finalWitnessFacts; phaseSnapshot = finalWitnessSnapshot; }
      try {
      if (absent() && current(op.operationId).lapse !== undefined) return {
        status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: op.operationId, externalOutcome: "NOT_PROVEN",
      };
      if (absent() && (blockedReason === "STOPPED" || result.reason === "STOPPED" || stoppingExists(storage, op.operationId))) {
        const facts = current(op.operationId);
        if (facts.dispatchEvidence) return { status: "RECONCILIATION_ONLY", reason: "RECORDED_EVIDENCE", operationId: op.operationId, externalOutcome: "NOT_PROVEN" };
        return { status: "STOPPED", ...stopInfo(storage, op.operationId), operationId: op.operationId, externalOutcome: "NOT_PROVEN" };
      }
      if (permitLapsed && absent()) return permitInvalid();
      if (result.reason === "DISPATCH_STATE_UNCERTAIN") return {
        status: "OUTCOME_UNKNOWN", reason: relayStop?.reason ?? blockedReason ?? result.reason, operationId: op.operationId, externalOutcome: "NOT_PROVEN",
        ...(relayStop?.relayWrite === undefined ? {} : { relayWrite: relayStop.relayWrite }),
      };
      if (relayConfirmRefusal !== undefined && absent()) return relayConfirmRefusal === "STORAGE_RECOVERED" || relayConfirmRefusal === "STORAGE_UNAVAILABLE"
        ? { status: "OUTCOME_UNKNOWN", reason: relayConfirmRefusal, operationId: op.operationId, externalOutcome: "NOT_PROVEN" }
        : { ...noDispatch(relayConfirmRefusal), ...relayCodeMessage("call", relayConfirmRefusal, maySay()) };
      if (barrier !== undefined && needsOwner()) { const needed = permitRequired(result.status); if (needed !== undefined) return needed; }
      if (barrier !== undefined && absent() && current(op.operationId).admission !== undefined) {
        const reason = relayStop?.reason ?? blockedReason ?? result.reason ?? "INTENT_NOT_OPEN";
        return { ...noDispatch(reason), ...(relayStop?.relayWrite === undefined ? {} : { relayWrite: relayStop.relayWrite }),
          ...(relay === undefined || relayStop === undefined || reason === "DELAYED" || reason === "STOPPED" ? {} : relay.describe(reason, maySay())) };
      }
      // The core may answer with an existing consumption without calling reconcile: load the retained bytes and compare their digest.
      if (report === undefined) {
        try { const admission = current(op.operationId).admission; if (admission !== undefined) report = getReport(op.operationId, admission.adapterIdentity as unknown as Json, op.terms, recordBudget); } catch { /* stays unknown */ }
      }
      if (requestLostAtStart && !forwardedThisRun && report === undefined && result.status === "RECONCILIATION_ONLY") return { ...outcomeUnknown("ADMISSION_MISMATCH", op.operationId), notice: REQUEST_LOST_NOTICE };
      if (barrier === undefined && report === undefined) { const needed = permitRequired(result.status); if (needed !== undefined) return needed; }
      const invocation = result.invocation ?? result.result;
      // TWO-GATEWAYS-5: no admission of this operation before this run, and none after it. A read that fails gives no advice.
      const firstNonAdmission = (): boolean => {
        if (wasAdmitted || previousAdmission !== undefined) return false;
        try { return current(op.operationId).admission === undefined; } catch { return false; }
      };
      const status = result.status === "NOT_AUTHORIZED" || result.status === "POLICY_REFUSED" ? "DENIED" : result.status === "NOT_ADMITTED" ? "REFUSED"
        : report !== undefined ? (forwardedThisRun ? "RESPONSE_RETAINED" : "RECONCILIATION_ONLY") : "OUTCOME_UNKNOWN";
      // The upstream's own reports (format 2, configured per job or tool): recorded once, when the reply was first retained.
      // No validated projection may survive the optional-report await.
      phaseFacts = previousFacts; phaseSnapshot = previousSnapshot;
      const writesReports = status === "RESPONSE_RETAINED" && report !== undefined && (op.records?.length ?? 0) > 0;
      const witnessedReports = writesReports && rt.shared!.witnessReadRequired();
      // An auxiliary failure alone does not erase the earlier canonical outcome.
      // Only an actual required witness gate can require renewal of this answer.
      recorded = writesReports ? await h2Await("gateway/await-020", () => (upstreamRecords(rt, op, report!.result, true))) : {};
      if (witnessedReports) await h2Await("gateway/witness-report-query", () => rt.shared!.inspectWitnessedOperation(op.operationId));
      const noReply = forwardedThisRun ? upstream?.callFailure() : undefined; // why the call that this run sent has no reply to keep
      return {
        status, operationId: op.operationId, coreStatus: result.status, canonicalDisposition: invocation?.status ?? null,
        // Core cannot tell whether the admission's line was written (a full disk): never told as a call without an effect.
        ...(result.admission?.admissionMayHavePersisted === true ? { mayHaveCommitted: true } : {}),
        ...(relay !== undefined && forwardedThisRun ? { dispatchPerformed: true } : {}),
        externalOutcome: "NOT_PROVEN", enforcement: "GATEWAY_ADMISSION",
        // A notice only where an attempt leaves the outcome uncertain (never on a retained reply), worded for this path.
        ...(!absent() && status === "OUTCOME_UNKNOWN" ? (upstream?.failure() === "UPSTREAM_RATE_LIMIT"
          ? { reason: "UPSTREAM_RATE_LIMIT", notice: RATE_LIMIT_AFTER_DISPATCH + uncertainNotice } : { ...(noReply === undefined ? {} : { reason: noReply }), notice: uncertainNotice }) : {}),
        ...(barrier === undefined && wasAdmitted && !permitResume && !forwardedThisRun && absent() ?
          { notice: "A matching owner recovery permit is required to resume this admission. Run `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>` for review." } : {}),
        // The outcome stays unknown: an earlier run may have sent the job. What this run met is said beside it.
        ...(permitStop !== undefined && status === "OUTCOME_UNKNOWN" && absent() ? { reason: permitStop, mayHaveCommitted: true,
          notice: permitStop === "RECOVERY_PERMIT_INVALID" ? permitNotice(storage, op.operationId) : PERMIT_KEPT_NOTICE } : {}),
        ...(forwardedThisRun && dispatchContext?.resumed ? { resumed: true } : {}),
        ...(status === "DENIED" ? { reason: result.status === "POLICY_REFUSED" ? "ADDITIONAL_POLICY" : "CORE_POLICY", ...refusalOf(result) } : {}),
        ...(result.status === "NOT_ADMITTED" ? notAdmittedWords((result as { admission?: unknown }).admission, firstNonAdmission(), mode) : {}),
        ...(report === undefined ? {} : { upstreamResult: report.result, upstreamContentTrust: "UNTRUSTED_DATA" }), ...recorded,
      } satisfies GatewayResult;
      } finally { phaseFacts = previousFacts; phaseSnapshot = previousSnapshot; }
      } catch (error) {
        // Any failure after transmission may follow an effect at the service,
        // including failures while evaluating the returned result.
        if (forwardedThisRun || ownedWitnessFailure(error)) return localUnavailable(error);
        // Core's no-start uncertainty survives a later unavailable generation
        // read, including the identity/outcome of any required relay write.
        if (coreDispatchUncertain) return {
          status: "OUTCOME_UNKNOWN", reason: relayStop?.reason ?? blockedReason ?? "DISPATCH_STATE_UNCERTAIN", operationId: op.operationId, externalOutcome: "NOT_PROVEN",
          ...(relayStop?.relayWrite === undefined ? {} : { relayWrite: relayStop.relayWrite }),
        };
        // A failed required relay write ended the hook before submit. A later
        // unavailable no-start/read check cannot erase that write's identity or
        // replace its outcome with a generic history error.
        if (!submitEntered && relay !== undefined && relayStop?.relayWrite !== undefined) return {
          ...noDispatch(relayStop.reason), relayWrite: relayStop.relayWrite, ...relay.describe(relayStop.reason),
        };
        throw error;
      } finally {
        if (forwardedThisRun && report !== undefined) tellReportsMissing(op, (report as Retained).result, recorded);
        unsent.delete(op.operationId); if (runs.delete(thisRun) && forwardedThisRun) sentHere.set(sentKey, lastLook ?? { at: Infinity, permits: new Set() }); }
    },
  };
  } catch (error) { records.release(); throw error; }
}

// ---------------------------------------------------------------- exactly-once jobs

type PreparedJob = Job & Readonly<{ inputSchema: Json; validate: JsonSchemaValidator<Json>; operationId: string; published: ToolAnnotations }>;

function prepareJobs(options: ExactlyOnceOptions, domain: AuthorizationDomain, servers: ReadonlyMap<string, UpstreamConfig>): Map<string, PreparedJob> {
  check(Array.isArray(options.operations) && options.operations.length > 0 && options.operations.length <= 32);
  const jobs = new Map<string, PreparedJob>(), business = new Set<string>();
  for (const input of options.operations) {
    const j = exact(data(input), ["name", "upstream", "tool", "businessKey", "action", "resource", "role", "tenure", "approval"], ["annotations", "records", "description", "descriptionDigest"]) as unknown as Job;
    recordsOf(j.records);
    check(TOOL_NAME.test(j.name) && !RESERVED_TOOL_NAMES.has(j.name) && !jobs.has(j.name));
    for (const k of ["upstream", "tool", "businessKey", "action", "resource", "role", "tenure"] as const) id(j[k]);
    check(servers.has(j.upstream) && !business.has(j.businessKey));
    business.add(j.businessKey);
    checkApproval(j.approval, j.tool, `operation "${j.name}"`);
    checkDescription(j.description, j.descriptionDigest, `operation "${j.name}"`);
    const inputSchema: Json = { ...j.approval.inputSchema, additionalProperties: false };
    jobs.set(j.name, { ...j, inputSchema, validate: compileSchema(inputSchema), operationId: operationIdentity(domain, j.businessKey),
      published: toolAnnotations(j.annotations, j.approval.annotations, { idempotent: true }) });
  }
  return jobs;
}

function relayBindingFor(rt: Runtime, options: GatewayOptions, storage: string, binding: StorageBinding, barrier: AnchorBarrier | undefined): RelayBinding | undefined {
  const relay = captureRelayOptions(options.relay);
  if (relay === undefined) return undefined;
  check(rt.shared !== undefined, "RELAY_VERSION_REQUIRED");
  check(barrier !== undefined && options.connectorSigner !== undefined, "RELAY_WRITER_REQUIRED");
  return createRelayBinding({ core: rt.shared, host: { historyFile: rt.local.historyFile, storage, binding, algorithm: rt.algorithm, ...(rt.retained === undefined ? {} : { records: rt.retained }),
      readRecord: operationId => {
        check(rt.retained !== undefined, "STORAGE_UNAVAILABLE");
        return beginRecordReadOperation(rt.retained, operationId, selector => rt.shared!.operationFacts(operationId, [], selector.packedItem ?? undefined));
      } },
    connectorSession: options.connectorSigner.session, expiresAfterMs: relay.expiresAfterMs, target: `anchor:${barrier.profile.chainId}`,
    now: rt.local.now, anchorPositions: barrier.requestedPositions });
}
function checkRelayRuntime(rt: Runtime, options: GatewayOptions, storage: string | undefined): void {
  if (options.relay === undefined) return;
  const version = relayCodeMessage("write", "RELAY_VERSION_REQUIRED");
  check(rt.shared !== undefined, "RELAY_VERSION_REQUIRED", `${version.message} ${version.nextStep}`);
  check(storage !== undefined && options.connectorSigner !== undefined, "RELAY_WRITER_REQUIRED");
  checkRelayOpening(rt.shared, options.connectorSigner.session, storage);
}
function relayQueueFor(rt: Runtime, storage: string | undefined, binding: StorageBinding, operations: readonly string[], relay: RelayBinding | undefined, query: RelayQueueQuery): RelayQueueResult {
  check(rt.shared !== undefined, "RELAY_VERSION_REQUIRED");
  const core = rt.shared;
  return buildRelayQueue({ read: request => core.inspectRelayLog(request), now: rt.local.now, operations,
    ...(storage === undefined ? {} : { host: { historyFile: rt.local.historyFile, storage, binding, algorithm: rt.algorithm, ...(rt.retained === undefined ? {} : { records: rt.retained }),
      readRecord: (operationId: string) => {
        check(rt.retained !== undefined, "STORAGE_UNAVAILABLE");
        return beginRecordReadOperation(rt.retained, operationId, selector => core.operationFacts(operationId, [], selector.packedItem ?? undefined));
      } } }),
    ...(relay === undefined ? {} : { live: relay.live.read, forget: relay.live.forget }),
    ...(storage === undefined ? {} : { sentHere: (operationId: string) => sentInThisProcess(sendKey(storage, operationId)) }),
  }, query);
}

async function createExactlyOnceGateway(options: ExactlyOnceOptions): Promise<Gateway> {
  const rt = await h2Await("gateway/await-021", () => (openRuntime(options)));
  // H2-STAGE1-CONSTRUCTION-01: construction is transactional. The execution's registry hold and the barrier index are
  // released if construction fails after each was taken; ownership passes to the gateway only when it is returned.
  let releaseExecution: (() => void) | undefined, releaseIndexOnFailure: (() => void) | undefined;
  try {
  const storage = privateDirectory(options.storage), timeout = options.timeoutMs ?? 5000;
  checkRelayRuntime(rt, options, storage);
  const binding: StorageBinding = { id: options.storageId, slot: options.storageSlot ?? DEFAULT_STORAGE_SLOT };
  check(Number.isSafeInteger(timeout) && timeout >= 100 && timeout <= 30000);
  const pool = upstreamPool(data<unknown[]>(options.upstreams).map(captureUpstream), timeout);
  check(pool.servers.size > 0 && pool.servers.size <= 8);
  const jobs = prepareJobs(options, rt.local.domain, pool.servers);
  pool.describe(jobs.values());
  /** The folder shows that this job was sent, whatever the history says. */
  const tracedHere = (operationId: string): boolean => {
    try { return execution.present(operationId) || olderTrace(storage, operationId); } catch { return true; } // what can't be looked at counts as there
  };
  const priorPossible = (name: string): boolean => {
    const job = jobs.get(name);
    if (!job) return false;
    try {
      if (tracedHere(job.operationId)) return true; // also when the history does not show the job
      return rt.shared === undefined ? readState(rt).intentAdmissions.has(job.operationId)
        : readOperation(rt, job.operationId, [], true).admission !== undefined;
    } catch { return true; }
  };
  const barrier = options.anchoring === undefined ? undefined : await h2Await("gateway/await-022", () => (openAnchorBarrierFromIdentity(options.anchoring!, anchorIdentity(rt), storage)));
  if (barrier !== undefined) rt.inspector?.bindBarrierProfile(barrier.profile);
  // A-183.2 (iii) / A-195.1: every status() under anchoring carries the profile class and, for TEST, its label.
  const anchorClass = barrier === undefined ? {} : { profileClass: barrier.profileClass, barrierMode: barrier.barrierMode, classLabel: barrier.classLabel };
  /**
   * A-168.4: the operation's whole barrier chain, each record with its digest, and the record dispatch relied on. Barrier
   * records are never appended once the attempt exists, so with an attempt that is the last record; without one, none.
   * A chain that does not validate is listed as ADMISSION_MISMATCH, as the dispatch path would refuse it.
   */
  const barrierListing = (operationId: string, admissionHead: ExecutionDispatchContext["admissionHead"], started: boolean, snapshot?: GatewayStorageSnapshot) => {
    if (barrier === undefined) return {};
    try {
      const inspected = snapshot?.storage;
      if (inspected !== undefined) check(inspected.status === "AVAILABLE" && inspected.barrier.status === "AVAILABLE", "ADMISSION_MISMATCH");
      const chain = inspected?.status === "AVAILABLE" && inspected.barrier.status === "AVAILABLE" ? inspected.barrier.value
        : readBarrierChain(storage, { operationId, admissionHead } as ExecutionDispatchContext, barrier.profile);
      const last = chain.length - 1;
      return {
        barrierChain: chain.map((r, i) => ({ barrierSeq: r.barrierSeq, digest: hash(r), resumed: r.resumed, statementDigest: r.statementDigest, statementHead: r.statementHead,
          profileId: r.profileId, chainId: r.chainId, label: r.label, mode: r.mode, reportDigest: r.reportDigest, reliedOn: started && i === last })),
        reliedOnBarrierDigest: started && last >= 0 ? hash(chain[last]) : null,
      };
    } catch { return { barrierChain: null, barrierChainStatus: "ADMISSION_MISMATCH", reliedOnBarrierDigest: null }; }
  };
  /** Whether a run would accept the owner's permit now. If not, it was used, or it can't be read, or it no longer fits. */
  const permitFits = (operationId: string, facts?: SharedOperationFacts): boolean => { try { execution.fittingPermit(operationId, facts); return true; } catch { return false; } };
  const permitUnfit = (operationId: string): GatewayResult => ({ ...outcomeUnknown("RECOVERY_PERMIT_INVALID", operationId), notice: permitNotice(storage, operationId) });
  /** status() without live anchoring, for a job of an earlier run without an attempt file: it may have been sent, and only the owner's permit sends it (again). */
  const awaitsPermit = (operationId: string, facts?: SharedOperationFacts): GatewayResult => {
    if (!recoveryPermitPresent(storage, operationId)) return { ...outcomeUnknown("RECOVERY_PERMIT_REQUIRED", operationId), notice: PERMIT_REQUIRED_NOTICE };
    return permitFits(operationId, facts) ? { ...outcomeUnknown("DISPATCH_STATE_UNCERTAIN", operationId), notice: PERMIT_READY_NOTICE } : permitUnfit(operationId);
  };
  /** With live anchoring: the history shows the job as admitted and not closed, and its kept request is gone. */
  const admittedRequestLost = (operationId: string, known?: SharedOperationFacts): boolean => {
    if (barrier === undefined) return false;
    let commitment: ContentHash | undefined;
    try {
      const facts = known ?? (rt.shared === undefined ? undefined : readOperation(rt, operationId, [], true));
      if (facts !== undefined) { if (facts.admission === undefined || facts.lapse !== undefined) return false; commitment = facts.declaration?.data.termsCommitment; }
      else { const state = readState(rt); if (!state.intentAdmissions.has(operationId) || state.admissionLapses.has(operationId)) return false; commitment = state.intentDeclarations.get(operationId)?.data.termsCommitment; }
    } catch { return false; } // the history can't be read now: the other answers say so
    return dispatchRequestLost(storage, operationId, commitment, rt.algorithm);
  };
  /** An admitted job without an attempt file. With a barrier record it is never "not started": the attempt may have been lost, and run
   * says the same (RECOVERY_PERMIT_REQUIRED, or what the open wait says while the owner's permit is there). */
  const undispatched = (operationId: string, admissionHead: ExecutionDispatchContext["admissionHead"], permitPresent: () => boolean, snapshot?: GatewayStorageSnapshot): GatewayResult => {
    const listing = barrierListing(operationId, admissionHead, false, snapshot) as Readonly<{ barrierChain?: readonly unknown[] | null }>;
    if (replyPresent(storage, operationId)) return { ...outcomeUnknown("DISPATCH_STATE_UNCERTAIN", operationId), notice: ATTEMPT_PRESENT_NOTICE, ...listing } as GatewayResult;
    const shown = barrier?.status(operationId) ?? { status: "NOT_DISPATCHED", reason: "NOT_STARTED", dispatchPerformed: false };
    if (barrier === undefined) return mustSayMaybeSent(judgeSent({ attempt: false, evidence: false, admittedNow: execution.admittedHere(operationId) }), () => true)
      ? awaitsPermit(operationId, snapshot?.facts) : { ...shown, operationId } as GatewayResult;
    const permitUsed = usedRecoveryPermitPresent(storage, operationId), requestLost = admittedRequestLost(operationId, snapshot?.facts);
    if (!permitUsed && !requestLost && !sentInThisProcess(sendKey(storage, operationId)) && Array.isArray(listing.barrierChain) && listing.barrierChain.length === 0) return { ...shown, operationId, ...listing } as GatewayResult;
    const { dispatchPerformed: _unproven, ...rest } = shown; // whether the call was sent before is not known
    if (permitUsed) return { ...rest, ...permitUnfit(operationId), ...listing } as GatewayResult;
    if (requestLost) return { ...rest, ...outcomeUnknown("ADMISSION_MISMATCH", operationId), notice: REQUEST_LOST_NOTICE, ...listing } as GatewayResult;
    const damaged = !Array.isArray(listing.barrierChain); // run refuses such records as ADMISSION_MISMATCH
    if (!damaged && permitPresent() && !permitFits(operationId, snapshot?.facts)) return { ...rest, ...permitUnfit(operationId), ...listing } as GatewayResult;
    return { ...rest, ...(shown.status === "DELAYED" ? {} : { status: "OUTCOME_UNKNOWN" }),
      ...(damaged ? (shown.reason === "NOT_STARTED" ? { reason: "ADMISSION_MISMATCH" } : {})
        : permitPresent() ? (shown.reason === "NOT_STARTED" ? { reason: "DELAYED" } : {}) : { status: "OUTCOME_UNKNOWN", reason: "RECOVERY_PERMIT_REQUIRED", notice: PERMIT_REQUIRED_NOTICE }),
      mayHaveCommitted: true, externalOutcome: "NOT_PROVEN", operationId, ...listing } as GatewayResult;
  };
  const relay = relayBindingFor(rt, options, storage, binding, barrier);
  if (relay !== undefined) await relay.openSweep();
  const execution = recordedExecution(rt, storage, binding, pool, "exactly-once", barrier, relay);
  releaseExecution = () => execution.close();
  const lookup = (name: string): PreparedJob => { const job = jobs.get(name); check(job !== undefined, "UNKNOWN_TOOL"); return job; };
  /** Current permission for `action` on the job's resource, under a current runtime and tenure. */
  const inspectPolicy = (job: PreparedJob, action = "inspect-operation", termsCommitment?: ContentHash) => {
    if (rt.shared !== undefined) return sharedPolicy(rt, job.operationId, { action, resource: job.resource, role: job.role, tenure: job.tenure,
      explain: true, ...(termsCommitment === undefined ? {} : { termsCommitment }) });
    const state = readState(rt), at = rt.local.now();
    assertRuntimeCurrent(rt, state, at, job);
    const observation = observeState(state, { at }), request = { actor: rt.session.agentId, action, resource: job.resource, ...(termsCommitment === undefined ? {} : { termsCommitment }) };
    const decision = observation.authorize(request);
    return { decision: decision.decision, code: denialCode(decision.evidence as never), head: decision.head.hash, at, why: () => whySummary(observation.why(request)) };
  };
  const termsFor = (job: PreparedJob, args: Json): Json => data({
    version: "irontrellis-mcp-job/1", upstream: pool.servers.get(job.upstream), tool: job.tool, approval: job.approval,
    businessKey: job.businessKey, action: job.action, resource: job.resource, arguments: args,
  });
  /** Whether the kept request of just this call is gone; for a history that changed, whose declaration can't be asked. What can't be read counts as gone. */
  const ownRequestLost = (job: PreparedJob, input: unknown): boolean => {
    try { return dispatchRequestLost(storage, job.operationId, hash(termsFor(job, data<Json>(input)), rt.algorithm), rt.algorithm); } catch { return true; }
  };
  /** What the job was recorded with: its attempt file, or with live anchoring its kept request. `terms` is absent when neither can be read whole. */
  const recordedFor = (job: PreparedJob): Readonly<{ commitment: ContentHash; terms?: Json }> | undefined => {
    if (rt.shared === undefined) return undefined;
    const { facts, storage: side } = execution.snapshotFor(job.operationId), commitment = facts.declaration?.data.termsCommitment;
    if (commitment === undefined || facts.admission === undefined) return undefined;
    if (side.status === "AVAILABLE" && side.attempt.status === "PRESENT") {
      const terms = side.attempt.contents.status === "AVAILABLE" ? data<Json>(side.attempt.contents.value.terms) : undefined;
      return terms !== undefined && hash(terms, rt.algorithm) === commitment ? { commitment, terms } : { commitment };
    }
    if (barrier === undefined) return { commitment };
    const kept = readDispatchRequest(storage, job.operationId, commitment, rt.algorithm);
    check(kept.role === job.role && kept.tenure === job.tenure && kept.upstream === job.upstream, "ADMISSION_MISMATCH");
    return { commitment, terms: kept.terms };
  };
  // A job's recorded terms never change, and the entries don't while this gateway runs: each job is compared once.
  const comparedEntries = new Map<string, Readonly<{ args: unknown; changes: readonly string[]; approval: boolean }>>(), entryTold = new Set<string>();
  const NO_CHANGES = { changes: [], approval: false };
  const entryChangesFor = (job: PreparedJob, args?: Json): ReturnType<typeof termsChanges> => {
    let known = comparedEntries.get(job.operationId);
    if (known === undefined) {
      const recorded = recordedFor(job);
      if (recorded === undefined) return NO_CHANGES;
      if (recorded.terms === undefined) {
        if (args === undefined) return NO_CHANGES;
        const now = termsFor(job, args), before = entryBeforeAdditions(now, (terms) => hash(terms, rt.algorithm) === recorded.commitment);
        return before === undefined ? NO_CHANGES : termsChanges({ ...now, upstream: before }, now);
      }
      const now = termsFor(job, {});
      known = { args: recorded.terms.arguments, ...(onlyEntryDiffers(recorded.terms, now) ? termsChanges(recorded.terms, now) : NO_CHANGES) };
      comparedEntries.set(job.operationId, known);
    }
    return args === undefined || same(known.args, args) ? known : NO_CHANGES;
  };
  /** Adds one sentence to an answer that is already decided, when only the server's entry or the tool's approval stands between the job and its run or its reply.
   * The agent isn't told what changed; the operator is, once for each job. Whatever can't be read leaves the answer as it is. */
  const withEntryNotice = (result: GatewayResult, name: string, input?: unknown): GatewayResult => {
    try {
      const waits = (result.status === "NOT_DISPATCHED" || result.status === "DELAYED") && result.mayHaveCommitted !== true;
      if (waits ? input !== undefined && result.reason !== "ADMISSION_MISMATCH" : result.status !== "OUTCOME_UNKNOWN" && result.reason !== "OPERATION_CONFLICT") return result;
      const job = lookup(name);
      if (comparedEntries.get(job.operationId)?.changes.length === 0) return result; // before the permission is asked, which is a look into the history too
      if (inspectPolicy(job).decision !== "ALLOW") return result;
      const { changes, approval } = entryChangesFor(job, input === undefined ? undefined : data<Json>(input));
      if (changes.length === 0) return result;
      if (!entryTold.has(job.operationId)) {
        entryTold.add(job.operationId);
        operatorLine(JSON.stringify({ notice: approval ? "TOOL_APPROVAL_CHANGED" : "SERVER_ENTRY_CHANGED", job: name, operationId: job.operationId, server: job.upstream, changes,
          nextStep: approval ? (waits ? APPROVAL_NEXT_WAITING : APPROVAL_NEXT_MAYBE_SENT) : waits ? ENTRY_NEXT_WAITING : ENTRY_NEXT_MAYBE_SENT }) + "\n");
      }
      const told = approval ? (waits ? APPROVAL_CHANGED_WAITING : APPROVAL_CHANGED_MAYBE_SENT) : waits ? ENTRY_CHANGED_WAITING : ENTRY_CHANGED_MAYBE_SENT;
      return { ...result, notice: typeof result.notice === "string" ? `${result.notice} ${told}` : told };
    } catch { return result; }
  };
  // B2-PACKING-06 §7.1: the one root listing of this open (legacy chains move into their folders only at version set 2.4
  // or later, which every released older reader refuses); calls then list only their own barrier folder, never the root.
  // PERCALL-01 (Coordinator ruling 021028Z): every exactly-once gateway holds it, anchored or not, because each call's record
  // resolution asks whether a legacy chain refuses the operation, and with no index held that question lists the whole
  // storage root on every call. Opened last, when nothing below can fail, and released on close.
  let releaseBarrierIndex: (() => void) | undefined;
  {
    // integ-01 candidate (Astra-Sec AMEND 180747Z): on the shared core the version set is read and the index opened (and legacy
    // root names converted) inside one current validation boundary, after every await of this construction; the release
    // closure stays in this local and never crosses the core boundary. The legacy path is unchanged (no await between its
    // read and the open).
    if (rt.shared !== undefined) rt.shared.withCurrentVersionGate((convert) => { releaseBarrierIndex = openBarrierIndex(storage, { convert }); });
    else releaseBarrierIndex = openBarrierIndex(storage, { convert: versionSetAtLeast(readState(rt), "2.4") });
    releaseIndexOnFailure = releaseBarrierIndex;
  }
  let busy = false, closed = false;
  let statusRelayNeeded = false;
  const drain = gatewayDrain();
  /** A-38.4: a call of a job refused because the agent's session is not current; recorded once, bounded, never throws. */
  const recordNotCurrent = async (boundary: string, job: PreparedJob): Promise<void> => {
    try { await h2Await(boundary, () => (rt.recorder.withoutSession({ actorId: rt.session.agentId, action: job.action, resource: job.resource }))); }
    catch { /* recording is best effort and bounded; the refusal stands */ }
  };
  /** For a job whose attempt file is not there: whether an answer has to say that an earlier run may have sent it. */
  const maybeSentEarlier = (operationId: string, prior: boolean): boolean =>
    mustSayMaybeSent(judgeSent({ attempt: false, evidence: false, admittedNow: !prior && !sentInThisProcess(sendKey(storage, operationId)) }), () => barrier === undefined || tracePresent(storage, operationId) || admittedRequestLost(operationId));
  const gateway: Gateway = {
    mode: "exactly-once",
    relayQueue(query = {}) {
      try { check(!closed, "GATEWAY_UNAVAILABLE"); exact(data(query), [], ["after", "recovered"]); return relayQueueFor(rt, storage, binding, [...jobs.values()].map(job => job.operationId), relay, query); }
      catch (error) { return publicError(error, "NOT_DISPATCHED"); }
    },
    tools: () => [...jobs.values()].map((j) => ({
      name: j.name, inputSchema: data<Json>(j.inputSchema), annotations: j.published,
      description: describedTool(`Run the operator-approved ${j.tool} job exactly once. Repeating this job inspects its original attempt; it never creates a new business operation.`, j.description),
    })),
    async run(name, input, { assertCurrent: guard = () => {} }: RunOptions = {}) {
      const assertCurrent = synchronousGuard(guard);
      if (closed) return priorJobRefusal(new GatewayError("GATEWAY_UNAVAILABLE"), jobs.has(name));
      if (busy) return { status: "BUSY", nextStep: BUSY_STEP };
      const leave = drain.enter();
      busy = true;
      // Before execution, a refusal can concern an earlier admission.
      let beforeExecution = true, prior = false;
      let dispatch: DispatchState = "NOT_DISPATCHED";
      try {
        check(!closed, "GATEWAY_UNAVAILABLE");
        try { if (rt.shared !== undefined) await h2Await("gateway/await-023", () => (rt.shared!.prepareWitness())); else await h2Await("gateway/await-024", () => (witnessCheck(rt.store))); }
        catch (error) {
          // MR-220: an earlier attempt of this job may have been sent; the answer says mayHaveCommitted, so its outcome is UNKNOWN.
          if (codeOf(error) === "WITNESS_UNAVAILABLE") return { ...publicError(error, "UNKNOWN"), mayHaveCommitted: true, externalOutcome: "NOT_PROVEN" };
          throw error;
        }
        assertCurrent();
        const job = lookup(name), args = data<Json>(input);
        if (rt.readOnly !== undefined) throw new GatewayError("FORMAT_READ_ONLY", false, rt.readOnly);
        generationFor(rt, storage, binding, job.operationId);
        check(job.validate(args).valid, "INVALID_ARGUMENTS");
        assertCurrent();
        const terms = termsFor(job, args), termsCommitment = hash(terms, rt.algorithm);
        const wasAdmitted = readOperation(rt, job.operationId).admission !== undefined;
        prior = wasAdmitted || tracedHere(job.operationId);
        if (wasAdmitted) check(inspectPolicy(job).decision === "ALLOW", "INSPECTION_DENIED");
        else comparedEntries.set(job.operationId, { args, ...NO_CHANGES }); // recorded with today's entry: no answer needs another look into the history
        beforeExecution = false;
        dispatch = "UNKNOWN";
        return withEntryNotice(await h2Await("gateway/await-025", () => (execution.execute(
          { name: job.name, operationId: job.operationId, action: job.action, resource: job.resource, role: job.role, tenure: job.tenure, upstream: job.upstream, approval: job.approval, args, terms, ...(job.records === undefined ? {} : { records: job.records }) },
          assertCurrent, wasAdmitted,
          async () => {
            const policy = inspectPolicy(job, job.action, termsCommitment);
            if (policy.decision === "ALLOW") return undefined;
            const denied = { status: "DENIED", reason: "CORE_POLICY", decision: policy.decision, action: job.action, resource: job.resource, historyHead: policy.head, evaluationTime: policy.at, why: policy.why(), executionCapability: false };
            // Verdict first (A-38.1): the refusal is recorded within recordBudgetMs, else spooled; the answer is the same either way.
            const refusal = await h2Await("gateway/await-026", () => (rt.recorder.decision({ actorId: rt.session.agentId, action: job.action, resource: job.resource })));
            return { ...denied, ...(refusal === undefined ? {} : { refusal }) };
          },
        ))), name, args);
      } catch (error) {
        if (dispatch === "UNKNOWN") {
          // The attempt file is written before any dispatch: its absence proves this job dispatched nothing.
          const started = jobs.get(name);
          try { if (started !== undefined && !execution.present(started.operationId)) dispatch = "NOT_DISPATCHED"; } catch { /* stays UNKNOWN */ }
        }
        if (codeOf(error) === "FORMAT_READ_ONLY") return beforeExecution
          ? priorJobRefusal(error, prior || priorPossible(name)) : priorJobRefusal(error, dispatch === "UNKNOWN");
        // CHECKPOINT-OUTCOME-01: a record of this call IS committed and a step after it found a problem. Reported as such,
        // never as OUTCOME_UNKNOWN or a refusal: whether the upstream call was dispatched is read from the attempt file.
        if (codeOf(error) === "COMMITTED_WITH_FINDING") {
          const job = jobs.get(name);
          let dispatched: boolean | undefined;
          try { dispatched = job === undefined ? undefined : execution.present(job.operationId) || (maybeSentEarlier(job.operationId, prior) ? undefined : false); } catch { dispatched = undefined; }
          return { ...publicError(error, dispatch), ...(job === undefined ? {} : { operationId: job.operationId }),
            ...(dispatched === undefined ? {} : { dispatchPerformed: dispatched }), ...(dispatched === false ? {} : { externalOutcome: "NOT_PROVEN" }) };
        }
        let historyUnavailable = false, alarm: string | undefined, looked: SharedOperationFacts | undefined;
        try {
          const known = jobs.get(name);
          // The look into the history needs a current answer of a required witness. When it has run out, the witness is asked once more;
          // without a new answer the look fails, and the outcome stays unknown.
          const renewal = known === undefined ? undefined : rt.shared?.renewWitness();
          if (renewal !== undefined) await renewal;
          const facts = rt.shared === undefined || known === undefined ? undefined : readOperation(rt, known.operationId, [], true);
          looked = facts;
          // The answer of the witness ran out, and the look shows the job as closed without a sending: the run says so, as status does. Asked first,
          // because Core counts every recorded outcome as evidence of a sending, this one too.
          if (!beforeExecution && known !== undefined && dispatch === "NOT_DISPATCHED" && facts?.lapse !== undefined && (renewal !== undefined || answerRanOut(error)) && !replyPresent(storage, known.operationId)) return {
            status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: known.operationId, externalOutcome: "NOT_PROVEN" };
          // What the history shows as sent was sent, also when the file of the attempt is gone.
          if (!beforeExecution && known !== undefined && (facts === undefined ? hasHistoryDispatchEvidence(readState(rt), known.operationId) : facts.dispatchEvidence)) dispatch = "UNKNOWN";
          // A job from an earlier run: the missing file of the attempt alone does not prove that it was not sent, the file can be lost.
          // Neither does a relay entry that never became ANCHORED: the gateway writes one for any admitted job that has none, also for
          // one that was sent while the relay was off. So the new answer of the witness changes nothing here, and the outcome stays
          // unknown. The look itself worked, so the reason isn't the history.
          if (!beforeExecution && known !== undefined && prior && dispatch === "NOT_DISPATCHED" && (renewal !== undefined || answerRanOut(error))) return outcomeUnknown("DISPATCH_STATE_UNCERTAIN", known.operationId);
          // A job of an earlier run: its call may have been sent, the file of the attempt can be lost.
          if (!beforeExecution && known !== undefined && dispatch === "NOT_DISPATCHED" && maybeSentEarlier(known.operationId, prior)) dispatch = "UNKNOWN";
          if (beforeExecution && known) prior ||= tracedHere(known.operationId) || (facts === undefined
            ? readState(rt).intentAdmissions.has(known.operationId) : facts.admission !== undefined);
          try { generationFor(rt, storage, binding, known?.operationId ?? "gateway:unknown", facts); }
          catch (storageError) {
            // Below 2.4 the same holds for STORAGE_GENERATION_REQUIRED: an admission from before the upgrade may have been sent.
            if (codeOf(storageError) === "STORAGE_UNAVAILABLE" || (storageError as GatewayError | null)?.reason === "STORAGE_GENERATION_REQUIRED") {
              const job = jobs.get(name);
              // An existing admission may have been sent before storage was
              // lost; its absence cannot prove an uncommitted outcome.
              if (job !== undefined && (facts?.admission !== undefined || rt.shared === undefined && readState(rt).intentAdmissions.has(job.operationId))) return {
                status: "OUTCOME_UNKNOWN", reason: "STORAGE_UNAVAILABLE", operationId: job.operationId, externalOutcome: "NOT_PROVEN",
              };
              return priorJobRefusal(storageError, dispatch === "UNKNOWN");
            }
            throw storageError;
          }
        } catch (lookError) {
          historyUnavailable = true;
          // An alarm is named, to the caller and to the operator, whether the call itself met it or only this look finds it.
          const met = historyAlarm(codeOf(error));
          alarm = met ?? historyAlarm(codeOf(lookError));
          if (jobs.has(name) && alarm !== undefined) recordHistoryAlarm(met === undefined ? lookError : error, alarm);
          // If current history cannot be inspected, a known job might have an
          // earlier admission or effect. Preserve a detected history alarm while
          // avoiding a claim that the operation had no committed outcome.
          const job = jobs.get(name);
          // The anchored path has its own explicit HISTORY_DIVERGED response
          // below, after its protected local-attempt check.
          if (job !== undefined && !(barrier !== undefined && ["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(codeOf(error) ?? ""))) {
            const original = codeOf(error);
            const reason = alarm ?? (original === "STORAGE_UNAVAILABLE" || original === "INVALID_HISTORY" ? original : "HISTORY_UNAVAILABLE");
            return { status: "OUTCOME_UNKNOWN", reason, operationId: job.operationId, externalOutcome: "NOT_PROVEN",
              ...(reason === "INVALID_HISTORY" ? { detail: CORE_REFUSALS.INVALID_HISTORY, ...historyRefusal(error) } : {}) };
          }
        }
        const code = codeOf(error), job = jobs.get(name);
        if (barrier !== undefined && job !== undefined && ["STOPPED", "STORAGE_UNAVAILABLE", "ACCESS_NOT_CURRENT", "RUNTIME_NOT_CURRENT", "CLOCK_INVALID", "CLOCK_AHEAD_OF_READER", "RESUME_HORIZON", "ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(code ?? "")) {
          try {
            const historyChanged = ["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(code ?? "");
            const notSent = (facts: SharedOperationFacts): boolean => facts.admission !== undefined && !facts.dispatchEvidence;
            if (!execution.present(job.operationId) && (historyChanged || notSent(looked ?? readOperation(rt, job.operationId, [], true)))) {
              const reason = historyChanged ? "HISTORY_DIVERGED" : code === "STOPPED" ? "STOPPED" : code === "RESUME_HORIZON" || code === "STORAGE_UNAVAILABLE" ? code : "ACCESS_NOT_CURRENT";
              barrier.remember(job.operationId, reason);
              if (reason === "ACCESS_NOT_CURRENT") recordAnchoredFailure(error, code);
              // A-38.4 here too (Astra-Review 20261122T085604Z finding 1; the Coordinator's ruling 20261122T092627Z item 1): the
              // agent's session is not current, so the same bounded recorder runs once, before the unchanged anchored answer.
              if (code === "RUNTIME_NOT_CURRENT") await recordNotCurrent("gateway/await-047", job);
              const sent = judgeSent({ attempt: false, evidence: false, admittedNow: !beforeExecution && !prior && !sentInThisProcess(sendKey(storage, job.operationId)) });
              // A changed history can't say whether the job was admitted. The kept request of just this call, still whole, shows that its files are not all lost.
              // One with other arguments shows nothing: a run that was denied leaves such a file too.
              const requestLost = historyChanged ? ownRequestLost(job, input) : admittedRequestLost(job.operationId, looked);
              return mustSayMaybeSent(sent, () => (historyChanged ? olderTrace : tracePresent)(storage, job.operationId) || requestLost) ? { ...outcomeUnknown(reason, job.operationId), ...(requestLost && !historyChanged ? { notice: REQUEST_LOST_NOTICE } : {}) }
                : { status: "NOT_DISPATCHED", reason, operationId: job.operationId, dispatchPerformed: false };
            }
          } catch { /* Presence cannot be established; keep the bounded public failure. */ }
        }
        if (historyUnavailable && job !== undefined) return { status: "OUTCOME_UNKNOWN",
          reason: alarm ?? (code === "INVALID_HISTORY" ? code : "HISTORY_UNAVAILABLE"),
          operationId: job.operationId, externalOutcome: "NOT_PROVEN",
          ...(alarm === undefined && code === "INVALID_HISTORY" ? { detail: CORE_REFUSALS.INVALID_HISTORY, ...historyRefusal(error) } : {}) };
        // A-38.4 (SPEC r5.2 §10.1.1 item 9(d)): the agent has no current session (fenced, terminated or expired), so the
        // gateway records a CONNECTOR refusal through its own session (records.ts withoutSession; nothing without one), with
        // the code Core derives as the hook does. Best effort: the answer below is the same whatever the recording gives.
        if (code === "RUNTIME_NOT_CURRENT" && job !== undefined) await recordNotCurrent("gateway/await-045", job);
        return withEntryNotice(priorJobRefusal(error, beforeExecution ? prior : dispatch === "UNKNOWN"), name, input);
      } finally {
        busy = false; leave();
      }
    },
    status(name) {
      statusRelayNeeded = relay !== undefined;
      let inspectionAllowed = false;
      let knownJob: PreparedJob | undefined;
      try {
        const job = lookup(name); knownJob = job;
        if (rt.shared !== undefined) {
          // B3 §9.2: name the packed item before the query (or, with packed/ present, ask only for the admission count), so
          // Core's facts are the ones the resolver needs; a call packed while this ran is asked again once, by its item.
          // B3 §9.2: name the packed item first (execution.requestFor); a call packed during the query is asked again once.
          const positions = barrier?.requestedPositions() ?? [], permissions = [{ action: "inspect-operation", resource: job.resource, role: job.role, tenure: job.tenure }];
          const snapshot = execution.snapshotFor(job.operationId, positions, permissions);
          check(snapshot.facts.permissions[0]!.decision === "ALLOW", "INSPECTION_DENIED");
          statusRelayNeeded = relay !== undefined || snapshot.facts.relay !== undefined;
          inspectionAllowed = true;
          const facts = snapshot.facts, side = snapshot.storage, admission = facts.admission, declared = facts.declaration;
          if (side.status !== "AVAILABLE") throw snapshotStorageError(snapshot);
          // B3 §9.3: a record that is not LIVE or PACKED is its own answer. A call closed without dispatch keeps its closure
          // answer whatever the evidence; an entry with a history behind it is never "not started".
          const evidence = side.evidence;
          if (evidence.source !== "LIVE" && evidence.source !== "PACKED") {
            if (facts.lapse !== undefined) return { status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: job.operationId, externalOutcome: "NOT_PROVEN", note: evidence.source === "AHEAD" ? "RECORDS_AHEAD_OF_HISTORY" : evidence.source === "INVALID" ? "EVIDENCE_INVALID" : "MISSING_EVIDENCE", ...anchorClass };
            if (evidence.source === "AHEAD") {
              if (admission === undefined) return publicError(new GatewayError("STORAGE_UNAVAILABLE", false, STORAGE_REMEDIES.RECORDS_AHEAD_OF_HISTORY, "RECORDS_AHEAD_OF_HISTORY"), "NOT_DISPATCHED");
              return { status: "OUTCOME_UNKNOWN", reason: "STORAGE_UNAVAILABLE", storageReason: "RECORDS_AHEAD_OF_HISTORY", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
            }
            return { status: "OUTCOME_UNKNOWN", reason: evidence.source === "INVALID" ? "EVIDENCE_INVALID" : "MISSING_EVIDENCE", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
          }
          if (admission !== undefined && predatesStorageRecovery(side.generation ?? undefined, admission.admissionHead.position)) return {
            status: "OUTCOME_UNKNOWN", reason: "STORAGE_RECOVERED", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
          };
          check(side.attempt.status !== "UNAVAILABLE" && side.stop.status !== "UNAVAILABLE", "STORAGE_UNAVAILABLE");
          const started = side.attempt.status === "PRESENT", stopped = side.stop.status === "PRESENT";
          const stop = side.stop.status === "PRESENT" && side.stop.contents.status === "AVAILABLE" ? side.stop.contents.value : undefined;
          const stopDetails = stop?.version === "irontrellis-mcp-ambiguous/1" ? { reason: "AMBIGUOUS_STOP", notice: AMBIGUOUS_NOTICE }
            : { reason: "STOPPING", notice: STOPPING_NOTICE };
          if (admission === undefined) {
            if (started) return { status: "RECONCILIATION_ONLY", reason: "ATTEMPT_PRESENT", operationId: job.operationId, externalOutcome: "NOT_PROVEN", notice: ATTEMPT_PRESENT_NOTICE, ...anchorClass };
            if (stopped) return { status: "STOPPED", ...stopDetails, operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
            if (olderTrace(storage, job.operationId)) return { ...outcomeUnknown("ADMISSION_MISMATCH", job.operationId), notice: ATTEMPT_PRESENT_NOTICE, ...anchorClass };
            return { status: declared === undefined ? "NOT_STARTED" : "NOT_ADMITTED", operationId: job.operationId, dispatchPerformed: false, ...anchorClass };
          }
          if (!started && facts.lapse !== undefined) return { status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
          if (!started && facts.dispatchEvidence) return { status: "RECONCILIATION_ONLY", reason: "RECORDED_EVIDENCE", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
          if (!started && stopped) return { status: "STOPPED", ...stopDetails, operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass };
          if (!started) return undispatched(job.operationId, admission.admissionHead, () => side.permit.status === "PRESENT", snapshot);
          let report: Retained | undefined;
          try {
            check(side.attempt.status === "PRESENT" && side.attempt.contents.status === "AVAILABLE" && side.report.status === "PRESENT" && side.report.contents.status === "AVAILABLE", "STORAGE_UNAVAILABLE");
            const attempt = side.attempt.contents.value, terms = data<Json>(attempt.terms);
            check(hash(terms, rt.algorithm) === declared?.data.termsCommitment, "STORAGE_UNAVAILABLE");
            check(terms.resource === job.resource && terms.action === job.action && terms.tool === job.tool && terms.businessKey === job.businessKey &&
              same(terms.upstream, pool.servers.get(job.upstream)) && same(terms.approval, job.approval), "STORAGE_UNAVAILABLE");
            report = retainedReport(attempt, side.report.contents.value as Retained, admission.adapterIdentity as unknown as Json, terms, facts.consumption);
          } catch { /* present but unreadable/mismatched report stays unknown */ }
          return { status: report === undefined ? "OUTCOME_UNKNOWN" : "RESPONSE_RETAINED", operationId: job.operationId, dispatchPerformed: false,
            responseDigest: report === undefined ? null : hash(report), reportedError: report === undefined ? null : report.result.isError,
            canonicalResponseRecorded: facts.consumption !== undefined, externalOutcome: "NOT_PROVEN", notice: ATTEMPT_PRESENT_NOTICE,
            ...(barrier === undefined ? {} : { resumeHorizon: barrier.resumeHorizon ?? null }), ...anchorClass,
            ...barrierListing(job.operationId, admission.admissionHead, true, snapshot) };
        }
        return legacyStore(rt).withExclusiveWriter(() => {
        check(inspectPolicy(job).decision === "ALLOW", "INSPECTION_DENIED");
        inspectionAllowed = true;
        const state = readState(rt), admission = state.intentAdmissions.get(job.operationId), declared = state.intentDeclarations.get(job.operationId);
        const generation = inspectStorageGeneration(rt.local.historyFile, storage, binding, state);
        if (admission !== undefined && predatesStorageRecovery(generation, admission.admissionHead.position)) return {
          status: "OUTCOME_UNKNOWN", reason: "STORAGE_RECOVERED", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
        };
        if (admission === undefined) {
          if (execution.present(job.operationId)) return {
            status: "RECONCILIATION_ONLY", reason: execution.records.hasEntry(job.operationId) ? "RECORD_PRESENT" : "ATTEMPT_PRESENT", operationId: job.operationId, externalOutcome: "NOT_PROVEN", notice: ATTEMPT_PRESENT_NOTICE, ...anchorClass,
          };
          if (stoppingExists(storage, job.operationId)) return {
            status: "STOPPED", ...stopInfo(storage, job.operationId), operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
          };
          if (olderTrace(storage, job.operationId)) return { ...outcomeUnknown("ADMISSION_MISMATCH", job.operationId), notice: ATTEMPT_PRESENT_NOTICE, ...anchorClass };
          return { status: declared !== undefined ? "NOT_ADMITTED" : "NOT_STARTED", operationId: job.operationId, dispatchPerformed: false, ...anchorClass };
        }
        if (!execution.present(job.operationId) && state.admissionLapses.has(job.operationId)) return {
          status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
        };
        if (!execution.present(job.operationId) && hasHistoryDispatchEvidence(state, job.operationId)) return {
          status: "RECONCILIATION_ONLY", reason: "RECORDED_EVIDENCE", operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
        };
        if (!execution.present(job.operationId) && stoppingExists(storage, job.operationId)) return {
          status: "STOPPED", ...stopInfo(storage, job.operationId), operationId: job.operationId, externalOutcome: "NOT_PROVEN", ...anchorClass,
        };
        if (!execution.present(job.operationId)) return undispatched(job.operationId, admission.admissionHead, () => recoveryPermitPresent(storage, job.operationId));
        let report: Retained | undefined;
        try {
          const attempt = readPrivate<Readonly<{ terms: Json & { upstream: unknown; approval: unknown } }>>(execution.paths(job.operationId).attempt);
          check(hash(attempt.terms, rt.algorithm) === declared!.data.termsCommitment, "STORAGE_UNAVAILABLE");
          // Only the configured resource/tool/contract may be inspected under this alias.
          check(attempt.terms.resource === job.resource && attempt.terms.action === job.action && attempt.terms.tool === job.tool && attempt.terms.businessKey === job.businessKey &&
            same(attempt.terms.upstream, pool.servers.get(job.upstream)) && same(attempt.terms.approval, job.approval), "STORAGE_UNAVAILABLE");
          report = execution.getReport(job.operationId, admission.adapterIdentity as unknown as Json, attempt.terms);
        } catch { /* unknown */ }
        return {
          status: report !== undefined ? "RESPONSE_RETAINED" : "OUTCOME_UNKNOWN", operationId: job.operationId, dispatchPerformed: false,
          responseDigest: report === undefined ? null : hash(report), reportedError: report === undefined ? null : report.result.isError,
          canonicalResponseRecorded: state.intentConsumptions.has(job.operationId), externalOutcome: "NOT_PROVEN", notice: ATTEMPT_PRESENT_NOTICE,
          ...(barrier === undefined ? {} : { resumeHorizon: barrier.resumeHorizon ?? null }), ...anchorClass,
          ...barrierListing(job.operationId, admission.admissionHead, true),
        };
        });
      } catch (error) {
        if (knownJob !== undefined && inspectionAllowed) {
          // A storage refusal names its reason and the next step (as RECORDS_AHEAD_OF_HISTORY does above), e.g.
          // RECORDS_UNVERIFIABLE: run inspect with the full history.
          const storageReason = error instanceof GatewayError && error.reason !== undefined && error.reason !== "STORAGE_GENERATION_REQUIRED" && Object.hasOwn(STORAGE_REMEDIES, error.reason)
            ? error.reason as keyof typeof STORAGE_REMEDIES : undefined;
          return { status: "OUTCOME_UNKNOWN", reason: codeOf(error) ?? "HISTORY_UNAVAILABLE", ...(storageReason === undefined ? {} : { storageReason, remedy: STORAGE_REMEDIES[storageReason] }),
            operationId: knownJob.operationId, externalOutcome: "NOT_PROVEN" };
        }
        // MR-220: a known job may have been sent earlier; beside mayHaveCommitted the outcome is UNKNOWN, never "nothing".
        if (knownJob !== undefined) return { ...publicError(error, "UNKNOWN"), mayHaveCommitted: true };
        return publicError(error, "NOT_DISPATCHED");
      }
    },
    why(name) {
      try {
        const job = lookup(name);
        if (rt.shared !== undefined) {
          const snapshot = rt.shared.inspectOperationStatus(job.operationId, [], [
            { action: "inspect-operation", resource: job.resource, role: job.role, tenure: job.tenure },
            { action: job.action, resource: job.resource, explain: true },
          ]) as GatewayStorageSnapshot;
          check(snapshot.facts.permissions[0]!.decision === "ALLOW", "INSPECTION_DENIED");
          if (snapshot.storage.status !== "AVAILABLE" && snapshot.storage.status !== "PERMISSION_DENIED") throw snapshotStorageError(snapshot);
          const answer = snapshot.facts.permissions[1]!;
          return { status: "EXPLAINED", ...whySummary(answer.why!), action: job.action, resource: job.resource,
            historyHead: snapshot.facts.head.hash, evaluationTime: answer.at, scope: "CURRENT_PERMISSION_ONLY", executionCapability: false,
            notes: "Admission also requires matching original arguments, current runtime, role, schema and available capacity." };
        }
        check(inspectPolicy(job).decision === "ALLOW", "INSPECTION_DENIED");
        const state = readState(rt), at = rt.local.now();
        inspectStorageGeneration(rt.local.historyFile, storage, binding, state);
        const why = observeState(state, { at }).why({ actor: rt.session.agentId, action: job.action, resource: job.resource });
        return {
          status: "EXPLAINED", ...whySummary(why), action: job.action, resource: job.resource, historyHead: state.head.hash, evaluationTime: at,
          scope: "CURRENT_PERMISSION_ONLY", executionCapability: false,
          notes: "Admission also requires matching original arguments, current runtime, role, schema and available capacity.",
        };
      } catch (error) {
        return priorJobRefusal(error, priorPossible(name));
      }
    },
    ...(rt.shared === undefined ? {} : { packState: ((work) => rt.shared!.withPackState(work)) as WithPackState }),
    close(options?: CloseOptions) { closed = true; return drain.close(async () => {
      // The B2 barrier index is released after the drain, so a call still in flight keeps the shared refusals until it ends.
      try {
        // B3-S1-PACKCLOSE-01: pack at close on this gateway's own open store, after the drain, before the store closes.
        const packAtClose = options?.packAtClose;
        if (packAtClose !== undefined) await packAtClose(rt.shared === undefined ? undefined : (work) => rt.shared!.withPackState(work));
      } finally {
        try { execution?.close(); await h2Await("gateway/await-027", () => (closeRuntime(rt))); } finally { releaseBarrierIndex?.(); await h2Await("gateway/await-028", () => (pool.close())); }
      }
    }); },
  };
  return Object.freeze({ ...gateway, status(name: string): GatewayResult {
    const result = withEntryNotice(gateway.status(name), name);
    if (!statusRelayNeeded) return result;
    try {
      const job = lookup(name); check(inspectPolicy(job).decision === "ALLOW", "INSPECTION_DENIED");
      const queue = relayQueueFor(rt, storage, binding, [], relay, { operation: job.operationId });
      return relay === undefined && queue.rows.length === 0 ? result : { ...result, relay: queue.rows[0] ?? null };
    } catch { return relay === undefined ? result : { ...result, relay: null }; }
  } });
  } catch (error) {
    try { releaseIndexOnFailure?.(); } catch { /* preserve construction failure */ }
    try { releaseExecution?.(); } catch { /* preserve construction failure */ }
    try { await h2Await("gateway/await-029", () => (closeRuntime(rt))); } catch { /* preserve construction failure */ }
    throw error;
  }
}

// ---------------------------------------------------------------- per-call tools

type PreparedTool = PerCallTool & Readonly<{ action: string; inputSchema: Json; validate: JsonSchemaValidator<Json>; published: ToolAnnotations }>;
function prepareTools(options: PerCallOptions, servers: ReadonlyMap<string, UpstreamConfig>): Map<string, PreparedTool> {
  check(Array.isArray(options.tools) && options.tools.length > 0 && options.tools.length <= 64);
  const tools = new Map<string, PreparedTool>();
  for (const input of options.tools) {
    const t = exact(data(input), ["name", "upstream", "tool", "resource", "approval"], ["action", "annotations", "records", "description", "descriptionDigest"]) as unknown as PerCallTool;
    recordsOf(t.records);
    check(TOOL_NAME.test(t.name) && !RESERVED_TOOL_NAMES.has(t.name) && !tools.has(t.name));
    id(t.upstream); id(t.tool); id(t.resource);
    check(servers.has(t.upstream));
    checkApproval(t.approval, t.tool, `tool "${t.name}"`);
    checkDescription(t.description, t.descriptionDigest, `tool "${t.name}"`);
    const inputSchema = publishedSchema(t.approval);
    tools.set(t.name, { ...t, action: t.action === undefined ? t.tool : id(t.action), inputSchema, validate: compileSchema(inputSchema),
      published: toolAnnotations(t.annotations, t.approval.annotations, { idempotent: false }) });
  }
  return tools;
}

async function createPerCallGateway(options: PerCallOptions): Promise<Gateway> {
  const rt = await h2Await("gateway/await-030", () => (openRuntime(options)));
  // H2-STAGE1-CONSTRUCTION-01: as in the exactly-once constructor.
  let releaseExecution: (() => void) | undefined, releaseIndexOnFailure: (() => void) | undefined;
  try {
  const timeout = options.timeoutMs ?? 5000;
  check(Number.isSafeInteger(timeout) && timeout >= 100 && timeout <= 30000);
  const recordCalls = options.recordCalls === true;
  check(options.anchoring === undefined || recordCalls, "INVALID_INPUT");
  check(options.recordCalls === undefined || typeof options.recordCalls === "boolean");
  const pool = upstreamPool(data<unknown[]>(options.upstreams).map(captureUpstream), timeout);
  check(pool.servers.size > 0 && pool.servers.size <= 8);
  const tools = prepareTools(options, pool.servers);
  pool.describe(tools.values());
  const tenure = recordCalls ? { role: id(options.role), tenure: id(options.tenure) } : undefined;
  const storage = recordCalls ? privateDirectory(options.storage as string) : undefined;
  checkRelayRuntime(rt, options, storage);
  const binding: StorageBinding = { id: options.storageId, slot: options.storageSlot ?? DEFAULT_STORAGE_SLOT };
  const barrier = options.anchoring === undefined ? undefined : await h2Await("gateway/await-031", () => (openAnchorBarrierFromIdentity(options.anchoring!, anchorIdentity(rt), storage!)));
  if (barrier !== undefined) rt.inspector?.bindBarrierProfile(barrier.profile);
  const relay = storage === undefined ? undefined : relayBindingFor(rt, options, storage, binding, barrier);
  if (relay !== undefined) await relay.openSweep();
  const execution = recordCalls ? recordedExecution(rt, storage!, binding, pool, "per-call", barrier, relay) : undefined;
  if (execution !== undefined) releaseExecution = () => execution.close();
  const lookup = (name: string): PreparedTool => { const tool = tools.get(name); check(tool !== undefined, "UNKNOWN_TOOL"); return tool; };
  /** The per-call decision: actor = the configured agent, action = the tool's action, resource = the resolved template. */
  const decide = (tool: PreparedTool, args: Json) => {
    const resource = resolveResource(tool.resource, args);
    if (rt.shared !== undefined && recordCalls) return { resource, ...sharedPolicy(rt, "gateway:per-call", { action: tool.action, resource, ...tenure, explain: true }) };
    if (rt.shared !== undefined) {
      const decision = rt.shared.permission({ action: tool.action, resource, ...tenure }, true);
      return { resource, decision: decision.decision, code: denialCode(decision.evidence as never), head: decision.head.hash,
        at: decision.at, why: () => whySummary(decision.why!) };
    }
    const state = readState(rt), at = rt.local.now();
    assertRuntimeCurrent(rt, state, at, tenure);
    const observation = observeState(state, { at }), action = { actor: rt.session.agentId, action: tool.action, resource };
    const decision = observation.authorize(action);
    return { resource, decision: decision.decision, code: denialCode(decision.evidence as never), head: state.head.hash, at, why: () => whySummary(observation.why(action)) };
  };
  /** A per-call DENY: recorded as a CORE/BUDGET refusal, or (a template rendering arguments) a CONNECTOR refusal by digest (A-42). */
  const denied = async (tool: PreparedTool, d: ReturnType<typeof decide>): Promise<GatewayResult> => {
    const rendered = /\{[A-Za-z_][A-Za-z0-9_]*\}/.test(tool.resource);
    const refusal = await h2Await("gateway/await-032", () => (rt.recorder.decision({ actorId: rt.session.agentId, action: tool.action, resource: d.resource }, rendered ? { template: tool.resource, code: d.code } : {})));
    return { status: "DENIED", reason: "CORE_POLICY", decision: d.decision, action: tool.action, resource: d.resource, historyHead: d.head, evaluationTime: d.at, why: d.why(), executionCapability: false, ...(refusal === undefined ? {} : { refusal }) };
  };
  // PERCALL-01 (Coordinator ruling 021028Z; B2-PACKING-06 §7.1): a recorded per-call gateway resolves each call's records,
  // which asks whether a legacy chain refuses the operation; with no barrier index held that lists the whole storage root on
  // every call. So it holds the same index as the exactly-once gateway, for its whole open: the one root listing, opened
  // under the current version gate, last in construction, released after the drain at close and on a construction failure.
  let releaseBarrierIndex: (() => void) | undefined;
  if (storage !== undefined) {
    if (rt.shared !== undefined) rt.shared.withCurrentVersionGate((convert) => { releaseBarrierIndex = openBarrierIndex(storage, { convert }); });
    else releaseBarrierIndex = openBarrierIndex(storage, { convert: versionSetAtLeast(readState(rt), "2.4") });
    releaseIndexOnFailure = releaseBarrierIndex;
  }
  let active = 0, closed = false;
  const drain = gatewayDrain();
  const gateway: Gateway = {
    mode: "per-call",
    relayQueue(query = {}) {
      try { check(!closed, "GATEWAY_UNAVAILABLE"); exact(data(query), [], ["after", "recovered"]); return relayQueueFor(rt, storage, binding, [], relay, query); }
      catch (error) { return publicError(error, "NOT_DISPATCHED"); }
    },
    tools: () => [...tools.values()].map(perCallListing),
    async run(name, input, { assertCurrent: guard = () => {} }: RunOptions = {}) {
      const assertCurrent = synchronousGuard(guard);
      if (closed) return publicError(new GatewayError("GATEWAY_UNAVAILABLE"), "NOT_DISPATCHED");
      if (recordCalls && active > 0) return { status: "BUSY", nextStep: BUSY_STEP };
      const leave = drain.enter();
      active++;
      let called: Readonly<{ tool: PreparedTool; args: Json }> | undefined;
      // H2 (FABLE-REVIEW-01): NOT_DISPATCHED until the request is written to the upstream tool (DISPATCHED from then on); a
      // recorded execution is UNKNOWN once it starts, and NOT_DISPATCHED again only while its attempt file is absent.
      let dispatch: DispatchState = "NOT_DISPATCHED";
      let executionId: string | undefined;
      try {
        check(!closed, "GATEWAY_UNAVAILABLE");
        if (rt.shared !== undefined) await h2Await("gateway/await-033", () => (rt.shared!.prepareWitness())); else await h2Await("gateway/await-034", () => (witnessCheck(rt.store)));
        assertCurrent();
        const tool = lookup(name), args = data<Json>(input), writerWait = writerWaitBudget();
        const first = whenWriterFree(() => {
          if (storage !== undefined) generationFor(rt, storage, binding, "gateway:per-call");
          check(tool.validate(args).valid, "INVALID_ARGUMENTS");
          called = { tool, args };
          return decide(tool, args);
        }, () => { check(!closed, "GATEWAY_UNAVAILABLE"); assertCurrent(); }, writerWait);
        const d = first instanceof Promise ? await first : first;
        if (d.decision !== "ALLOW") return await h2Await("gateway/await-035", () => (denied(tool, d)));
        if (execution !== undefined) {
          const terms = data<Json>({ version: "irontrellis-mcp-call/1", upstream: pool.servers.get(tool.upstream), tool: tool.tool, approval: tool.approval, action: tool.action, resource: d.resource, arguments: args });
          const operationId = "mcp-call:" + hash({ version: "irontrellis-mcp-call/1", domain: rt.local.domain, call: randomUUID() }, rt.algorithm).slice(2);
          executionId = operationId; dispatch = "UNKNOWN";
          const result = await h2Await("gateway/await-036", () => (execution.execute({ name: tool.name, operationId, action: tool.action, resource: d.resource, role: tenure!.role, tenure: tenure!.tenure, upstream: tool.upstream, approval: tool.approval, args, terms, ...(tool.records === undefined ? {} : { records: tool.records }) }, assertCurrent, false, undefined, writerWait)));
          // recorded: the call went the recorded way. outcomeRecorded: Core reports that the history holds its outcome. The session can end
          // during the call; then the reply is real, and no outcome is recorded.
          return { ...result, status: result.status === "RESPONSE_RETAINED" ? "FORWARDED" : result.status, recorded: true, outcomeRecorded: outcomeRecorded((result as GatewayResult).canonicalDisposition), decision: "ALLOW", action: tool.action, resource: d.resource };
        }
        assertCurrent();
        const upstream = await h2Await("gateway/await-037", () => (pool.connection(tool.upstream)));
        await h2Await("gateway/await-038", () => (upstream!.verify(tool.approval)));
        assertCurrent();
        // Re-check after discovery: the history may have moved while the upstream started.
        // TWO-GATEWAYS-1: nothing is sent yet, so this check waits for a busy writer lock too.
        const again = whenWriterFree(() => decide(tool, args), () => { check(!closed, "GATEWAY_UNAVAILABLE"); assertCurrent(); }, writerWait);
        const fresh = again instanceof Promise ? await again : again;
        if (fresh.decision !== "ALLOW") return await h2Await("gateway/await-039", () => (denied(tool, fresh)));
        // GATEWAY-RATE-01: refused here (UPSTREAM_RATE_LIMIT, BEFORE_DISPATCH) while nothing is written to the upstream.
        upstream.reserveCall();
        let upstreamResult: UpstreamResult;
        // H2: from here the request is written; a refusal after it (RESPONSE_LIMIT, UNSUPPORTED_RESULT, a failed record of
        // the upstream's answer) never says that nothing was dispatched, and never asks for the same call again.
        dispatch = "DISPATCHED";
        try { upstreamResult = await h2Await("gateway/await-040", () => (upstream.call(tool.approval, args))); } catch (error) {
          // The request was written: a failure now cannot show the upstream did nothing.
          if (upstream.failure() === undefined && codeOf(error) !== undefined && isSafeCode(codeOf(error)!)) throw error;
          return { status: "OUTCOME_UNKNOWN", reason: upstream.failure() ?? causeOfCall(codeOf(error)), recorded: false, action: tool.action, resource: fresh.resource, externalOutcome: "NOT_PROVEN",
            notice: (upstream.failure() === "UPSTREAM_RATE_LIMIT" ? RATE_LIMIT_AFTER_DISPATCH : "") + UNRECORDED_UNKNOWN_NOTICE };
        }
        // No intent is admitted for an unrecorded call: only an upstream refusal can be recorded (CONNECTOR).
        const reported = await h2Await("gateway/await-041", () => (upstreamRecords(rt, { action: tool.action, resource: fresh.resource, ...(tool.records === undefined ? {} : { records: tool.records }) }, upstreamResult, false)));
        return { status: "FORWARDED", decision: "ALLOW", action: tool.action, resource: fresh.resource, historyHead: fresh.head, evaluationTime: fresh.at, recorded: false, externalOutcome: "NOT_PROVEN", upstreamResult, upstreamContentTrust: "UNTRUSTED_DATA", ...reported };
      } catch (error) {
        // A frame-rate refusal raised before the request was written (BEFORE_DISPATCH) dispatched nothing.
        if (error instanceof UpstreamRateLimited && error.reason === "BEFORE_DISPATCH") dispatch = "NOT_DISPATCHED";
        if (dispatch === "UNKNOWN") { try { if (executionId !== undefined && !execution!.present(executionId)) dispatch = "NOT_DISPATCHED"; } catch { /* stays UNKNOWN */ } }
        if (storage !== undefined) {
          try { generationFor(rt, storage, binding, "gateway:per-call"); }
          catch (storageError) { if (codeOf(storageError) === "STORAGE_UNAVAILABLE" || (storageError as GatewayError | null)?.reason === "STORAGE_GENERATION_REQUIRED") return publicError(storageError, dispatch); }
        }
        // A-38.4, as in the exactly-once gateway: a CONNECTOR refusal through the gateway's own session; a template that
        // renders arguments is recorded by digest, the rendered request only to the local side log (A-42). Best effort.
        if (codeOf(error) === "RUNTIME_NOT_CURRENT" && called !== undefined) {
          const { tool, args } = called;
          try {
            const rendered = /\{[A-Za-z_][A-Za-z0-9_]*\}/.test(tool.resource);
            await h2Await("gateway/await-046", () => (rt.recorder.withoutSession({ actorId: rt.session.agentId, action: tool.action, resource: resolveResource(tool.resource, args) },
              rendered ? { template: tool.resource } : {})));
          } catch { /* recording is best effort and bounded; the refusal stands */ }
        }
        return publicError(error, dispatch);
      } finally {
        active--; leave();
      }
    },
    status(name) {
      try { lookup(name); return { status: "REFUSED", reason: "NOT_A_JOB", mode: "per-call" }; } catch (error) { return publicError(error, "NOT_DISPATCHED"); }
    },
    why(name, args) {
      try {
        const tool = lookup(name), given = args === undefined ? {} : data<Json>(args);
        if (storage !== undefined) {
          if (rt.shared !== undefined) { const facts = readOperation(rt, "gateway:per-call", [], true); inspectStorageGenerationView(rt.local.historyFile, storage, binding, facts.storageGeneration!); }
          else inspectStorageGeneration(rt.local.historyFile, storage, binding, readState(rt));
        }
        const d = decide(tool, given);
        return { status: "EXPLAINED", ...d.why(), action: tool.action, resource: d.resource, historyHead: d.head, evaluationTime: d.at, scope: "CURRENT_PERMISSION_ONLY", executionCapability: false };
      } catch (error) {
        return publicError(error, "NOT_DISPATCHED");
      }
    },
    close() { closed = true; return drain.close(async () => {
      try { execution?.close(); await h2Await("gateway/await-042", () => (closeRuntime(rt))); } finally { releaseBarrierIndex?.(); await h2Await("gateway/await-043", () => (pool.close())); }
    }); },
  };
  return Object.freeze(gateway);
  } catch (error) {
    try { releaseIndexOnFailure?.(); } catch { /* preserve construction failure */ }
    try { releaseExecution?.(); } catch { /* preserve construction failure */ }
    try { await h2Await("gateway/await-044", () => (closeRuntime(rt))); } catch { /* preserve construction failure */ }
    throw error;
  }
}

/** Privileged host factory. Never expose this handle or its options to agents. */
export function createGateway(options: GatewayOptions): Promise<Gateway> {
  check(options !== null && typeof options === "object");
  const relay = captureRelayOptions(options.relay);
  if (relay !== undefined) {
    check(options.anchoring !== undefined, "INVALID_CONFIG", 'field "relay" requires live anchoring supplied by the embedding host. Start the gateway through that host; see docs/LIVE-ANCHORING.md.', "RELAY_ANCHORING_REQUIRED");
    check(options.connectorSigner !== undefined, "INVALID_CONFIG", 'field "relay" requires "connector"');
  }
  const mode = options.mode ?? "exactly-once";
  check(mode === "exactly-once" || mode === "per-call");
  const captured = { ...options, ...(relay === undefined ? {} : { relay }) };
  startOperatorOutput();
  const open = (): Promise<Gateway> => mode === "per-call" ? createPerCallGateway(captured as PerCallOptions) : createExactlyOnceGateway(captured as ExactlyOnceOptions);
  // TWO-GATEWAYS-3: a start that meets another writer's lock (STORE_BUSY only) is made again, whole, within the same bound. A
  // start that failed has closed what it opened and has served nothing.
  return open().catch(async (error: unknown) => {
    const deadline = performance.now() + WRITER_BUSY_WAIT_MS;
    for (let waits = 0; ; waits++) {
      if (codeOf(error) !== "STORE_BUSY" || performance.now() >= deadline) throw error;
      await writerBusyPause(waits);
      try { return await open(); } catch (next) { error = next; }
    }
  });
}
export { GatewayError };
