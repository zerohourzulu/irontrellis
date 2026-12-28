import { keyPairFromPrivateKey, signHashWith, type StorageGenerationView, type ContentHash, type HistoryStore, type ReplayState } from "@ramex-labs/irontrellis";
import { GatewayError, algorithmFor, captureData, check, codeOf, exact, id, pathField, type Json } from "./data.ts";
import { StrictJsonError } from "./strict-json.ts";
import { readRelayMetadataConfig, readKeyFile, storageBindingOf, type GatewayConfigFile } from "./config.ts";
import { operationIdentity } from "./gateway.ts";
import { STORAGE_REMEDIES, checkStorageGeneration, type StorageBinding } from "./storage-generation.ts";
import { types } from "node:util";
import { buildRelayQueue, type RelayQueueResult } from "./relay-queue.ts";
import { relayHistoryHalt } from "./relay-history-halt.ts";
import { tracePresent } from "./recovery-permit.ts";
import { relayDispatchNotStarted, retainedRelayRequest, type RelayHostFacts, type RelayHost } from "./outbox-relay.ts";
import { beginRecordReadOperation, openCompletedHistoryRequestReader, openRetainedRequestReader, type RetainedRequestReader } from "./retained-request.ts";
import type { RecordReadSelector } from "@ramex-labs/irontrellis/adapter";
import { identifier, relayLogDataOf, relayQueueRow, relayApplyRowEffect, relayCodeMessage, classifyRelayWrite, relayCommittedReceiptOf, openRelayOperator, type RelayLogData, type RelayLogQuery, type RelayRecord, type RelayAdmissionData, type RelayQueueRow, type RelayOperator } from "@ramex-labs/irontrellis/adapter";
import { relayCommandRowId } from "@ramex-labs/irontrellis";
import { observeRelayHost } from "./history-read-observation.ts";
import type { GatewayCodeArg } from "./gateway-codes.ts";
import { openCaseHistory } from "./operations-case.ts";

/** Relay CLI functions own their operator handle. They do not borrow the gateway or its signing keys. */
export type RelayOperatorInput = Readonly<{
  configFile: string; operationId: string; commandId: string; operatorSession: string; operatorKey: string; now?: () => number;
}>;
export type RelayQueueLocation = Readonly<{ historyFile: string }> | Readonly<{ configFile: string }>;
export type RelayQueueQuery = Readonly<{ operation?: string; after?: string; recovered?: boolean; now?: number }>;
type RelayStorageState = RelayQueueRow["storageState"];
type RelayContext = RelayHost & Readonly<{ config: GatewayConfigFile }>;
export type { RelayQueueResult };
type RelayOperatorKind = "CANCELLED" | "RESCHEDULED" | "HELD" | "RELEASED";

function relayIdentifier(value: unknown, code: GatewayCodeArg): string {
  try {
    const result = identifier(value);
    // These command operands use the short alphabet advertised by the r4 command messages.
    check(/^[A-Za-z0-9:._@/+\-]{1,128}$/.test(result), code);
    return result;
  } catch { throw new GatewayError(code, false); }
}
function relayTime(value: unknown): number {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0), "INVALID_INPUT", "the relay clock must be non-negative integer milliseconds");
  return value;
}
function relayCoreBinding(binding: StorageBinding): Readonly<{ slot: string; id?: string }> {
  return Object.freeze({ slot: binding.slot, ...(binding.id === undefined ? {} : { id: binding.id }) });
}
function relayContentHash(value: unknown): value is ContentHash {
  return typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value);
}
function relayContext(configFile: string): RelayContext {
  let config: GatewayConfigFile;
  try { config = readRelayMetadataConfig(pathField(configFile)); }
  catch (error) {
    // Preserve schema/strict-JSON refusals. Native metadata-read failures occur
    // before a writer is opened and use the existing bounded operator refusal.
    if (error instanceof GatewayError || error instanceof StrictJsonError) throw error;
    throw new GatewayError("OPERATION_UNAVAILABLE", false);
  }
  check(typeof config.storage === "string", "PROFILE_MISMATCH", "relay commands need a configuration with attempt storage");
  return Object.freeze({ config, historyFile: config.historyFile, storage: config.storage, binding: storageBindingOf(config), algorithm: algorithmFor(config.domain) });
}
/** Keep clocks as captured host functions; all other request fields must be plain captured data. */
function relayRequest(input: unknown, required: readonly string[], optional: readonly string[] = []): Readonly<{ values: Json; clock: () => number }> {
  check(input !== null && typeof input === "object" && !types.isProxy(input));
  const proto = Object.getPrototypeOf(input);
  check(proto === Object.prototype || proto === null);
  const values: Record<string, unknown> = {};
  let clock: () => number = Date.now;
  for (const key of Reflect.ownKeys(input)) {
    check(typeof key === "string");
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    check(descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, "value"));
    const value: unknown = descriptor.value;
    if (key === "now") { check(typeof value === "function"); clock = () => relayTime(value()); }
    else Object.defineProperty(values, key, { value, enumerable: true });
  }
  return Object.freeze({ values: exact(captureData(values), required, optional), clock });
}
function relayStorageNextStep(error: unknown, use: "queue" | "command"): string {
  const reason = error instanceof GatewayError ? error.reason : undefined;
  return reason !== undefined && Object.hasOwn(STORAGE_REMEDIES, reason)
    ? STORAGE_REMEDIES[reason as keyof typeof STORAGE_REMEDIES] : relayCodeMessage(use, "STORAGE_UNAVAILABLE").nextStep;
}
function relayRequestPresent(context: RelayContext, intentId: string, termsCommitment: ContentHash | null): void {
  const state = retainedRelayRequest(context, intentId, termsCommitment);
  check(state !== "UNVERIFIED", "STORAGE_UNAVAILABLE", "The retained request could not be read as a private file.");
  check(state === "CURRENT", "RELAY_STORAGE_MISMATCH");
}
function relayFolderCurrent(context: RelayContext, storage: StorageGenerationView | null): void {
  check(storage !== null, "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.GENERATION_UNRECORDED);
  checkStorageGeneration(context.historyFile, context.storage, context.binding, storage);
}
/** Side files only; Core supplies the signed generation and declaration facts under its writer lock. */
function relayHostCheck(context: RelayContext, intentId: string, facts: RelayHostFacts): boolean {
  return observeRelayHost("relayHostCheck", intentId, context.historyFile,
    () => relayDispatchNotStarted(context, intentId, facts));
}
function relayStorage(context: RelayContext | undefined, view: Pick<RelayLogData, "storage">): RelayQueueResult["storage"] {
  if (context === undefined) return Object.freeze({ state: "NONE", storageId: null });
  try { relayFolderCurrent(context, view.storage); return Object.freeze({ state: "CURRENT", storageId: context.binding.id ?? null }); }
  catch (error) { return Object.freeze({ state: "UNVERIFIED", storageId: context.binding.id ?? null, code: codeOf(error) ?? "STORAGE_UNAVAILABLE",
    message: "The attempt folder could not be matched to the signed history.", nextStep: relayStorageNextStep(error, "queue") }); }
}
function relayRowStorage(context: RelayContext | undefined, storage: RelayQueueResult["storage"], record: RelayRecord | undefined,
  admission: RelayAdmissionData | undefined): Readonly<{ storageState: RelayStorageState; attemptPresent: boolean | null; sendTrace?: boolean }> {
  if (record?.storageRecovered === true) return { storageState: "RECOVERED", attemptPresent: null };
  if (context === undefined) return { storageState: "UNKNOWN", attemptPresent: null };
  if (record !== undefined && record.storageId !== context.binding.id) return { storageState: "OTHER", attemptPresent: null };
  if (storage.state !== "CURRENT") return { storageState: "UNVERIFIED", attemptPresent: null };
  const intentId = record?.intentId ?? admission?.intentId;
  if (intentId === undefined) return { storageState: "OTHER", attemptPresent: null };
  try {
    relayRequestPresent(context, intentId, record?.termsCommitment ?? admission?.termsCommitment ?? null);
  } catch (error) { return { storageState: codeOf(error) === "STORAGE_UNAVAILABLE" ? "UNVERIFIED" : "OTHER", attemptPresent: null }; }
  try {
    check(context.readRecord !== undefined, "STORAGE_UNAVAILABLE");
    const read = context.readRecord(intentId).read();
    return read.state.request === "CURRENT" ? { storageState: "CURRENT", attemptPresent: read.state.attemptPresent, sendTrace: tracePresent(context.storage, intentId) }
      : { storageState: "OTHER", attemptPresent: null };
  } catch { return { storageState: "UNVERIFIED", attemptPresent: null }; }
}
function relayRow(context: RelayContext | undefined, view: Pick<RelayLogData, "policy">, storage: RelayQueueResult["storage"], now: number,
  record?: RelayRecord, admission?: RelayAdmissionData): RelayQueueRow | undefined {
  return relayQueueRow({ ...(record === undefined ? {} : { relay: record }), ...(admission === undefined ? {} : { admission }), policy: view.policy, now,
    ...relayRowStorage(context, storage, record, admission), liveReason: null, liveReasonAt: null });
}

/** Read-only metadata projection. No actor, connector or operator private key is needed to inspect a queue. */
export async function relayQueue(location: RelayQueueLocation, query: RelayQueueQuery = {}): Promise<RelayQueueResult> {
  const loc = exact(captureData(location), [], ["historyFile", "configFile"]);
  check((loc.historyFile === undefined) !== (loc.configFile === undefined), "INVALID_INPUT", "give exactly one history or configuration");
  const q = exact(captureData(query), [], ["operation", "after", "recovered", "now"]);
  const now = relayTime(q.now ?? Date.now());
  const operation = q.operation === undefined ? undefined : identifier(q.operation);
  check(q.after === undefined || typeof q.after === "string");
  check(q.recovered === undefined || typeof q.recovered === "boolean");
  const context = loc.configFile === undefined ? undefined : relayContext(pathField(loc.configFile));
  const historyFile = context?.historyFile ?? pathField(loc.historyFile);
  const configured = context?.config.mode === "per-call" ? [] : context?.config.operations ?? [];
  const operations = configured.map((job) => { check(job !== null && typeof job === "object"); return operationIdentity(context!.config.domain, id(job.businessKey)); });
  let reader: HistoryStore;
  try {
    reader = openCaseHistory(historyFile);
    try { if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses(); }
    catch (error) { reader.close(); throw error; }
  } catch (error) {
    const code = codeOf(error) ?? "INVALID_HISTORY";
    return Object.freeze({ now, health: "HALTED", halt: Object.freeze({ code, ...relayHistoryHalt(error, code) }),
      storage: Object.freeze({ state: context === undefined ? "NONE" : "UNVERIFIED", storageId: context?.binding.id ?? null }),
      counts: Object.freeze({ open: 0, overdue: 0, unregistered: null, storageRecovered: 0 }), recoveredNote: null, rows: Object.freeze([]), truncated: false, next: null });
  }
  let records: ReturnType<typeof openCompletedHistoryRequestReader> | undefined;
  let completedState: ReplayState | undefined;
  try {
    const binding = context === undefined ? undefined : relayCoreBinding(context.binding);
    const read = (input: RelayLogQuery): RelayLogData => reader.withExclusiveWriter(() => {
      const state = reader.state();
      if (context?.config.historyId !== undefined) check(state.eventHistoryHashes[0] === context.config.historyId, "HISTORY_IDENTITY_MISMATCH");
      const view = relayLogDataOf(state, input, binding);
      completedState = state; // private to this normally validated offline owner, used only after this read boundary returns
      return view;
    });
    const observeRecord = context === undefined ? undefined : (operationId: string) => {
      check(completedState !== undefined, "STORAGE_UNAVAILABLE");
      const historyId = completedState.eventHistoryHashes[0]; check(historyId !== undefined, "INVALID_HISTORY");
      records ??= openCompletedHistoryRequestReader({ ...context, historyId });
      return records.read(operationId, completedState);
    };
    return buildRelayQueue({ read, now: () => now, operations, ...(context === undefined ? {} : { host: context }),
      ...(observeRecord === undefined ? {} : { observeRecord }) },
      { ...(operation === undefined ? {} : { operation }), ...(q.after === undefined ? {} : { after: q.after }), ...(q.recovered === undefined ? {} : { recovered: q.recovered }) });
  } finally { completedState = undefined; try { records?.close(); } finally { reader.close(); } }
}

type RelayCommand = Readonly<{
  configFile: string; operationId: string; commandId: string; operatorSession: string; operatorKey: string;
  clock: () => number;
}> & (Readonly<{ kind: "RESCHEDULED"; reason: "operator"; expiresAt: number }> |
  Readonly<{ kind: "CANCELLED" | "HELD" | "RELEASED"; reason: string; expiresAt?: never }>);
type RelayCommandBase = Readonly<{ operationId: string; commandId: string; relay: RelayQueueRow | null }>;
type RelayRecordedOutput = RelayCommandBase & Readonly<{ status: "RECORDED"; kind: RelayOperatorKind; eventId: string; written: true }>;
type RelayCommandProgress = { attempted: boolean; relay: RelayQueueRow | null; eventId: string; known?: Readonly<{ eventId: string; relay: RelayQueueRow | null }> };
export type RelayCommandResult = Readonly<(
  RelayRecordedOutput |
  (RelayCommandBase & Readonly<{ status: "ALREADY_RECORDED"; kind: RelayOperatorKind; eventId: string; written: false;
    recorded: Readonly<{ position: number; seq: number; at: number }>; rowsSince: number; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "UNCHANGED"; kind: "RESCHEDULED"; written: false; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "REFUSED"; reason: string; written: false; message: string; nextStep: string }>) |
  Readonly<{ status: "HALTED"; reason: string; detail: string; written: false; message: string; nextStep: string }> |
  (RelayCommandBase & Readonly<{ status: "COMMITTED_WITH_FINDING"; eventId: string; finding: string; written: true; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "WRITE_UNCONFIRMED"; eventId: string; written: "UNKNOWN"; message: string; nextStep: string }>)
) & { closeFinding?: string }>;

function relayCommand(kind: RelayOperatorKind, input: RelayOperatorInput & Readonly<{ reason?: string; expiresAt?: number }>): RelayCommand {
  const required = ["configFile", "operationId", "commandId", "operatorSession", "operatorKey", kind === "RESCHEDULED" ? "expiresAt" : "reason"];
  const { values, clock } = relayRequest(input, required);
  const common = { configFile: pathField(values.configFile), operationId: identifier(values.operationId), commandId: relayIdentifier(values.commandId, "RELAY_COMMAND_ID_INVALID"),
    operatorSession: identifier(values.operatorSession), operatorKey: pathField(values.operatorKey), clock };
  return kind === "RESCHEDULED" ? Object.freeze({ ...common, kind, reason: "operator", expiresAt: relayTime(values.expiresAt) })
    : Object.freeze({ ...common, kind, reason: relayIdentifier(values.reason, "RELAY_REASON_INVALID") });
}
class RelayHistoryFailure extends Error {
  readonly failure: unknown;
  constructor(failure: unknown) { super("relay history unavailable"); this.failure = failure; }
}
/** Capture only public credential metadata; close this read-only handle before opening the owned producer. */
async function relayOperatorSigner(context: RelayContext, command: RelayCommand) {
  const privateKey = readKeyFile(command.operatorKey);
  const credential = await (async () => {
    let reader: HistoryStore | undefined;
    try {
    reader = openCaseHistory(context.historyFile);
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    const selected = reader;
    return selected.withExclusiveWriter(() => {
      const state = selected.state();
      if (context.config.historyId !== undefined) check(state.eventHistoryHashes[0] === context.config.historyId, "HISTORY_IDENTITY_MISMATCH");
      const session = state.runtimeSessions.get(command.operatorSession);
      check(session !== undefined && session.controllerId === context.config.controller, "RUNTIME_NOT_CURRENT");
      return Object.freeze({ scheme: session.credentialScheme, keyId: session.credentialKeyId, address: session.credentialAddressKey });
    });
    } catch (error) {
      if (codeOf(error) === "RUNTIME_NOT_CURRENT") throw error;
      throw new RelayHistoryFailure(error);
    } finally { reader?.close(); }
  })();
  const pair = (() => { try { return keyPairFromPrivateKey(credential.scheme, credential.keyId, privateKey); }
    catch { throw new GatewayError("KEY_MISMATCH", false); } })();
  check(pair.credential.toLowerCase() === credential.address.toLowerCase(), "KEY_MISMATCH");
  return Object.freeze({ signHash: signHashWith(pair), credential: credential.address });
}
/** The policy still names this session, so neither irontrellis verify nor the queue row shows what is wrong. */
const OPERATOR_SESSION_ENDED = "The operator session given is no longer current: it ended, or its agent was terminated or moved to a new epoch. The owner admits a new operator session (irontrellis session admit) and then sets a relay policy that names it. No irontrellis command does the latter: it is the library call setRelayPolicy on the owner handle. Then run this command again with the new session and its key file. The deadline of the call keeps running meanwhile.";
function relayRefused(command: RelayCommand, relay: RelayQueueRow | null, code: string, error?: unknown): RelayCommandResult {
  const explanation = relayCodeMessage("command", code);
  return Object.freeze({ status: "REFUSED", reason: code, operationId: command.operationId, commandId: command.commandId, written: false, relay,
    ...explanation, ...(code === "STORAGE_UNAVAILABLE" && error !== undefined ? { nextStep: relayStorageNextStep(error, "command") } : {}) });
}
function relayHalted(error: unknown): RelayCommandResult {
  const reason = codeOf(error) ?? "INVALID_HISTORY";
  const { reason: detail, ...text } = relayHistoryHalt(error, reason);
  return Object.freeze({ status: "HALTED", reason, detail, written: false, ...text });
}
function relayStateRefusal(command: RelayCommand, record: RelayRecord, now: number): string | undefined {
  if (command.kind === "RESCHEDULED" && record.status !== "PENDING") return "RELAY_NOT_PENDING";
  if ((command.kind === "HELD" && record.held) || (command.kind === "RELEASED" && !record.held)) return "RELAY_HOLD_STATE";
  if (command.kind === "RESCHEDULED") {
    const deadline = command.expiresAt;
    if (deadline === undefined || deadline < now + 1_000 || deadline > now + 2_592_000_000) return "RELAY_DEADLINE_INVALID";
    if (deadline === record.expiresAt) return undefined;
  }
  if (command.kind !== "CANCELLED" && record.seq >= 250) return "RELAY_CHAIN_FULL";
  return undefined;
}
type RelayEventAnswer = RelayLogData["events"][number];
type RelayKnownEvent = RelayEventAnswer & Readonly<{ position: number; row: NonNullable<RelayEventAnswer["row"]> }>;
function relaySameCommand(command: RelayCommand, event: RelayEventAnswer | undefined): event is RelayKnownEvent {
  const row = event?.row;
  return event !== undefined && event.position !== null && row !== null && row !== undefined && row.type === "RELAY_COMPENSATION_RECORDED" &&
    row.intentId === command.operationId && row.commandId === command.commandId && row.kind === command.kind && row.reason === command.reason && row.expiresAt === command.expiresAt;
}
function relayAlreadyRecorded(command: RelayCommand, event: RelayKnownEvent, record: RelayRecord | undefined, relay: RelayQueueRow | null): RelayCommandResult {
  return Object.freeze({ status: "ALREADY_RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
    eventId: event.eventId, written: false, recorded: Object.freeze({ position: event.position, seq: event.row.seq, at: event.row.timestamp }),
    rowsSince: Math.max(0, (record?.seq ?? event.row.seq) - event.row.seq), relay, ...relayCodeMessage("command", "ALREADY_RECORDED") });
}
type RelayWriteDecision = Readonly<{ kind: "WRITE"; now: number; view: RelayLogData; record: RelayRecord; relay: RelayQueueRow; sendTrace: boolean; selector: RecordReadSelector }>;
type RelayCommandDecision = RelayWriteDecision | Readonly<{ kind: "RETURN"; result: RelayCommandResult }>;
function relayOperatorDecision(context: RelayContext, command: RelayCommand, handle: RelayOperator): RelayCommandDecision {
  const now = relayTime(command.clock());
  let view: RelayLogData;
  try { view = handle.view({ intents: [command.operationId], eventIds: [relayCommandRowId(command.operationId, command.commandId)], now }); }
  catch (error) { throw new RelayHistoryFailure(error); }
  const record = view.relays.find((row) => row.intentId === command.operationId);
  const admission = view.admissions.find((row) => row.intentId === command.operationId);
  const event = view.events.find((row) => row.eventId === relayCommandRowId(command.operationId, command.commandId));
  if (event !== undefined && event.position !== null) {
    if (!relaySameCommand(command, event)) return { kind: "RETURN", result: relayRefused(command, null, "RELAY_COMMAND_ID_REUSED") };
    const storage = relayStorage(context, view);
    const repeated = record === undefined && admission === undefined ? null : relayRow(context, view, storage, now, record, admission) ?? null;
    return { kind: "RETURN", result: relayAlreadyRecorded(command, event, record, repeated) };
  }
  const storage = relayStorage(context, view);
  const relay = record === undefined && admission === undefined ? null : relayRow(context, view, storage, now, record, admission) ?? null;
  const refused = (code: string, error?: unknown): RelayCommandDecision => ({ kind: "RETURN", result: relayRefused(command, relay, code, error) });
  if (view.policy?.operatorSessionId === null || view.policy === null) return refused("RELAY_OPERATOR_SIGNER_REQUIRED");
  if (view.policy.operatorSessionId !== command.operatorSession) return refused("RELAY_SIGNER");
  if (record?.dispatchEvidence === true || admission?.dispatchEvidence === true) return refused("DISPATCH_STARTED");
  if (record === undefined) return refused("RELAY_UNKNOWN_INTENT");
  if (record.status === "EXPIRED" || record.status === "CANCELLED") return refused("RELAY_CLOSED");
  if (record.storageRecovered) return refused("STORAGE_RECOVERED");
  if (record.storageId !== context.binding.id) return refused("RELAY_STORAGE_MISMATCH");
  try { relayFolderCurrent(context, view.storage); relayRequestPresent(context, command.operationId, record.termsCommitment); }
  catch (error) { return refused(codeOf(error) ?? "STORAGE_UNAVAILABLE", error); }
  let selector: RecordReadSelector;
  try {
    check(context.readRecord !== undefined, "STORAGE_UNAVAILABLE");
    const retained = context.readRecord(command.operationId).read();
    if (retained.state.request !== "CURRENT" || retained.facts.declaration?.data.termsCommitment !== record.termsCommitment)
      return refused("RELAY_STORAGE_MISMATCH");
    if (retained.state.attemptPresent) return refused("DISPATCH_STARTED");
    selector = retained.selector;
  } catch (error) { return refused("STORAGE_UNAVAILABLE", error); }
  const state = relayStateRefusal(command, record, now);
  if (state !== undefined) return refused(state);
  if (command.kind === "RESCHEDULED" && command.expiresAt === record.expiresAt)
    return { kind: "RETURN", result: Object.freeze({ status: "UNCHANGED", kind: "RESCHEDULED", operationId: command.operationId,
      commandId: command.commandId, written: false, relay, ...relayCodeMessage("command", "UNCHANGED") }) };
  check(relay !== null, "INVALID_INPUT", "an existing relay chain must have a queue row");
  return { kind: "WRITE", now, view, record, relay, sendTrace: tracePresent(context.storage, command.operationId), selector };
}
function relayRecordedRow(decision: RelayWriteDecision, event: RelayKnownEvent): RelayQueueRow {
  const record = relayApplyRowEffect(decision.record, event.row, { eventId: event.eventId, position: event.position });
  const row = relayQueueRow({ relay: record, policy: decision.view.policy, now: decision.now,
    storageState: decision.relay.storageState, attemptPresent: decision.relay.attemptPresent, sendTrace: decision.sendTrace, liveReason: null, liveReasonAt: null });
  check(row !== undefined, "INVALID_INPUT");
  return row;
}
type RelayOperatorWriteResult = Awaited<ReturnType<RelayOperator["record"]>>;
type RelayOperatorReceipt = RelayOperatorWriteResult["receipt"];
function relayReceiptEvent(receipt: RelayOperatorReceipt): RelayKnownEvent {
  return { eventId: receipt.row.eventId, position: receipt.position, row: receipt.row };
}
function relayRecordedReceipt(command: RelayCommand, decision: RelayWriteDecision, receipt: RelayOperatorReceipt, progress: RelayCommandProgress): RelayQueueRow {
  const event = relayReceiptEvent(receipt);
  check(relaySameCommand(command, event), "INVALID_HISTORY", "the writer returned another command's receipt");
  progress.known = { eventId: event.eventId, relay: decision.relay };
  const relay = relayQueueRow({ relay: receipt.relay, policy: receipt.view.policy, now: decision.now,
    storageState: decision.relay.storageState, attemptPresent: decision.relay.attemptPresent, sendTrace: decision.sendTrace, liveReason: null, liveReasonAt: null });
  check(relay !== undefined, "INVALID_HISTORY");
  progress.known = { eventId: event.eventId, relay };
  return relay;
}
function relaySuccessfulWrite(context: RelayContext, command: RelayCommand, decision: RelayWriteDecision,
  written: RelayOperatorWriteResult, progress: RelayCommandProgress): RelayCommandResult {
  const event = relayReceiptEvent(written.receipt);
  check(relaySameCommand(command, event), "INVALID_HISTORY", "the writer returned another command's receipt");
  if (written.alreadyRecorded === true) {
    // No new append took place. The receipt carries the actual current snapshot, including intervening decisions.
    progress.attempted = false;
    const relay = relayRecordedReceipt(command, decision, written.receipt, progress);
    return relayAlreadyRecorded(command, event, written.receipt.relay, relay);
  }
  const relay = relayRecordedReceipt(command, decision, written.receipt, progress);
  return Object.freeze({ status: "RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
    eventId: event.eventId, written: true, relay });
}
function relayUnconfirmed(command: RelayCommand, relay: RelayQueueRow | null): RelayCommandResult {
  return Object.freeze({ status: "WRITE_UNCONFIRMED", operationId: command.operationId, commandId: command.commandId,
    eventId: relayCommandRowId(command.operationId, command.commandId), written: "UNKNOWN", relay, ...relayCodeMessage("command", "WRITE_UNCONFIRMED") });
}
async function executeRelayOperatorCommand(context: RelayContext, command: RelayCommand, handle: RelayOperator, progress: RelayCommandProgress): Promise<RelayCommandResult> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const decision = relayOperatorDecision(context, command, handle);
    if (decision.kind === "RETURN") return decision.result;
    const common = { intentId: command.operationId, commandId: command.commandId, reason: command.reason };
    const input: Parameters<RelayOperator["record"]>[0] = command.kind === "RESCHEDULED"
      ? { ...common, kind: command.kind, expiresAt: command.expiresAt } : { ...common, kind: command.kind };
    progress.attempted = true; progress.relay = decision.relay;
    let written: RelayOperatorWriteResult;
    try { written = await handle.record(input, decision.selector); }
    catch (error) {
      const classified = classifyRelayWrite(error);
      if (classified.kind === "MOVED") {
        progress.attempted = false;
        if (attempt === 2) return relayRefused(command, decision.relay, "RELAY_STATE_CHANGED");
        continue;
      }
      if (classified.kind === "REFUSED") {
        progress.attempted = false;
        const refused = relayRefused(command, decision.relay, classified.code);
        return classified.code === "RUNTIME_NOT_CURRENT" ? Object.freeze({ ...refused, nextStep: OPERATOR_SESSION_ENDED }) : refused;
      }
      if (classified.kind === "COMMITTED") {
        // Only the producer's authentic receipt is used; arbitrary detail objects cannot supply a row.
        const receipt = relayCommittedReceiptOf(error);
        if (receipt === undefined) return relayUnconfirmed(command, decision.relay);
        const relay = relayRecordedReceipt(command, decision, receipt, progress);
        return Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
          eventId: receipt.row.eventId, finding: classified.finding, written: true, relay, ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
      }
      // UNKNOWN always looks for this command's own derived ID, never for a convenient row or a peer's candidate.
      let reread: RelayLogData;
      try { reread = handle.view({ eventIds: [progress.eventId], now: decision.now }); }
      catch { return relayUnconfirmed(command, decision.relay); }
      const event = reread.events.find((candidate) => candidate.eventId === progress.eventId);
      if (event === undefined || event.position === null) return relayUnconfirmed(command, decision.relay);
      if (!relaySameCommand(command, event)) {
        progress.attempted = false;
        return relayRefused(command, decision.relay, "RELAY_COMMAND_ID_REUSED");
      }
      progress.known = { eventId: event.eventId, relay: decision.relay };
      const relay = relayRecordedRow(decision, event);
      progress.known = { eventId: event.eventId, relay };
      // R4-N1: this establishes the logical command after our attempt, without attributing the physical append.
      return Object.freeze({ status: "RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
        eventId: event.eventId, written: true, relay });
    }
    return relaySuccessfulWrite(context, command, decision, written, progress);
  }
  return relayRefused(command, progress.relay, "RELAY_STATE_CHANGED");
}

async function runRelayOperatorCommand(command: RelayCommand): Promise<RelayCommandResult> {
  let handle: RelayOperator | undefined;
  let records: RetainedRequestReader | undefined;
  let result = relayRefused(command, null, "OPERATION_UNAVAILABLE");
  const progress: RelayCommandProgress = { attempted: false, relay: null, eventId: relayCommandRowId(command.operationId, command.commandId) };
  try {
    const baseContext = relayContext(command.configFile);
    let context = baseContext;
    const storageId = context.binding.id;
    check(relayContentHash(storageId), "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.GENERATION_UNRECORDED);
    const historyId = context.config.historyId;
    check(historyId === undefined || relayContentHash(historyId), "HISTORY_IDENTITY_MISMATCH");
    const signer = await relayOperatorSigner(context, command);
    try {
      handle = await openRelayOperator({ historyFile: context.historyFile, domain: context.config.domain, owner: context.config.owner,
        controller: context.config.controller, session: command.operatorSession, ...signer, now: command.clock, storageBinding: { slot: context.binding.slot, id: storageId },
        ...(historyId === undefined ? {} : { historyId }) },
      { dispatchNotStarted: (intentId: string, facts: RelayHostFacts) => {
        check(records !== undefined, "STORAGE_UNAVAILABLE");
        return relayHostCheck({ ...context, records }, intentId, facts);
      } });
    } catch (error) {
      if (codeOf(error) === "RUNTIME_NOT_CURRENT" || codeOf(error) === "KEY_MISMATCH") throw error;
      throw new RelayHistoryFailure(error);
    }
    // Lazily own this reader only after command-id classification. Missing storage may affect repeat display, not erase
    // an authenticated ALREADY_RECORDED answer. Once created, the operation's discovery budget survives all retries.
    let recordOperation: ReturnType<typeof beginRecordReadOperation> | undefined;
    context = Object.freeze({ ...baseContext, readRecord: (operationId: string) => {
      check(operationId === command.operationId, "STORAGE_UNAVAILABLE");
      if (recordOperation === undefined) {
        const first = handle!.recordReadFacts({ operationId, packedItem: null });
        records = openRetainedRequestReader({ ...baseContext, historyId: first.historyId });
        recordOperation = beginRecordReadOperation(records, operationId, selector => handle!.recordReadFacts(selector));
      }
      return recordOperation;
    } });
    result = await executeRelayOperatorCommand(context, command, handle, progress);
  } catch (error) {
    if (progress.known !== undefined) result = Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
      eventId: progress.known.eventId, written: true, relay: progress.known.relay, finding: codeOf(error) ?? "OPERATION_UNAVAILABLE", ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
    else if (progress.attempted) result = Object.freeze({ status: "WRITE_UNCONFIRMED", operationId: command.operationId, commandId: command.commandId,
      eventId: progress.eventId, written: "UNKNOWN", relay: progress.relay, ...relayCodeMessage("command", "WRITE_UNCONFIRMED") });
    else result = error instanceof RelayHistoryFailure ? relayHalted(error.failure) : relayRefused(command, null, codeOf(error) ?? "OPERATION_UNAVAILABLE", error);
  } finally {
    if (handle !== undefined) try { await handle.close(); }
    catch (error) {
      const finding = codeOf(error) ?? "READ_UNAVAILABLE";
      if (result.status === "RECORDED" || result.status === "COMMITTED_WITH_FINDING") {
        result = Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
          eventId: result.eventId, written: true, relay: result.relay, finding, ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
      } else result = Object.freeze({ ...result, closeFinding: finding });
    } finally { records?.close(); }
  }
  return result;
}
export const relayCancel = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("CANCELLED", input));
export const relayHold = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("HELD", input));
export const relayRelease = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("RELEASED", input));
export const relayReschedule = (input: RelayOperatorInput & Readonly<{ expiresAt: number }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("RESCHEDULED", input));
