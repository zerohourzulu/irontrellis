/** Relay host binding: side files only; signed state and every write remain owned by Core. */
import { readdirSync } from "node:fs";
import type { ContentHash, ExecutionDispatchContext } from "@ramex-labs/irontrellis";
import { classifyRelayWrite, relayAnchoredProposal, relayCallDecision, relayCodeMessage,
  type SharedCore, type SharedOperationFacts, type RelayLogQuery } from "@ramex-labs/irontrellis/adapter";
import { GatewayError, check, codeOf, data, exact, type HashAlgorithm } from "./data.ts";
import { checkStorageGeneration, type StorageBinding } from "./storage-generation.ts";
import { h2Await } from "./h2-trace.ts";
import { operatorLine } from "./operator-output.ts";
import { observeRelayHost } from "./history-read-observation.ts";
import type { RecordReadFacts, RecordReadSelector, RelayHostFacts } from "@ramex-labs/irontrellis/adapter";
import type { RecordReadOperation, RetainedRequestReader } from "./retained-request.ts";
import type { GatewayCodeArg } from "./gateway-codes.ts";
export type { RelayHostFacts } from "@ramex-labs/irontrellis/adapter";

export type RelayOptions = Readonly<{ expiresAfterMs?: number }>;
export type RelayHost = Readonly<{ historyFile: string; storage: string; binding: StorageBinding; algorithm: HashAlgorithm;
  records?: RetainedRequestReader;
  /** Unlocked preparatory capability only. The locked predicate never invokes this function. */
  readRecord?: (operationId: string) => RecordReadOperation;
}>;
export type RelayLiveReason = Readonly<{ liveReason: string | null; liveReasonAt: number | null }>;

/** Bounded display state only. Neither queue decisions nor writes consult these values. */
export function relayLiveReasons(now: () => number) {
  const entries = new Map<string, Readonly<{ liveReason: string; liveReasonAt: number }>>();
  return Object.freeze({
    remember(intentId: string, reason: string) {
      const liveReason = reason.slice(0, 200);
      if (entries.get(intentId)?.liveReason === liveReason) return;
      const liveReasonAt = now(); check(Number.isSafeInteger(liveReasonAt) && liveReasonAt >= 0, "CLOCK_INVALID");
      entries.delete(intentId);
      if (entries.size >= 4096) {
        const oldest = entries.keys().next().value;
        if (oldest !== undefined) entries.delete(oldest);
      }
      entries.set(intentId, Object.freeze({ liveReason, liveReasonAt }));
      operatorLine(`irontrellis-mcp: relay ${intentId}: ${liveReason}\n`);
    },
    forget(intentId: string) { entries.delete(intentId); },
    read(intentId: string): RelayLiveReason { return entries.get(intentId) ?? Object.freeze({ liveReason: null, liveReasonAt: null }); },
  });
}

export function captureRelayOptions(input: RelayOptions | undefined): Readonly<{ expiresAfterMs: number }> | undefined {
  if (input === undefined) return undefined;
  const option = exact(data(input), [], ["expiresAfterMs"]), expiresAfterMs = option.expiresAfterMs ?? 86_400_000;
  check(typeof expiresAfterMs === "number" && Number.isSafeInteger(expiresAfterMs) && expiresAfterMs >= 1000 && expiresAfterMs <= 2_592_000_000,
    "INVALID_INPUT", 'field "relay.expiresAfterMs" must be an integer between 1000 and 2592000000');
  return Object.freeze({ expiresAfterMs });
}

/** The only legacy-name literals: inspect names, never read or remove their contents. */
const LEGACY_NAMES = [/\.relay-journal\.jsonl$/, /\.relay-prepared[^/]*\.json$/, /\.relay-expected\.json$/];
export function refuseLegacyRelayFiles(storage: string): void {
  const names = readdirSync(storage).filter(name => LEGACY_NAMES.some(pattern => pattern.test(name))).sort();
  check(names.length === 0, "RELAY_LEGACY_RECORDS", `Move the unsupported relay-format files out of the storage folder: ${names.join(", ")}`);
}

/** This helper never reads history. Core supplies its current, frozen side of the comparison. */
export function relayDispatchNotStarted(host: RelayHost, intentId: string, facts: RelayHostFacts): boolean {
  return observeRelayHost("relayDispatchNotStarted", intentId, host.historyFile, () => {
    check(host.records !== undefined, "STORAGE_UNAVAILABLE");
    const read = host.records.readRelayCurrent(intentId, facts);
    check(read.request === "CURRENT", "STORAGE_UNAVAILABLE");
    return !read.attemptPresent;
  });
}

/** Missing/wrong retained terms mean OTHER; an existing unreadable file remains UNVERIFIED. */
export function retainedRelayRequest(host: RelayHost, intentId: string, termsCommitment: ContentHash | null): "CURRENT" | "OTHER" | "UNVERIFIED" {
  if (termsCommitment === null) return "OTHER";
  try {
    check(host.readRecord !== undefined, "STORAGE_UNAVAILABLE");
    const read = host.readRecord(intentId).read();
    return read.facts.declaration?.data.termsCommitment === termsCommitment ? read.state.request : "OTHER";
  } catch { return "UNVERIFIED"; }
}

const requestUnavailable = (error: unknown): boolean =>
  !["ENOENT", "ADMISSION_MISMATCH"].includes(codeOf(error) ?? "");

/** The V1 folder check is synchronous and must run immediately after the pure confirm. */
export function confirmRelayFolder(host: RelayHost, intentId: string, facts: SharedOperationFacts | RecordReadFacts): void {
  try {
    check(host.records !== undefined, "STORAGE_UNAVAILABLE");
    const selector: RecordReadSelector = { operationId: intentId, packedItem: facts.packedItemFacts?.request ?? null };
    check(host.records.readCurrent(selector, facts).request === "CURRENT", "ADMISSION_MISMATCH");
  } catch (error) {
    throw new GatewayError(requestUnavailable(error) ? "STORAGE_UNAVAILABLE" : "RELAY_STORAGE_MISMATCH");
  }
}

export type RelayStepWriter = Readonly<{
  recordRelayIntent(input: Readonly<{ intentId: string; target: string; expiresAt: number }>): Promise<Readonly<{ eventId: string }>>;
  recordRelayResult(input: Readonly<{ intentId: string; reportDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }> }>): Promise<Readonly<{ eventId: string }>>;
  recordRelayExpired(input: Readonly<{ intentId: string }>, selector?: RecordReadSelector): Promise<Readonly<{ eventId: string }>>;
}>;
export type RelayStop = Readonly<{ reason: string; relayWrite?: Readonly<{
  kind: "INTENT" | "ANCHORED" | "EXPIRED"; written: true | "UNKNOWN"; eventId: string | null; finding?: string;
}> }>;
export function checkRelayOpening(core: SharedCore, connectorSession: string, storage: string): void {
  const requireRelay: (ok: unknown, code: GatewayCodeArg) => asserts ok = (ok, code) => {
    const text = relayCodeMessage("write", code);
    check(ok, code, `${text.message} ${text.nextStep}`);
  };
  let version = false;
  core.withCurrentVersionGate(current => { version = current; });
  requireRelay(version, "RELAY_VERSION_REQUIRED");
  // INIT's signed-data observation is only a startup compatibility check.
  // It cannot authorize a write and does not enumerate any relay chains.
  const read = core.facts().initialRelay;
  requireRelay(read.policy !== null, "RELAY_POLICY_REQUIRED");
  requireRelay(read.policy.connectorSessionId === connectorSession, "RELAY_SIGNER");
  refuseLegacyRelayFiles(storage);
}
type WriteChoice = Readonly<{ kind: "WRITE"; work: () => Promise<Readonly<{ eventId: string }>> }> |
  Readonly<{ kind: "DONE" }> | Readonly<{ kind: "EXPIRE" }> | Readonly<{ kind: "REFUSED"; code: string }>;
type WriteOutcome = Exclude<WriteChoice, Readonly<{ kind: "WRITE"; work: unknown }>> |
  Readonly<{ kind: "COMMITTED"; eventId: string; finding: string }> | Readonly<{ kind: "UNKNOWN"; eventId: string | null }>;

/** Each required step is awaited. The Core drain alone cannot turn a failed host step into a refusal. */
export function createRelayBinding(input: Readonly<{
  core: SharedCore; host: RelayHost; connectorSession: string; expiresAfterMs: number;
  target: string; now: () => number; anchorPositions: () => readonly number[];
}>) {
  const { core, host, now } = input, live = relayLiveReasons(now);
  let cursor: Exclude<RelayLogQuery["overdueAfter"], undefined> = null;
  checkRelayOpening(core, input.connectorSession, host.storage);
  const queued = core.recording().connector;
  check(queued !== undefined, "RELAY_WRITER_REQUIRED");
  const facts = (intentId: string): SharedOperationFacts => core.operationFacts(intentId, input.anchorPositions());
  const contextOf = (context: ExecutionDispatchContext) => ({ admissionEventId: context.admissionEventId, storageId: host.binding.id, now: now() });
  const runWrite = async (name: string, choose: () => WriteChoice, existingChain?: () => boolean): Promise<WriteOutcome> => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const selected = choose();
      if (selected.kind !== "WRITE") return selected;
      try { await h2Await(name, selected.work); return { kind: "DONE" }; }
      catch (error) {
        const outcome = classifyRelayWrite(error);
        if (outcome.kind === "MOVED") continue;
        // E-09: registration's internal collision is never a caller answer.
        // An empty reread restarts R1 within this same three-attempt budget.
        if (outcome.kind === "REFUSED" && outcome.code === "RELAY_CHAIN_EXISTS" && existingChain !== undefined) {
          if (existingChain()) return { kind: "DONE" };
          continue;
        }
        if (outcome.kind === "UNKNOWN") {
          if (outcome.eventId !== null) {
            try {
              const read = core.inspectRelayLog({ now: now(), eventIds: [outcome.eventId] });
              if (read.events.some(event => event.eventId === outcome.eventId && event.position !== null)) return { kind: "DONE" };
            } catch { /* An unavailable reread cannot establish the row's absence or presence. */ }
          }
          return outcome;
        }
        return outcome;
      }
    }
    return { kind: "REFUSED", code: "RELAY_STATE_CHANGED" };
  };
  const stop = (kind: "INTENT" | "ANCHORED" | "EXPIRED", result: WriteOutcome): RelayStop | undefined => {
    if (result.kind === "DONE" || result.kind === "EXPIRE") return undefined;
    if (result.kind === "REFUSED") return { reason: result.code };
    return result.kind === "COMMITTED" ? { reason: "COMMITTED_WITH_FINDING", relayWrite: { kind, written: true, eventId: result.eventId, finding: result.finding } }
      : { reason: "WRITE_UNCONFIRMED", relayWrite: { kind, written: "UNKNOWN", eventId: result.eventId } };
  };
  const readOperation = (intentId: string): RecordReadOperation => {
    check(host.readRecord !== undefined, "STORAGE_UNAVAILABLE"); return host.readRecord(intentId);
  };
  const expire = (writer: Pick<RelayStepWriter, "recordRelayExpired">, intentId: string, operation = readOperation(intentId)) =>
    runWrite("gateway/relay-await-002", () => {
      const read = core.inspectRelayLog({ now: now(), intents: [intentId] }), record = read.relays.find(item => item.intentId === intentId);
      if (record === undefined || record.status !== "PENDING" || record.expiresAt > now()) return { kind: "DONE" };
      const retained = operation.read();
      if (retained.state.request !== "CURRENT" || retained.facts.declaration?.data.termsCommitment !== record.termsCommitment)
        return { kind: "REFUSED", code: "RELAY_STORAGE_MISMATCH" };
      if (retained.state.attemptPresent) return { kind: "REFUSED", code: "DISPATCH_STARTED" };
      return { kind: "WRITE", work: () => writer.recordRelayExpired({ intentId }, retained.selector) };
    });
  const sweep = async (writer: Pick<RelayStepWriter, "recordRelayExpired">, maxWrites: number, maxLooked: number, ownIntent?: string, ownOperation?: RecordReadOperation): Promise<RelayStop | undefined> => {
    // Validate before constructing any overdue list. The startup observation
    // may be stale: this bounded current QUERY is only a negative preflight,
    // and the unchanged per-page/write checks below remain authoritative.
    // Only its configured-storage data is used; this selector starts no operation.
    const preflight = core.operationFacts(ownIntent ?? "gateway:relay-sweep-preflight");
    if (preflight.storageGeneration === undefined) return undefined;
    try { checkStorageGeneration(host.historyFile, host.storage, host.binding, preflight.storageGeneration); }
    catch (error) { if (codeOf(error) !== "STORAGE_UNAVAILABLE") throw error; return undefined; }
    let written = 0, looked = 0;
    while (written < maxWrites && looked < maxLooked) {
      const read = core.inspectRelayLog({ now: now(), overdueAfter: cursor });
      if (read.storage === null) return undefined;
      try { checkStorageGeneration(host.historyFile, host.storage, host.binding, read.storage); }
      catch { return undefined; }
      if (read.overdue.length === 0) { cursor = null; return undefined; }
      for (const record of read.overdue) {
        if (written >= maxWrites || looked >= maxLooked) return undefined;
        cursor = { expiresAt: record.expiresAt, position: record.intentPosition }; looked++;
        let operation: RecordReadOperation;
        try {
          operation = record.intentId === ownIntent && ownOperation !== undefined ? ownOperation : readOperation(record.intentId);
          const retained = operation.read();
          if (retained.state.request !== "CURRENT" || retained.facts.declaration?.data.termsCommitment !== record.termsCommitment || retained.state.attemptPresent) continue;
        } catch { return undefined; }
        written++;
        const result = await expire(writer, record.intentId, operation), refusal = stop("EXPIRED", result);
        if (refusal !== undefined) {
          if (ownIntent === record.intentId && !(result.kind === "REFUSED" && ["RELAY_CLOSED", "RELAY_NOT_PENDING"].includes(result.code))) return refusal;
          if (result.kind === "COMMITTED" || result.kind === "UNKNOWN") operatorLine(`irontrellis-mcp: relay ${record.intentId}: ${refusal.reason}\n`);
        }
      }
      if (read.overdueNext === null) { cursor = null; return undefined; }
    }
    return undefined;
  };
  const decide = async (context: ExecutionDispatchContext, writer: RelayStepWriter, operation: RecordReadOperation): Promise<RelayStop | undefined> => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const decision = relayCallDecision(facts(context.intentId), contextOf(context));
      if (decision.kind === "STOP") {
        if (["RELAY_CANCELLED", "ANCHOR_EXPIRED", "STORAGE_RECOVERED"].includes(decision.code)) live.forget(context.intentId);
        return { reason: decision.code };
      }
      if (decision.kind !== "EXPIRE") return undefined;
      const outcome = await expire(writer, context.intentId, operation);
      if (outcome.kind === "REFUSED" && ["RELAY_CLOSED", "RELAY_NOT_PENDING"].includes(outcome.code)) continue;
      const refusal = stop("EXPIRED", outcome);
      if (refusal !== undefined) return refusal;
      // A successful expiry changes the next decision to a closed state. A peer may have anchored instead.
    }
    return { reason: "RELAY_STATE_CHANGED" };
  };
  return Object.freeze({
    live,
    async openSweep() { await sweep(queued, 64, 1024); },
    async begin(context: ExecutionDispatchContext, writer: RelayStepWriter, assertCurrent: () => void, operation = readOperation(context.intentId)): Promise<RelayStop | undefined> {
      const swept = await sweep(writer, 8, 64, context.intentId, operation); if (swept !== undefined) return swept;
      const registered = await runWrite("gateway/relay-await-001", () => {
        assertCurrent(); const current = facts(context.intentId);
        if (current.admission?.admissionEventId !== context.admissionEventId) return { kind: "REFUSED", code: "ANCHORED_ADMISSION_MISSING" };
        if (current.relay !== undefined) return { kind: "DONE" };
        const expiresAt = now() + input.expiresAfterMs; check(Number.isSafeInteger(expiresAt), "CLOCK_INVALID");
        return { kind: "WRITE", work: () => writer.recordRelayIntent({ intentId: context.intentId, target: input.target, expiresAt }) };
      }, () => facts(context.intentId).relay !== undefined);
      const refusal = stop("INTENT", registered); if (refusal !== undefined) return refusal;
      return decide(context, writer, operation);
    },
    async afterWait(context: ExecutionDispatchContext, writer: RelayStepWriter, report: Readonly<{ target: string; reportDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }> }> | undefined, assertCurrent: () => void, operation = readOperation(context.intentId)): Promise<RelayStop | undefined> {
      if (report === undefined) return (await decide(context, writer, operation)) ?? { reason: "DELAYED" };
      const anchored = await runWrite("gateway/relay-await-003", () => {
        assertCurrent(); const proposal = relayAnchoredProposal(facts(context.intentId), contextOf(context), report);
        if (proposal.kind === "WRITE") return { kind: "WRITE", work: () => writer.recordRelayResult(proposal.input) };
        if (proposal.kind === "STOP") return { kind: "REFUSED", code: proposal.code };
        if (proposal.kind === "EXPIRE") return { kind: "EXPIRE" };
        return { kind: "DONE" };
      });
      if (anchored.kind === "EXPIRE") return decide(context, writer, operation);
      // A peer may close or anchor the chain after proposal selection but
      // before the writer reads it. Report the current durable decision.
      if (anchored.kind === "REFUSED" && ["RELAY_CLOSED", "RELAY_NOT_PENDING"].includes(anchored.code))
        return decide(context, writer, operation);
      return stop("ANCHORED", anchored);
    },
    describe(reason: string, maybeSent = false) { return relayCodeMessage("call", reason, maybeSent); },
  });
}
export type RelayBinding = ReturnType<typeof createRelayBinding>;
