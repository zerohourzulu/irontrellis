/** One Gateway-owned LIVE/PACKED retained-request reader. No Core entry or history reads. */
import type { ContentHash, ReplayState } from "@ramex-labs/irontrellis";
import type { PackedItemRequest, RecordReadFacts, RecordReadSelector, RelayHostFacts, SharedOperationFacts } from "@ramex-labs/irontrellis/adapter";
import { GatewayError, captureData, check, codeOf, exact, privateDirectory, same, type HashAlgorithm } from "./data.ts";
import { readDispatchRequest } from "./dispatch-files.ts";
import { openRecordLookup, type RecordLookup } from "./record-lookup.ts";
import { checkStorageGeneration, requireStorageGeneration, type StorageBinding } from "./storage-generation.ts";
import { RequestMismatch, factsView, stateView, type HistoryView } from "./verify-family.ts";

type SuppliedFacts = SharedOperationFacts | RecordReadFacts;
export type RetainedRequestState = Readonly<{ request: "CURRENT"; attemptPresent: boolean; source: "LIVE" | "PACKED" }> |
  Readonly<{ request: "OTHER"; attemptPresent: null; source: "LIVE" }>;
export type RetainedRequestReader = ReturnType<typeof openRetainedRequestReader>;
export type RecordReadOperation = ReturnType<typeof beginRecordReadOperation>;
export function recordReadBudget() {
  let used = false;
  return Object.freeze({ use(): void { check(!used, "STORAGE_UNAVAILABLE"); used = true; } });
}
export type RecordReadBudget = ReturnType<typeof recordReadBudget>;
type Options = Readonly<{
  historyFile: string; historyId: ContentHash; storage: string;
  binding: StorageBinding; algorithm: HashAlgorithm;
}>;
const storageFailure = (error: unknown): GatewayError =>
  error instanceof GatewayError && error.code === "STORAGE_UNAVAILABLE" ? error : new GatewayError("STORAGE_UNAVAILABLE");

/** The selector is a trusted adapter input, never a field selection or a caller-provided authority. */
function selectorData(input: RecordReadSelector): RecordReadSelector {
  const value = exact(captureData(input, 4096, 128, 8), ["operationId", "packedItem"]);
  check(typeof value.operationId === "string", "STORAGE_UNAVAILABLE");
  if (value.packedItem !== null) {
    const item = exact(value.packedItem, ["finalPosition"], ["permit"]);
    check(Number.isSafeInteger(item.finalPosition) && (item.finalPosition as number) >= 0, "STORAGE_UNAVAILABLE");
    if (item.permit !== undefined) {
      const permit = exact(item.permit, ["approvedPosition", "generationId"]);
      check(Number.isSafeInteger(permit.approvedPosition) && (permit.approvedPosition as number) >= 0 &&
        typeof permit.generationId === "string" && /^0x[0-9a-f]{64}$/.test(permit.generationId), "STORAGE_UNAVAILABLE");
    }
  }
  return value as RecordReadSelector;
}

/**
 * An unlocked enclosing operation owns this budget across movement and witness retries. Construct it once, outside
 * those loops. This is the only helper here allowed to call an explicitly supplied facts-acquisition function;
 * readCurrent/readRelayCurrent never call it or retain it.
 */
export function beginRecordReadOperation(reader: RetainedRequestReader, operationId: string,
  acquire: (selector: RecordReadSelector) => SuppliedFacts, budget = recordReadBudget()) {
  let selector = selectorData({ operationId, packedItem: null }), reading = false;
  const discover = (next: RecordReadSelector): void => {
    if (same(next, selector)) return;
    budget.use();
    selector = next;
  };
  return Object.freeze({
    read(): Readonly<{ selector: RecordReadSelector; facts: SuppliedFacts; state: RetainedRequestState }> {
      check(!reading, "STORAGE_UNAVAILABLE"); reading = true;
      try {
        let facts = acquire(selector);
        const prepared = reader.prepare(operationId, facts);
        if (!same(prepared, selector)) { discover(prepared); facts = acquire(selector); }
        try { return Object.freeze({ selector, facts, state: reader.readCurrent(selector, facts) }); }
        catch (error) {
          // A newly packed tuple can be discovered only outside lock. Damage, a foreign item, N7 or ordinary I/O failure
          // cannot be turned into a generic retry: the observed tuple must actually have changed.
          const next = reader.prepare(operationId, facts);
          if (same(next, selector)) throw error;
          discover(next);
          facts = acquire(selector);
          return Object.freeze({ selector, facts, state: reader.readCurrent(selector, facts) });
        }
      } finally { reading = false; }
    },
  });
}

/**
 * The only listing allowance comes from the supplied current facts. In particular there is no freshAllowance, state,
 * Core/query or witness callback. N7 remains state-poor and fail-closed, including when the registry already holds an item.
 */
export function openRetainedRequestReader(input: Options) {
  const storage = privateDirectory(input.storage), binding = Object.freeze({ ...input.binding });
  let admissions = 0, released = false, reading = false;
  const records = openRecordLookup({ storage, historyId: input.historyId, slot: binding.slot, lease: false,
    allowance: () => admissions });
  const withFacts = <T>(operationId: string, supplied: SuppliedFacts, work: (facts: SuppliedFacts) => T): T => {
    check(!released && !reading, "STORAGE_UNAVAILABLE");
    // This bound is the existing general-facts bound. Actual locked Relay envelopes have their separate, smaller bound.
    const facts = captureData(supplied, 1_048_576, 65_536, 24) as SuppliedFacts;
    check(facts.intentId === operationId && facts.historyId === input.historyId, "STORAGE_UNAVAILABLE");
    check(facts.storageGeneration !== undefined && facts.storageGeneration.historyId === facts.historyId &&
      Number.isSafeInteger(facts.storageAdmissions) && facts.storageAdmissions! >= 0, "STORAGE_UNAVAILABLE");
    checkStorageGeneration(input.historyFile, storage, binding, facts.storageGeneration);
    admissions = facts.storageAdmissions!;
    reading = true;
    try { return work(facts); }
    finally { reading = false; }
  };
  const reader = {
    /** Discovery only. A caller may acquire current facts for this tuple outside lock; this does not authorize a write. */
    prepare(operationId: string, suppliedInitialFacts: SuppliedFacts): RecordReadSelector {
      return withFacts(operationId, suppliedInitialFacts, () => {
        // The loose attempt is looked at before the bounded namespace listing. Missing loose files never skip packed/.
        records.attemptPresent(operationId);
        const packedItem = records.requestFor(operationId);
        check(packedItem !== undefined || !records.hasEntry(operationId), "STORAGE_UNAVAILABLE");
        return selectorData({ operationId, packedItem: packedItem ?? null });
      });
    },
    /** Synchronous current-state answer: no discovery retry and no callback capable of acquiring Core facts. */
    readCurrent(capturedSelector: RecordReadSelector, suppliedCurrentFacts: SuppliedFacts): RetainedRequestState {
      try {
      const selector = selectorData(capturedSelector);
      return withFacts(selector.operationId, suppliedCurrentFacts, facts => {
        const selected = selector.packedItem ?? undefined;
        // Checks exact request/permit echo even when the loose route would not need a HistoryView.
        const view = factsView(facts, selected, input.algorithm);
        return readRetainedEvidence(records, storage, selector.operationId, input.algorithm, asked => {
          if (!same(asked ?? null, selector.packedItem)) throw new RequestMismatch();
          return view;
        }, selector.packedItem);
      });
      } catch (error) { throw storageFailure(error); }
    },
    /** The actual locked callback route has one whole-envelope guard; aliases are compared structurally after capture. */
    readRelayCurrent(intentId: string, supplied: RelayHostFacts): RetainedRequestState {
      try {
        const envelope = exact(captureData(supplied, 65_536, 4096, 16), ["storage", "termsCommitment", "recordRead"]);
        const recordRead = exact(envelope.recordRead, ["scope", "selector", "operation"]);
        check(recordRead.scope === "LOCKED_RELAY_CURRENT", "STORAGE_UNAVAILABLE");
        const selector = selectorData(recordRead.selector as RecordReadSelector);
        const operation = exact(recordRead.operation, ["intentId", "historyId", "head", "storageGeneration", "storageAdmissions"],
          ["admission", "declaration", "consumption", "lapse", "packedItemFacts"]) as RecordReadFacts;
        check(intentId === selector.operationId && intentId === operation.intentId && operation.historyId === input.historyId,
          "STORAGE_UNAVAILABLE");
        check(same(envelope.storage, operation.storageGeneration), "STORAGE_UNAVAILABLE");
        const terms = operation.declaration?.data.termsCommitment;
        check(same(envelope.termsCommitment, terms ?? null), "STORAGE_UNAVAILABLE");
        check(operation.admission !== undefined && terms !== undefined && !(operation.consumption !== undefined && operation.lapse !== undefined),
          "STORAGE_UNAVAILABLE");
        return reader.readCurrent(selector, operation);
      } catch (error) { throw storageFailure(error); }
    },
    close(): void { if (!released) { released = true; records.release(); } },
  };
  return Object.freeze(reader);
}


/** One storage/family/item classifier for both authenticated fact and completed full-history owners. */
function readRetainedEvidence(records: RecordLookup, storage: string, operationId: string, algorithm: HashAlgorithm,
  query: (request: PackedItemRequest | undefined) => HistoryView, selected: PackedItemRequest | null | undefined): RetainedRequestState {
  const evidence = records.resolve(operationId, query);
        // B3's generic damaged-pack fallback is useful to offline tooling; it cannot establish live dispatch absence.
        check(evidence.findings.length === 0, "STORAGE_UNAVAILABLE");
        if (evidence.kind === "PACKED") {
          check(selected !== null, "STORAGE_UNAVAILABLE");
          return Object.freeze({ request: "CURRENT", attemptPresent: true, source: "PACKED" });
        }
        check(evidence.kind === "LIVE" && (selected === undefined || selected === null), "STORAGE_UNAVAILABLE");
        const terms = query(undefined).termsCommitment(operationId);
        if (terms === undefined) return Object.freeze({ request: "OTHER", attemptPresent: null, source: "LIVE" });
        try { readDispatchRequest(storage, operationId, terms, algorithm); }
        catch (error) {
          if (codeOf(error) === "ENOENT" || codeOf(error) === "ADMISSION_MISMATCH")
            return Object.freeze({ request: "OTHER", attemptPresent: null, source: "LIVE" });
          throw new GatewayError("STORAGE_UNAVAILABLE");
        }
        const stem = operationId.slice(operationId.indexOf(":") + 1);
        const attempt = evidence.family.members.get(`${stem}.attempt.json`);
        check(attempt !== undefined && attempt.status !== "UNREADABLE", "STORAGE_UNAVAILABLE");
        return Object.freeze({ request: "CURRENT", attemptPresent: attempt.status === "PRESENT", source: "LIVE" });
}

/**
 * Metadata/offline owner only. The caller must already have completed normal history validation and retain that owner
 * for this synchronous call. No LOCKED_RELAY_CURRENT facade or Core acquisition function is available on this object.
 */
export function openCompletedHistoryRequestReader(input: Options) {
  const storage = privateDirectory(input.storage), binding = Object.freeze({ ...input.binding });
  let current: ReplayState | undefined, closed = false;
  let namespaceChecked = false, namespaceFailure: GatewayError | undefined;
  const records = openRecordLookup({ storage, historyId: input.historyId, slot: binding.slot, lease: false,
    allowance: () => { check(current !== undefined, "STORAGE_UNAVAILABLE"); return current.intentAdmissions.size; },
    state: () => { check(current !== undefined, "STORAGE_UNAVAILABLE"); return current; } });
  return Object.freeze({
    read(operationId: string, validatedState: ReplayState): Readonly<{ state: RetainedRequestState; termsCommitment: ContentHash | undefined }> {
      check(!closed && current === undefined, "STORAGE_UNAVAILABLE");
      check(validatedState.eventHistoryHashes[0] === input.historyId, "STORAGE_UNAVAILABLE");
      current = validatedState;
      try {
        requireStorageGeneration(input.historyFile, storage, binding, validatedState, input.historyId);
        const view = stateView(validatedState, binding.slot);
        check(view.algorithm === input.algorithm, "STORAGE_UNAVAILABLE");
        // This owner spans one metadata operation. Check even held entries against its current namespace once;
        // retain a refusal so later rows cannot spend another full listing or turn damage into a current answer.
        if (!namespaceChecked) {
          namespaceChecked = true;
          try { records.refresh(); } catch (error) { namespaceFailure = storageFailure(error); }
        }
        if (namespaceFailure !== undefined) throw namespaceFailure;
        return Object.freeze({ state: readRetainedEvidence(records, storage, operationId, input.algorithm, () => view, undefined),
          termsCommitment: view.termsCommitment(operationId) });
      } catch (error) { throw storageFailure(error); }
      finally { current = undefined; }
    },
    close(): void { if (!closed) { closed = true; records.release(); } },
  });
}
