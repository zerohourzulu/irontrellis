/** Common retained-record facts. Acquisition and authority remain with the enclosing Core owner. */
import { types } from "node:util";
import { EngineError } from "./errors.ts";
import { captureData, contentHash, identifier, IronTrellisError, record, requireCondition, time } from "./input.ts";
import { capturePackedItemRequest, packedItemFacts, type PackedItemFacts, type PackedItemRequest } from "./packed-item-facts.ts";
import { storageGenerationView, type StorageGenerationView } from "./state.ts";
import type { ContentHash, HistoryHead, ReplayState, U53 } from "./types.ts";

export type RecordReadSelector = Readonly<{
  operationId: string;
  packedItem: PackedItemRequest | null;
}>;

export type RecordReadFacts = Readonly<{
  intentId: string;
  historyId: ContentHash;
  head: HistoryHead;
  admission?: Readonly<{
    admissionEventId: string;
    admissionEventPosition: U53;
    admissionHead: HistoryHead;
    adapterIdentity: Readonly<{
      idempotencyKey: ContentHash;
      submissionFingerprint: ContentHash;
    }>;
  }>;
  declaration?: Readonly<{
    data: Readonly<{ termsCommitment?: ContentHash }>;
  }>;
  consumption?: Readonly<{
    eventId: string;
    eventPosition: U53;
    acknowledgment: Readonly<{
      result: Readonly<{
        kind: string;
        reportDigest?: Readonly<{ algorithm: string; value: string }>;
      }>;
    }>;
  }>;
  lapse?: Readonly<{ eventId: string; position: U53 }>;
  storageGeneration?: StorageGenerationView;
  storageAdmissions?: U53;
  packedItemFacts?: PackedItemFacts;
}>;

export type RelayRecordReadFacts = Readonly<{
  scope: "LOCKED_RELAY_CURRENT";
  selector: RecordReadSelector;
  operation: RecordReadFacts & Readonly<{
    storageGeneration: StorageGenerationView;
    storageAdmissions: U53;
  }>;
}>;

export type RelayHostFacts = Readonly<{
  storage: StorageGenerationView;
  termsCommitment: ContentHash | null;
  recordRead: RelayRecordReadFacts;
}>;

type Binding = Readonly<{ slot: string; id?: ContentHash | undefined }>;
const ownRecord = <T extends object>(fields: T): Readonly<T> => Object.freeze(Object.assign(Object.create(null) as T, fields));

/** Closed own-data selector, captured before witness/sign/queue work; never a wire input field. */
export function captureRecordReadSelector(input: unknown): RecordReadSelector {
  try {
    const r = record(input, ["operationId", "packedItem"]);
    return ownRecord({ operationId: identifier(r.operationId), packedItem: r.packedItem === null ? null : capturePackedItemRequest(r.packedItem) });
  } catch { throw new IronTrellisError("INVALID_INPUT"); }
}

export function recordReadSelectorFor(operationId: string, supplied?: RecordReadSelector): RecordReadSelector {
  const id = identifier(operationId);
  const selector = supplied === undefined ? ownRecord({ operationId: id, packedItem: null }) : captureRecordReadSelector(supplied);
  requireCondition(selector.operationId === id);
  return selector;
}

/**
 * The shared raw family collector. The broader query factory uses these original records unchanged, including its
 * unknown-operation count-only packed query. Compact extraction below is a separate, strict consumer of the same family.
 * No store acquisition, query, lock or await occurs here.
 */
export function collectRecordReadFamily(state: ReplayState, historyId: ContentHash | undefined, binding: Binding | undefined, intentId: string, packed?: PackedItemRequest) {
  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);
  requireCondition(historyId === undefined || historyId === actualHistoryId);
  return {
    intentId, historyId: actualHistoryId, head: state.head,
    admission: state.intentAdmissions.get(intentId), declaration: state.intentDeclarations.get(intentId),
    consumption: state.intentConsumptions.get(intentId), lapse: state.admissionLapses.get(intentId),
    storageGeneration: binding === undefined ? undefined : storageGenerationView(state, { slot: binding.slot, id: binding.id }),
    storageAdmissions: binding === undefined ? undefined : state.intentAdmissions.size,
    packedItemFacts: binding === undefined || packed === undefined ? undefined : packedItemFacts(state, binding.slot, packed),
  };
}
type Family = ReturnType<typeof collectRecordReadFamily>;

/** Read selected own data only; malformed extraction never becomes an absent optional member. */
function field(value: unknown, key: string): unknown {
  requireCondition(value !== null && typeof value === "object" && !types.isProxy(value) && !Array.isArray(value));
  const proto = Object.getPrototypeOf(value);
  requireCondition(proto === null || proto === Object.prototype);
  const d = Object.getOwnPropertyDescriptor(value, key);
  if (d === undefined) return undefined;
  requireCondition(Object.hasOwn(d, "value") && d.enumerable === true);
  return d.value;
}
function has(value: object, key: string): boolean { return Object.hasOwn(value, key); }
function head(value: unknown): HistoryHead {
  return ownRecord({ hash: contentHash(field(value, "hash")), position: time(field(value, "position")), canonicalTime: time(field(value, "canonicalTime")) });
}

/** One semantic compact mapper; both detached query answers and the final locked host envelope use it. */
function compact(state: ReplayState, family: Family, selector: RecordReadSelector): RecordReadFacts {
  requireCondition(family.intentId === selector.operationId && family.historyId === state.eventHistoryHashes[0]);
  const admission = family.admission === undefined ? undefined : ownRecord({
    admissionEventId: identifier(field(family.admission, "admissionEventId")),
    admissionEventPosition: time(field(family.admission, "admissionEventPosition")),
    admissionHead: head(field(family.admission, "admissionHead")),
    adapterIdentity: ownRecord({
      idempotencyKey: contentHash(field(field(family.admission, "adapterIdentity"), "idempotencyKey")),
      submissionFingerprint: contentHash(field(field(family.admission, "adapterIdentity"), "submissionFingerprint")),
    }),
  });
  if (family.admission !== undefined) requireCondition(field(family.admission, "intentId") === family.intentId);
  let declaration: RecordReadFacts["declaration"];
  if (family.declaration !== undefined) {
    const data = field(family.declaration, "data");
    // Check the record even when termsCommitment is absent, preserving a genuine declaration without an own commitment.
    const commitment = field(data, "termsCommitment");
    declaration = ownRecord({ data: ownRecord(has(data as object, "termsCommitment") ? { termsCommitment: contentHash(commitment) } : {}) });
  }
  requireCondition(family.consumption === undefined || family.lapse === undefined);
  let consumption: RecordReadFacts["consumption"];
  if (family.consumption !== undefined) {
    requireCondition(field(family.consumption, "intentId") === family.intentId);
    const result = field(field(family.consumption, "acknowledgment"), "result"), kind = field(result, "kind");
    requireCondition(typeof kind === "string" && (kind === "SIMULATED_SUBMISSION" || kind === "LOCAL_PACKET_CREATED" ||
      kind === "REMOTE_SERVICE_REPORTED" || kind === "LOCAL_DOCUMENT_RELEASED" || kind === "LOCAL_ENDPOINT_STATE_CHANGED"));
    let reportDigest: Readonly<{ algorithm: string; value: string }> | undefined;
    if (has(result as object, "reportDigest")) {
      const digest = field(result, "reportDigest"), algorithm = field(digest, "algorithm"), value = field(digest, "value");
      requireCondition(typeof algorithm === "string" && typeof value === "string");
      reportDigest = ownRecord({ algorithm, value });
    }
    if (kind === "REMOTE_SERVICE_REPORTED") requireCondition(reportDigest?.algorithm === "sha256" && /^0x[0-9a-f]{64}$/.test(reportDigest.value));
    consumption = ownRecord({ eventId: identifier(field(family.consumption, "eventId")), eventPosition: time(field(family.consumption, "eventPosition")),
      acknowledgment: ownRecord({ result: ownRecord({ kind, ...(reportDigest === undefined ? {} : { reportDigest }) }) }) });
  }
  const lapse = family.lapse === undefined ? undefined : ownRecord({ eventId: identifier(field(family.lapse, "eventId")), position: time(field(family.lapse, "position")) });
  if (selector.packedItem !== null) {
    requireCondition(admission !== undefined && (consumption !== undefined || lapse !== undefined));
    // Project the requested position even when the packed claim is corrupt.
    // The verifier compares that claim with the actual final reference and owns its refusal.
    const echoed = family.packedItemFacts?.request;
    requireCondition(echoed !== undefined && echoed.finalPosition === selector.packedItem.finalPosition);
    requireCondition((echoed.permit === undefined) === (selector.packedItem.permit === undefined));
    if (selector.packedItem.permit !== undefined) {
      const permit = echoed.permit;
      requireCondition(permit !== undefined && permit.approvedPosition === selector.packedItem.permit.approvedPosition && permit.generationId === selector.packedItem.permit.generationId);
    }
  } else requireCondition(family.packedItemFacts === undefined);
  return ownRecord({
    intentId: identifier(family.intentId), historyId: contentHash(family.historyId), head: head(family.head),
    ...(admission === undefined ? {} : { admission }), ...(declaration === undefined ? {} : { declaration }),
    ...(consumption === undefined ? {} : { consumption }), ...(lapse === undefined ? {} : { lapse }),
    ...(family.storageGeneration === undefined ? {} : { storageGeneration: family.storageGeneration, storageAdmissions: time(family.storageAdmissions) }),
    ...(family.packedItemFacts === undefined ? {} : { packedItemFacts: family.packedItemFacts }),
  });
}

/** Pure compact query projection; the owner supplies an already validated state and a captured selector. */
export function projectRecordReadFacts(state: ReplayState, historyId: ContentHash | undefined, binding: Binding | undefined, selector: RecordReadSelector): RecordReadFacts {
  try {
    const family = collectRecordReadFamily(state, historyId, binding, selector.operationId, selector.packedItem ?? undefined);
    return captureData(compact(state, family, selector), 65_536, 4096, 16) as RecordReadFacts;
  } catch (error) {
    // Preserve only the native reader's stable conflict classification; do not expose extraction errors.
    if (typeof error === "object" && error !== null && !types.isProxy(error) && Object.getPrototypeOf(error) === EngineError.prototype) {
      const code = Object.getOwnPropertyDescriptor(error, "code")?.value;
      const detail = Object.getOwnPropertyDescriptor(error, "detail")?.value;
      if (code === "HISTORY_CONFLICT" && typeof detail === "object" && detail !== null && !types.isProxy(detail)
        && Object.getOwnPropertyDescriptor(detail, "reason")?.value === "CHANGED_DURING_RUN") {
        throw new IronTrellisError("HISTORY_CONFLICT", false, "HISTORY_CONFLICT", Object.freeze({ reason: "CHANGED_DURING_RUN" }));
      }
    }
    throw new IronTrellisError("READ_UNAVAILABLE", false, "READ_UNAVAILABLE", Object.freeze({ reason: "FACTS_UNAVAILABLE" }));
  }
}

/** Sole whole-host capture: aliases are copied and charged per occurrence; nothing is captured as a wider full record. */
export function projectRelayHostFacts(state: ReplayState, historyId: ContentHash | undefined, binding: Binding, selector: RecordReadSelector): RelayHostFacts {
  try {
    requireCondition(binding.id !== undefined);
    const family = collectRecordReadFamily(state, historyId, binding, selector.operationId, selector.packedItem ?? undefined);
    const operation = compact(state, family, selector), storage = operation.storageGeneration;
    requireCondition(operation.admission !== undefined && operation.declaration !== undefined);
    requireCondition(storage !== undefined && operation.storageAdmissions !== undefined);
    requireCondition(storage.historyId === operation.historyId && storage.atVersionSet24 && storage.slot === binding.slot);
    requireCondition(storage.record !== null && storage.record.storageId === binding.id && storage.record.slot === binding.slot && storage.slotStorageId === binding.id);
    const complete = { storage, termsCommitment: operation.declaration?.data.termsCommitment ?? null,
      recordRead: { scope: "LOCKED_RELAY_CURRENT" as const, selector,
        operation: { ...operation, storageGeneration: storage, storageAdmissions: operation.storageAdmissions } } };
    return captureData(complete, 65_536, 4096, 16) as RelayHostFacts;
  } catch { throw new IronTrellisError("READ_UNAVAILABLE"); }
}
