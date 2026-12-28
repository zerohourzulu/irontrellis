/** Bounded queue assembly shared by the live Gateway and the metadata-only CLI reader. No signer or history state. */
import { relayCodeMessage, relayQueueRow, type RelayLogData, type RelayLogQuery, type RelayRecord,
  type RelayAdmissionData, type RelayQueueRow } from "@ramex-labs/irontrellis/adapter";
import { captureData, check, codeOf, exact, data } from "./data.ts";
import { checkStorageGeneration, STORAGE_REMEDIES } from "./storage-generation.ts";
import type { RelayHost, RelayLiveReason } from "./outbox-relay.ts";
import { relayHistoryHalt } from "./relay-history-halt.ts";
import { tracePresent } from "./recovery-permit.ts";
import type { RetainedRequestState } from "./retained-request.ts";

export type RelayQueueQuery = Readonly<{ operation?: string; after?: string; recovered?: boolean }>;
export type RelayQueueStorage = Readonly<{ state: "CURRENT" | "UNVERIFIED" | "NONE"; storageId: string | null; code?: string; message?: string; nextStep?: string }>;
export type RelayQueueResult = Readonly<{
  now: number; health: "OK" | "HALTED";
  halt?: Readonly<{ code: string; reason: string; message: string; nextStep: string }>;
  storage: RelayQueueStorage;
  counts: Readonly<{ open: number; overdue: number; unregistered: number | null; storageRecovered: number }>;
  recoveredNote: Readonly<{ message: string; nextStep: string }> | null;
  rows: readonly RelayQueueRow[]; truncated: boolean; next: string | null;
}>;
export type RelayQueueSource = Readonly<{
  read: (query: RelayLogQuery) => RelayLogData;
  now: () => number;
  host?: RelayHost;
  /** Metadata's completed full-history owner; distinct from the live locked-facts facade. */
  observeRecord?: (operationId: string) => Readonly<{ state: RetainedRequestState; termsCommitment: string | undefined }>;
  operations?: readonly string[];
  live?: (intentId: string) => RelayLiveReason;
  /** Whether the process that asks has sent this job's call: it knows that also when every file of the sending is lost. */
  sentHere?: (intentId: string) => boolean;
  forget?: (intentId: string) => void;
}>;

function storageOf(source: RelayQueueSource, read: RelayLogData): RelayQueueStorage {
  if (source.host === undefined) return { state: "NONE", storageId: null };
  const storageId = source.host.binding.id ?? null;
  try {
    check(read.storage !== null, "STORAGE_UNAVAILABLE");
    checkStorageGeneration(source.host.historyFile, source.host.storage, source.host.binding, read.storage);
    return { state: "CURRENT", storageId };
  } catch (error) {
    const reason = error !== null && typeof error === "object" && "reason" in error ? error.reason : undefined;
    const nextStep = typeof reason === "string" && Object.hasOwn(STORAGE_REMEDIES, reason)
      ? Object.entries(STORAGE_REMEDIES).find(([key]) => key === reason)![1] : relayCodeMessage("queue", "STORAGE_UNAVAILABLE").nextStep;
    return { state: "UNVERIFIED", storageId, code: typeof reason === "string" ? reason : "STORAGE_UNAVAILABLE",
      message: relayCodeMessage("queue", "STORAGE_UNAVAILABLE").message, nextStep };
  }
}

function buildRelayQueueInner(source: RelayQueueSource, input: RelayQueueQuery): RelayQueueResult {
  const captured = exact(data(input), [], ["operation", "after", "recovered"]);
  check(captured.operation === undefined || typeof captured.operation === "string" && captured.operation.length > 0 && captured.operation.length <= 128 && !/[\u0000-\u001f\u007f]/u.test(captured.operation), "INVALID_INPUT");
  check(captured.after === undefined || typeof captured.after === "string", "INVALID_INPUT");
  check(captured.recovered === undefined || typeof captured.recovered === "boolean", "INVALID_INPUT");
  const operation = captured.operation, recovered = captured.recovered === true, after = captured.after;
  check(operation === undefined || after === undefined, "INVALID_INPUT");
  const match = after === undefined ? undefined : /^(u|o|r):(0|[1-9][0-9]*)$/.exec(after);
  check(after === undefined || match !== null && match !== undefined, "INVALID_INPUT");
  const group = match?.[1], position = match === undefined || match === null ? 0 : Number(match[2]);
  check(Number.isSafeInteger(position) && position >= 0 && (group === undefined || (recovered ? group === "r" : group === "u" || group === "o")), "INVALID_INPUT");
  const now = source.now(); check(Number.isSafeInteger(now) && now >= 0, "CLOCK_INVALID");
  const first = source.read({ now, ...(operation === undefined ? {} : { intents: [operation] }), list: recovered ? "recovered" : "open", pageSize: 256,
    ...((group === "o" || group === "r") ? { pageAfter: position } : {}) });
  const storage = storageOf(source, first), rows: RelayQueueRow[] = [];
  const observation = (record?: RelayRecord, admission?: RelayAdmissionData) => {
    if (record?.storageRecovered) return { storageState: "RECOVERED" as const, attemptPresent: null };
    if (source.host === undefined) return { storageState: "UNKNOWN" as const, attemptPresent: null };
    if (record !== undefined && record.storageId !== source.host.binding.id) return { storageState: "OTHER" as const, attemptPresent: null };
    if (storage.state !== "CURRENT") return { storageState: "UNVERIFIED" as const, attemptPresent: null };
    const intentId = record?.intentId ?? admission?.intentId;
    check(intentId !== undefined, "INVALID_INPUT");
    try {
      const retained = source.observeRecord?.(intentId) ?? (() => {
        check(source.host!.readRecord !== undefined, "STORAGE_UNAVAILABLE");
        const read = source.host!.readRecord(intentId).read();
        return { state: read.state, termsCommitment: read.facts.declaration?.data.termsCommitment };
      })();
      const terms = record?.termsCommitment ?? admission?.termsCommitment ?? null;
      if (retained.state.request !== "CURRENT" || retained.termsCommitment !== terms)
        return { storageState: "OTHER" as const, attemptPresent: null };
      return { storageState: "CURRENT" as const, attemptPresent: retained.state.attemptPresent,
        sendTrace: source.sentHere?.(intentId) === true || tracePresent(source.host.storage, intentId) };
    } catch { return { storageState: "UNVERIFIED" as const, attemptPresent: null }; }
  };
  const make = (record?: RelayRecord, admission?: RelayAdmissionData): RelayQueueRow | undefined => {
    const intentId = record?.intentId ?? admission?.intentId; check(intentId !== undefined, "INVALID_INPUT");
    const observed = observation(record, admission);
    if (observed.attemptPresent === true || record?.status === "EXPIRED" || record?.status === "CANCELLED" || record?.storageRecovered) source.forget?.(intentId);
    return relayQueueRow({ ...(record === undefined ? {} : { relay: record }), ...(admission === undefined ? {} : { admission }),
      policy: first.policy, now, ...observed, ...source.live?.(intentId) });
  };
  let unregistered: number | null = storage.state === "CURRENT" ? 0 : null, next: string | null = null;
  const operations = source.operations ?? [];
  if (storage.state === "CURRENT") {
    for (let start = 0; start < operations.length; start += 64) {
      const batch = operations.slice(start, start + 64), read = source.read({ now, intents: [...batch], pageSize: 1 });
      for (let offset = 0; offset < batch.length; offset++) {
        const intentId = batch[offset]!;
        if (read.relays.some(record => record.intentId === intentId)) continue;
        const admission = read.admissions.find(item => item.intentId === intentId);
        if (admission === undefined || admission.storageRecovered !== false) continue;
        const row = make(undefined, admission); if (row === undefined) continue;
        unregistered = (unregistered ?? 0) + 1;
        if (operation !== undefined || recovered || group === "o" || group === "u" && start + offset < position) continue;
        if (rows.length < 1024) rows.push(row);
        else if (next === null) next = `u:${start + offset}`;
      }
    }
  }
  if (operation !== undefined) {
    const record = first.relays.find(item => item.intentId === operation), admission = first.admissions.find(item => item.intentId === operation);
    const row = record === undefined && admission === undefined ? undefined : make(record, admission);
    check(row !== undefined, "RELAY_UNKNOWN_INTENT"); rows.push(row);
  } else {
    if (next === null) {
      let page = first, lastPosition = group === "o" || group === "r" ? position : 0;
      for (;;) {
        for (const record of page.page) {
          if (rows.length >= 1024) { next = `${recovered ? "r" : "o"}:${lastPosition}`; break; }
          const row = make(record); if (row !== undefined) rows.push(row);
          lastPosition = record.intentPosition;
        }
        if (next !== null || page.pageNext === null) break;
        if (rows.length >= 1024) { next = `${recovered ? "r" : "o"}:${page.pageNext}`; break; }
        page = source.read({ now, list: recovered ? "recovered" : "open", pageAfter: page.pageNext, pageSize: 256 });
      }
    }
  }
  const result: RelayQueueResult = { now, health: "OK", storage, counts: { open: first.openCount, overdue: first.overdueCount, unregistered, storageRecovered: first.recoveredCount },
    recoveredNote: first.recoveredCount > 0 && !recovered ? relayCodeMessage("queue", "STORAGE_RECOVERED_LISTED") : null,
    rows, truncated: next !== null, next };
  return captureData(result, 8_388_608, 262_144, 24) as RelayQueueResult;
}

/** A failure on any page halts the whole view; earlier partial rows are never returned. */
export function buildRelayQueue(source: RelayQueueSource, input: RelayQueueQuery = {}): RelayQueueResult {
  let failed = false, failure: unknown;
  try {
    return buildRelayQueueInner({ ...source, read(query) {
      try { return source.read(query); } catch (error) { failed = true; failure = error; throw error; }
    } }, input);
  } catch (error) {
    if (!failed) throw error;
    const code = codeOf(failure) ?? "READ_UNAVAILABLE", text = relayHistoryHalt(failure, code);
    const result: RelayQueueResult = { now: source.now(), health: "HALTED", halt: { code, ...text }, storage: { state: "NONE", storageId: null },
      counts: { open: 0, overdue: 0, unregistered: null, storageRecovered: 0 }, recoveredNote: null, rows: [], truncated: false, next: null };
    return captureData(result, 8_388_608, 262_144, 24) as RelayQueueResult;
  }
}
