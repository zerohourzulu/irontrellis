/** Typed checkpoint policy and native snapshot presentation for the retained session owner. */
import { deriveRecord, eventRecord, stateRecordsOf, positionKey, canonicalRecordText, STATE_RECORD_KINDS, type StateRecordKind } from "./state-records.ts";
import { wireAmounts } from "./canonical.ts";
import { eventHash } from "./hash.ts";
import { EngineError } from "./errors.ts";
import type { MutableReplayState } from "./state.ts";
import type { StateRecordEntry } from "./types.ts";

export function checkpointRequiresPromotion(sessionEligible: boolean): boolean { return !sessionEligible; }
export function nativeSnapshotRecords(state: MutableReplayState): Array<Pick<StateRecordEntry, "kind" | "key" | "record">> {
  return stateRecordsOf(state).map(entry => {
    let record: Readonly<Record<string, unknown>> | undefined;
    if (entry.kind === "event") {
      const position = Number(entry.key), event = state.events[position], recordHash = state.eventHistoryHashes[position];
      if (!Number.isSafeInteger(position) || position < 0 || positionKey(position) !== entry.key || event === undefined || recordHash === undefined)
        throw new EngineError("READ_UNAVAILABLE", "native snapshot event is unavailable", { reason: "SNAPSHOT_RECORD_MISMATCH" });
      record = eventRecord(event, position, eventHash(event), recordHash);
    } else {
      if (!(STATE_RECORD_KINDS as readonly string[]).includes(entry.kind)) throw new EngineError("READ_UNAVAILABLE", "native snapshot record kind is unavailable", { reason: "SNAPSHOT_RECORD_MISMATCH" });
      record = deriveRecord(state, entry.kind as StateRecordKind, entry.key);
    }
    if (record !== undefined && entry.kind === "budgetUsage") {
      const usage = record;
      if (Object.keys(usage).length !== 4 || !["budgetId", "periodIndex", "amount", "count"].every(k => Object.hasOwn(usage, k)))
        throw new EngineError("READ_UNAVAILABLE", "native budget usage shape differs", { reason: "SNAPSHOT_RECORD_MISMATCH" });
      const { budgetId, periodIndex, amount, count } = record as {budgetId: string; periodIndex: number; amount: string; count: number};
      record = { budgetId, periodIndex, amount, count };
    }
    if (record === undefined) throw new EngineError("READ_UNAVAILABLE", "native snapshot record is unavailable", { reason: "SNAPSHOT_RECORD_MISMATCH" });
    const wired = wireAmounts(record) as StateRecordEntry["record"];
    if (canonicalRecordText(wired) !== canonicalRecordText(entry.record)) throw new EngineError("READ_UNAVAILABLE", "native snapshot record differs from authenticated backing", { reason: "SNAPSHOT_RECORD_MISMATCH" });
    return { kind: entry.kind, key: entry.key, record: structuredClone(wired) };
  });
}
