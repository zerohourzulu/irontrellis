/** Conditional logical-entry telemetry. No observer, context, or promise work when published. */
import { types } from "node:util";
import { HISTORY_READS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

export type HistoryReadOutcome = "returned" | "threw" | "fulfilled" | "rejected";
export type HistoryReadMetadata = Readonly<{ kind: "open" | "read" | "validation" | "cache" | "metadata";
  role: "history" | "state" | "journal" | "state-temporary" | "store-cache";
  historyPath?: string; path?: string; entry: string; async: boolean }>;
const nativeThen = Promise.prototype.then;

export function historyReadObservationEnabled(): boolean {
  return typeof ownSeam(HISTORY_READS, "beginEntry") === "function";
}

/** A synchronous route-entry mark, not a claim about completion of the route's later work. */
export function historyReadMark(kind: HistoryReadMetadata["kind"], role: HistoryReadMetadata["role"], historyPath: string | undefined,
  entry: string, path?: string): void {
  const begin = ownSeam(HISTORY_READS, "beginEntry");
  if (typeof begin !== "function") return;
  try {
    const token = begin({ kind, role, entry, async: false, ...(historyPath === undefined ? {} : { historyPath }), ...(path === undefined ? {} : { path }) });
    ownSeam(HISTORY_READS, "settleEntry")?.(token, "returned");
  } catch { /* telemetry never replaces a native outcome; live hooks retain their own errors */ }
}

/** For a complete operation: the original native promise/value/error and delegation count are preserved. */
export function historyReadEntry<T>(metadata: HistoryReadMetadata, work: () => T): T {
  const begin = ownSeam(HISTORY_READS, "beginEntry");
  if (typeof begin !== "function") return work();
  let token: unknown;
  try { token = begin(metadata); } catch { /* live observer records failures */ }
  const settle = (outcome: HistoryReadOutcome): void => {
    try { ownSeam(HISTORY_READS, "settleEntry")?.(token, outcome); } catch { /* diagnostic only */ }
  };
  let result: T;
  try { result = work(); } catch (error) { settle("threw"); throw error; }
  if (types.isPromise(result)) {
    // Test-live rejection observation affects unhandled-rejection bookkeeping only.
    try { void nativeThen.call(result, () => settle("fulfilled"), () => settle("rejected")); }
    catch { /* preserve the native promise; the incomplete entry fails qualification */ }
  } else settle("returned");
  return result;
}
