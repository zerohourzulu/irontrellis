import { HISTORY_FILE_LIMITS, openHistoryStore, type CapacityReport, type HistoryStore, type ReplayState } from "@ramex-labs/irontrellis";
import { codeOf, privateFileCheck } from "./data.ts";

const RECORD_LIMIT = 131072, RECORD_ENTRIES = 4096;
/** The history may be as large as the core store allows (1 GiB for formats 2 and 1, 64 MiB legacy); the operator tools must not stop earlier than the writer. */
const MAX_HISTORY_BYTES = Math.max(...Object.values(HISTORY_FILE_LIMITS));
const historyLimit = (format: string | undefined): number =>
  format !== undefined && Object.hasOwn(HISTORY_FILE_LIMITS, format) ? HISTORY_FILE_LIMITS[format as keyof typeof HISTORY_FILE_LIMITS] : MAX_HISTORY_BYTES;

/** Open the case history after checking it is a private file within the store's limit for its format (PRIVATE_FILE_TOO_LARGE names size and limit). */
function openCaseHistory(historyFile: string): HistoryStore {
  privateFileCheck(historyFile, MAX_HISTORY_BYTES);
  const store = openHistoryStore(historyFile);
  privateFileCheck(historyFile, historyLimit(store.format));
  return store;
}
/**
 * `requireOnOpen`'s gate (WITNESS_UNAVAILABLE, reason NOT_CHECKED). The core store raises it only after its read guard
 * found no rollback or split-view evidence (this process's alarm, the side file's remembered witness head or recorded
 * split view): those are thrown first and still refuse the operator tools.
 */
export const awaitingWitnessCheck = (error: unknown): boolean => {
  const info = error as { detail?: { reason?: unknown }; context?: { reason?: unknown } } | null;
  return codeOf(error) === "WITNESS_UNAVAILABLE" && (info?.detail?.reason === "NOT_CHECKED" || info?.context?.reason === "NOT_CHECKED");
};
/**
 * The case history's state for the offline operator tools (inspect, snapshot). They never ask the remote witnesses,
 * so they never establish currentness: a policy with `requireOnOpen` (readers must ask the witnesses first) does not
 * gate them, the history is then read without its witness session and `remoteWitnessCheck: "SKIPPED"` says so.
 * Evidence of a rollback or a split view still refuses (the store's guard raises it before the gate).
 */
function readCaseHistory(historyFile: string): { store: HistoryStore; state: ReplayState; remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" } {
  const store = openCaseHistory(historyFile);
  try {
    return { store, state: store.state(), remoteWitnessCheck: "NOT_REQUIRED" };
  } catch (error) {
    if (!awaitingWitnessCheck(error)) throw error;
    store.close();
    const offline = openHistoryStore(historyFile, { witness: false });
    return { store: offline, state: offline.state(), remoteWitnessCheck: "SKIPPED" };
  }
}

function historyState(historyFile: string): { state: ReplayState; verification: ReturnType<HistoryStore["verify"]>; remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" } {
  const { store, state, remoteWitnessCheck } = readCaseHistory(historyFile);
  return { state, verification: store.verify(), remoteWitnessCheck };
}

export type CaseLocation = Readonly<{ historyFile: string; storage: string }>;
export type CaseDiagnostic = Readonly<{
  memory?: import("@ramex-labs/irontrellis/internal-memory/gateway").CommandMemoryReport;
  profile: string; format: string; eventCount: number; maxEvents: number | null; mode: CapacityReport["mode"]; canDeclareJob: boolean; declaredJobs: number;
  remainingCoreEvents: number | null; capacity: CapacityReport; observedHeadHash: string; chain: string; pinnedHeadStatus: string; rollback: boolean;
  recordFiles: number; recordBytes: number; stoppingFiles: number; stoppingNotice?: string; leasePresent: boolean; warnings: readonly string[]; limits: Readonly<{ recordEntries: null; recordBytes: number; historyBytes: number }>;
  /** Spec r3 §15.3 (stage 1 part): final indexes and packed calls in packed/, and the history's admissions that bound them. */
  packed: Readonly<{ indexes: number; operations: number; admissions: number }>;
  /** docs/API.md §2, SPEC §13.3: attempt duties by their current view (`OPEN`, `COMPLETED_UNDER_POLICY`, `NEEDS_REVIEW`, `CONTESTED`, …; `NO_POLICY` without one). Counts only. */
  duties: Readonly<{ total: number; withPolicy: number; outstanding: number; byView: Readonly<Record<string, number>> }>;
  inspectionScope: "GLOBAL" | "SLOT";
  pointInTimeOnly: true; restoreAuthorization: false;
}>;

export { RECORD_LIMIT, RECORD_ENTRIES, MAX_HISTORY_BYTES, historyLimit, openCaseHistory, readCaseHistory };
