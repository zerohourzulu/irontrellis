/**
 * TEST-SEAMS-01: the test seams as published, inert. package.json "imports" maps `#test-seams` here (built:
 * `dist/seams-inert.js`) unless the process runs with `--conditions=irontrellis-test`, which maps it to
 * `test/support/seams-live.mjs`. That file is never in `files`, so a packed install started with the condition fails to load
 * (ERR_MODULE_NOT_FOUND) instead of falling back to anything live.
 *
 * Everything here is frozen, empty and null-prototype (Astra-Sec 131736Z finding 1): no hook can be set, no counter moves, and there is no format-1 mark (a checker must see
 * `typeof FORMAT1_TEST_TOOLING === "symbol"` before reading anything). Production code reads the seams through this module only.
 */
import type { Socket } from "node:net";
import type { HistoryReadMetadata, HistoryReadOutcome } from "./history-read-observation.ts";

/** The committed event a post-append seam is told about. */
export type SeamCommitted = Readonly<{ eventId: string; position: number }>;
/** The store's diagnostic counters (tests and benchmarks only). */
export type StoreCounterName = "fullReplays" | "resumes" | "snapshotRebuilds" | "rootRecomputations" | "poolPrefixHashes" | "poolPrefixBytes" | "poolReloads" | "historyReads" | "packedItemIndexBuilds" | "packedItemIndexEvents" | "rotationBaseReplays"
  | "serialPrefixPasses" | "keptOpens" | "keptCompares" | "keptMatches" | "keptReadBytes" | "keptComparedBytes" | "keptSeeds" | "keptSeedBytes" | "keptPublished"
  | "keptEmptied" | "keptGiveUps" | "keptStaged" | "keptCommits" | "keptCommitsVoid" | "keptBesideOwner" | "keptDenied";
export const HISTORY_READS: Readonly<{
  beginEntry?: (metadata: HistoryReadMetadata) => unknown;
  settleEntry?: (token: unknown, outcome: HistoryReadOutcome) => void;
  enterHost?: (name: string, intentId: string, historyPath: string) => unknown;
  leaveHostContext?: (token: unknown) => void;
  settleHost?: (token: unknown, outcome: HistoryReadOutcome) => void;
}> = Object.freeze(Object.create(null));

/** False here; true only in the test-only live module. */
export const SEAMS_LIVE: boolean = false;
/** Only checkout tests bind a temporary account for install previews. */
export const INSTALL_HOME: (() => string) | undefined = undefined;
/** The mark that lets the legacy and format-1 writers run: absent from a published install. */
export const FORMAT1_TEST_TOOLING: symbol | undefined = undefined;
/** settleAfterAppend: throw from a step after the append has committed (tests). */
export const POST_APPEND: Readonly<{ attestation?: (committed: SeamCommitted) => void; witness?: (committed: SeamCommitted) => void }> = Object.freeze(Object.create(null));
/** store.ts: called at each named format-2 write-interruption point (tests). */
export const STORE_CUT: Readonly<{ hook?: (name: string) => void }> = Object.freeze(Object.create(null));
/** store.ts: counts full replays, resumes, snapshot rebuilds and root recomputations (tests and benchmarks). */
export const STORE_COUNTERS: Readonly<{ count?: (name: StoreCounterName, amount?: number) => void }> = Object.freeze(Object.create(null));
/** H2 tracing/tamper hooks exist only in the conditional test module. */
export const H2_TRACE: Readonly<{ record?: (entry: Readonly<{ kind: string; name?: string }>) => void; awaitHook?: (name: string) => void | Promise<void> }> = Object.freeze(Object.create(null));
/** witness-session.ts: each session registers a reader of its observation-map size (tests: QUORUM-REFUSAL QR12). */
export const WITNESS_OBSERVED: Readonly<{ register?: (session: object, size: () => number, workerTick: () => Promise<void>) => void }> = Object.freeze(Object.create(null));
/** witness-session.ts (MR-212, MR-217): the session's two clocks, read as mono() and wall() in place of performance.now() and
 * Date.now(), and learned(url), told each time the session records a witness's answer. Tests replace the clocks so that a
 * loaded machine cannot age an answer (time moves only as the test says); published, the real clocks are read. */
export const WITNESS_CLOCK: Readonly<{ mono?: () => number; wall?: () => number; learned?: (url: string) => void }> = Object.freeze(Object.create(null));
/** owner-memory-ledger.ts (MEM-01 Stage 2): per-step switches, the dense audit, and the stamp start (tests only). */
/** 3A-R08: steps.d switches the whole-capture exit of stage-3A ledgers; onCapture(site, fast) is the M5 capture counter
 * (test seam only, never product output): called once per capture with its entry site and whether the exit was taken.
 * sealCounterStart: a stage-3A ledger's seal phase token and each new seal entry's write counter start there, so the
 * overflow tests reach their guards (tests only).
 * orderKeySalt: entity-runtime.ts calls it with the salt a stage-3A logical index drew (a copy); a 16-byte Uint8Array it
 * returns becomes that index's salt instead (literal and forced-collision tests; tests only).
 * residentRowBytes: resident-rows.ts reads it once per stage-3A owner: the size of that owner's resident arena in bytes (0:
 * no resident tier, the physical path and the head comparator for every row; tests only). */
export const LEDGER: import("./memory-observation-types.ts").MemoryObservation & Readonly<{ steps?: Readonly<{ a?: boolean; b?: boolean; c?: boolean; d?: boolean }>; denseAudit?: boolean; stampStart?: number; sealCounterStart?: number; orderKeySalt?: (drawn: Uint8Array) => Uint8Array | undefined; residentRowBytes?: number; onCapture?: (site: 'sample' | 'stableEntry' | 'stableExit' | 'audit' | 'report', fast: boolean) => void }> = Object.freeze(Object.create(null));
/** MEM-01 3A-R05 (PSEUDOCODE-06 A1): the allocation-origin record, live only in the test build. The dedicated-allocation
 * helpers (staging-buffer.ts) add each store they make; a stage-3A ledger checks every shown store against it. */
export const ALLOCATION_ORIGINS: Readonly<{ add?: (store: ArrayBufferLike) => void; has?: (store: ArrayBufferLike) => boolean }> = Object.freeze(Object.create(null));
/** Test-only environment switches (IRONTRELLIS_TEST_*, IRONTRELLIS_DEBUG_RESUME): read only through here. */
export const TEST_ENV: Readonly<{ envValue?: (name: string) => string | undefined }> = Object.freeze(Object.create(null));
/** owner.ts: the checkpoint after an owner key change: a callback right before it, and the generator's switch to skip it. */
export const KEY_CHANGE: Readonly<{ beforeCheckpoint?: () => void; skip?: boolean }> = Object.freeze(Object.create(null));
/** owner.ts: legacy writer placement (pre-rc.3); not a current writer requirement (RULING-EVERYEVENTS-01; the generator only). */
export const CHECKPOINT_PLACEMENT: Readonly<{ legacy?: boolean }> = Object.freeze(Object.create(null));
/** store.ts: a callback between an acceptRollback open's judgment and the locked accept (F-11, KNOWN-ISSUES 98). */
export const STORE_ACCEPT: Readonly<{ beforeLockedAccept?: (historyPath: string) => void }> = Object.freeze(Object.create(null));
/** owner.ts: a callback between verify's identity check and the rest (KNOWN-ISSUES 98). */
export const VERIFY_IDENTITY: Readonly<{ afterIdentityCheck?: () => void }> = Object.freeze(Object.create(null));
/** Module-private test setters (capacity limits, rotation faults, …) register here; published, nothing is registered. */
export const TEST_HOOKS: Readonly<{ register?: (name: string, hook: (...args: never[]) => unknown) => void }> = Object.freeze(Object.create(null));
/** ssh-agent: a replacement connector, and the platform the default socket is chosen for (tests). */
export const AGENT_CONNECTOR: Readonly<{ connector?: (path: string) => Socket; platform?: NodeJS.Platform }> = Object.freeze(Object.create(null));
/** SPEC-HEAP-SELF-RAISE-05 4.8: the heap step's seams (heap-start.ts), live only under the test condition. defaultHeapLimitMiB:
 * the heap limit this process reports when no heap option is in effect; totalMemoryBytes: os.totalmem(); constrainedMemoryBytes:
 * process.constrainedMemory() (0 and a non-safe integer are libuv's "unknown"); cgroupRoot: a directory standing in for "/" in
 * every control-group path (it also turns the reader on off Linux); trace: one JSON-able record per decision of the step and per
 * call of the refusal check; startOptionsVerified (Astra-Sec finding 3): this run has no preload, so the step may raise on a
 * system where it cannot read NODE_OPTIONS as the process started (outside Linux it never raises otherwise). Product code names
 * none of the test variables; the live module reads them. */
/** STEP-1 M7, design r4 section 4 (Astra 20261214T151704Z): one completeTail call (store.ts), as a measurement records it.
 * startedAt, endedAt and each time: this process's performance.now(), unrounded; the wall readings beside the first and last;
 * reads: the history reads it made; decision: when it decided to wait for a live writer (kind "wait") or not to wait
 * (kind "prompt-busy", the prompt option), null where it decided neither; wakes: each sleep's start and wake with the time
 * asked; outcome: "returned" (terminated: whether the bytes end with a newline) or "threw" (code and reason of the error). */
export type TailTimingRecord = Readonly<{ path: string; ownsLock: boolean; prompt: boolean; startedAt: number; startedWall: number; endedAt: number; endedWall: number; reads: number;
  decision: Readonly<{ at: number; kind: "wait" | "prompt-busy" }> | null; wakes: readonly Readonly<{ sleptAt: number; wokeAt: number; askedMs: number }>[];
  outcome: "returned" | "threw"; terminated?: boolean; code?: string | null; reason?: string | null }>;
/** completeTail's timing seam: `tail` receives one record per call. Off by default: here it is frozen and empty, so nothing in
 * a published install can turn it on; only the live test module sets it (a test's setter, or a measurement's
 * IRONTRELLIS_TEST_TAIL_TIMING folder, which only the live module reads). */
export const TAIL_TIMING: Readonly<{ tail?: (record: TailTimingRecord) => void }> = Object.freeze(Object.create(null));
export type HeapStartTraceRecord = Readonly<Record<string, unknown>>;
export const HEAP_START: Readonly<{ defaultHeapLimitMiB?: number; totalMemoryBytes?: number; constrainedMemoryBytes?: number; cgroupRoot?: string; trace?: (record: HeapStartTraceRecord) => void; startOptionsVerified?: boolean }> = Object.freeze(Object.create(null));
