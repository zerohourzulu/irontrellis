import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
import { enterHistoryWriterTenure } from "./history-facts-writer-fence.ts";
import {takeExperimentalOrdinaryReport,experimentalMemoryUnavailable,type ExperimentalOrdinaryMemoryReport} from './experimental-command-memory.ts';
import type { SharedCoreOptions } from "./execution.ts";
import type { RelayOperatorOptions, RelayOperatorHost } from "./relay-operator.ts";
import type { WitnessSession } from "./witness-session.ts";
import type { StoreOptions } from "./store-contract-104.ts";
import type { CombinedReplayOptions } from "./replay-held-combined-owner.ts";
import type { Hash } from "node:crypto";
import type { BigIntStats } from "node:fs";
import type { CanonicalEvent, ContentHash, HistoryFormat, HistoryHead, OwnerKey, OwnerKeyEpoch, OwnerPolicy, TrellisDomain, U53 } from "./types.ts";
import { ReplayGeneration } from "./replay-generation.ts";
import type { MutableReplayState, ReplayHooks } from "./state.ts";
import type { RecordInput } from "./state-rebuild.ts";
import type { RecordChange } from "./snapshot.ts";
import type { ReaderPin } from "./reader-pins.ts";
import type { AnchorTarget, PinnedHeadStatus } from "./anchor.ts";
import type { Signer } from "./signer.ts";
import type { MigratedMarker, PinnedHead, HeadAttestation, HistoryStore } from "./store-contract-104.ts";
export type { StoreFormat, HeadAttestation, PinnedHead, StoreOptions, TrustMode, MigratedMarker, RemoteVerifyOptions, RepinOptions, HistoryStore, SessionTailObservation, SessionTailAccepted } from "./store-contract-104.ts";
type ParsedLine = Readonly<{ event: unknown; recordHash: ContentHash }>;
/** Internal state must be present before an operation can use it; never substitute a default history value. */
function requiredStoreValue<T>(value: T | undefined, field: string): T {
    if (value === undefined) throw invalid(`missing store invariant: ${field}`, { reason: "STORE_INVARIANT" });
    return value;
}
type SnapshotPlan = { baseAt: number; baseRecords?: RecordInput[]; baseRoot?: ContentHash | undefined; journal: Array<{ position: number; type: CanonicalEvent["type"]; recordHash: ContentHash; changes: readonly RecordChange[] }> };
type Loaded = {
  format: HistoryFormat | undefined; state: MutableReplayState | undefined; recordHashes: ContentHash[]; size: number; lastLine: Buffer | undefined; error: EngineError | undefined; digest?: Hash | undefined;
  /** Bytes read at snapshot resume; never a claim that the prefix was fully replayed. */
  poolDigest?: Hash | undefined;
  /** DESIGN-06 finding 5: the same, for a writer's resume without a pool digest; it seeds the store's running digest. */
  runningDigest?: Hash | undefined;
  /** SPEC §7.5: the state was resumed from the snapshot (no full replay); `snapshot` says what was found. */
  resumed?: boolean; snapshot?: "USED" | "STALE" | "NONE"; journalEnd?: number; journalLines?: number;
  /** Full replay confirmed a defect within the rejected candidate prefix. */
  discardSnapshot?: true;
  historyRollback?: EngineError;
  /** A-101.0: why the pin's attestation was not a resume root (the history was replayed in full). */
  resumeRefusal?: string;
  /** CHECKPOINT-READER-PINS: which owner-signed root seeded the resume, and, for a cached reader pin, the cache file's
   * SHA-256 (an explicit resume input for H2/file-guard accounting). */
  resumeRoot?: Readonly<{ source: "PIN" | "CHECKPOINT" | "READER_PIN"; position: number; keyId?: string; readerPinsSha256?: string }>;
  /** A full replay in resume mode: the snapshot material collected for the rebuild. */
  plan?: SnapshotPlan | undefined;
  /** A-33.2: told when a lazily verified line fails (the store then discards the snapshot). */
  generation?: ReplayGeneration;
  lazyFailure?: { notify?: (error: EngineError) => void };
};
/** Stop candidate selection and let full replay determine the first failing position. */
type CheckPrefix = { checkPrefixThrough: number };
type EventRecordView = Readonly<{ eventId: string; type: string; timestamp: number; eventHash: ContentHash; recordHash: ContentHash }>;
type OwnerKeyLike = Readonly<{ keyId: string; scheme: string; credential: string }>;
type CachedReplay = Readonly<{ format: HistoryFormat | undefined; state: MutableReplayState | undefined; recordHashes: readonly ContentHash[]; size: number; lastLine: Buffer | undefined; digest: string | undefined }>;
type LockHolder = Readonly<{ pid: number; hostname: string; createdAt?: unknown }>;
/** Additive reconstruction from retained compiled JavaScript; not original authored source. Strict typing and source union are incomplete. */
export function tightOwnedLastLine(bytes: Buffer | undefined): Buffer | undefined { if (bytes === undefined) return undefined; const owned = Buffer.allocUnsafeSlow(bytes.length); owned.set(bytes); return owned; }
import { AsyncLocalStorage } from "node:async_hooks";
import { openRoot09Loaded } from "./mem-internal/root-loaded-binding.ts";
import { entityRuntime } from "./entity-runtime.ts";
import { StoreRuntimeOwnership, releaseStoreReader } from "./store-runtime-ownership.ts";
import { EntityFrameError } from "./entity-frame.ts";
/**
 * JSONL history store for both formats (spec 01 §E; docs/HISTORY-FORMAT.md §3, §9).
 *
 * One file, one line per event, each line chained to the previous by its
 * `recordHash`. Legacy files (`continuity-portable-file-store/0.2`) use the
 * reference SDK's tagged-tuple encoding and keccak record hashes, byte for byte,
 * so the reference store keeps reading what this store appends. Format-1 files
 * (`irontrellis-portable-file-store/1`) store the event as plain JSON with
 * bigint markers and sha256 record hashes.
 *
 * The store keeps the replayed state in memory and never replays the whole
 * file on append: every append applies one event to the live state. Before
 * touching the state it compares the file size and the raw bytes of the last
 * line it knows; a file that grew is read from the tail, anything else is
 * re-read in full and checked against the pinned head (`<path>.head`), which
 * turns truncation into `ROLLBACK_DETECTED`. A format-1 or format-2 history with events
 * after genesis must have a pin: deleting the pin is itself reported as a
 * rollback (`PIN_MISSING`), never silently re-pinned. Its pin must also carry
 * an owner attestation of a prefix of the file (every other field of a pin is
 * public: `PIN_UNATTESTED`, `PIN_ATTESTATION_INVALID`, `PIN_ATTESTED_NOT_PREFIX`),
 * and every head the local anchor log `<path>.anchors` holds must be a prefix
 * of the file (`ANCHOR_LOG_ROLLBACK`; an unreadable log is `ANCHOR_LOG_UNREADABLE`).
 * Writers without the owner key, and asynchronous signers until they answer,
 * carry the previous attestation forward. Writers serialise through
 * `<path>.writer-lock`, which records `{pid, hostname, createdAt,
 * pidNamespace}`: a lock left by a dead process on this host, in this PID
 * namespace, is reclaimed at once. A lock from another host, from another PID
 * namespace, or without pidNamespace (1.0.0-rc.2.3 or earlier) is never
 * reclaimed: its STORE_BUSY says what to check. An unreadable lock (the
 * reference SDK's empty file) is reclaimed after 60 s, as before. A reclaim
 * renames the stale lock aside first, so two reclaimers never both hold it.
 * `verify()` also compares the history with its witnesses (the local log
 * `<path>.anchors` and any given ones).
 */
import { createHash, hash as oneShotHash, randomInt } from "node:crypto";
import { closeSync, constants, existsSync, fchmodSync, fchownSync, fstatSync, fsyncSync, linkSync, lstatSync, openSync, readFileSync, readSync, readlinkSync, realpathSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { compareProtocolStrings, isContentHash, isU53, jsonParseWithBigints, jsonStringifyWithBigints, reviveBigintMarkers } from "./canonical.ts";
import { StoreConflictError } from "./coordinators.ts";
import { WRITER_LOCK_WAIT_MS, enterWriterTenure, registerWriterLockPath, setLockedSectionsLookup } from "./writer-wait.ts";
import { EngineError, historySizeLimitError } from "./errors.ts";
import { format2StoreOptions, isFormat2Only, restrictToFormat2, genesisSnapshot, refuseFormat1Writer } from "./store-fence.ts";
import { hasFormat1TestTooling } from "./format1-tooling.ts";
import { LINE_LIMIT } from "./s1/foundation.ts";
import { dedicatedBuffer } from "./staging-buffer.ts";
import { capacityLimits, RESERVE_CLASS } from "./capacity.ts";
import { STRICT_JSON_CODES, parseStrictJson, strictJsonProblem } from "./strict-json.ts";
import { LEGACY_FORMAT, TRELLIS2_FORMAT, TRELLIS_FORMAT, hashAlgorithmOf, isFormat2, isTrellis } from "./events.ts";
import { canonicalEncode } from "./canonical.ts";
import { verificationNotes } from "./verify-notes.ts";
import { bytesToHex, historyIdOfGenesis, createHistoryHasher, eventHash as eventHashOf, hashCanonical, hexToBytes, recordHash as chainRecordHash, heldRecordHash, recordHashBytes } from "./hash.ts";
import { projectionHeadAt, rootAt } from "./state-records.ts";
import { rebuildReplayState, recomputeRootTree } from "./state-rebuild.ts";
import { appendJournalLine, readSnapshotFiles, recordsAt, SNAPSHOT_JOURNAL_LIMIT, takeRecordChanges, writeSnapshotBase, writeSnapshotBaseRecords } from "./snapshot.ts";
import { stateRecordsOf } from "./state-records.ts";
import { nativeSnapshotRecords, checkpointRequiresPromotion } from "./native-snapshot-records-99.ts";
import { checkpointSignedFor, controlSignatureFailure, ownerKeyEpochAt, ownerKeysAt, pinRootFailureFor, verifyRotationEvent } from "./owner-keys.ts";
import { verifyHeadAttestation } from "./signer.ts";
import { challengeProfile } from "./session-auth.ts";
import { HEAD_ATTESTATION_VERSION_2 } from "./signer.ts";
import { readReaderPins, readerPinsPathFor } from "./reader-pins.ts";
import { formatLabelNote, formatLabelSentence } from "./format-releases.ts";
import { applyEvent, applyForAppend, defaultReplayHooks, detectFormat, incompleteMigration } from "./replay.ts";
import { createOrdinaryReplayState as createReplayState } from "./state.ts";
import { attestHead, attestHeadSync, ownerKeyPathFor } from "./signer.ts";
import { ownerKeyInForce, unqualifiedHeadSigner, verifyHeadAttestationAt } from "./owner-keys.ts";
import { anchorsPathFor, attestedRootMismatch, checkAnchorLogs, checkInspectAnchorFindings, localAnchorLog } from "./anchor.ts";
import { openWitnessSession } from "./witness-session.ts";
import { leaveKeyChange, leavesKeyChange, settlesKeyChange } from "./owner-state.ts";
import { pendingRotationKeysMissing, rotationFenceReason, matchesRotationFile, rotationPublicationPath, discardRotationPublication, type RotationFileIdentity, type PendingRotationRecord, assertRotationAuthorityAvailable, rotationFencePath, rotationFencePresent, rotationAuthorityFinding, assessPendingRotation, readPendingRotation, refuseUnknownRotationRecord, pendingRotationBatch, pendingRotationPathFor, forgetRotationBaseJudgements, seedRotationBaseJudgement } from "./rotation-pending.ts";
import { speculate } from "./crypto/parallel-verify.ts";
import { H2_TRACE, STORE_ACCEPT, STORE_COUNTERS, STORE_CUT, TAIL_TIMING, TEST_ENV, TEST_HOOKS, type TailTimingRecord } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { historyReadMark } from "./history-read-observation.ts";
import { gatewaySharedCoreForStore } from "./execution.ts";
import { configuration, isGeneratedHookWrite, openStore } from "./owner.ts";
import { relayOperatorForStore } from "./relay-operator.ts";
import { captureSharedOptions } from "./shared-options.ts";
import { capturePolicy } from "./policy.ts";
import { identifier, requireCondition, record } from "./input.ts";
import { completeValidationOf, validationBoundaryOf, withCompleteValidation } from "./h2-boundaries.ts";
import { KeptHistory, keptHistoryLimitBytes, keptHistoryNeedBytes, keptHistoryReason, keptHistoryWanted, type KeptHistoryReason, type KeptStage } from "./kept-history.ts";
import { isNotRegularFileError, isWindowsTransientError, openNewFileAtName, openNewLockFileAtName, openRegularFileForAppendSync, openRegularFileSync, readRegularFileSync, replaceFileSync, syncDirectorySync } from "./platform.ts";
import { ROTATION_TRIAL_NAME, beginWindowsPreparation, beginWindowsPublication, windowsRotationRules, type WindowsPreparation, type WindowsPublication } from "./windows-rotation.ts";
/** Internal opt-in for retaining a digest for protected execution stores. */
export const EXECUTION_PREFIX_DIGEST = Symbol("execution prefix digest");
/** SPEC §16.1: legacy and format-1 files open read only unless the opener asks for the earlier writer (`readOnlyFormats: false`). */
export const FORMAT_READ_ONLY_DEFAULT = true;
/** SPEC §16.2 step 6: the fence marker beside a migrated source, `<source>.migrated`. */
export const MIGRATED_MARKER_VERSION = "irontrellis-migrated/1";
export const migratedMarkerPathFor = (historyPath: string): string => `${historyPath}.migrated`;
/** A path canonicalised for comparison (A-184.1): symlinks resolved (`realpath`) when the file exists, else its directory's. */
export function canonicalPath(path: string): string {
  historyReadMark("metadata", "history", path, "store/canonicalPath/entry");
  const absolute = resolve(path);
  try { return existsSync(absolute) ? realpathSync(absolute) : join(realpathSync(dirname(absolute)), basename(absolute)); } catch { return absolute; }
}
/**
 * A-184.1 (§16.2 step 6): the marker's `target` as written, relative to the directory containing the source file, with `/`
 * separators (a leading run of `..` only); the absolute path with `/` separators when no relative path exists (another
 * Windows drive). Both sides are canonicalised first.
 */
export function markerTargetOf(sourcePath: string, targetPath: string): string {
  const to = canonicalPath(targetPath), rel = relative(dirname(canonicalPath(sourcePath)), to);
  return (rel === "" || isAbsolute(rel) ? to : rel).split(sep).join("/");
}
/** A-184.1: a marker `target` in either form, resolved against the source's directory and canonicalised; compare only these. */
export function markerTargetPath(sourcePath: string, target: string): string {
  return canonicalPath(resolve(dirname(canonicalPath(sourcePath)), target));
}
/** The marker as written, `undefined` when absent; a malformed marker is `MIGRATION_MARKER_INVALID` (it cannot name its target or source). */
export function readMigratedMarker(historyPath: string): MigratedMarker | undefined {
  let text: string;
  try { text = readRegularFileSync(migratedMarkerPathFor(historyPath), "utf8"); } catch (error) {
    if (errnoCode(error) === "ENOENT") return undefined;
    throw unavailable("cannot read the migration marker", error);
  }
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { parsed = undefined; }
  const head = (value: unknown): value is HistoryHead => value !== null && typeof value === "object" && isContentHash((value as HistoryHead).hash) && isU53((value as HistoryHead).position) && isU53((value as HistoryHead).canonicalTime);
  const m = parsed as Record<string, unknown> | undefined;
  if (m === null || m === undefined || typeof m !== "object" || m.version !== MIGRATED_MARKER_VERSION || typeof m.target !== "string" || !head(m.sourceHead) || !head(m.targetHead) || !isU53(m.migratedAt)) {
    const { reason, formatLabel } = labelled(`the migration marker ${migratedMarkerPathFor(historyPath)} is malformed`, typeof m === "object" && m !== null ? m.version : undefined, MIGRATED_MARKER_VERSION, "file");
    throw new EngineError("MIGRATION_MARKER_INVALID", reason, { markerPath: migratedMarkerPathFor(historyPath), ...(formatLabel === undefined ? {} : { formatLabel }) });
  }
  return Object.freeze({ version: MIGRATED_MARKER_VERSION, target: m.target, sourceHead: m.sourceHead, targetHead: m.targetHead, migratedAt: m.migratedAt });
}
/** Store diagnostics for tests and benchmarks (TEST-SEAMS-01: counted only through the live `#test-seams`; inert when published). */
const count = (name: "fullReplays" | "resumes" | "snapshotRebuilds" | "rootRecomputations" | "poolPrefixHashes" | "poolPrefixBytes" | "poolReloads"
  | "serialPrefixPasses" | "keptOpens" | "keptCompares" | "keptMatches" | "keptReadBytes" | "keptComparedBytes" | "keptSeeds" | "keptSeedBytes" | "keptPublished"
  | "keptEmptied" | "keptGiveUps" | "keptStaged" | "keptCommits" | "keptCommitsVoid" | "keptBesideOwner" | "keptDenied", amount = 1): void => { ownSeam(STORE_COUNTERS, "count")?.(name, amount); };
const traceH2 = (kind: string, name?: string) => { try {
    ownSeam(H2_TRACE, "record")?.(name === undefined ? { kind } : { kind, name });
}
catch { /* test telemetry must not alter locking */ } };
/**
 * TEST ONLY (builder test T3): the live `#test-seams` STORE_CUT hook is called at the named write-interruption points of a
 * format-2 write (`before-append`, `line-appended`, `before-pin-replace`, `pin-replaced`, `pin-directory-synced`,
 * `before-journal`, `journal-written`, `base-replaced`, `before-reply`; and `before-base-publication`, the rebuilt base written and not
 * yet published, SPEC-HEAP-SELF-RAISE-05 T28); a test's worker process kills itself there.
 * TEST-SEAMS-01: inert (frozen, no hook) when published.
 */
const cut = (name: string): void => { ownSeam(STORE_CUT, "hook")?.(name); };
export const PINNED_HEAD_VERSION = "irontrellis-pinned-head/1";
export const LOCK_STALE_MS = 60_000;
/**
 * This process's PID namespace, recorded in every writer lock it takes: the /proc/self/ns/pid link on Linux
 * (`pid:[4026531836]`); `none:darwin` and `none:win32` on macOS and Windows, which have none (a Windows container gets
 * its own hostname by default, and a lock from another host is never reclaimed; one sharing a volume AND a forced
 * identical hostname with another can misjudge its writer: give containers distinct hostnames); else
 * `unknown:<platform>` (a Linux that does not show the link, or another platform). A PID means something only in its own
 * namespace: two containers sharing a volume and a hostname can have separate PID namespaces, where a PID one side sees
 * as dead is the other's live writer. So a lock is judged by its PID only when it records this same value and that
 * value can be judged (lockNamespaceJudgeable); any other lock (another namespace, an unknown one even if identical, or
 * none recorded: IronTrellis 1.0.0-rc.2.3 or earlier) is never reclaimed by this process: it stays STORE_BUSY and its
 * error tells the operator what to check.
 */
export const LOCK_PID_NAMESPACE = (() => {
    if (process.platform === "darwin" || process.platform === "win32")
        return `none:${process.platform}`;
    if (process.platform !== "linux")
        return `unknown:${process.platform}`;
    try {
        return readlinkSync("/proc/self/ns/pid");
    }
    catch {
        return "unknown:linux";
    }
})();
/** Whether a lock recording `recorded` can be judged by its PID from a process in `ours`: both the same, known value. */
export const lockNamespaceJudgeable = (recorded: unknown, ours: string = LOCK_PID_NAMESPACE): boolean =>
  recorded === ours && (/^pid:\[\d+\]$/.test(ours) || ours === "none:darwin" || ours === "none:win32");
/** The record `version` of each history format's lines (format-releases.ts lists each with the release that reads it). */
export const STORE_LINE_VERSIONS = Object.freeze({
    "continuity-event/0.2": "continuity-portable-file-store/0.2", "irontrellis-event/1": "irontrellis-portable-file-store/1", "irontrellis-event/2": "irontrellis-portable-file-store/2",
});
const LINE_VERSIONS = STORE_LINE_VERSIONS;
/** `reason`, then which release reads `found` when it is a label other than `expected`; and the structured `formatLabel` detail. */
const labelled = (reason: string, found: unknown, expected: string | readonly string[], subject = "history"): Readonly<{ reason: string; formatLabel?: ReturnType<typeof formatLabelNote> }> => {
  const note = formatLabelNote(found, expected);
  return note === undefined ? { reason } : { reason: `${reason}: ${formatLabelSentence(note, subject)}`, formatLabel: note };
};
const FILE_CAPS = Object.freeze({ "continuity-event/0.2": 64 * 1024 * 1024, "irontrellis-event/1": 1024 * 1024 * 1024, "irontrellis-event/2": 1024 * 1024 * 1024 });
/** The hard size limit of a history file, per format, in bytes (`HISTORY_FILE_LIMIT` on append; refused on open above it). */
export const HISTORY_FILE_LIMITS = FILE_CAPS;
const RECORD_KEYS = "event,previousHash,recordHash,version";
/** Per-line strict decoder; a BOM is kept (and then refused by the JSON parser), never silently dropped. */
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const invalid = (reason: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", reason, detail);
/** MR-341 (P2): the strict parser's own closed problem code (e.g. DUPLICATE_KEY), carried beside UNPARSABLE. MR-346: only a
 * StrictJsonError code (STRICT_JSON_CODES), never another error's code (a Node ERR_*, say). */
// A duplicate key is refused with its own closed reason (DUPLICATE_KEY) on every line, so it is never passed on as a parserCode.
const PARSER_CODES: ReadonlySet<string> = new Set(STRICT_JSON_CODES.filter((c) => c !== "DUPLICATE_KEY"));
const parserCode = (error: unknown): { parserCode?: string } => { const c = (error as { code?: unknown } | null)?.code; return typeof c === "string" && PARSER_CODES.has(c) ? { parserCode: c } : {}; };
const errnoCode = (error: unknown): string | undefined => (error as { code?: unknown } | null)?.code as string | undefined;
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const unavailable = (what: string, error: unknown): EngineError => new EngineError("READ_UNAVAILABLE", `${what}: ${messageOf(error)}`, { cause: errnoCode(error) });
/**
 * Opens `path` for reading only if it is a regular file (platform.ts `openRegularFileSync`): a FIFO or device planted at
 * a history or any of its side files is refused at once instead of hanging the reader in open(2). The error has code
 * ENOTREGULAR, which callers report like any other read failure (READ_UNAVAILABLE).
 */
const openRegularFile = (path: string): number => openRegularFileSync(path);
// ---------------------------------------------------------------- legacy tagged-tuple encoding (spec 01 §E.2)
/**
 * Writer side. With `sort`, records are emitted the way the reference does after
 * canonical capture: keys in protocol order, inserted into a null-prototype
 * record and enumerated (so integer-like keys come first, as JS enumerates them).
 * Without it, entries keep their current order (the reader's round-trip check).
 */
const encodeTagged = (v: unknown, sort: boolean): unknown => {
  if (v === null) return ["null"];
  if (typeof v === "bigint") return ["bigint", v.toString()];
  if (Array.isArray(v)) return ["array", v.map((x) => encodeTagged(x, sort))];
  if (typeof v === "object") {
    let record = v as Record<string, unknown>;
    if (sort) {
      const ordered: Record<string, unknown> = Object.create(null);
      for (const key of Object.keys(record).sort(compareProtocolStrings)) ordered[key] = record[key];
      record = ordered;
    }
    return ["object", Object.entries(record).map(([k, x]) => [k, encodeTagged(x, sort)])];
  }
  if (typeof v === "string" || typeof v === "boolean" || typeof v === "number") return [typeof v, v];
  throw invalid("unsupported stored value", { reason: "STORED_ENCODING" });
};
const decodeTagged = (v: unknown, depth = 0): unknown => {
  if (depth > 128 || !Array.isArray(v)) throw invalid("invalid stored encoding", { reason: "STORED_ENCODING" });
  const [tag, body] = v as [unknown, unknown];
  if (tag === "null" && v.length === 1) return null;
  if (v.length !== 2) throw invalid("invalid stored encoding", { reason: "STORED_ENCODING" });
  if (tag === "bigint" && typeof body === "string" && /^(0|[1-9][0-9]*)$/.test(body) && body.length <= 78) return BigInt(body);
  if (tag === "string" && typeof body === "string") return body;
  if (tag === "number" && typeof body === "number" && Number.isSafeInteger(body) && body >= 0) return body;
  if (tag === "boolean" && typeof body === "boolean") return body;
  if (tag === "array" && Array.isArray(body)) return body.map((x) => decodeTagged(x, depth + 1));
  if (tag === "object" && Array.isArray(body)) {
    const result: Record<string, unknown> = Object.create(null);
    for (const entry of body) {
      if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string" || Object.hasOwn(result, entry[0])) throw invalid("invalid stored object", { reason: "STORED_ENCODING" });
      Object.defineProperty(result, entry[0], { value: decodeTagged(entry[1], depth + 1), enumerable: true });
    }
    return result;
  }
  throw invalid("invalid stored encoding", { reason: "STORED_ENCODING" });
};
/**
 * Which line format a file uses, from its first record's `version`. Every refusal names position 0, as a refusal of any later
 * line names its own (cloud audit P1 F2). A first record without a readable version that is not strict JSON (a lone
 * surrogate, a duplicate key, \u2026) is refused with that strict reason rather than "unknown store format undefined".
 */
/**
 * F1C: the first line read once. Duplicate names are refused before anything is read from it (every format: "record 0:
 * duplicate key"), the line is parsed once, its `version` selects the format, and the same parsed value is the record
 * parseLine checks for line 0 (passed as `first`), so no second parse of line 0 can disagree with the first.
 */
export type FirstLine = Readonly<{ format: HistoryFormat; raw: unknown }>;
const readFirstLine = (firstLine: string): FirstLine => {
  const at0 = { position: 0 } as const;
  // A byte order mark is what some Windows editors add when they save UTF-8: refused like any other edit, but named.
  if (firstLine.startsWith("\uFEFF")) throw invalid("first record is unparsable: the file starts with a UTF-8 byte order mark (added by an editor?); a history is UTF-8 without one", { ...at0, reason: "BYTE_ORDER_MARK" });
  if (hasDuplicateName(firstLine)) throw invalid(`record 0: ${LINE_REFUSALS.duplicateKey}`, { ...at0, reason: "DUPLICATE_KEY" });
  let raw: unknown, version: unknown;
  try {
    raw = JSON.parse(firstLine);
    version = (raw as { version?: unknown } | null)?.version;
  } catch (error) {
    throw invalid(`first record is unparsable: ${messageOf(error)}`, { ...at0, ...parserCode(error), reason: "UNPARSABLE" });
  }
  const format = (Object.keys(LINE_VERSIONS) as HistoryFormat[]).find((key) => LINE_VERSIONS[key] === version);
  if (format === undefined) {
    const strict = typeof version === "string" ? undefined : strictJsonProblem(firstLine);
    if (strict !== undefined) throw invalid(`first record is unparsable: ${strict.message}`, { ...at0, ...parserCode(strict), reason: "UNPARSABLE" });
    const { reason, formatLabel } = labelled(`unknown store format ${String(version)}`, version, Object.values(LINE_VERSIONS));
    throw invalid(reason, { ...at0, reason: "UNKNOWN_FORMAT", ...(formatLabel === undefined ? {} : { formatLabel }) });
  }
  return Object.freeze({ format, raw });
};
/** Which line format a file uses (readFirstLine's selection, for callers that need only the format). */
const lineFormatOf = (firstLine: string): HistoryFormat => readFirstLine(firstLine).format;
/**
 * Every check the reference reader makes (spec 01 §E.4 step 4), for every format. Format 2 (SPEC §4): the line is plain
 * JSON (never marker-decoded, so a planted marker reaches the schema and is `EVENT_DATA_INVALID`) and `recordHash` is the
 * §4.3 chain hash of the event at `position`.
 */
const parseLine = (text: string, format: HistoryFormat, previousHash: ContentHash | null, position: number, ending?: LineEnding, first?: FirstLine, ledger?: OwnerMemoryLedger): ParsedLine => {
  // A-33 / C-37: INVALID_HISTORY (the chain-break store code) names the position of the line it refuses.
  const invalid = (reason: string, extra?: Readonly<Record<string, unknown>>): EngineError => new EngineError("INVALID_HISTORY", reason, { position, ...extra });
  const legacy = format === LEGACY_FORMAT;
  // F1C: a legacy or format-1 file is all LF or all CRLF (record 0 decides); the CR is not part of the line.
  let line = text;
  if (format !== TRELLIS2_FORMAT) {
    const cr = text.endsWith("\r");
    if (ending !== undefined && cr !== (ending === "CRLF")) throw invalid(LINE_REFUSALS.lineEnding, { reason: "LINE_ENDING" });
    if (cr) line = text.slice(0, -1);
  }
  // F1C: line 0 was scanned and parsed once by readFirstLine; its value is used here, never a second parse of it.
  const read = position === 0 && first !== undefined && first.format === format ? first : undefined;
  // F1C: a legacy or format-1 line names no member twice at any depth (format 2's scanner, A-34), checked before the value
  // is read (format 2's own parser refuses it below).
  if (format !== TRELLIS2_FORMAT && read === undefined && hasDuplicateName(line)) throw invalid(LINE_REFUSALS.duplicateKey, { reason: "DUPLICATE_KEY" });
  let record: unknown;
  try {
    if (read !== undefined) {
      // The format's own rules on that one value: A-34's grammar for format 2 (a scan, not a parse), marker decoding for format 1.
      const strict = format === TRELLIS2_FORMAT ? strictJsonProblem(line) : undefined;
      if (strict !== undefined) throw strict;
      record = format === TRELLIS_FORMAT ? reviveBigintMarkers(read.raw) : read.raw;
    } else {
      // A-34: a format-2 line is parsed strictly (no duplicate key, integers only within ±(2^53−1), no -0, no lone surrogate).
      record = format === TRELLIS2_FORMAT ? parseStrictJson(line) : legacy ? JSON.parse(line) : jsonParseWithBigints(line);
    }
  } catch (error) {
    const code = parserCode(error);
    // A member named twice is the same fault on every line of every format: the duplicate-key refusal (as on line 0 and on a
    // legacy or format-1 line), not an unparsable line. Only on this refusal path: a line that parses does no extra work. The
    // strict parser's own code is read here, since PARSER_CODES leaves DUPLICATE_KEY out (MR-430 L-8).
    if (errnoCode(error) === "DUPLICATE_KEY") throw invalid(LINE_REFUSALS.duplicateKey, { reason: "DUPLICATE_KEY" });
    throw invalid(`unparsable record: ${messageOf(error)}`, { ...code, reason: "UNPARSABLE" });
  }
  if (record === null || typeof record !== "object" || Array.isArray(record) || Object.keys(record).sort().join(",") !== RECORD_KEYS) {
    throw invalid("record must carry exactly version, previousHash, event and recordHash", { reason: "RECORD_SHAPE" });
  }
  const { version, previousHash: previous, event: stored, recordHash } = record as Record<string, unknown>;
  if (version !== LINE_VERSIONS[format]) {
    const { reason, formatLabel } = labelled(`unexpected record version ${String(version)}`, version, LINE_VERSIONS[format]);
    throw invalid(reason, { reason: "UNEXPECTED_VERSION", ...(formatLabel === undefined ? {} : { formatLabel }) });
  }
  if (previous !== previousHash) throw invalid("record hash chain mismatch", { reason: "HASH_CHAIN" });
  let event = stored;
  if (legacy) {
    event = decodeTagged(stored);
    if (JSON.stringify(encodeTagged(event, false)) !== JSON.stringify(stored)) throw invalid("noncanonical store encoding", { reason: "STORED_ENCODING" });
  }
  let hash: ContentHash;
  const mark = ledger?.failureMark();
  try {
    hash = format === TRELLIS2_FORMAT ? heldRecordHash(previousHash, event, position, ledger, "buffers") : hashCanonical({ version, previousHash, event }, hashAlgorithmOf(format));
  } catch (error) {
    const failure = mark === undefined ? undefined : ledger?.failureSince(mark);
    if (failure) throw failure.value;
    throw invalid(`record is not canonical: ${messageOf(error)}`, { reason: "EVENT_NOT_HASHABLE" });
  }
  if (recordHash !== hash) throw invalid("record integrity check failed", { reason: "RECORD_INTEGRITY" });
  // F1C: a legacy or format-1 line is exactly the line its format's writer writes for this record (legacyLineV1,
  // format1LineV1); any other spelling of the same value (whitespace, CR, escapes, number forms, member order) is refused.
  if (format !== TRELLIS2_FORMAT && line !== (legacy ? legacyLineV1(version, previous, event, recordHash) : format1LineV1(version, previous, stored, recordHash))) {
    throw invalid(LINE_REFUSALS.notCanonical, { reason: "NOT_CANONICAL" });
  }
  return { event, recordHash: hash };
};
/**
 * Format-1 writer: plain JSON (bigint markers) with every record's keys in
 * canonical order (`compareProtocolStrings`, recursively; arrays keep their
 * order), so a line does not depend on the caller's key order. Serialised by
 * hand because JS enumerates integer-like keys first whatever the insertion
 * order. Part of the frozen format-1 line form (format1LineV1): the reader
 * requires these exact bytes.
 */
const stringifySorted = (v: unknown): string => {
  if (Array.isArray(v)) return `[${v.map(stringifySorted).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const record = v as Record<string, unknown>;
    const members = Object.keys(record).sort(compareProtocolStrings).filter((key) => record[key] !== undefined)
      .map((key) => `${JSON.stringify(key)}:${stringifySorted(record[key])}`);
    return `{${members.join(",")}}`;
  }
  return jsonStringifyWithBigints(v);
};
/**
 * F1C: the format-1 line form, version 1, frozen. Every format-1 writer released (1.0.0-rc.1 to 1.0.0-rc.2.3) wrote these
 * bytes, and the reader (parseLine, parseReadOnlyRecord) requires them: the members version, previousHash, event, recordHash
 * in that order, no whitespace; the event with its keys in code-point order at every level (stringifySorted), strings and
 * numbers as JSON.stringify spells them, bigints as {"$continuity.bigint":"<decimal>"}. No newline (the file adds LF).
 * Never change it: a golden test pins it to every genuine format-1 line found (test/format1-line-form.test.mjs).
 */
export const format1LineV1 = (version: unknown, previousHash: unknown, event: unknown, recordHash: unknown): string =>
  `{"version":${JSON.stringify(version)},"previousHash":${JSON.stringify(previousHash)},"event":${stringifySorted(event)},"recordHash":${JSON.stringify(recordHash)}}`;
/**
 * F1C: the legacy (`continuity-portable-file-store/0.2`) line form, version 1, frozen: what the Continuity 0.2 reference
 * store and every IronTrellis release wrote. JSON.stringify of the record {version, previousHash, event, recordHash} in
 * that member order, the event (decoded) in tagged tuples with each record's keys inserted in code-point order and then
 * enumerated as ECMAScript does (array-index keys first, ascending). No newline. Never change it (golden test).
 */
export const legacyLineV1 = (version: unknown, previousHash: unknown, event: unknown, recordHash: unknown): string =>
  JSON.stringify({ version, previousHash, event: encodeTagged(event, true), recordHash });
/** F1C: the plain-language line refusals (MR-341: defined beside the reader allow-list, history-reader-text.ts, so every surface
 * prints the same texts). */
export { LINE_REFUSALS } from "./history-reader-text.ts";
import { LINE_REFUSALS, closedReason } from "./history-reader-text.ts";
/** F1C: the line ending of a legacy or format-1 file, decided by record 0 (docs/PLATFORMS.md §5). */
export type LineEnding = "LF" | "CRLF";
/** The ending of a line read before its LF (`undefined` for format 2, whose lines tolerate whitespace, HF1 §3). */
const endingOf = (format: HistoryFormat | undefined, line: string | Buffer | undefined): LineEnding | undefined => {
  if (format === undefined || format === TRELLIS2_FORMAT || line === undefined) return undefined;
  if (typeof line === "string") return line.endsWith("\r") ? "CRLF" : "LF";
  // A raw last line, LF included.
  return line.length >= 2 && line[line.length - 2] === 0x0d ? "CRLF" : "LF";
};
/** F1C: whether a JSON text names a member twice in one object, at any depth (format 2's strict scanner, A-34). */
const hasDuplicateName = (text: string): boolean => strictJsonProblem(text, Number.POSITIVE_INFINITY, true)?.code === "DUPLICATE_KEY";
/**
 * The record of one legacy or format-1 line, read exactly as parseLine reads it (no duplicate member, the writer's exact
 * bytes), without the chain and hash checks; INVALID_HISTORY otherwise. For callers that need one field of a line. The
 * legacy event stays in its stored (tagged) form.
 */
export const parseReadOnlyRecord = (text: string, format: HistoryFormat, first?: FirstLine): Readonly<Record<string, unknown>> => {
  if (format === TRELLIS2_FORMAT) throw invalid("format-2 lines are read with the strict parser", { reason: "WRONG_READER" });
  const line = text.endsWith("\r") ? text.slice(0, -1) : text; // a line read alone: one CR before its LF is the file's ending
  // `first`: this is line 0, already scanned and parsed once by readFirstLine.
  const read = first !== undefined && first.format === format ? first : undefined;
  if (read === undefined && hasDuplicateName(line)) throw invalid(LINE_REFUSALS.duplicateKey, { reason: "DUPLICATE_KEY" });
  let record: unknown;
  try {
    record = read !== undefined ? (format === LEGACY_FORMAT ? read.raw : reviveBigintMarkers(read.raw)) : format === LEGACY_FORMAT ? JSON.parse(line) : jsonParseWithBigints(line);
  } catch (error) { throw invalid(`unparsable record: ${messageOf(error)}`, { ...parserCode(error), reason: "UNPARSABLE" }); }
  if (record === null || typeof record !== "object" || Array.isArray(record) || Object.keys(record).sort().join(",") !== RECORD_KEYS) {
    throw invalid("record must carry exactly version, previousHash, event and recordHash", { reason: "RECORD_SHAPE" });
  }
  const { version, previousHash, event, recordHash } = record as Record<string, unknown>;
  let canonical: string;
  try { canonical = format === LEGACY_FORMAT ? legacyLineV1(version, previousHash, decodeTagged(event), recordHash) : format1LineV1(version, previousHash, event, recordHash); } catch { throw invalid(LINE_REFUSALS.notCanonical, { reason: "NOT_CANONICAL" }); }
  if (line !== canonical) throw invalid(LINE_REFUSALS.notCanonical, { reason: "NOT_CANONICAL" });
  return record as Record<string, unknown>;
};
/**
 * F1C (founder decision 3): a read-only report on every line of a legacy or format-1 history, read to the end (the open path
 * stops at the first refused line). Each affected line gets its number (1-based, as an editor shows it), its kind, whether
 * its record hash still matches its own content, and one plain sentence. The file is opened read only and nothing is written
 * (`irontrellis verify --report-lines`). A format-2 history is not reported here (its lines are checked by verify).
 */
export type HistoryLineFinding = Readonly<{
  /** 1-based, as an editor shows it. */
  line: number;
  /** 0-based, as a refusal names it ("record N"). */
  recordIndex: number;
  kind: "DUPLICATE_FIELD" | "NOT_AS_WRITTEN" | "CONTENT_CHANGED" | "LINE_ENDING" | "UNREADABLE" | "INCOMPLETE";
  recordHashMatches: boolean | null;
  sentence: string;
}>;
export type HistoryLineReport = Readonly<{
  path: string; format: HistoryFormat | null; lines: number; lineEnding: LineEnding | null; findings: readonly HistoryLineFinding[]; reportedFormats: string;
}>;
export function reportHistoryLines(path: string): HistoryLineReport {
  const bytes = readHistoryBytes(path);
  const findings: HistoryLineFinding[] = [];
  const add = (line: number, kind: HistoryLineFinding["kind"], recordHashMatches: boolean | null, sentence: string): void => { findings.push(Object.freeze({ line, recordIndex: line - 1, kind, recordHashMatches, sentence })); };
  const done = (format: HistoryFormat | null, lines: number, lineEnding: LineEnding | null): HistoryLineReport =>
    Object.freeze({ path, format, lines, lineEnding, findings: Object.freeze(findings), reportedFormats: "legacy (continuity-event/0.2) and format 1 (irontrellis-event/1)" });
  if (bytes.length === 0) return done(null, 0, null);
  const ends: number[] = [];
  for (let at = bytes.indexOf(0x0a); at !== -1; at = bytes.indexOf(0x0a, at + 1)) ends.push(at);
  const complete = ends.length > 0 && ends[ends.length - 1] === bytes.length - 1;
  if (!complete) ends.push(bytes.length);
  const text = (i: number): string | undefined => { try { return UTF8.decode(bytes.subarray(i === 0 ? 0 : ends[i - 1]! + 1, ends[i])); } catch { return undefined; } };
  const first = text(0);
  // The format the file names: line 1's "version" (the last one, if it is named twice: then line 1 is reported too).
  let format: HistoryFormat | undefined;
  try { format = (Object.keys(LINE_VERSIONS) as HistoryFormat[]).find((key) => LINE_VERSIONS[key] === (JSON.parse(first ?? "") as { version?: unknown } | null)?.version); } catch { format = undefined; }
  if (format === TRELLIS2_FORMAT) return done(format, ends.length, null);
  if (format === undefined) { add(1, "UNREADABLE", null, "Line 1 does not name a history format IronTrellis reads, so the file is not a history it can check."); return done(null, ends.length, null); }
  const ending = endingOf(format, first!)!;
  for (let i = 0; i < ends.length; i += 1) {
    const n = i + 1, raw = text(i);
    if (!complete && i === ends.length - 1) { add(n, "INCOMPLETE", null, "This last line has no line ending, so it is incomplete (for example, a write that was cut short)."); continue; }
    if (raw === undefined) { add(n, "UNREADABLE", null, "This line is not valid UTF-8 text."); continue; }
    const endingDiffers = endingOf(format, raw) !== ending;
    const endingSentence = `This line ends with ${ending === "CRLF" ? "LF" : "CRLF"}, and line 1 with ${ending}; a history uses one line ending throughout.`;
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    let record: Record<string, unknown> | undefined;
    try { const v = format === LEGACY_FORMAT ? JSON.parse(line) : jsonParseWithBigints(line); record = v !== null && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join(",") === RECORD_KEYS ? v as Record<string, unknown> : undefined; } catch { record = undefined; }
    if (record === undefined) {
      if (endingDiffers) add(n, "LINE_ENDING", null, endingSentence);
      add(n, "UNREADABLE", null, "This line is not a readable history record (not JSON, or not the four members version, previousHash, event and recordHash).");
      continue;
    }
    let event: unknown, matches: boolean;
    try {
      event = format === LEGACY_FORMAT ? decodeTagged(record.event) : record.event;
      matches = hashCanonical({ version: record.version, previousHash: record.previousHash, event }, hashAlgorithmOf(format)) === record.recordHash;
    } catch { event = undefined; matches = false; }
    if (endingDiffers) add(n, "LINE_ENDING", matches, endingSentence);
    if (hasDuplicateName(line)) {
      add(n, "DUPLICATE_FIELD", matches, "A field appears twice in this line, so other JSON readers may see a different value from the one IronTrellis checks.");
      continue;
    }
    let canonical: string | undefined;
    try { canonical = event === undefined ? undefined : format === LEGACY_FORMAT ? legacyLineV1(record.version, record.previousHash, event, record.recordHash) : format1LineV1(record.version, record.previousHash, event, record.recordHash); } catch { canonical = undefined; }
    if (line !== canonical) {
      add(n, "NOT_AS_WRITTEN", matches, matches
        ? "The record hash still matches, so the content is what was recorded, but the line's spacing, escapes, number spelling or field order differ from how it was written."
        : "The line differs from how it was written, and its record hash does not match its content: the content itself was changed.");
    } else if (!matches) {
      add(n, "CONTENT_CHANGED", false, "The line is written the way IronTrellis writes lines, but its record hash does not match its content: the content was changed.");
    }
  }
  return done(format, ends.length, ending);
}
/** Format 2 writes the event as its canonical text (SPEC §4.1) and chains with the §4.3 record hash. */
export const encodeLine = (format: HistoryFormat, previousHash: ContentHash | null, event: CanonicalEvent, position: number): { bytes: Buffer; recordHash: ContentHash } => {
  const version = LINE_VERSIONS[format];
  if (format !== TRELLIS2_FORMAT) {
    const recordHash = hashCanonical({ version, previousHash, event }, hashAlgorithmOf(format));
    return { bytes: Buffer.from(`${(format === LEGACY_FORMAT ? legacyLineV1 : format1LineV1)(version, previousHash, event, recordHash)}\n`), recordHash };
  }
  const text = canonicalEncode(event);
  const recordHash = chainRecordHash(previousHash, event, position);
  const previous = previousHash === null ? "null" : `"${previousHash}"`;
  return { bytes: Buffer.from(`{"version":"${version}","previousHash":${previous},"event":${text},"recordHash":"${recordHash}"}\n`), recordHash };
};
/**
 * 1.0.0-rc.3 (G3 R14): the exact bytes a new history of `events` is written as (genesis first), so a caller can tell
 * whether an unreadable file is a torn write of exactly these events (a prefix of these bytes) and nothing else.
 */
export const encodedHistoryBytes = (format: HistoryFormat, events: readonly CanonicalEvent[]): Buffer => {
  let previousHash: ContentHash | null = null;
  return Buffer.concat(events.map((event, position) => { const line = encodeLine(format, previousHash, event, position); previousHash = line.recordHash; return line.bytes; }));
};
/**
 * Offsets of the newline ending each line; the file must end with one. The
 * buffer is split on the byte 0x0A and never decoded as a whole: a format-1
 * history may grow to 1 GiB, past V8's maximum string length (~512 MiB).
 * Splitting on 0x0A is safe for UTF-8, whose multi-byte sequences never contain it.
 */
const verificationPositions = new WeakMap<EngineError, number>();
const lineEnds = (bytes: Buffer, firstPosition = 0): number[] => {
  const ends: number[] = [];
  for (let at = bytes.indexOf(0x0a); at !== -1; at = bytes.indexOf(0x0a, at + 1)) ends.push(at);
  if (bytes.length === 0 || bytes[bytes.length - 1] !== 0x0a) {
    const error = invalid("history file has an incomplete record", { reason: "INCOMPLETE_RECORD" });
    verificationPositions.set(error, firstPosition + ends.length);
    throw error;
  }
  return ends;
};
const checkLineLimit = (ends: readonly number[], index: number, position = index): void => {
  if (ends[index]! - (index === 0 ? 0 : ends[index - 1]! + 1) > LINE_LIMIT)
    throw invalid("LINE_TOO_LONG", { position, reason: "LINE_TOO_LONG" });
};
const historyFailurePosition = (error: unknown): number | undefined =>
  error instanceof EngineError ? ((error.detail as { position?: number } | undefined)?.position ?? verificationPositions.get(error)) : undefined;
/** Line `index` as strict UTF-8 text. */
const lineText = (bytes: Buffer, ends: readonly number[], index: number): string => {
  try {
    return UTF8.decode(bytes.subarray(index === 0 ? 0 : ends[index - 1]! + 1, ends[index]));
  } catch {
    throw invalid("not valid UTF-8", { reason: "INVALID_UTF8" });
  }
};
const lastLineOf = (bytes: Buffer): Buffer => bytes.subarray(bytes.lastIndexOf(10, bytes.length - 2) + 1);
/** Retain one overflow sentinel: longer journals cannot be used to rebuild a resumable snapshot. */
export const retainSnapshotPlanJournal = (plan: SnapshotPlan, line: SnapshotPlan["journal"][number]): void => {
  if (plan.journal.length <= SNAPSHOT_JOURNAL_LIMIT) plan.journal.push(line);
};
/** Parse and apply the lines of `bytes` onto `state`, extending `recordHashes`; the first line chains to its last entry. */
const applyLines = (state: MutableReplayState, recordHashes: ContentHash[], bytes: Buffer, ends: readonly number[], format: HistoryFormat, hooks: ReplayHooks, plan?: SnapshotPlan, fileEnding?: LineEnding, first?: FirstLine): void => {
  let previousHash = recordHashes.at(-1) ?? null;
  // F1C: the file's line ending (legacy, format 1): record 0's, or the caller's for a tail.
  let ending = fileEnding;
  for (let index = 0; index < ends.length; index += 1) {
    const position = state.events.length;
    if (format === TRELLIS2_FORMAT) checkLineLimit(ends, index, position);
    let parsed: ParsedLine;
    try {
      const text = lineText(bytes, ends, index);
      if (position === 0) ending = endingOf(format, text);
      parsed = parseLine(text, format, previousHash, position, ending, first);
    } catch (error) {
      const formatLabel = error instanceof EngineError ? (error.detail as { formatLabel?: unknown } | undefined)?.formatLabel : undefined;
      // f22 MR-190: the inner refusal's closed reason stays with the position (an output step explains it without the message).
      const innerReason = error instanceof EngineError ? (error.detail as { reason?: unknown } | undefined)?.reason : undefined;
      // MR-346: the inner reason only when it is a code of the closed set (closedReason), else READER_FAILURE.
      throw invalid(`record ${position}: ${messageOf(error)}`, { position, ...(formatLabel === undefined ? {} : { formatLabel }), reason: closedReason(innerReason) });
    }
    let result;
    try { result = applyEvent(state, parsed.event, hooks); }
    catch (cause) {
      const error = cause instanceof EngineError ? cause : invalid(messageOf(cause), { reason: "READER_FAILURE" });
      if (historyFailurePosition(error) === undefined) verificationPositions.set(error, position);
      throw error;
    }
    if (!result.ok) throw invalid(`history rejected at position ${position}: ${result.code} (${result.reason})`, { position, reason: "HISTORY_REJECTED", code: result.code });
    recordHashes.push(parsed.recordHash);
    previousHash = parsed.recordHash;
    if (plan !== undefined && format === TRELLIS2_FORMAT) {
      const changes = takeRecordChanges(state);
      if (position === plan.baseAt) { plan.baseRecords = stateRecordsOf(state).map((e) => ({ kind: e.kind, key: e.key, record: e.record })); plan.baseRoot = state.stateRoots[position]; }
      else if (position > plan.baseAt) retainSnapshotPlanJournal(plan, { position, type: result.event.type, recordHash: parsed.recordHash, changes });
    }
  }
};
// ---------------------------------------------------------------- files
/**
 * `digest`: a running SHA-256 of exactly the bytes the cached replay was parsed from (the whole file as read, then
 * each tail another writer appended). `undefined` once this instance has written (its own lines were encoded, not
 * parsed back), so `verify()` then re-parses as before.
 */
/** CHECKPOINT-READER-PINS coverage: the root that seeded each store's resume (module-internal; not on the public handle). */
const resumeRoots = new WeakMap<object, NonNullable<Loaded["resumeRoot"]>>();
/** The owner-signed root the store's last load resumed from, or `undefined` after a full replay (inspect-only diagnostic). */
export const resumeRootOf = (store: HistoryStore): Loaded["resumeRoot"] => resumeRoots.get(store);

function readHistoryFirstLineBytes(fd: number): Buffer {
  const chunks: Buffer[] = [];
  const chunk = Buffer.allocUnsafe(64 * 1024);
  for (let total = 0; ;) {
    const read = readSync(fd, chunk, 0, chunk.length, total);
    if (read === 0) break;
    const end = chunk.subarray(0, read).indexOf(10);
    chunks.push(Buffer.from(chunk.subarray(0, end === -1 ? read : end)));
    total += read;
    if (end !== -1 || total > LINE_LIMIT) break;
  }
  return Buffer.concat(chunks);
}

/**
 * f19 (r34 F1): the leading bytes of line 0 as every writer of each format spells them (legacyLineV1, format1LineV1 and
 * format 2's writer all begin `{"version":"<line version>",`). The size refusal's format hint matches these bytes only.
 */
const HELD_FORMAT_PREFIXES: readonly (readonly [HistoryFormat, Uint8Array])[] = Object.freeze((Object.keys(LINE_VERSIONS) as HistoryFormat[])
  .map((format) => Object.freeze([format, new TextEncoder().encode(`{"version":${JSON.stringify(LINE_VERSIONS[format])},`)] as const)));
/** The one block the hint reads: the longest prefix, rounded up (far below the 4 KiB bound r34 set). */
const HELD_FORMAT_BLOCK = 64;
if (HELD_FORMAT_PREFIXES.some(([, prefix]) => prefix.length > HELD_FORMAT_BLOCK)) throw new Error("HELD_FORMAT_BLOCK");
/**
 * Format hint for the size refusal. The caller retains the descriptor and its position (positioned reads from offset 0).
 * f19 (r34 F1): never reads or parses the whole first line. One dedicated block of HELD_FORMAT_BLOCK bytes, shown to the
 * caller's ledger through `charge` (the Gateway passes borrowCommandBuffers) for the read, receives the file's first bytes;
 * the hint is the format whose exact writer prefix those bytes begin with, else `undefined` (the caller keeps the walk
 * ceiling). A line the writers produced gives the same format as the full parse did; anything else gives no hint, and the
 * open that would follow refuses it anyway.
 */
export function readHeldHistoryFormat(fd: number, charge?: (views: readonly Uint8Array[]) => () => void): HistoryFormat | undefined {
  const block = dedicatedBuffer(HELD_FORMAT_BLOCK);
  const release = charge?.([block]) ?? (() => {});
  try {
    let filled = 0;
    while (filled < block.length) {
      const read = readSync(fd, block, filled, block.length - filled, filled);
      if (read === 0) break;
      filled += read;
    }
    for (const [format, prefix] of HELD_FORMAT_PREFIXES) {
      if (filled < prefix.length) continue;
      let same = true;
      for (let i = 0; i < prefix.length; i += 1) if (block[i] !== prefix[i]) { same = false; break; }
      if (same) return format;
    }
    return undefined;
  } finally { release(); }
}

/**
 * What line 0 of the history at `path` claims — its store format and the genesis event as written — read from that line
 * alone, without replaying or verifying anything (the open that follows verifies). For a caller that must name the
 * format, or the genesis domain, before it opens the history (the hook: a full replay just to learn the format was the
 * cost of every tool check). `undefined` for an absent or empty file, or a first line that does not parse.
 */
export function readGenesisLine(path: string): Readonly<{ format: HistoryFormat; event: unknown }> | undefined {
  historyReadMark("read", "history", path, "store/readGenesisLine/entry");
  let fd: number;
  try { fd = openRegularFile(path); } catch (error) { if (errnoCode(error) === "ENOENT") return undefined; throw unavailable("cannot read history", error); }
  let bytes: Buffer;
  try {
    bytes = readHistoryFirstLineBytes(fd);
  } catch (error) {
    throw unavailable("cannot read history", error);
  } finally {
    closeSync(fd);
  }
  if (bytes.length > LINE_LIMIT) throw invalid("LINE_TOO_LONG", { position: 0, reason: "LINE_TOO_LONG" });
  if (bytes.length === 0) return undefined;
  try {
    const line = UTF8.decode(bytes);
    // F1C: the line read once (readFirstLine), then held to its format's rules: A-34's grammar for format 2, the writer's
    // line form for legacy and format 1. A line that fails them gives no hint (the open that follows refuses it).
    const first = readFirstLine(line);
    const format = first.format;
    if (format === TRELLIS2_FORMAT && strictJsonProblem(line) !== undefined) return undefined;
    const stored = (format === TRELLIS2_FORMAT ? first.raw as { event?: unknown } : parseReadOnlyRecord(line, format, first)).event;
    return Object.freeze({ format, event: format === LEGACY_FORMAT ? decodeTagged(stored) : stored });
  } catch {
    return undefined;
  }
}
/** The whole file; an absent file reads as empty (I/O defects throw READ_UNAVAILABLE). */
const readHistoryBytes = (path: string): Buffer => {
  historyReadMark("read", "history", path, "store/readHistoryBytes/entry");
  try {
    const fd = openRegularFile(path);
    try { return readFileSync(fd); } finally { closeSync(fd); }
  } catch (error) {
    if (errnoCode(error) === "ENOENT") return Buffer.alloc(0);
    throw unavailable("cannot read history", error);
  }
};
/**
 * Files with at least this many records replay with their Ed25519 verifications on the verification pool
 * (crypto/parallel-verify.ts); smaller ones are not worth the hand-off.
 */
export const SPECULATIVE_REPLAY_MIN_RECORDS = 1_024;
/** A fresh replay of all `ends` lines of `bytes`: the state, or the first defect thrown. */
const replayLines = (bytes: Buffer, ends: readonly number[], format: HistoryFormat, hooks: ReplayHooks, recordHashes: ContentHash[], plan?: SnapshotPlan, created?: (state: MutableReplayState) => void, first?: FirstLine): MutableReplayState => {
    const state = createReplayState(format);
    created?.(state);
    applyLines(state, recordHashes, bytes, ends, format, hooks, plan, undefined, first);
    const incomplete = incompleteMigration(state);
    if (incomplete !== undefined)
        throw invalid(`history rejected: ${incomplete.code} (${incomplete.reason})`, { position: state.events.length, reason: "HISTORY_REJECTED", code: incomplete.code });
    return state;
};
/** Full replay of the file's bytes; content defects land in `error`. With `plan`, the snapshot material of SPEC §7.5 is collected on the way. */
const loadBytes = (bytes: Buffer, hooks: ReplayHooks, plan?: SnapshotPlan): Loaded => {
    const loaded: Loaded = { format: undefined, state: undefined, recordHashes: [], size: 0, lastLine: undefined, error: undefined };
    if (bytes.length === 0)
        return loaded;
    count("fullReplays");
    // Default engine hooks do not expose State. Keep only this replay's provisional states
    // so a refusal or discarded speculative result cannot orphan their owned backing.
    const provisional = hooks === defaultReplayHooks ? new Set<MutableReplayState>() : undefined;
    const created = (state: MutableReplayState): void => { provisional?.add(state); };
    loaded.plan = plan;
    loaded.size = bytes.length;
    loaded.lastLine = lastLineOf(bytes);
    try {
        const ends = lineEnds(bytes);
        checkLineLimit(ends, 0);
        let first;
        try {
            first = lineText(bytes, ends, 0);
        }
        catch (error) {
            throw invalid(`record 0: ${messageOf(error)}`, { position: 0, reason: "INVALID_UTF8" }); // lineText fails only on UTF-8
        }
        const firstLine = readFirstLine(first);
        const format = firstLine.format;
        loaded.format = format;
        if (bytes.length > FILE_CAPS[format])
            throw historySizeLimitError(bytes.length, FILE_CAPS[format]);
        // Large files: the signatures are verified on the pool while the replay runs; its result is kept only when every
        // one of them verified (then it is exactly the sequential result, error included), otherwise the file is replayed
        // again sequentially, which finds the exact first defect. Only with the engine's own validators: caller-supplied
        // hooks must never observe a replay whose signature answers were not yet confirmed.
        // Format 2 too (E5): the speculative run collects its snapshot material into a private plan, adopted only with its result.
        const hashes: ContentHash[] = [];
        const speculativePlan: SnapshotPlan | undefined = plan === undefined ? undefined : { baseAt: plan.baseAt, journal: [] };
        const outcome = ends.length >= SPECULATIVE_REPLAY_MIN_RECORDS && (format === TRELLIS_FORMAT || format === TRELLIS2_FORMAT) && hooks === defaultReplayHooks
            ? speculate(() => replayLines(bytes, ends, format, hooks, hashes, speculativePlan, created, firstLine))
            : { speculated: false as const };
        if (outcome.speculated && outcome.verified) {
            loaded.recordHashes = hashes;
            loaded.plan = speculativePlan;
            if (outcome.threw)
                throw outcome.error;
            loaded.state = outcome.value;
        }
        else {
            loaded.state = replayLines(bytes, ends, format, hooks, loaded.recordHashes, plan, created, firstLine);
        }
    }
    catch (error) {
        loaded.error = error instanceof EngineError ? error : invalid(messageOf(error), { reason: "READER_FAILURE" });
    }
    loaded.digest = createHash("sha256").update(bytes);
    const closeErrors: unknown[] = [];
    for (const state of provisional ?? [])
        if (state !== loaded.state)
            try {
                entityRuntime(state)?.close();
            }
            catch (error) {
                closeErrors.push(error);
            }
    if (closeErrors.length > 0) {
        if (loaded.state !== undefined && provisional?.has(loaded.state))
            try {
                entityRuntime(loaded.state)?.close();
            }
            catch (error) {
                closeErrors.push(error);
            }
        const cleanup = new AggregateError(closeErrors, "STORE_PROVISIONAL_RUNTIME_CLOSE_FAILED");
        if (loaded.error !== undefined)
            throw new AggregateError([loaded.error, cleanup], "STORE_OPERATION_AND_CLOSE_FAILED");
        throw cleanup;
    }
    return loaded;
};
/**
 * The lazily verified event array of a resumed state (SPEC §7.5 step 2, the lazy option): element `q` is parsed from
 * the file's line `q` when first read, chained from the trusted `event` record of `q−1` and required to hash to the
 * trusted record of `q` (its `recordHash` commits to the event hash); a line that does not is `INVALID_HISTORY` at that
 * read. The array has exactly `count` elements; the tail replay pushes verified events after them as usual.
 */
const lazyEvents = (bytes: Buffer, ends: readonly number[], format: HistoryFormat, records: readonly EventRecordView[], count: number, failure?: { notify?: (error: EngineError) => void; historyPath?: string }, first?: FirstLine): CanonicalEvent[] => {
  const target: (CanonicalEvent | undefined)[] = new Array<CanonicalEvent | undefined>(count);
  // A-33.2: the read that found the defect fails with INVALID_HISTORY {position}; the store discards the snapshot.
  // MR-346: every call names its closed reason (the repo guard checks each call's third argument).
  const refuse = (q: number, text: string, closed: string): never => {
    // f22 MR-190: the inner refusal's closed reason stays with the position.
    const error = invalid(`record ${q}: ${text}`, { position: q, reason: closed });
    failure?.notify?.(error);
    throw error;
  };
  // The writer's own line form (encodeLine): `{"version":V,"previousHash":P,"event":` ‖ canonical(event) ‖ `,"recordHash":R}`.
  const head = (q: number): Buffer => Buffer.from(`{"version":"${LINE_VERSIONS[format]}","previousHash":${q === 0 ? "null" : `"${records[q - 1]!.recordHash}"`},"event":`);
  const tail = (q: number): Buffer => Buffer.from(`,"recordHash":"${records[q]!.recordHash}"}`);
  /**
   * A line in exactly the writer's form, chained from the trusted record of q − 1 and naming the trusted record hash of q:
   * the event text between the two is hashed as it stands, and when its SHA-256 is the trusted record's `eventHash` and the
   * §4.3 record hash recomputed over it is the trusted `recordHash`, that text is byte for byte the canonical text the
   * owner-signed state committed to (a strictly valid JSON text: it was produced by the canonical encoder from an accepted
   * event), so `JSON.parse` of it is the event the strict parse would give. Same facts as the full path (A-33.1: both
   * hashes recomputed, never a stored string trusted), without re-validating and re-encoding text already proven
   * canonical by its hash. `undefined` — and the full path decides, with its exact error — for anything else.
   */
  const verifiedByHash = (q: number): CanonicalEvent | undefined => {
    if (format !== TRELLIS2_FORMAT) return undefined;
    const record = records[q]!, start = q === 0 ? 0 : ends[q - 1]! + 1, end = ends[q]!;
    const before = head(q), after = tail(q);
    if (end - start < before.length + after.length || bytes.compare(before, 0, before.length, start, start + before.length) !== 0 || bytes.compare(after, 0, after.length, end - after.length, end) !== 0) return undefined;
    const text = bytes.subarray(start + before.length, end - after.length);
    const eventHash = oneShotHash("sha256", text, "buffer");
    if (`0x${bytesToHex(eventHash)}` !== record.eventHash) return undefined;
    if (`0x${bytesToHex(recordHashBytes(q === 0 ? null : hexToBytes(records[q - 1]!.recordHash), eventHash, q))}` !== record.recordHash) return undefined;
    let event: { id?: unknown; type?: unknown; timestamp?: unknown; data?: unknown };
    try { event = JSON.parse(UTF8.decode(text)) as typeof event; } catch { return undefined; }
    if (event === null || typeof event !== "object" || event.id !== record.eventId || event.type !== record.type || event.timestamp !== record.timestamp) return undefined;
    return Object.freeze({ id: record.eventId, type: record.type as CanonicalEvent["type"], timestamp: record.timestamp, data: event.data as CanonicalEvent["data"] });
  };
  const verified = (q: number): CanonicalEvent => {
    const fast = q === 0 && first !== undefined ? undefined : verifiedByHash(q); // line 0: its one parse (readFirstLine)
    if (fast !== undefined) return fast;
    const record = records[q]!;
    let parsed: ParsedLine;
    // A-33.1: parseLine checks the line's `previousHash` against the trusted record of q − 1 and recomputes the record hash
    // from the recomputed event hash (it requires the line's own `recordHash` field to equal it); both recomputed hashes
    // are then compared with the trusted `event` record of q — never a stored string in place of a recomputation.
    try {
      parsed = parseLine(lineText(bytes, ends, q), format, q === 0 ? null : records[q - 1]!.recordHash, q, undefined, first);
    } catch (error) {
      return refuse(q, messageOf(error), closedReason(error instanceof EngineError ? (error.detail as { reason?: unknown } | undefined)?.reason : undefined));
    }
    const event = parsed.event as { id?: unknown; type?: unknown; timestamp?: unknown; data?: unknown };
    let recomputedEventHash: ContentHash | undefined;
    try { recomputedEventHash = eventHashOf(parsed.event); } catch { recomputedEventHash = undefined; }
    if (parsed.recordHash !== record.recordHash || recomputedEventHash !== record.eventHash || event.id !== record.eventId || event.type !== record.type || event.timestamp !== record.timestamp) {
      // MR-346: the line is consistent in itself (parseLine checked its chain and recomputed its record hash) but differs
      // from the owner-signed state the read resumed from: SNAPSHOT_MISMATCH, as resumeAt's same comparison.
      return refuse(q, "the file's line does not match the owner-signed state's event record", "SNAPSHOT_MISMATCH");
    }
    return Object.freeze({ id: record.eventId, type: record.type as CanonicalEvent["type"], timestamp: record.timestamp, data: event.data as CanonicalEvent["data"] });
  };
  // The target starts as holes: `get` verifies a line on first touch; `has` and `getOwnPropertyDescriptor` answer for the
  // holes too, so `slice`, spread, `for…of` and `Array.from` see a dense array (a resumed store's export view replays prefixes).
  const index = (key: string | symbol): number | undefined => {
    if (typeof key !== "string" || key.length > 16) return undefined;
    const q = Number(key);
    return Number.isInteger(q) && q >= 0 && q < count && String(q) === key ? q : undefined;
  };
  return new Proxy(target as CanonicalEvent[], {
    get(t, key, receiver) {
      if (failure?.historyPath !== undefined) historyReadMark("cache", "store-cache", failure.historyPath, "store/lazyEvents/entry");
      const q = index(key);
      if (q !== undefined && t[q] === undefined) t[q] = verified(q);
      return Reflect.get(t, key, receiver);
    },
    has(t, key) { return index(key) !== undefined || Reflect.has(t, key); },
    getOwnPropertyDescriptor(t, key) {
      if (failure?.historyPath !== undefined) historyReadMark("cache", "store-cache", failure.historyPath, "store/lazyEvents/entry");
      const q = index(key);
      if (q !== undefined && t[q] === undefined) t[q] = verified(q);
      return Reflect.getOwnPropertyDescriptor(t, key);
    },
  });
};
/**
 * SPEC §7.5 `CHECKPOINT_RESUME`, steps (2)–(5) (step (1), rollback detection, is `#judge` on the result, exactly as for
 * a full replay, and is never skipped). Chooses the snapshot position `S` with an owner-signed root: the pin's `/2`
 * attestation when it attests exactly `S`, else the latest `STATE_CHECKPOINT` at `S + 1` the journal records; anchors
 * trust in the file's genesis line and every owner key rotation (both parsed and chain-checked eagerly, the rotations'
 * control signatures verified), verifies the signed root's signature under the keys in force, recomputes the §7.1 root
 * from the snapshot's records (never a stored field) and requires equality, rebuilds the state, then replays the tail
 * with full validation. `undefined` whenever the snapshot cannot be used (absent, torn, ahead of the file, no signed
 * root at its position, a mismatch): the caller replays in full and rebuilds it (`SNAPSHOT_STALE`).
 */
/** Addendum A-19.1: the lines that may be `OWNER_KEYS_ROTATED` events, found by scanning every line's bytes for the type name (a parse decides). */
const ROTATION_TOKEN = Buffer.from("OWNER_KEYS_ROTATED");
const rotationLineCandidates = (bytes: Buffer, ends: readonly number[]): number[] => {
  const lines: number[] = [];
  let from = 0, line = 0;
  for (let at = bytes.indexOf(ROTATION_TOKEN, from); at !== -1; at = bytes.indexOf(ROTATION_TOKEN, from)) {
    while (line < ends.length && ends[line]! < at) line += 1;
    if (line >= ends.length) break;
    if (lines.at(-1) !== line) lines.push(line);
    from = ends[line]! + 1;
  }
  return lines;
};
const loadWithSnapshot = (path: string, bytes: Buffer, pin: PinnedHead | undefined, hooks: ReplayHooks, signer: Signer | undefined, reasons?: string[], seedPrefixDigest = false, suspects?: ReaderPin[], bindDigest = false): Loaded | CheckPrefix | undefined => {
  if (bytes.length === 0) return undefined;
  const files = readSnapshotFiles(path);
  if (files === undefined) return undefined;
  // Even on a cold open, classify a tear against the snapshot's candidate roots. Parse only
  // complete lines here. Full replay owns the original incomplete-record diagnostic and index.
  const torn = bytes[bytes.length - 1] !== 0x0a;
  const complete = torn ? bytes.subarray(0, bytes.lastIndexOf(0x0a) + 1) : bytes;
  let ends: number[], format: HistoryFormat, first: FirstLine;
  try {
    ends = lineEnds(complete);
    checkLineLimit(ends, 0);
    first = readFirstLine(lineText(bytes, ends, 0));
    format = first.format;
  } catch { return { checkPrefixThrough: 0 }; }
  if (format !== TRELLIS2_FORMAT || bytes.length > FILE_CAPS[format]) return undefined;
  const lineCount = ends.length;
  const journalEnd = files.journal.at(-1)?.position ?? files.base.position;
  if (!torn && journalEnd > lineCount - 1) return undefined;
  // Candidates with a signed root: the head the pin's attestation signs (the pin's own, or an earlier one carried forward by
  // writers without the owner key), a checkpoint at the next position of a journal line.
  const candidates: Array<{ position: number; checkpointAt?: number; cached?: ReaderPin }> = [];
  const attested = (pin?.attestation as { head?: { position?: unknown } } | null | undefined)?.head?.position;
  if (pin !== undefined && typeof attested === "number" && Number.isSafeInteger(attested) && attested >= files.base.position && attested <= Math.min(journalEnd, pin.position)) candidates.push({ position: attested });
  for (const line of files.journal) if (line.type === "STATE_CHECKPOINT" && line.position >= files.base.position + 1) candidates.push({ position: line.position - 1, checkpointAt: line.position });
  // CHECKPOINT-READER-PINS (design 01, Astra-Sec 162921Z): cache-held /2 attestations for THIS reader (its own key when it
  // holds an owner signer) within the snapshot's range are further candidates. They are untrusted: resumeAt applies every
  // check a pin attestation gets, recomputes every signed commitment, and turns a disagreeing qualified one into a suspect
  // (FULL_REPLAY, judged after the replay). The cache never replaces the pin, anchors, witnesses or the file's epochs.
  const cache = readerPinsFor(path, bytes, ends, format, signer, files.base.position, journalEnd, first);
  for (const cached of cache.entries) candidates.push({ position: cached.head.position, cached });
  // Highest position first; at one position the pin or checkpoint first, then cache entries in key order (deterministic).
  candidates.sort((a, b) => b.position - a.position || (a.cached === undefined ? 0 : 1) - (b.cached === undefined ? 0 : 1) || (a.cached?.keyId ?? "").localeCompare(b.cached?.keyId ?? ""));
  if (torn) return { checkPrefixThrough: candidates[0]?.position ?? files.base.position };
  const rotations = rotationLineCandidates(bytes, ends);
  for (const candidate of candidates) {
    const siblings = cache.entries.filter((e) => e.head.position === candidate.position);
    const loaded = resumeAt(path, bytes, ends, format, files, candidate.position, candidate.checkpointAt, pin, hooks, rotations, signer, reasons, candidate.cached, siblings, suspects, first);
    if (loaded === "FULL_REPLAY") return { checkPrefixThrough: candidate.position };
    // A disagreeing signed cache entry at this base forces FULL_REPLAY, even if another candidate would match (condition 2).
    if (suspects !== undefined && suspects.length > 0) return undefined;
    if (loaded !== undefined) {
      loaded.journalEnd = journalEnd; loaded.journalLines = files.journal.length;
      if (candidate.cached !== undefined) loaded.resumeRoot = { source: "READER_PIN", position: candidate.position, keyId: candidate.cached.keyId, ...(cache.sha256 === undefined ? {} : { readerPinsSha256: cache.sha256 }) };
      else loaded.resumeRoot = { source: candidate.checkpointAt === undefined ? "PIN" : "CHECKPOINT", position: candidate.position };
      if (seedPrefixDigest) loaded.poolDigest = createHash("sha256").update(bytes);
      else if (bindDigest) loaded.runningDigest = createHash("sha256").update(bytes);
      return loaded;
    }
  }
  return undefined;
};
/** The usable reader pins for `signer` (or any key when there is none) at positions [from, to]; never throws. */
const readerPinsFor = (path: string, bytes: Buffer, ends: readonly number[], format: HistoryFormat, signer: Signer | undefined, from: number, to: number, first?: FirstLine): Readonly<{ entries: readonly ReaderPin[]; sha256?: string }> => {
  try {
    const historyId = parseLine(lineText(bytes, ends, 0), format, null, 0, undefined, first).recordHash;
    const cachePath = readerPinsPathFor(path), read = readReaderPins(cachePath, historyId);
    if (read.status !== "OK") return { entries: [] };
    // The digest of exactly the bounded bytes the entries were parsed from (Astra-Sec 205237Z item 4): never a second read.
    const entries = read.entries.filter((e) => e.head.position >= from && e.head.position <= to && (signer === undefined || e.keyId === signer.keyId));
    return read.sha256 === undefined ? { entries } : { entries, sha256: read.sha256 };
  } catch { return { entries: [] }; }
};
/** The four hex digits after a JSON Unicode escape. An ambiguous width requires full validation. */
const escapedUnit = (line: Buffer, at: number, position: number): number => {
  const hex = line.toString("latin1", at, at + 4);
  if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw invalid("invalid Unicode escape", { position, reason: "INVALID_ESCAPE" });
  return Number.parseInt(hex, 16);
};

/** For accepted format-2 lines, key order and integer spelling preserve length. Count only the difference due to
 * inter-token whitespace and string escapes. Literal UTF-8 and each terminating LF already have the right width.
 * This scan neither materializes an event nor verifies its chain. The reader that needs a body still verifies it. */
const canonicalPrefixBytes = (bytes: Buffer, ends: readonly number[], S: number): number => {
  let size = ends[S]! + 1;
  for (let q = 0; q <= S; q++) {
    checkLineLimit(ends, q);
    const line = bytes.subarray(q === 0 ? 0 : ends[q - 1]! + 1, ends[q]);
    if (!line.includes(0x20) && !line.includes(0x09) && !line.includes(0x0d) && !line.includes(0x5c)) continue;
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const b = line[i]!;
      if (b === 0x22) quoted = !quoted;
      else if (!quoted) {
        if (b === 0x20 || b === 0x09 || b === 0x0d) size--;
      } else if (b === 0x5c) {
        const escape = String.fromCharCode(line[++i]!);
        switch (escape) {
          case '"': case "\\": break; // already canonical
          case "/": size--; break;
          case "b": case "f": case "n": case "r": case "t": size += 4; break; // C0 controls use six bytes
          case "u": {
            const unit = escapedUnit(line, i + 1, q);
            i += 4;
            if (unit >= 0xd800 && unit <= 0xdfff) {
              if (unit > 0xdbff || line[i + 1] !== 0x5c || line[i + 2] !== 0x75) throw invalid("unpaired surrogate", { position: q, reason: "UNPAIRED_SURROGATE" });
              const low = escapedUnit(line, i + 3, q);
              if (low < 0xdc00 || low > 0xdfff) throw invalid("unpaired surrogate", { position: q, reason: "UNPAIRED_SURROGATE" });
              i += 6;
              size -= 8; // twelve escape bytes become one four-byte scalar
            } else if (unit >= 0x20) {
              const width = unit === 0x22 || unit === 0x5c ? 2 : Buffer.byteLength(String.fromCharCode(unit));
              size += width - 6;
            }
            break;
          }
          default: throw invalid("invalid string escape", { position: q, reason: "INVALID_ESCAPE" });
        }
      } else if (b < 0x20) throw invalid("unescaped control character", { position: q, reason: "CONTROL_CHARACTER" });
    }
    if (quoted) throw invalid("unterminated string", { position: q, reason: "UNTERMINATED_STRING" });
  }
  return size;
};
const resumeAt = (path: string, bytes: Buffer, ends: readonly number[], format: HistoryFormat, files: NonNullable<ReturnType<typeof readSnapshotFiles>>, S: number, checkpointAt: number | undefined, pin: PinnedHead | undefined, hooks: ReplayHooks, rotations: readonly number[], signer: Signer | undefined, reasons?: string[], cached?: ReaderPin, siblings: readonly ReaderPin[] = [], suspects?: ReaderPin[], first?: FirstLine): Loaded | "FULL_REPLAY" | undefined => {
  try {
    const records = recordsAt(files, S);
    if (records === undefined) return undefined;
    // The trusted event records 0…S (contiguous) and the snapshot's owner key epochs (compared with the file's below, A-19.3).
    const eventRecords: EventRecordView[] = [];
    const claimed: Array<{ epoch: number; fromPosition: number; keys: readonly OwnerKeyLike[]; nextKeyDigests: unknown; policy: unknown }> = [];
    for (const entry of records) {
      if (entry.kind === "event") {
        const r = entry.record as Partial<EventRecordView> & { position?: unknown };
        if (typeof r.position !== "number" || typeof r.eventId !== "string" || typeof r.type !== "string" || typeof r.timestamp !== "number" || !isContentHash(r.eventHash) || !isContentHash(r.recordHash)) return undefined;
        eventRecords[r.position] = { eventId: r.eventId, type: r.type, timestamp: r.timestamp, eventHash: r.eventHash, recordHash: r.recordHash };
      } else if (entry.kind === "ownerKeyEpoch") {
        const r = entry.record as { epoch?: unknown; fromPosition?: unknown; keys?: unknown; nextKeyDigests?: unknown; policy?: unknown };
        if (typeof r.epoch !== "number" || typeof r.fromPosition !== "number" || !Array.isArray(r.keys)) return undefined;
        claimed.push({ epoch: r.epoch, fromPosition: r.fromPosition, keys: r.keys as readonly OwnerKeyLike[], nextKeyDigests: r.nextKeyDigests ?? null, policy: r.policy });
      }
    }
    if (eventRecords.length !== S + 1 || eventRecords.some((r) => r === undefined)) return undefined;
    // Astra-Sec 20261110T024621Z item 2: every journal line up to S must name the recordHash of the event at its position;
    // a line that disagrees (a flipped or swapped cache line) makes the snapshot stale (full replay), never silently used.
    for (const line of files.journal) if (line.position <= S && line.recordHash !== eventRecords[line.position]!.recordHash) return undefined;
    claimed.sort((a, b) => a.epoch - b.epoch);
    const chained = (q: number): CanonicalEvent => {
      checkLineLimit(ends, q);
      const parsed = parseLine(lineText(bytes, ends, q), format, q === 0 ? null : eventRecords[q - 1]!.recordHash, q, undefined, first);
      const record = eventRecords[q];
      const event = parsed.event as CanonicalEvent;
      if (record !== undefined && (parsed.recordHash !== record.recordHash || event.id !== record.eventId || event.type !== record.type || event.timestamp !== record.timestamp)) throw invalid(`record ${q} does not match the snapshot`, { position: q, reason: "SNAPSHOT_MISMATCH" });
      return event;
    };
    // Addendum A-19.1: the owner key epochs come from the FILE, never from the snapshot — epoch 0 from the genesis line
    // (chain-checked, with its owner approval policy as written), each later epoch from an OWNER_KEYS_ROTATED line at a
    // position ≤ S found by scanning every line, chain-checked and validated under the epoch before it by the state-free
    // rotation verifier (A-120.1 `acceptSF`: control authorization under the epoch's policy, T2, policy validity, HF1).
    const genesis = chained(0);
    if (genesis.type !== "DEPLOYMENT_INITIALIZED") return undefined;
    const domain = genesis.data.domain as TrellisDomain;
    const genesisKeys = ((genesis.data.ownerKeys as readonly OwnerKeyLike[] | undefined) ?? []) as readonly OwnerKey[];
    const genesisDigests = genesis.data.nextKeyDigests as readonly ContentHash[] | undefined;
    const genesisPolicy = genesis.data.ownerPolicy as OwnerPolicy | undefined;
    let epochs: readonly OwnerKeyEpoch[] = [Object.freeze({
      fromPosition: 0, keys: Object.freeze(genesisKeys.slice()), ...(genesisDigests === undefined ? {} : { nextKeyDigests: Object.freeze(genesisDigests.slice()) }),
      ...(genesisPolicy === undefined ? {} : { policy: genesisPolicy }),
    })];
    const openedAt: number[] = [genesis.timestamp];
    for (const r of rotations) {
      if (r > S) break;
      if (r < 1) return undefined;
      const rotation = chained(r);
      if (rotation.type !== "OWNER_KEYS_ROTATED") continue; // the token sat inside another event's text
      const before = eventRecords[r - 1]!;
      const verdict = verifyRotationEvent(rotation, {
        domain, previousHead: { hash: before.recordHash, position: r - 1, canonicalTime: before.timestamp }, epochs, openedAt, historyId: eventRecords[0]!.recordHash, algorithm: "sha256",
      });
      if (!verdict.ok) return undefined;
      epochs = verdict.epochs;
      openedAt.push(verdict.openedAt);
    }
    // Addendum A-19.3: the snapshot's ownerKeyEpoch records must equal the file-derived epochs (else SNAPSHOT_STALE: fall back).
    const sameKeys = (a: readonly OwnerKeyLike[], b: readonly OwnerKeyLike[]): boolean => a.length === b.length && a.every((k, i) => k.keyId === b[i]!.keyId && k.scheme === b[i]!.scheme && k.credential === b[i]!.credential);
    const samePolicy = (claimedPolicy: unknown, derived: OwnerPolicy | undefined): boolean => claimedPolicy === undefined || derived === undefined ? claimedPolicy === derived : canonicalEncode(claimedPolicy) === canonicalEncode(derived);
    if (claimed.length !== epochs.length || claimed.some((c, index) => c.epoch !== index || c.fromPosition !== epochs[index]!.fromPosition || !sameKeys(c.keys, epochs[index]!.keys) ||
        JSON.stringify(c.nextKeyDigests) !== JSON.stringify(epochs[index]!.nextKeyDigests ?? null) || !samePolicy(c.policy, epochs[index]!.policy))) return undefined;
    const keysAt = (position: number): readonly OwnerKey[] => ownerKeysAt(epochs, position);
    // Addendum A-19.3: a reader holding an owner signer accepts only a seeding root signed by that signer's own key.
    const signedBy = (keyId: unknown, credentialKeys: readonly OwnerKey[]): boolean => signer === undefined || (keyId === signer.keyId && credentialKeys.some((k) => k.keyId === signer.keyId && k.scheme === signer.scheme && k.credential.toLowerCase() === signer.credential.toLowerCase()));
    // The owner-signed root at exactly S (step 3): the pin's attestation of S, or the checkpoint at S + 1.
    let signedRoot: ContentHash, projectionHead: ContentHash | null, recordCount: number | undefined;
    if (checkpointAt === undefined) {
      // The pin's attestation of S, or (CHECKPOINT-READER-PINS) a cache-held /2 attestation of S for this reader.
      const attestation = (cached ?? pin?.attestation) as HeadAttestation | undefined;
      if (attestation === undefined || attestation === null || typeof attestation !== "object" || attestation.version !== HEAD_ATTESTATION_VERSION_2) return undefined;
      if (cached === undefined && (pin === undefined || pin.position < S)) return undefined;
      if (attestation.head?.position !== S || attestation.head.hash !== eventRecords[S]!.recordHash) return undefined;
      if (cached === undefined && pin!.position === S && (pin!.hash !== eventRecords[S]!.recordHash || pin!.recordHash !== eventRecords[S]!.recordHash)) return undefined;
      if (!verifyHeadAttestation(attestation, domain, keysAt(S), "sha256") || !signedBy(attestation.keyId, keysAt(S))) return undefined;
      signedRoot = attestation.stateRoot;
      projectionHead = attestation.projectionHead;
    } else {
      if (checkpointAt > ends.length - 1) return undefined;
      checkLineLimit(ends, checkpointAt);
      const checkpoint = parseLine(lineText(bytes, ends, checkpointAt), format, eventRecords[S]!.recordHash, checkpointAt).event as CanonicalEvent;
      if (checkpoint.type !== "STATE_CHECKPOINT") return undefined;
      const d = checkpoint.data as { head: { hash: ContentHash; position: number }; stateRoot: ContentHash; recordCount: number; projectionHead: ContentHash | null };
      if (d.head?.position !== S || d.head.hash !== eventRecords[S]!.recordHash || !isContentHash(d.stateRoot)) return undefined;
      const checkpointContext = { domain, previousHead: { hash: eventRecords[S]!.recordHash, position: S as U53 }, keys: keysAt(checkpointAt), algorithm: "sha256" as const };
      if (controlSignatureFailure(checkpoint, checkpointContext) !== undefined) return undefined;
      // A-19.3 (architect's reading, 9 Nov 2026): the reader's own key signed it, as the primary or as a verified additional
      // authorization (checkpointSignedFor, shared with the detector); the tail replay below checks the policy threshold.
      if (signer !== undefined && !checkpointSignedFor(checkpoint, checkpointContext, signer)) return undefined;
      signedRoot = d.stateRoot;
      projectionHead = d.projectionHead;
      recordCount = d.recordCount;
    }
    // Step 3: the root is recomputed from the records, never read from the file.
    const recomputed = recomputeRootTree(records);
    count("rootRecomputations");
    // A pin or checkpoint root that differs is a stale snapshot (as before). A cached root that differs is judged below with
    // its siblings (a qualified disagreeing one forces FULL_REPLAY and is assessed after the replay).
    if (cached === undefined && (recomputed.root !== signedRoot || (recordCount !== undefined && recomputed.count !== recordCount))) return undefined;
    // Step 4: the state from the records, reading referenced events through the lazily verified array. The projection head is
    // the signed one, except when cache entries name this base: then it is recomputed over the event records (condition 1).
    const recompute = cached !== undefined || siblings.length > 0;
    const lazyFailure: { notify?: (error: EngineError) => void; historyPath?: string } = { historyPath: path };
    const generation = new ReplayGeneration();
    const events = generation.guard(lazyEvents(bytes, ends, format, eventRecords, S + 1, lazyFailure, first));
    const canonicalBytes = canonicalPrefixBytes(bytes, ends, S);
    const state = rebuildReplayState(records, events, { ...(recompute ? {} : { projectionHead }), canonicalBytes, leaves: recomputed.leaves, tree: recomputed.tree });
    if (state.head.hash !== eventRecords[S]!.recordHash) return undefined;
    if (recompute) {
      // Condition 1: every signed commitment at the exact base, recomputed: head hash and position (checked above), canonical
      // time, stateRoot and projectionHead. Condition 2: any well-formed cache entry for this reader and base whose signature
      // verifies under the file-derived keys at S and disagrees is a suspect: no resume (FULL_REPLAY), assessed after replay.
      const actualProjection = state.genesis.projection === null ? null : (state.projectionHeads[S] ?? null);
      if (cached === undefined && (projectionHead ?? null) !== actualProjection) return undefined;
      const disagreeing: ReaderPin[] = [];
      for (const entry of siblings) {
        if (entry.head.hash !== eventRecords[S]!.recordHash || !verifyHeadAttestation(entry, domain, keysAt(S), "sha256") || !signedBy(entry.keyId, keysAt(S))) continue; // junk: discarded, no claim
        if (entry.stateRoot !== recomputed.root || entry.projectionHead !== actualProjection || entry.head.canonicalTime !== state.head.canonicalTime) disagreeing.push(entry);
      }
      if (disagreeing.length > 0) {
        suspects?.push(...disagreeing);
        reasons?.push(`a cached reader pin of position ${S} (key ${disagreeing[0]!.keyId}) disagrees with the recomputed commitments: FULL_REPLAY, assessed after the replay`);
        return undefined;
      }
      if (cached !== undefined && (cached.stateRoot !== recomputed.root || cached.projectionHead !== actualProjection || cached.head.canonicalTime !== state.head.canonicalTime)) return undefined;
    }
    const loaded: Loaded = { format, state, recordHashes: eventRecords.map((r) => r.recordHash), size: bytes.length, lastLine: lastLineOf(bytes), error: undefined, resumed: true, snapshot: "USED", generation, lazyFailure };
    count("resumes");
    // Step 5: the tail, with full validation.
    try {
      if (S < ends.length - 1) {
        const offset = ends[S]! + 1;
        applyLines(state, loaded.recordHashes, bytes.subarray(offset), ends.slice(S + 1).map((end) => end - offset), format, hooks);
      }
      const incomplete = incompleteMigration(state);
      if (incomplete !== undefined) throw invalid(`history rejected: ${incomplete.code} (${incomplete.reason})`, { position: state.events.length, reason: "HISTORY_REJECTED", code: incomplete.code });
    } catch (error) {
      // Tail validation can demand a previously unread prefix body.
      const position = historyFailurePosition(error);
      if (position !== undefined && position <= S) return "FULL_REPLAY";
      loaded.error = error instanceof EngineError ? error : invalid(messageOf(error), { reason: "READER_FAILURE" });
    }
    // Addendum A-20.1: a pin attestation seeds a resume only when signed by a key of the epoch in force at the file's CURRENT
    // head (the tail replay validated every later rotation); a key retired at or before the head validates a prefix, never a snapshot.
    if (checkpointAt === undefined && loaded.error === undefined) {
      const attestation = (cached ?? pin!.attestation) as HeadAttestation;
      const key = keysAt(S).find((k) => k.keyId === attestation.keyId)!;
      if (!ownerKeyInForce(state, state.head.position, { keyId: attestation.keyId, scheme: attestation.scheme, credential: key?.credential ?? "" })) return undefined;
      // A-101.0 (a)(b) and A-111.1 (c): under owner approval policies the signer's class at the attested head and under the
      // append epoch (in force at head + 1, A-120.0), and a single-key checkpoint threshold there. Otherwise FULL_REPLAY with the reason.
      const refusal = pinRootFailureFor(key, signer, attestation.head.canonicalTime, ownerKeyEpochAt(epochs, S)!, state.ownerKeyEpochs.at(-1)!);
      if (refusal !== undefined) { reasons?.push(`${cached === undefined ? "the pin's attestation" : `the cached reader pin (key ${cached.keyId})`} of ${S}: ${refusal}`); return undefined; }
    }
    if (signer !== undefined && loaded.error === undefined && !ownerKeyInForce(state, state.head.position, signer)) return undefined;
    return loaded;
  } catch (error) {
    if (error instanceof EngineError && error.code === "INVALID_HISTORY") return "FULL_REPLAY";
    if (ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_DEBUG_RESUME")) console.error("resume failed:", error);
    return undefined;
  }
};
/**
 * verify() without re-parsing: the bytes are exactly the ones the cached replay was parsed from (same length, same
 * SHA-256 as the running digest of every byte that replay read), so re-parsing them would reproduce the cached record
 * hashes, chain and prefix hashes line for line. Any other bytes fall through to `recheckAgainstCache`.
 */
const cachedIfUnchanged = (bytes: Buffer, cache: CachedReplay): Loaded | undefined => {
  const { format, state, recordHashes, lastLine, digest } = cache;
  if (digest === undefined || format === undefined || state === undefined || lastLine === undefined || bytes.length !== cache.size || bytes.length > FILE_CAPS[format]) return undefined;
  if (incompleteMigration(state) !== undefined || createHash("sha256").update(bytes).digest("hex") !== digest) return undefined;
  return { format, state, recordHashes: recordHashes.slice(), size: bytes.length, lastLine, error: undefined };
};
/**
 * verify() without a second replay: when the raw bytes have the cached size and
 * last line, every line is re-parsed (record hash, chain link, record shape) and
 * re-hashed into the history prefix hashes, and each must equal what the cached
 * replay recorded. Equal record hashes mean the replayed events are the file's
 * events, so the cached state stands for the chain/state check. `undefined`
 * whenever the cache cannot vouch for the bytes; the caller then replays in full.
 */
const recheckAgainstCache = (bytes: Buffer, cache: CachedReplay): Loaded | undefined => {
  const { format, state, recordHashes, lastLine } = cache;
  if (format === undefined || state === undefined || lastLine === undefined || bytes.length !== cache.size || bytes.length > FILE_CAPS[format]) return undefined;
  if (!lastLineOf(bytes).equals(lastLine) || incompleteMigration(state) !== undefined) return undefined;
  try {
    const ends = lineEnds(bytes);
    if (ends.length !== state.events.length || ends.length !== recordHashes.length) return undefined;
    const first = readFirstLine(lineText(bytes, ends, 0));
    if (first.format !== format) return undefined;
    const hasher = createHistoryHasher(format);
    let previousHash: ContentHash | null = null;
    const ending = endingOf(format, lineText(bytes, ends, 0));
    for (let position = 0; position < ends.length; position += 1) {
      const parsed = parseLine(lineText(bytes, ends, position), format, previousHash, position, ending, first);
      if (parsed.recordHash !== recordHashes[position] || hasher.push(parsed.event) !== state.eventHistoryHashes[position]) return undefined;
      previousHash = parsed.recordHash;
    }
  } catch {
    return undefined;
  }
  return { format, state, recordHashes: recordHashes.slice(), size: bytes.length, lastLine, error: undefined };
};
const readRange = (path: string, offset: number, length: number): Buffer => {
  historyReadMark("read", "history", path, "store/readRange/entry");
  const fd = openRegularFile(path);
  try {
    const bytes = Buffer.alloc(length);
    let done = 0;
    while (done < length) {
      const count = readSync(fd, bytes, done, length - done, offset + done);
      if (count === 0) throw invalid("history file shrank during read", { reason: "FILE_SHRANK" });
      done += count;
    }
    return bytes;
  } finally {
    closeSync(fd);
  }
};
/** Experimental H2 prefix hash, bounded in-memory even near the history file cap. */
const hashHistoryPrefix = (path: string, length: number): Readonly<{ digest: string; identity: BigIntStats }> => {
  historyReadMark("validation", "history", path, "store/hashHistoryPrefix/entry");
  const fd = openRegularFile(path), hasher = createHash("sha256");
  try {
    const before = fstatSync(fd, { bigint: true });
    const bytes = Buffer.allocUnsafe(Math.min(1024 * 1024, Math.max(1, length)));
    let done = 0;
    while (done < length) {
      const count = readSync(fd, bytes, 0, Math.min(bytes.length, length - done), done);
      if (count === 0) throw invalid("history file shrank during prefix hash", { reason: "FILE_SHRANK" });
      hasher.update(bytes.subarray(0, count));
      done += count;
    }
    const after = fstatSync(fd, { bigint: true }), named = statSync(path, { bigint: true });
    const stable = (a: BigIntStats, b: BigIntStats) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    if (!stable(before, after) || !stable(after, named)) throw invalid("history changed during prefix hash", { reason: "CHANGED_DURING_READ" });
    return { digest: hasher.digest("hex"), identity: after };
  } finally { closeSync(fd); }
};
/** Item 13 (DESIGN-COMPARE-01 C2, C4): today's guard, as hashHistoryPrefix judges it: device, inode, size and both times equal
 * before the read, after the read and by name. The identity after the read when it holds. */
const keptGuard = (fd: number, path: string, before: BigIntStats): BigIntStats | undefined => {
  const after = fstatSync(fd, { bigint: true }), named = statSync(path, { bigint: true });
  const stable = (a: BigIntStats, b: BigIntStats) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
  return stable(before, after) && stable(after, named) ? after : undefined;
};
/** Item 13 (C5): the seeding pass, beside hashHistoryPrefix (K1: unchanged): the same read mark, one descriptor of its own,
 * the same guard; each piece read straight into its chunk, and SHA-256 fed from that chunk. The caller compares the digest
 * with the raw pool digest and publishes the kept bytes only then. */
const seedKeptHistory = (path: string, length: number, kept: KeptHistory): Readonly<{ digest: string; identity: BigIntStats; readBytes: number }> | undefined => {
  historyReadMark("validation", "history", path, "store/hashHistoryPrefix/entry");
  count("keptSeeds");
  const fd = openRegularFile(path), hasher = createHash("sha256");
  count("keptOpens");
  try {
    const before = fstatSync(fd, { bigint: true });
    const readBytes = kept.fill(length, (target, offset, want, position) => readSync(fd, target, offset, want, position), (bytes) => { hasher.update(bytes); });
    count("keptSeedBytes", readBytes);
    const identity = keptGuard(fd, path, before);
    return identity === undefined ? undefined : { digest: hasher.digest("hex"), identity, readBytes };
  } finally { closeSync(fd); }
};
/** Item 13 (C2-C4): one full check by exact comparison with the kept bytes, on a descriptor of its own: every piece read and
 * compared, a difference never ending the reading, the guard judged at the end. The identity on a match. */
const compareKeptHistory = (path: string, length: number, kept: KeptHistory): Readonly<{ identity: BigIntStats }> | undefined => {
  historyReadMark("validation", "history", path, "store/hashHistoryPrefix/entry");
  count("keptCompares");
  const fd = openRegularFile(path);
  count("keptOpens");
  try {
    const before = fstatSync(fd, { bigint: true });
    const run = kept.compare(length, (target, offset, want, position) => readSync(fd, target, offset, want, position));
    count("keptReadBytes", run.readBytes);
    count("keptComparedBytes", run.comparedBytes);
    const identity = keptGuard(fd, path, before);
    // Said by the comparison, and counted: every byte asked for was read, and every byte was compared.
    return run.equal && run.complete && run.readBytes === length && run.comparedBytes === length && identity !== undefined ? { identity } : undefined;
  } finally { closeSync(fd); }
};
/** Item 13, tests only: set by the live seam keptStoresForTests; undefined when published. */
let keptStoresForTests: Set<HistoryStore> | undefined;
/** Prepare under the native writer lock. Only the owner calls this before sealing and dispatching. */
export function prepareRotationPublication(store: HistoryStore, base: HistoryHead, events: readonly CanonicalEvent[]) {
  return FileHistoryStore.preparePublication(store, base, events);
}
const publishingRotations = new WeakMap<HistoryStore, PendingRotationRecord>();
/** Q: the sealed record (/2 or /3) whose batch the store's next append completes, for the writer's seed (#writeNative). */
const sealedRotations = new WeakMap<HistoryStore, PendingRotationRecord>();
export function withRotationPublication<T>(store: HistoryStore, record: PendingRotationRecord, append: () => T): T {
  if (!record.publication) {
    if (sealedRotations.has(store)) return append();
    sealedRotations.set(store, record);
    try { return append(); } finally { sealedRotations.delete(store); }
  }
  if (publishingRotations.has(store)) throw rotationRepairRefusal("ROTATION_PUBLICATION_BUSY", "A rotation publication is already active.");
  publishingRotations.set(store, record);
  sealedRotations.set(store, record);
  try { return append(); } finally { publishingRotations.delete(store); sealedRotations.delete(store); }
}
/**
 * Q, the writer's seed: `record` was judged OUTSTANDING on this writer's own base before its batch was applied, in this
 * locked section. When the applied state holds the record's events at their positions, with its rotation at r under the
 * record's head hash, and the record file still reads as that record, its base judgement is remembered for those exact
 * bytes (rotation-pending.ts seedRotationBaseJudgement). Never throws: a seed only saves replays.
 */
function seedSealedBase(path: string, record: PendingRotationRecord, state: MutableReplayState): void {
  try {
    const r = record.head.position, batch = [record.event, ...(record.dispositions ?? [])];
    if (state.eventHistoryHashes[r] !== record.head.hash || !batch.every((event, index) => canonicalEncode(state.events[r + index]) === canonicalEncode(event))) return;
    const onDisk = readPendingRotation(pendingRotationPathFor(path));
    if (onDisk && canonicalEncode(onDisk) === canonicalEncode(record)) seedRotationBaseJudgement(onDisk, record.head.hash);
  } catch { /* no seed */ }
}
const fileIdentity = (stat: BigIntStats): RotationFileIdentity => Object.freeze({
  device: stat.dev.toString(), inode: stat.ino.toString(), birthtimeNs: stat.birthtimeNs.toString(),
});

/** Checks the cached prefix's landing file and tail without claiming to verify its middle. */
const cheapCachedPrefix = (path: string, length: number, lastLine: Buffer | undefined, identity: BigIntStats | undefined): boolean => {
  historyReadMark("validation", "history", path, "store/cheapCachedPrefix/entry");
  const fd = openRegularFile(path);
  try {
    const before = fstatSync(fd, { bigint: true });
    if (identity === undefined || !sameFile(before, identity) || before.size < BigInt(length)) return false;
    if (lastLine !== undefined) {
      const tail = Buffer.allocUnsafe(lastLine.length);
      let done = 0;
      while (done < tail.length) {
        const read = readSync(fd, tail, done, tail.length - done, length - tail.length + done);
        if (read === 0) return false;
        done += read;
      }
      if (!tail.equals(lastLine)) return false;
    }
    const after = fstatSync(fd, { bigint: true }), named = statSync(path, { bigint: true });
    const stable = (a: BigIntStats, b: BigIntStats) => sameFile(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    return stable(before, after) && stable(after, named);
  } finally { closeSync(fd); }
};
/** Syncs the directory holding `path` (errors propagate; skipped on Windows, which cannot fsync a directory: platform.ts). */
const fsyncDirectory = (path: string): void => {
  syncDirectorySync(dirname(path));
};
const writeFully = (fd: number, bytes: Buffer): void => {
  let done = 0;
  while (done < bytes.length) {
    const count = writeSync(fd, bytes, done, bytes.length - done);
    if (count <= 0) throw new Error("write made no progress");
    done += count;
  }
};
const rotationFenceBytes = (identity: BigIntStats): Buffer =>
  Buffer.from(JSON.stringify({ device: identity.dev.toString(), inode: identity.ino.toString() }) + "\n");
/** Called under the history writer lock. Even an unreadable existing marker keeps authority fenced. */
function persistRotationFence(path: string, identity: BigIntStats): string {
  const marker = rotationFencePath(path);
  if (!rotationFencePresent(path)) {
    const fd = openNewFileAtName(marker, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
    try {
      writeFully(fd, rotationFenceBytes(identity));
      fsyncSync(fd);
    } finally { closeSync(fd); }
  }
  fsyncDirectory(marker);
  forgetRotationBaseJudgements();
  return marker;
}
/** An operator may quarantine a damaged file even when the record or its last line is unreadable.
 * The marker's presence only withdraws authority. Its contents can never authorize recovery.
 * `confirm` runs under the writer lock, before the first write: when it throws, nothing is marked. */
export function quarantineRotationBatch(historyFile: string, confirm?: () => void): string {
  // Acquire the same lock as a normal append. Forensic open allows a torn tail and never re-pins it.
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  try {
    return store.withExclusiveWriter(() => {
      const path = store.path;
      const historyFd = openRegularFileSync(path);
      try {
        const identity = fstatSync(historyFd, { bigint: true });
        confirm?.();
        const marker = persistRotationFence(path, identity);
        if (!sameFile(identity, lstatSync(path, { bigint: true }))) {
          throw new EngineError("READ_UNAVAILABLE", "The history name changed during quarantine. Preserve the marker and both files.", { reason: "ROTATION_FILE_CHANGED" });
        }
        return marker;
      } finally { closeSync(historyFd); }
    });
  } finally { store.close(); }
}

const rotationRepairRefusal = (reason: string, message: string): EngineError =>
  new EngineError("READ_UNAVAILABLE", message, { reason });

const refusePriorUse = () => rotationRepairRefusal("ROTATION_PRIOR_USE_UNKNOWN",
    "Reopening is refused because the partial rotation may already have been used. Matching bytes and a valid seal cannot show when readers lost access. Keep this history, its pending record and quarantine marker together. Restore a known-good complete backup to a separate location and verify it against your trusted head before use.");

/** Under writer exclusion, match the physical file to its original sealed base and writer-encoded suffix.
 * A match is diagnostic. It does not prove a partial file was always fenced. */
function inspectSealedRotationBytes(path: string, fd: number) {
  const before = fstatSync(fd, { bigint: true });
  const recordPath = pendingRotationPathFor(path);
  const record = readPendingRotation(recordPath);
  if (!record?.source || !record.dispositions || !record.finalHead)
    throw rotationRepairRefusal("ROTATION_SOURCE_UNKNOWN", "The original physical source is missing from the sealed rotation. Preserve the record and quarantine.");
  const { source } = record;
  if ((!matchesRotationFile(source, before) && !(record.publication && matchesRotationFile(record.publication, before))) ||
      !sameFile(before, lstatSync(path, { bigint: true })))
    throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The named file does not uniquely match the original sealed file identity.");
  if (before.size < BigInt(source.bytes) || before.size > BigInt(FILE_CAPS[TRELLIS2_FORMAT]))
    throw rotationRepairRefusal("ROTATION_SIZE_MISMATCH", "The observed size cannot contain the original bounded history prefix.");
  const shortened = () => rotationRepairRefusal("ROTATION_FILE_CHANGED", "The file shortened during inspection.");
  // The base alone is held: its one forensic replay needs it. The bytes after it are compared streamed (DESIGN-06 finding 5).
  const base = Buffer.allocUnsafe(source.bytes);
  for (let offset = 0; offset < base.length;) {
    const n = readSync(fd, base, offset, base.length - offset, offset);
    if (n === 0) throw shortened();
    offset += n;
  }
  const baseDigest = `0x${createHash("sha256").update(base).digest("hex")}`;
  if (baseDigest !== source.sha256)
    throw rotationRepairRefusal("ROTATION_BASE_BYTES_CHANGED", "The original history prefix differs from its sealed byte digest.");
  const loaded = loadBytes(base, defaultReplayHooks);
  return releaseStoreReader(() => {
    if (loaded.error || loaded.format !== TRELLIS2_FORMAT || !loaded.state)
      throw rotationRepairRefusal("ROTATION_BASE_INVALID", "The original physical base failed full replay.");
    const assessment = assessPendingRotation(loaded.state, record);
    if (assessment.status !== "OUTSTANDING")
      throw rotationRepairRefusal("ROTATION_SEAL_INVALID", "The original base, ordered batch, head statement and owner seal could not be verified.");
    const baseRecordHash = requiredStoreValue(loaded.recordHashes.at(-1), "replayed base record hash");
    let previousHash = baseRecordHash;
    const chunks: Buffer[] = [], expectedHashes: ContentHash[] = [];
    for (const [index, event] of [record.event, ...record.dispositions!].entries()) {
      const line = encodeLine(TRELLIS2_FORMAT, previousHash, event, record.head.position + index);
      chunks.push(line.bytes);
      expectedHashes.push(line.recordHash);
      previousHash = line.recordHash;
    }
    const expected = Buffer.concat(chunks);
    if (source.bytes + expected.length > FILE_CAPS[TRELLIS2_FORMAT])
      throw rotationRepairRefusal("ROTATION_SIZE_MISMATCH", "The original base and sealed batch exceed the history file limit.");
    const observedBytes = Number(before.size) - source.bytes;
    const suffix = streamSealedBytes(fd, Number(before.size), source.bytes, expected, shortened, undefined, source.bytes);
    if (observedBytes > expected.length || !suffix.batchMatches)
      throw rotationRepairRefusal("ROTATION_BATCH_BYTES_CHANGED", "The bytes after the original base diverge from the sealed batch.");
    if (suffix.trailing) throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The file, rotation record or quarantine changed during inspection.");
    const after = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    if (![after, named].every(id => sameFile(before, id) && before.size === id.size && before.mtimeNs === id.mtimeNs && before.ctimeNs === id.ctimeNs) ||
        canonicalEncode(readPendingRotation(recordPath) ?? null) !== canonicalEncode(record) || !rotationFencePresent(path))
      throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The file, rotation record or quarantine changed during inspection.");
    const finding = { status: observedBytes === 0 ? "ORIGINAL_BASE" as const : observedBytes === expected.length ? "COMPLETE_BATCH" as const : "EXACT_PREFIX" as const,
      baseBytes: source.bytes, matchingBatchBytes: observedBytes, missingBatchBytes: expected.length - observedBytes,
      finalHead: record.finalHead! };
    return { finding, base, expected, record, baseDigest, baseRecordHash, expectedHashes };
  }, () => { if (loaded.state) entityRuntime(loaded.state)?.close(); });
}

/** Read-only corruption diagnostics. A later repair must verify the file again under its own exclusive custody. */
export function inspectRotationBatch(historyFile: string) {
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  try {
    return store.withExclusiveWriter(() => {
      if (!rotationFencePresent(store.path)) throw rotationRepairRefusal("ROTATION_NOT_QUARANTINED", "Quarantine the history before inspecting the rotation for repair.");
      const fd = openRegularFileSync(store.path, constants.O_NOFOLLOW ?? 0);
      try {
        return Object.freeze(inspectSealedRotationBytes(store.path, fd).finding);
      } finally { closeSync(fd); }
    });
  } finally { store.close(); }
}

/** Restore only the withheld private copy. The canonical history and its quarantine stay intact. */
export function repairRotationBatch(historyFile: string) {
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  try {
    return store.withExclusiveWriter(() => FileHistoryStore.repairWithheldCopy(store));
  } finally { store.close(); }
}

type RotationReopenResult = Readonly<{ status: "REOPENED"; appendedBytes: number; finalHead: HistoryHead; quarantined: false }>;
type RotationCustody = { files?: { source: number; stage: number }; armed: boolean };
const rotationCustodians = new Map<string, RotationCustody>();
const preparingCustody = new AsyncLocalStorage<RotationCustody>();

/** Supervise one new publication. Only the creating process can retain its original descriptors. */
export async function withRotationRepairCustody<T>(historyFile: string,
  work: (reopen: () => Promise<RotationReopenResult>) => Promise<T>): Promise<T> {
  const path = realpathSync(historyFile);
  if (rotationCustodians.has(path)) throw rotationRepairRefusal("ROTATION_CUSTODY_ACTIVE", "This history already has a rotation custodian.");
  const custody: RotationCustody = { armed: false };
  rotationCustodians.set(path, custody);
  let inFlight: Promise<RotationReopenResult> | undefined;
  const release = async (): Promise<RotationReopenResult> => {
    if (rotationCustodians.get(path) !== custody || !custody.files || custody.armed) throw refusePriorUse();
    const store = openHistoryStore(path, { inspect: true });
    try {
      return await store.withExclusiveWriter(() => FileHistoryStore.reopenWithheldCopy(store, custody));
    } finally { store.close(); }
  };
  const reopen = (): Promise<RotationReopenResult> => {
    if (inFlight) return inFlight;
    const attempt = release();
    inFlight = attempt;
    const clear = () => { inFlight = undefined; };
    void attempt.then(clear, clear);
    return attempt;
  };
  try {
    return await preparingCustody.run(custody, () => work(reopen));
  } finally {
    rotationCustodians.delete(path);
    // A caller can leave without awaiting its attempt. Revoke authority immediately,
    // then keep the descriptors live until its outstanding witness reads have settled.
    if (inFlight) await inFlight.catch(() => undefined);
    if (custody.files) {
      try { closeSync(custody.files.stage); } finally { closeSync(custody.files.source); }
    }
  }
}

/** The one buffer a sealed publication's byte checks hold, at any history size (DESIGN-06 finding 5). */
const PUBLICATION_CHUNK_BYTES = 1024 * 1024;
/**
 * One streamed pass over `fd` (PLAN-F5-01 checks 1 and 4; Astra-Sec 20261122T174129Z condition 3), at most
 * `PUBLICATION_CHUNK_BYTES` per read, over exactly the bytes [from, length) with no gap: each positional read continues at
 * the offset the previous one reached, however few bytes it returned, and a read that returns nothing before `length` is
 * `shortened()`. Bytes [0, prefixBytes) are hashed (only when the pass starts at 0), byte 0 read as `firstByte` when one is
 * given (the withheld private copy); bytes [prefixBytes, length) are compared, in order, with batch[0, length - prefixBytes)
 * (a file that ends inside the batch matches its prefix; one longer than the batch never does). Returns the prefix's `0x`
 * digest, byte 0 as stored, whether the bytes after the prefix are the batch's, and whether any byte follows `length`.
 */
function streamSealedBytes(fd: number, length: number, prefixBytes: number, batch: Buffer, shortened: () => EngineError, firstByte?: number, from = 0) {
  if (!(Number.isSafeInteger(length) && Number.isSafeInteger(prefixBytes) && 0 <= from && from <= length && prefixBytes <= length)) throw shortened();
  const hasher = from === 0 ? createHash("sha256") : undefined;
  const buffer = Buffer.allocUnsafe(Math.max(1, Math.min(PUBLICATION_CHUNK_BYTES, length - from)));
  let storedFirst: number | undefined;
  let batchMatches = length - Math.max(prefixBytes, from) <= batch.length;
  for (let offset = from; offset < length;) {
    const n = readSync(fd, buffer, 0, Math.min(buffer.length, length - offset), offset);
    if (!n) throw shortened();
    const chunk = buffer.subarray(0, n);
    if (offset === 0) {
      storedFirst = chunk[0];
      if (firstByte !== undefined) chunk[0] = firstByte;
    }
    const split = Math.min(n, Math.max(0, prefixBytes - offset));
    if (split > 0) hasher?.update(chunk.subarray(0, split));
    if (split < n && batchMatches) {
      const at = offset + split - prefixBytes;
      batchMatches = chunk.subarray(split).equals(batch.subarray(at, at + n - split));
    }
    offset += n;
  }
  const trailing = readSync(fd, buffer, 0, 1, length) !== 0;
  return { digest: hasher === undefined ? undefined : `0x${hasher.digest("hex")}`, storedFirst, batchMatches, trailing };
}

/** What the writer knows about the batch it publishes: the bytes its state stands for, and what it appended (PLAN-F5-01 D). */
type SealedPublicationBinding = Readonly<{
  /** Check 3: the `0x` SHA-256 of every byte the writer's state stands for (its running digest), and their count. */
  replayedDigest: string | undefined;
  replayedBytes: number;
  /** Check 2: the batch alone (`checkSealedBatch`). Throws `fail()` on any difference. */
  checkBatch: (fail: () => EngineError) => void;
}>;

/**
 * PLAN-F5-01 check 2, the batch alone (never a byte of the base; Astra-Sec condition 4): its lines parse, chained from the
 * base's last record hash (the sealed previous head) at the sealed positions, to exactly the record hashes the writer
 * appended, they are the sealed events, and the last one is the sealed final head. With the writer's live state, which has
 * applied the batch: that state stands at the sealed final head and holds the sealed events at their positions.
 */
function checkSealedBatch(record: PendingRotationRecord, batch: Buffer, baseRecordHash: ContentHash, appended: readonly ContentHash[],
  state: MutableReplayState | undefined, fail: () => EngineError): void {
  const events = [record.event, ...(record.dispositions ?? [])];
  let ends: number[];
  try { ends = lineEnds(batch); } catch { throw fail(); }
  const finalHead = record.finalHead;
  if (finalHead === undefined || ends.length !== events.length || appended.length !== events.length) throw fail();
  // The batch starts at the base the writer replayed: the sealed previous head is its last record.
  if (baseRecordHash !== record.previousHead.hash || record.head.position !== record.previousHead.position + 1) throw fail();
  let previous = baseRecordHash;
  for (const [index, event] of events.entries()) {
    let parsed: ParsedLine;
    try { parsed = parseLine(lineText(batch, ends, index), TRELLIS2_FORMAT, previous, record.head.position + index); } catch { throw fail(); }
    if (parsed.recordHash !== appended[index] || canonicalEncode(parsed.event) !== canonicalEncode(event)) throw fail();
    previous = parsed.recordHash;
  }
  // It ends at the sealed final head: the last line's record hash, at its position.
  if (previous !== finalHead.hash || record.head.position + events.length - 1 !== finalHead.position) throw fail();
  // RECORDED's conditions on the writer's applied state, with no replay from genesis: assessPendingRotation's RECORDED branch
  // re-derives the base by replaying every event before r (rotation-pending.ts), so the writer judges the record OUTSTANDING
  // on its own live base before it applies the batch (#writeNative) and the applied state is checked here.
  if (state !== undefined) {
    const r = record.head.position;
    if (canonicalEncode(state.head) !== canonicalEncode(finalHead) || state.eventHistoryHashes[r] !== record.head.hash ||
        state.eventHistoryHashes[finalHead.position] !== finalHead.hash ||
        !events.every((event, index) => canonicalEncode(state.events[r + index]) === canonicalEncode(event))) throw fail();
  }
}

/**
 * DESIGN-06 finding 5, PLAN-F5-01 option D (Astra-Sec scoped pass 20261122T174129Z): a sealed publication is verified by
 * bytes, never by a full replay in memory. `staged` (the private copy, before the rename): check 1, one streamed pass with
 * byte 0 read as the original's, exactly source.bytes + batch bytes and nothing after them, the prefix hashed against the
 * sealed source digest and the suffix byte-equal to the writer's batch (condition 3); check 3, the sealed digest and length
 * are the writer's running digest and byte count of the complete base its state stands for (conditions 1 and 2, with the
 * original's identity, size and full prefix digest checked by the caller); check 2, the batch alone (condition 4).
 * `published` (the canonical name, after the rename, under the caller's identity, lock and change checks and its fence on
 * any failure): check 4, the same streamed pass with no byte substituted (condition 5). `decide` sees byte 0 as stored
 * before any digest or batch is judged (the withheld-copy rules come first, as before).
 */
function verifySealedPublication(phase: "staged" | "published", fd: number, record: PendingRotationRecord, batch: Buffer,
  binding: SealedPublicationBinding, changed: () => EngineError, firstByte?: number, decide?: (storedFirst: number | undefined) => void): void {
  const source = requiredStoreValue(record.source, "sealed rotation source");
  const streamed = streamSealedBytes(fd, source.bytes + batch.length, source.bytes, batch, changed, firstByte);
  decide?.(streamed.storedFirst);
  if (streamed.digest !== source.sha256 || !streamed.batchMatches || streamed.trailing) throw changed();
  if (phase === "published") return;
  if (binding.replayedDigest === undefined || binding.replayedBytes !== source.bytes || binding.replayedDigest !== source.sha256) throw changed();
  binding.checkBatch(changed);
}

const publicationChanged = () => rotationRepairRefusal("ROTATION_PUBLICATION_CHANGED", "The original history, its sealed record or its prepared copy changed. Keep all evidence for explicit inspection.");

/** The staged file is already complete. Only the final rename changes the public history. */
function publishSealedRotation(path: string, record: PendingRotationRecord, bytes: Buffer, assertLock: () => void, binding: SealedPublicationBinding, requireWithheld = false): void {
  const source = record.source!, publication = record.publication!, pending = pendingRotationPathFor(path);
  const withheldName = rotationPublicationPath(pending, record.event.id);
  const armedName = withheldName + ".armed";
  const armed = lstatSync(armedName, { throwIfNoEntry: false }) !== undefined;
  let stage = armed ? armedName : withheldName;
  const changed = publicationChanged;
  let windows: WindowsPublication | undefined;
  const src = openRegularFileSync(path, constants.O_NOFOLLOW ?? 0);
  try {
    const original = fstatSync(src, BIG);
    if (!matchesRotationFile(source, original) || original.size !== BigInt(source.bytes) ||
        !matchesRotationFile(source, lstatSync(path, BIG)) || source.bytes + bytes.length > FILE_CAPS[TRELLIS2_FORMAT]) throw changed();
    const hash = hashHistoryPrefix(path, source.bytes);
    if (!matchesRotationFile(source, hash.identity) || `0x${hash.digest}` !== source.sha256) throw changed();
    if (armed && lstatSync(withheldName, { throwIfNoEntry: false }) !== undefined) throw changed();
    // f24 (Windows only): the covering approval; below, the check before arming, the publish child and its outcome.
    if (windowsRotationRules()) windows = beginWindowsPublication(path, original, publication, record.event.id, changed);
    const fd = openSync(stage, constants.O_RDWR | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    try {
      const staged = fstatSync(fd, BIG);
      if (!matchesRotationFile(publication, staged) || staged.size !== BigInt(source.bytes + bytes.length) ||
          staged.uid !== original.uid || staged.gid !== original.gid) throw changed();
      const first = Buffer.alloc(1);
      if (readSync(src, first, 0, 1, 0) !== 1 || first[0] === 0) throw changed();
      let withheld = false as boolean;
      verifySealedPublication("staged", fd, record, bytes, binding, changed, first[0], storedFirst => {
        if (storedFirst !== 0 && storedFirst !== first[0]) throw changed();
        withheld = storedFirst === 0;
        if (requireWithheld && (armed || !withheld)) throw refusePriorUse();
        if (!withheld && !armed) throw changed();
      });
      cut("rotation-publication-verified");
      const unchanged = (a: BigIntStats, b: BigIntStats) =>
        sameFile(a, b) && a.size === b.size && a.ctimeNs === b.ctimeNs && a.mtimeNs === b.mtimeNs;
      if (!unchanged(original, lstatSync(path, BIG)) || !unchanged(staged, lstatSync(stage, BIG)) ||
          canonicalEncode(readPendingRotation(pending) ?? null) !== canonicalEncode(record)) throw changed();
      assertLock();
      // f24: the check runs again before the copy is armed (or, already armed, before the publish child).
      windows?.check();
      // Permanently retire any local authority to reopen this private copy before arming it.
      const custody = rotationCustodians.get(path);
      if (custody) custody.armed = true;
      if (!armed) {
        if (lstatSync(armedName, { throwIfNoEntry: false }) !== undefined) throw changed();
        renameSync(stage, armedName);
        stage = armedName;
        fsyncDirectory(stage);
      }
      cut("rotation-publication-armed");
      if (withheld && writeSync(fd, first, 0, 1, 0) !== 1) throw changed();
      cut("rotation-publication-complete");
      fchmodSync(fd, Number(original.mode & 0o777n));
      fsyncSync(fd);
      assertLock();
      if (!sameFile(fstatSync(fd, BIG), lstatSync(stage, BIG)) || !unchanged(original, lstatSync(path, BIG))) throw changed();
      if (windows === undefined) replaceFileSync(stage, path);
      else if (windows.publish(stage, fd, () => {
        assertLock();
        if (!sameFile(fstatSync(fd, BIG), lstatSync(stage, BIG)) || !unchanged(original, lstatSync(path, BIG))) throw changed();
      }) === "other") {
        // f24: neither "replaced" nor "not replaced": the post-replace failure path. MR-281 5: the rename may have run, so the
        // refusal says the change may be in place (mayHaveCommitted), with the fence and the evidence kept.
        persistRotationFence(path, staged);
        throw new EngineError("READ_UNAVAILABLE", "The Windows publication may have replaced the history, but its outcome could not be established exactly. Keep all evidence for explicit inspection.", { reason: "ROTATION_FILE_CHANGED", mayHaveCommitted: true });
      }
      try {
        cut("rotation-publication-replaced");
        // f24: the descriptor of the armed copy is now the history's.
        if (windows !== undefined) fsyncSync(fd);
        fsyncDirectory(path);
        cut("rotation-publication-synced");
        // Reopen the canonical name after syncing the rename and verify it by bytes again (check 4).
        const published = openRegularFileSync(path, constants.O_NOFOLLOW ?? 0);
        try {
          const identity = fstatSync(published, BIG);
          if (!matchesRotationFile(publication, identity) || identity.size !== BigInt(source.bytes + bytes.length)) throw changed();
          verifySealedPublication("published", published, record, bytes, binding, changed);
          assertLock();
          if (!unchanged(identity, fstatSync(published, BIG)) || !unchanged(identity, lstatSync(path, BIG)) ||
              canonicalEncode(readPendingRotation(pending) ?? null) !== canonicalEncode(record)) throw changed();
        } finally { closeSync(published); }
        cut("rotation-publication-replayed");
      } catch (error) {
        persistRotationFence(path, staged);
        throw error;
      }
      windows?.published();
    } finally { closeSync(fd); }
  } finally { windows?.end(); closeSync(src); }
}

/** Appends `bytes`. A failure to open the file (nothing written) is `READ_UNAVAILABLE`; any later failure is thrown as is (bytes may be on disk). */
const appendBytes = (path: string, bytes: Buffer, fsync: boolean): void => {
  historyReadMark("open", "history", path, "store/appendBytes/entry");
  let fd: number;
  try {
    fd = openRegularFileForAppendSync(path, 0o600);
  } catch (error) {
    throw new EngineError("READ_UNAVAILABLE", `cannot open history ${path} for writing (nothing was written): ${messageOf(error)}`, { cause: errnoCode(error), mayHaveCommitted: false, path });
  }
  try {
    writeFully(fd, bytes);
    if (fsync) fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  if (fsync) fsyncDirectory(path);
};
/** The first number is random: a killed process's temporary file never holds the name a later process with its pid needs (in a container every command is pid 1). */
let temporaryCounter = randomInt(2 ** 40);
/** Write-to-temp + rename, so readers see either the old or the new file (the rename retries transient Windows sharing failures: platform.ts). */
const writeAtomically = (path: string, text: string, fsync: boolean, cuts?: Readonly<{ beforeReplace: string; replaced: string; synced: string }>): void => {
  const temporary = `${path}.tmp-${process.pid}-${(temporaryCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
  try {
    writeFully(fd, Buffer.from(text));
    if (fsync) fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw error;
  }
  closeSync(fd);
  if (cuts !== undefined) cut(cuts.beforeReplace);
  try {
    replaceFileSync(temporary, path);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw error;
  }
  if (cuts !== undefined) cut(cuts.replaced);
  if (fsync) fsyncDirectory(path);
  if (cuts !== undefined) cut(cuts.synced);
};
// ---------------------------------------------------------------- pinned head file
const isPin = (value: unknown): value is PinnedHead => {
  if (value === null || typeof value !== "object") return false;
  const pin = value as Record<string, unknown>;
  return pin.version === PINNED_HEAD_VERSION && isContentHash(pin.hash) && isU53(pin.position) && isU53(pin.canonicalTime) && isContentHash(pin.recordHash) && isU53(pin.pinnedAt);
};
/** `undefined` when absent; a malformed file is `ROLLBACK_DETECTED` (reason PIN_MALFORMED): the pin cannot vouch for anything. */
const readPin = (path: string): PinnedHead | undefined => {
  let text: string;
  try {
    const fd = openRegularFile(path);
    try { text = readFileSync(fd, "utf8"); } finally { closeSync(fd); }
  } catch (error) {
    if (errnoCode(error) === "ENOENT") return undefined;
    throw unavailable("cannot read pinned head", error);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  if (!isPin(parsed)) {
    const { reason, formatLabel } = labelled(`pinned head file is malformed: ${path}`, parsed !== null && typeof parsed === "object" ? (parsed as { version?: unknown }).version : undefined, PINNED_HEAD_VERSION);
    throw new EngineError("ROLLBACK_DETECTED", reason, { reason: "PIN_MALFORMED", pinPath: path, ...(formatLabel === undefined ? {} : { formatLabel }) });
  }
  const { version: _version, ...pin } = parsed as PinnedHead & { version: string };
  return Object.freeze(pin);
};
const PIN_PROBLEMS = new Set(["ROLLBACK", "MISSING", "MALFORMED"]);
const sleep = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
/**
 * The reader race (the Coordinator's ruling, 5 Nov 2026): several hooks read a history while one writes, so a read
 * can land in the middle of another process's append and see an unterminated last line. That is not damage.
 *  - If the history's writer lock names a LIVE writer (this host, this PID namespace, its PID alive: the store's own
 *    liveness rule), the reader re-reads for up to READER_SETTLE_MS (the writer-lock wait). When the line completes, it
 *    reads normally; if it doesn't, it reports STORE_BUSY naming the lock holder, never INVALID_HISTORY.
 *  - With no live writer (no lock, a dead PID, or a writer this host can't judge: another host on a shared volume,
 *    another PID namespace, an unreadable lock), nothing changes: INVALID_HISTORY "incomplete record", the documented
 *    manual recovery, and no silent repair. That fails closed where liveness is unknowable. The file is read once more
 *    first, since the writer may have finished and released its lock after the first read (then it reads normally), and
 *    if that read is still torn the lock is checked once more, since a new writer may have started in between (then
 *    the reader waits for it as above). Every writer takes the lock before it writes, so this covers each of them.
 * The partial bytes are never parsed, and nothing is ever truncated from the read path.
 */
export const READER_SETTLE_MS = 2000;
/** The holder of `path`'s writer lock when it is a live writer this process can judge; otherwise `undefined`. */
const liveWriterOf = (path: string): LockHolder | undefined => {
  let text: string;
  try {
    const fd = openRegularFile(`${path}.writer-lock`);
    try { text = readFileSync(fd, "utf8"); } finally { closeSync(fd); }
  } catch { return undefined; }
  let owner: { pid?: unknown; hostname?: unknown; createdAt?: unknown; pidNamespace?: unknown };
  try { owner = JSON.parse(text) as typeof owner; } catch { return undefined; }
  if (owner === null || typeof owner !== "object" || typeof owner.pid !== "number" || !Number.isSafeInteger(owner.pid) || owner.pid <= 0) return undefined;
  if (owner.hostname !== hostname() || !Object.hasOwn(owner, "pidNamespace") || !lockNamespaceJudgeable(owner.pidNamespace)) return undefined;
  try { process.kill(owner.pid, 0); } catch (error) { if (errnoCode(error) !== "EPERM") return undefined; }
  return Object.freeze({ pid: owner.pid, hostname: owner.hostname as string, ...(owner.createdAt === undefined ? {} : { createdAt: owner.createdAt }) });
};
const terminated = (bytes: Buffer): boolean => bytes.length === 0 || bytes[bytes.length - 1] === 0x0a;
/**
 * `read()` (the whole file, or the bytes appended since the last read), settled per the reader-race rule above: returned
 * as soon as it ends with a newline; with a live writer, read again until it does or READER_SETTLE_MS passes (then
 * STORE_BUSY); with none, read once more, and if the line is still torn, check the lock once more (a writer that started
 * in between holds it: wait for it as above); with still none, returned as is, so a torn line is INVALID_HISTORY (the
 * caller's `lineEnds`) exactly as before. `read()` must read the file afresh each time (the incremental path re-stats it).
 */
export const completeTail = (path: string, read: () => Buffer, ownsLock = false, prompt = false): Buffer => {
  // STEP-1 M7 (design r4 section 4): the test seam TAIL_TIMING times this call for a measurement; inert as published (no record).
  const timing = ownSeam(TAIL_TIMING, "tail");
  if (timing === undefined) return settleTail(path, read, ownsLock, prompt, undefined);
  const note: TailNote = { reads: 0, decision: null, wakes: [] }, startedAt = performance.now(), startedWall = Date.now();
  const report = (end: Pick<TailTimingRecord, "outcome" | "terminated" | "code" | "reason">): void => {
    timing({ path, ownsLock, prompt, startedAt, startedWall, endedAt: performance.now(), endedWall: Date.now(), reads: note.reads, decision: note.decision, wakes: note.wakes, ...end });
  };
  let bytes: Buffer;
  try { bytes = settleTail(path, () => { note.reads += 1; return read(); }, ownsLock, prompt, note); } catch (error) {
    const e = error as { code?: unknown; detail?: { reason?: unknown } } | undefined;
    report({ outcome: "threw", code: typeof e?.code === "string" ? e.code : null, reason: typeof e?.detail?.reason === "string" ? e.detail.reason : null });
    throw error;
  }
  report({ outcome: "returned", terminated: terminated(bytes) });
  return bytes;
};
type TailNote = { reads: number; decision: { at: number; kind: "wait" | "prompt-busy" } | null; wakes: { sleptAt: number; wokeAt: number; askedMs: number }[] };
const settleTail = (path: string, read: () => Buffer, ownsLock: boolean, prompt: boolean, note: TailNote | undefined): Buffer => {
  let bytes = read();
  // RULING-H2-ACCEPTANCE-01 §4 (the pooled matrix): this store holds the writer lock (a pooled revalidation runs inside it), so no
  // other writer can be mid-append: an unterminated tail is torn, judged at once exactly as a fresh open judges it, never
  // STORE_BUSY against this store's own lock.
  if (ownsLock) return bytes;
  let deadline: number | undefined;
  for (let delay = 2; ; delay = Math.min(delay * 2, 50)) {
    if (terminated(bytes)) return bytes;
    let holder = liveWriterOf(path);
    if (holder === undefined) {
      // No live writer now, but one may have completed its line and released the lock between the read and this check
      // (Astra's handoff case): one fresh read decides.
      bytes = read();
      if (terminated(bytes)) return bytes;
      // Still unterminated: either a new writer started in between (every writer takes the lock before it writes, so it
      // holds the lock now, and the reader waits for it), or no writer at all: a torn line, reported at once as before.
      holder = liveWriterOf(path);
      if (holder === undefined) return bytes;
    }
    // STEP-1-DESIGN-05-r4 L17 (MR-529): an unfinished record and a live writer seen together: the busy outcome at once, with no
    // sleep and no further read (the option of the open; off unless a caller sets it).
    if (prompt) { if (note !== undefined) note.decision = { at: performance.now(), kind: "prompt-busy" }; throw busyTail(path, holder, true); }
    if (deadline === undefined && note !== undefined) note.decision = { at: performance.now(), kind: "wait" };
    deadline ??= Date.now() + READER_SETTLE_MS;
    if (Date.now() >= deadline) throw busyTail(path, holder);
    const askedMs = Math.min(delay, Math.max(1, deadline - Date.now())), sleptAt = note === undefined ? 0 : performance.now();
    sleep(askedMs);
    note?.wakes.push({ sleptAt, wokeAt: performance.now(), askedMs });
    bytes = read();
  }
};
const busyTail = (path: string, holder: LockHolder, prompt = false): EngineError =>
  new EngineError("STORE_BUSY", `history ${path} ends with an incomplete record while a live writer (pid ${holder.pid} on ${holder.hostname}) holds ${path}.writer-lock, ${prompt ? "and this read does not wait for it" : `and it did not complete within ${READER_SETTLE_MS / 1000} s`}; nothing was read past the last complete record and nothing was changed. Try again; if it persists, check that writer`, {
    lockPath: `${path}.writer-lock`, holder, reason: "INCOMPLETE_TAIL_LIVE_WRITER",
  });
/** A format-1 or format-2 history with events after genesis must be pinned (every writer pins; only its creation can precede the first pin). */
const pinRequired = (state: MutableReplayState | undefined): boolean => state !== undefined && isTrellis(state.format) && state.events.length > 1;
/**
 * A consistent view of pin + file. A writer appends its line before it writes
 * the pin, so the pin is read FIRST: whatever the file then shows is at least as
 * long as that pin. Should the pin still be ahead, or still absent after a
 * history's first write (a slow or reordering filesystem), both are re-read a
 * bounded number of times before the gap is called a rollback.
 */
/**
 * `load` for `snapshot`: reads the file and parses it with `parse`, except when a retry finds exactly the bytes the
 * previous attempt parsed (same length and SHA-256): the result would be the same, so it is reused instead of
 * replaying the file again (a missing or rolled-back pin would otherwise cost `attempts` full replays).
 */
const rereadable = (path: string, parse: (bytes: Buffer, pin: PinnedHead | undefined) => Loaded, ownsLock: () => boolean = () => false, prompt = false): ((pin: PinnedHead | undefined) => Loaded) => {
  let previous: { size: number; digest: string; loaded: Loaded } | undefined;
  return (pin) => {
    const bytes = completeTail(path, () => readHistoryBytes(path), ownsLock(), prompt);
    if (previous !== undefined && previous.size === bytes.length && previous.digest === createHash("sha256").update(bytes).digest("hex")) return previous.loaded;
    const loaded = parse(bytes, pin);
    const digest = loaded.digest?.copy().digest("hex");
    previous = digest === undefined ? undefined : { size: bytes.length, digest, loaded };
    return loaded;
  };
};
// Ordinary replay returns Loaded with no session owner; a retained SESSION carries an exclusive owner and no raw State.
type OrdinaryLoaded104 = Loaded & { kind?: never; session?: never };
type SessionLoaded104 = { kind: "SESSION"; format: typeof TRELLIS2_FORMAT; recordHashes: ContentHash[]; size: number; lastLine: Buffer | undefined; digest: Hash; error: undefined; session: SessionEntry102; state?: never; plan?: never };
type SnapshotRead102 = OrdinaryLoaded104 | SessionLoaded104;
type SnapshotResult102<T extends SnapshotRead102> = Readonly<{ loaded: T; pin: PinnedHead | undefined; malformedPin: EngineError | undefined; status: PinnedHeadStatus }>;
const snapshot = <T extends SnapshotRead102>(headPath: string, load: (pin: PinnedHead | undefined) => T, attempts: number, delayMs: number): SnapshotResult102<T> | undefined => {
    let last: SnapshotResult102<T> | undefined;
    for (let attempt = 0; attempt < Math.max(1, attempts); attempt += 1) {
        if (attempt > 0)
            sleep(delayMs);
        let pin: PinnedHead | undefined;
        let malformedPin: EngineError | undefined;
        try {
            pin = readPin(headPath);
        }
        catch (error) {
            if (!(error instanceof EngineError && error.code === "ROLLBACK_DETECTED"))
                throw error;
            malformedPin = error;
        }
        const loaded = load(pin);
        const classify: (state: MutableReplayState | undefined) => PinnedHeadStatus = state => malformedPin !== undefined ? "MALFORMED"
            : pin === undefined ? (pinRequired(state) ? "MISSING" : "UNPINNED") : pinStatus(pin, state, loaded.recordHashes);
        const status = loaded.session === undefined ? classify(loaded.state) : loaded.session.owner.withRead(classify);
        last = { loaded, pin, malformedPin, status };
        // A pin ahead of (or missing beside) a *valid* file is worth a second look; an invalid file is reported as such regardless.
        if ((status !== "ROLLBACK" && status !== "MISSING") || loaded.error !== undefined)
            return last;
    }
    return last;
};
const pinStatus = (pin: PinnedHead, state: MutableReplayState | undefined, recordHashes: readonly ContentHash[]): PinnedHeadStatus => {
  if (state === undefined || pin.position > state.head.position) return "ROLLBACK";
  if (recordHashes[pin.position] !== pin.recordHash || state.eventHistoryHashes[pin.position] !== pin.hash) return "ROLLBACK";
  return pin.position === state.head.position ? "MATCHES" : "AHEAD";
};
/** Only the first records of a creation (no witness binding), without any file that a finished one leaves: it was cut off, or the file was cut back. */
const creationOnly = (path: string, state: MutableReplayState | undefined): boolean =>
  state !== undefined && state.format === TRELLIS2_FORMAT && state.genesis.migratedFrom === undefined && state.events.length === 2 && state.events[1]!.type === "PRINCIPAL_CREATED"
  && !["head", "state", "anchors", "witness.json"].some((name) => existsSync(`${path}.${name}`));
const CREATION_ONLY = "it holds only the first records of its creation, which was not finished, or the file was cut back to them; do not accept it as it is, because what its creation was asked to record (a witness) may be missing";
/** The error for a pin problem: each reason says what was found, never more. */
const pinProblemError = (status: PinnedHeadStatus, path: string, headPath: string, pin: PinnedHead | undefined, malformed: EngineError | undefined, state: MutableReplayState | undefined): EngineError => {
  if (status === "MALFORMED") return malformed ?? new EngineError("ROLLBACK_DETECTED", `pinned head file is malformed: ${headPath}`, { reason: "PIN_MALFORMED", pinPath: headPath });
  if (status === "MISSING" && creationOnly(path, state)) {
    return new EngineError("ROLLBACK_DETECTED", `history ${path} has no pinned head (pin missing: ${headPath}): ${CREATION_ONLY}`, { reason: "PIN_MISSING", pinPath: headPath, observedHead: state?.head, creationOnly: true });
  }
  if (status === "MISSING") {
    return new EngineError("ROLLBACK_DETECTED",
      `history ${path} has events after genesis but its pinned head is missing (pin missing: ${headPath}); deleting the pin hides a truncation, so the file is not trusted. Open with acceptRollback to re-pin it as it is`,
      { reason: "PIN_MISSING", pinPath: headPath, observedHead: state?.head });
  }
  return new EngineError("ROLLBACK_DETECTED", `history ${path} does not contain its pinned head (pinned position ${pin!.position}, file position ${state?.head.position ?? "none"}): events were removed or replaced`,
    { reason: "BEHIND_PIN", pinPath: headPath, pinnedHead: pin, observedHead: state?.head });
};
const pinRootMismatchError = (attestation: HeadAttestation, state: MutableReplayState, path: string, headPath: string, pin: PinnedHead): EngineError => {
  const head = attestation.head;
  return new EngineError("ATTESTED_STATE_ROOT_MISMATCH",
      `the pinned head of history ${path} (${headPath}) carries a valid owner attestation of position ${head.position} whose stateRoot or projectionHead is not this history's at that position: the owner key signed a state this history does not have`,
      { reason: "PIN", pinPath: headPath, pinnedHead: pin, observedHead: state.head, attestedHead: { hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }, attestedStateRoot: (attestation as { stateRoot?: unknown }).stateRoot, stateRoot: rootAt(state, head.position) });
};
/**
 * The owner's word for the pin, checked on open (format 1, events after
 * genesis): the pin must carry an attestation by a genesis owner key over a
 * head that is a prefix of the file (position at most the file head, the same
 * history hash there). Every field of a pin is public, so a pin without it can
 * be written by anyone who can write the directory, at any truncated head. The
 * attested head may trail the pin (`PIN_ATTESTED_EARLIER` in `verify()`): writers
 * without the owner key, and an asynchronous signer until it answers, carry the
 * previous attestation forward. `undefined` when the pin is acceptable.
 */
const attestationProblem = (pin: PinnedHead, state: MutableReplayState | undefined, path: string, headPath: string): EngineError | undefined => {
  if (state === undefined || !pinRequired(state)) return undefined;
  const attestation = pin.attestation;
  const where = { pinPath: headPath, pinnedHead: pin, observedHead: state.head };
  if (attestation === undefined) {
    return new EngineError("ROLLBACK_DETECTED",
      `history ${path} has events after genesis but its pinned head (position ${pin.position}, ${headPath}) carries no owner attestation; every field of an unattested pin is public, so it cannot rule out a truncation. Open with acceptRollback to re-pin it as it is, or allowUnpinned to read it`,
      { reason: "PIN_UNATTESTED", ...where });
  }
  if (!verifyHeadAttestationAt(attestation, state)) {
    return new EngineError("ROLLBACK_DETECTED", `the pinned head of history ${path} (${headPath}) carries an attestation that is not a valid signature by an owner key of this history`,
      { reason: "PIN_ATTESTATION_INVALID", ...where });
  }
  const head = attestation.head;
  if (head.position > state.head.position || state.eventHistoryHashes[head.position] !== head.hash) {
    return new EngineError("ROLLBACK_DETECTED",
      `the pinned head of history ${path} carries an owner attestation of position ${head.position}, which is not a prefix of the file (head position ${state.head.position}): events the owner vouched for were removed or replaced`,
      { reason: "PIN_ATTESTED_NOT_PREFIX", ...where, attestedHead: { hash: head.hash, position: head.position, canonicalTime: head.canonicalTime } });
  }
  // Addendum A-20.3: a valid owner signature over a root the history does not have at that position is misuse evidence (checked
  // by every opener that replayed; a resumed state matched the root at the attested position itself, or holds no earlier root).
  if (attestedRootMismatch(attestation, state, head.position)) {
    return pinRootMismatchError(attestation, state, path, headPath, pin);
  }
  return undefined;
};
/**
 * The anchor logs' view on open and in `repin()`: every head a log holds must
 * be a prefix of the file, exactly as `verify()` judges it (`checkAnchorLogs`).
 * A head past the file or off its history is a rollback (`ANCHOR_LOG_ROLLBACK`); a
 * log that exists but cannot be read cannot rule one out (`ANCHOR_LOG_UNREADABLE`).
 * Entries no owner key signed are left to `verify()` (`ANCHOR_LOG_INVALID`): anyone
 * who can write the log can add them, so they prove nothing either way.
 */
type AnchorLogProblems102 = Readonly<{ rollback?: EngineError; unreadable?: EngineError }>;
const anchorLogProblems: (path: string, state: MutableReplayState | undefined, format: HistoryFormat | undefined, logs: readonly import("./anchor.ts").AnchorTarget[], checker?: typeof checkAnchorLogs | typeof checkInspectAnchorFindings) => AnchorLogProblems102 = (path, state, format, logs, checker = checkAnchorLogs) => {
    if (format === LEGACY_FORMAT)
        return {};
    const check = checker(logs, state, format);
    const misuse = "heads" in check ? check.heads.find((head) => head.status === "STATE_ROOT_MISMATCH") : check.firstRootMismatch;
    if (misuse !== undefined) {
        // Addendum A-20.3: fail closed on open; `verify()` reports it as a failure line.
        const rollback = new EngineError("ATTESTED_STATE_ROOT_MISMATCH", `anchor log ${misuse.location ?? misuse.log} holds a valid owner attestation of position ${misuse.head.position} (key ${misuse.keyId}) whose stateRoot or projectionHead is not this history's at that position: the owner key signed a state this history does not have`, { reason: "ANCHOR_LOG", ...(misuse.location === undefined ? {} : { anchorLogPath: misuse.location }), anchoredHead: misuse.head, observedHead: state?.head });
        return { rollback };
    }
    const removed = "heads" in check ? check.heads.find((head) => head.status === "NEWER_THAN_FILE" || head.status === "NOT_A_PREFIX") : check.firstRollback;
    const where: (location: string | undefined, name: string) => string = (location, name) => (location === undefined ? name : `${name} ${location}`);
    const rollback = removed === undefined ? undefined : new EngineError("ROLLBACK_DETECTED", `anchor log ${where(removed.location, removed.log)} holds an owner-attested head at position ${removed.head.position} that ${removed.status === "NEWER_THAN_FILE" ? "is past the end of" : "is not a prefix of"} history ${path} (${state === undefined ? "empty" : `head position ${state.head.position}`}): events were removed or replaced`, { reason: "ANCHOR_LOG_ROLLBACK", ...(removed.location === undefined ? {} : { anchorLogPath: removed.location }), anchoredHead: removed.head, observedHead: state?.head });
    const failure = "failures" in check ? check.failures.find((line) => line.startsWith("ANCHOR_LOG_UNREADABLE: ")) : check.firstUnreadable;
    const location = logs.find((log) => log.location !== undefined && failure?.includes(log.location))?.location;
    const unreadable = failure === undefined ? undefined
        : new EngineError("ANCHOR_LOG_UNREADABLE", failure.slice("ANCHOR_LOG_UNREADABLE: ".length), { reason: "ANCHOR_LOG_UNREADABLE", ...(check.overlongLine === undefined ? {} : { cause: "LINE_TOO_LONG", line: check.overlongLine }), ...(location === undefined ? {} : { anchorLogPath: location }) });
    return { ...(rollback === undefined ? {} : { rollback }), ...(unreadable === undefined ? {} : { unreadable }) };
};
/** Format 2 (SPEC §7.4): the state root and projection head the attestation of `head` commits to; `undefined` for other formats. */
const attestationCommitment = (state: MutableReplayState, head: HistoryHead): Readonly<{ stateRoot: ContentHash; projectionHead: ContentHash | null }> | undefined => {
  if (!isFormat2(state.format)) return undefined;
  const stateRoot = rootAt(state, head.position), projectionHead = projectionHeadAt(state, head.position);
  return stateRoot === undefined || projectionHead === undefined ? undefined : { stateRoot, projectionHead };
};
/** The pin attests exactly `head` with a valid owner signature. */
const attestsExactly = (pin: PinnedHead | undefined, head: HistoryHead, state: MutableReplayState): boolean =>
  // The pin file is public: its attestation may be any JSON value (null included), never trusted for its shape.
  pin?.attestation !== undefined && pin.attestation !== null && typeof pin.attestation === "object" && pin.hash === head.hash && pin.position === head.position && pin.attestation.head?.hash === head.hash && pin.attestation.head.position === head.position &&
  verifyHeadAttestationAt(pin.attestation, state);
/** A pin attestation that `verify()` can accept: owner-signed, covering a head at or before the pin that is a prefix of the file. */
const attestationCovers = (attestation: HeadAttestation, pin: PinnedHead, state: MutableReplayState): boolean => {
  if ((attestation as unknown) === null || typeof attestation !== "object") return false; // e.g. `"attestation": null` in a planted pin
  const head = (attestation as { head?: unknown }).head as Partial<HistoryHead> | undefined;
  return head !== null && typeof head === "object" && typeof head.position === "number" && Number.isSafeInteger(head.position) && head.position <= pin.position &&
    state.eventHistoryHashes[head.position] === head.hash;
};
let reclaimCounter = 0;
/**
 * Same file by device and inode, compared as bigints: on Windows the inode is the 64-bit NTFS file id, which a
 * double rounds once its sequence number is past 31, so two lock files in neighbouring MFT records could compare equal.
 */
const sameFile = (a: BigIntStats | undefined, b: BigIntStats | undefined): boolean => a !== undefined && b !== undefined && a.ino === b.ino && a.dev === b.dev;
const BIG = { bigint: true } as const;
// ---------------------------------------------------------------- the store
const isThenable = (value: unknown): value is PromiseLike<unknown> =>
  value !== null && typeof value === "object" && typeof (value as { then?: unknown }).then === "function";
// Experimental pool-only prefix check; not part of the public store API.
const POOL_PREFIX_CHECKS = new WeakMap();
const POOL_BOUNDARY_CHECKS = new WeakMap();
/**
 * Which way a store's last full check of its history file took: compared with the kept bytes, seeded (hashed while filling them), or
 * hashed, with the reason. It names the attempt, not its success: a check that failed or read too little is reported in the same way.
 * An observation for a host's status and warnings: the file's length cannot tell it, and no check, bound or answer of Core's depends
 * on it. bytes is the length the check was asked for; needBytes is what keeping it would be charged on its own, one scratch included;
 * limitBytes is the bound.
 */
export type HistoryCheck = Readonly<{ how: "compared" | "seeded" | "hashed"; reason?: KeptHistoryReason; bytes: number; needBytes: number; limitBytes: number; milliseconds: number }>;
const HISTORY_CHECKS = new WeakMap<object, () => HistoryCheck | undefined>();
/** The clock of that observation; NaN where the host has no working one. */
const observationClock = (): number => { try { return performance.now(); } catch { return NaN; } };
/** Of a store, or of a gateway's shared handle (openGatewaySharedCore). Undefined: not known, as before the first full check. */
export const historyCheckOf = (of: object): HistoryCheck | undefined => HISTORY_CHECKS.get(of)?.();
/** Lets historyCheckOf answer for a handle that hands out no store; the handle itself, its keys included, stays as it is. */
export const withHistoryCheck = <T extends object>(handle: T, read: () => HistoryCheck | undefined): T => { HISTORY_CHECKS.set(handle, read); return handle; };
export function enablePooledPrefixChecks(store: HistoryStore): void {
  const enable = POOL_PREFIX_CHECKS.get(store);
  if (enable === undefined) throw new EngineError("READ_UNAVAILABLE", "pooled history prefix check is unavailable");
  enable();
}
/** The only boundary-mode constructor returns the opaque composite, never a raw store. */
export async function openGatewaySharedCore(input: SharedCoreOptions) {
  const options = captureSharedOptions(input);
  requireCondition(options !== null && typeof options === "object" && options.acceptRollback !== true && options.inspect !== true, "INVALID_INPUT");
  identifier(options.session);
  requireCondition(typeof options.signHash === "function" && (options.inspectOperation === undefined || typeof options.inspectOperation === "function"));
  capturePolicy(options.additionalPolicy);
  const capturedConfig = configuration(options);
  const opened: { identity?: Readonly<{ format: HistoryFormat; historyId: ContentHash | undefined }> } = {};
  let historyPath = capturedConfig.historyFile;
  // Open the one owned store directly. The generic owner's `openStore`
  // rejects an as-yet-unknown format as READ_UNAVAILABLE before replay can
  // report a torn tail. Here INIT must preserve that integrity refusal.
  const store = openHistoryStore(capturedConfig.historyFile, {
    trust: "FULL_REPLAY", ...(capturedConfig.historyId === undefined ? {} : { historyId: capturedConfig.historyId }),
    allowUnpinned: capturedConfig.allowUnpinned, readOnlyFormats: true,
    ...(capturedConfig.signer === undefined ? {} : { signer: capturedConfig.signer }),
    ...(capturedConfig.witness === undefined ? {} : { witness: capturedConfig.witness }),
    // The existing full-reader identity hook sees accepted replay data, not
    // line-0 claims. No state/map escapes; use these scalars only after open
    // completes its local judgments. The composite still owns the witness gate.
    expectIdentity(state: import("./types.ts").ReplayState | undefined) {
      if (state === undefined) return undefined;
      const observed = state.eventHistoryHashes[0];
      const previous = opened.identity;
      if (previous === undefined) opened.identity = { format: state.format, historyId: observed };
      else if (observed !== undefined && observed !== previous.historyId) {
        return new EngineError("HISTORY_IDENTITY_MISMATCH", `history ${historyPath} is not the expected history: its genesis line hashes to ${observed}, not ${previous.historyId}`, {
          expected: previous.historyId, observed,
        });
      }
      return undefined;
    },
  });
  historyPath = store.path;
  leaveKeyChange(store); // an interrupted owner key change is settled by an owner command, never by the gateway
  try {
    // readGenesisLine remains a bounded hint. With no accepted state, surface
    // the full reader's cached error/HISTORY_EMPTY before any classification.
    // Valid format-2 witness-backed opens keep the existing asynchronous check
    // in the composite constructor, without an earlier state() read.
    if (opened.identity === undefined || opened.identity.format !== TRELLIS2_FORMAT) store.state();
    const identity = opened.identity;
    requireCondition(identity !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
    // A gateway may separately open an explicitly opted-in older history for
    // read-only enforcement, but only after this full reader validated it.
    if (identity.format !== TRELLIS2_FORMAT) throw new EngineError("FORMAT_READ_ONLY", "shared gateway owner requires format 2", {
      reason: identity.format === LEGACY_FORMAT ? "LEGACY" : "FORMAT_1",
    });
    const historyId = identity.historyId;
    requireCondition(historyId !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
    const config = Object.freeze({ ...capturedConfig, historyId: capturedConfig.historyId ?? historyId });
    enablePooledPrefixChecks(store);
    const enable = POOL_BOUNDARY_CHECKS.get(store);
    if (enable === undefined) throw new EngineError("READ_UNAVAILABLE", "boundary validation is unavailable");
    enable();
    // The composite owns cleanup of its own asynchronous initialization errors.
    return gatewaySharedCoreForStore(options, config, store);
  } catch (error) {
    try { await store.attestationsSettled(); } catch { /* preserve initialization failure */ }
    try { store.close(); } catch { /* preserve initialization failure */ }
    throw error;
  }
}
/** A signed operator owns one history until all admitted work has drained. */
export async function openRelayOperator(input: RelayOperatorOptions, host: RelayOperatorHost) {
    const options = captureSharedOptions(input), capturedHost = captureSharedOptions(host);
    requireCondition(options !== null && typeof options === "object" &&
        !("acceptRollback" in options) && !("inspect" in options), "INVALID_INPUT");
    identifier(options.session);
    requireCondition(typeof options.signHash === "function", "INVALID_INPUT");
    // A competing operator may be completing its short synchronous append. Wait
    // within this bound, then revalidate/CAS against the actual resulting head.
    const config = configuration(options), store = openStore(config, true, 1000);
    try {
        return await relayOperatorForStore(options, capturedHost, config, store);
    }
    catch (error) {
        try {
            await store.attestationsSettled();
        }
        catch { /* preserve initialization failure */ }
        try {
            store.close();
        }
        catch { /* preserve initialization failure */ }
        throw error;
    }
}
const SESSIONS = new WeakMap();
// writer-wait.ts waits for these sessions' locked sections by their settle signal (one lookup, set once).
setLockedSectionsLookup((store) => (SESSIONS.get(store) as WitnessSession | undefined)?.lockedSectionsSettled());
/** The witness session of a store (host plumbing for the owner API; not exported from the package root). */
export function witnessSessionOf(store: HistoryStore): WitnessSession | undefined {
    return SESSIONS.get(store);
}
type SessionStorePort105 = Readonly<{ read: <Result>(operation: (state: MutableReplayState | undefined) => Result) => Result; diagnostics: () => unknown }>;
const SESSION_STORE_PORTS = new WeakMap<object, SessionStorePort105>();
// Private source-policy selector only; never an authentication/capture capability.
const MUTABLE_SESSION_OPTIONS = new WeakSet();
const sessionConflict = () => new EngineError("HISTORY_CONFLICT", "original history changed during session adoption", { reason: "CHANGED_DURING_RUN" });
const attachSessionCleanup: (primary: unknown, cleanup: unknown) => void = (primary, cleanup) => {
    if (primary instanceof Error && Object.isExtensible(primary)) {
        try {
            const prior = Object.getOwnPropertyDescriptor(primary, "cleanupError");
            if (prior === undefined || "value" in prior) {
                Object.defineProperty(primary, "cleanupError", { configurable: true, value: prior === undefined ? cleanup : new AggregateError([prior.value, cleanup], "SESSION_MULTIPLE_CLEANUP_FAILURES") });
                return;
            }
        } catch {}
    }
    throw new AggregateError([primary, cleanup], "SESSION_PRIMARY_AND_CLEANUP_FAILURE");
};
type SessionEntry102 = { owner: import("./mem-internal/root-loaded-binding.ts").BoundRootOwner105; released: boolean };
/** Private factory provenance; no caller flags/State can install a producer. */
const EXPERIMENTAL_ORDINARY_MEMORY=new WeakMap<object,(expected:Record<string,unknown>)=>ExperimentalOrdinaryMemoryReport>();
export function takeExperimentalOrdinaryStoreMemoryReport(store:unknown,expectedHead:unknown):ExperimentalOrdinaryMemoryReport{
 if(store===null||typeof store!=='object')throw experimentalMemoryUnavailable();
 const read=EXPERIMENTAL_ORDINARY_MEMORY.get(store);if(read===undefined)throw experimentalMemoryUnavailable();
 const expected=record(expectedHead,['hash','position','canonicalTime']);return read(expected);
}
class FileHistoryStore {
    static repairWithheldCopy(store: FileHistoryStore) {
        store.#assertLockOwned();
        const path = store.path;
        const marker = rotationFencePath(path);
        const fence = lstatSync(marker, { bigint: true, throwIfNoEntry: false });
        if (!fence?.isFile() || fence.nlink !== 1n)
            throw rotationRepairRefusal("ROTATION_NOT_QUARANTINED", "Repair requires an existing regular quarantine marker.");
        const src = openRegularFileSync(path, constants.O_NOFOLLOW ?? 0);
        try {
            const original = fstatSync(src, BIG);
            const { finding, base, expected, record } = inspectSealedRotationBytes(path, src);
            if (finding.status !== "ORIGINAL_BASE" || !record.source || !matchesRotationFile(record.source, original) || !record.publication)
                throw refusePriorUse();
            const pending = pendingRotationPathFor(path);
            const stage = rotationPublicationPath(pending, record.event.id);
            const armed = stage + ".armed";
            const initial = lstatSync(stage, { bigint: true, throwIfNoEntry: false });
            if (!initial || !matchesRotationFile(record.publication, initial) || lstatSync(armed, { throwIfNoEntry: false }))
                throw refusePriorUse();
            const fd = openSync(stage, constants.O_RDWR | constants.O_APPEND | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
            try {
                const total = base.length + expected.length;
                const changed = () => rotationRepairRefusal("ROTATION_FILE_CHANGED", "Rotation repair evidence changed. Preserve the quarantine.");
                const stable = (a: BigIntStats, b: BigIntStats) => sameFile(a, b) && a.size === b.size &&
                    a.ctimeNs === b.ctimeNs && a.mtimeNs === b.mtimeNs;
                const checkCustody = (snapshot: BigIntStats) => {
                    store.#assertLockOwned();
                    if (!stable(snapshot, fstatSync(fd, BIG)) || !stable(snapshot, lstatSync(stage, BIG)) ||
                        !matchesRotationFile(record.publication!, snapshot) || !stable(original, lstatSync(path, BIG)) ||
                        !stable(fence, lstatSync(marker, BIG)) || lstatSync(armed, { throwIfNoEntry: false }) ||
                        canonicalEncode(readPendingRotation(pending) ?? null) !== canonicalEncode(record)) throw changed();
                };
                // The same streamed byte checks as a publication (DESIGN-06 finding 5): never the whole copy in memory.
                const readStage = (size: number) => {
                    const streamed = streamSealedBytes(fd, size, base.length, expected, changed, base[0]);
                    if (streamed.storedFirst !== 0) throw refusePriorUse();
                    if (streamed.digest !== record.source!.sha256 || !streamed.batchMatches)
                        throw rotationRepairRefusal("ROTATION_BATCH_BYTES_CHANGED", "The withheld copy differs from the sealed bytes.");
                    if (streamed.trailing) throw changed();
                };
                checkCustody(initial);
                if (initial.size < BigInt(base.length) || initial.size > BigInt(total))
                    throw rotationRepairRefusal("ROTATION_SIZE_MISMATCH", "The private copy is outside the sealed batch boundaries.");
                const length = Number(initial.size);
                readStage(length);
                checkCustody(initial);
                // Each encoded record ends in LF. On retry the exact byte prefix determines where to resume.
                for (let offset = length - base.length; offset < expected.length;) {
                    const end = expected.indexOf(0x0a, offset) + 1;
                    if (end <= offset) throw changed();
                    writeFully(fd, expected.subarray(offset, end));
                    offset = end;
                    cut("rotation-repair-record");
                }
                fsyncSync(fd);
                fsyncDirectory(stage);
                const finished = fstatSync(fd, BIG);
                if (finished.size !== BigInt(total)) throw changed();
                checkCustody(finished);
                readStage(total);
                checkCustody(finished);
                return { status: "PRIVATE_COPY_VERIFIED" as const, appendedBytes: total - length, finalHead: finding.finalHead, quarantined: true };
            } finally { closeSync(fd); }
        } finally { closeSync(src); }
    }

    static async reopenWithheldCopy(store: FileHistoryStore, custody: RotationCustody): Promise<RotationReopenResult> {
        const path = store.path, pending = pendingRotationPathFor(path), marker = rotationFencePath(path);
        const record = readPendingRotation(pending);
        if (!record?.source || !record.publication) throw rotationRepairRefusal("ROTATION_SOURCE_UNKNOWN", "Preserve the original sealed publication.");
        if (!rotationFencePresent(path)) throw rotationRepairRefusal("ROTATION_NOT_QUARANTINED", "Quarantine the history before reopening a repaired rotation.");
        const files = custody.files;
        if (!files || custody.armed) throw refusePriorUse();
        const { source, stage: stageFd } = files;
        const markerFd = openRegularFileSync(marker, constants.O_NOFOLLOW ?? 0);
        try {
            const original = fstatSync(source, BIG);
            if (!matchesRotationFile(record.source, original)) throw refusePriorUse();
            const fence = fstatSync(markerFd, BIG);
            const fenceBytes = rotationFenceBytes(original);
            const observed = Buffer.alloc(fenceBytes.length);
            if (fence.size !== BigInt(observed.length) || readSync(markerFd, observed, 0, observed.length, 0) !== observed.length ||
                !observed.equals(fenceBytes)) throw refusePriorUse();
            const stage = rotationPublicationPath(pending, record.event.id);
            if (!lstatSync(stage, { throwIfNoEntry: false }) || lstatSync(stage + ".armed", { throwIfNoEntry: false })) throw refusePriorUse();
            if (!matchesRotationFile(record.publication, fstatSync(stageFd, BIG))) throw refusePriorUse();
            const repaired = FileHistoryStore.repairWithheldCopy(store);
            const withheld = fstatSync(stageFd, BIG);
            const { finding, expected, record: inspected, baseDigest, baseRecordHash, expectedHashes } = inspectSealedRotationBytes(path, source);
            if (finding.status !== "ORIGINAL_BASE" || canonicalEncode(inspected) !== canonicalEncode(record)) throw refusePriorUse();
            const sameSnapshot = (a: BigIntStats, b: BigIntStats) => sameFile(a, b) && a.nlink === 1n && b.nlink === 1n &&
                a.ctimeNs === b.ctimeNs && a.mtimeNs === b.mtimeNs && a.size === b.size;
            const checkEvidence = () => {
                store.#assertLockOwned();
                if (rotationCustodians.get(path) !== custody) throw refusePriorUse();
                if (!sameSnapshot(fence, lstatSync(marker, BIG)) || canonicalEncode(readPendingRotation(pending) ?? null) !== canonicalEncode(record))
                    throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The quarantine marker or sealed record changed. Keep the history quarantined.");
                const missing = pendingRotationKeysMissing(path, record);
                if (missing) throw rotationRepairRefusal("ROTATION_KEYS_UNAVAILABLE", missing);
            };
            const verifyFencedHead = (head: HistoryHead) => {
                const report = store.verify();
                if (report.failures.length !== 1 || report.failures[0] !== `ROTATION_BATCH_INCOMPLETE: ${rotationFenceReason}` ||
                    canonicalEncode(report.head ?? null) !== canonicalEncode(head) || report.pinnedAttestation !== "VERIFIED" ||
                    readMigratedMarker(path) !== undefined)
                    throw rotationRepairRefusal("ROTATION_VERIFICATION_FAILED", "The local history, pin or anchors failed verification. Keep the history quarantined.");
                return report;
            };
            checkEvidence();
            store.#reload();
            if (verifyFencedHead(record.previousHead).pinnedHeadStatus !== "MATCHES" || !store.#state)
                throw rotationRepairRefusal("ROTATION_BASE_INVALID", "The original history must match its verified pinned head.");
            // This is the normal read-only receipt, checkpoint and fresh latest-note verification.
            // Inspect mode never submits a statement or settles the pending rotation.
            const remote = await store.#witness.remoteFindings(store.#state);
            if (remote.failures.length || !remote.witnesses.length || !remote.witnesses.some(w => w.bound) ||
                !remote.witnesses.every(w => w.status === "OK" && w.rotationPending && w.receiptVerified && w.consistent &&
                    canonicalEncode(w.latest ?? null) === canonicalEncode(record.head)))
                throw rotationRepairRefusal("ROTATION_WITNESS_UNCONFIRMED", "A fresh answer from each configured witness must verify the sealed rotation head, including a witness bound by the history. Keep the history quarantined.");
            checkEvidence();
            if (!sameSnapshot(original, lstatSync(path, BIG)) || !sameSnapshot(withheld, lstatSync(stage, BIG)) ||
                !matchesRotationFile(record.source, original) || !matchesRotationFile(record.publication, withheld) ||
                lstatSync(stage + ".armed", { throwIfNoEntry: false }))
                throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The original file or withheld copy changed during witness verification.");
            if (verifyFencedHead(record.previousHead).pinnedHeadStatus !== "MATCHES")
                throw rotationRepairRefusal("ROTATION_BASE_INVALID", "The original pin changed during witness verification.");
            if (custody.armed) throw refusePriorUse();
            // Check 3 here is the forensic replay above: the base it replayed hashes to the sealed source digest.
            publishSealedRotation(path, record, expected, checkEvidence, Object.freeze({ replayedDigest: baseDigest, replayedBytes: finding.baseBytes,
                checkBatch: (fail: () => EngineError) => checkSealedBatch(record, expected, baseRecordHash, expectedHashes, undefined, fail) }), true);
            const published = fstatSync(stageFd, BIG);
            store.#reload();
            verifyFencedHead(repaired.finalHead);
            store.#writePin(repaired.finalHead, requiredStoreValue(store.#recordHashes.at(-1), "verified rotation record hash"));
            if (verifyFencedHead(repaired.finalHead).pinnedHeadStatus !== "MATCHES")
                throw rotationRepairRefusal("ROTATION_VERIFICATION_FAILED", "The repaired history does not match its final pin.");
            checkEvidence();
            if (!matchesRotationFile(record.publication, published) || !sameSnapshot(published, lstatSync(path, BIG)))
                throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The verified publication changed before reopening.");
            unlinkSync(marker);
            try { fsyncDirectory(marker); } catch (error) { persistRotationFence(path, withheld); throw error; }
            return { status: "REOPENED" as const, appendedBytes: repaired.appendedBytes, finalHead: repaired.finalHead, quarantined: false };
        } finally { closeSync(markerFd); }
    }

    static preparePublication(store: HistoryStore, base: HistoryHead, events: readonly CanonicalEvent[]) {
        if (!(store instanceof FileHistoryStore) || !store.#writing || !store.#state ||
            canonicalEncode(store.#state.head) !== canonicalEncode(base) || events.length < 2)
            throw rotationRepairRefusal("ROTATION_BASE_INVALID", "Rotation publication requires the original head under the native writer lock.");
        store.#assertLockOwned();
        const pending = pendingRotationPathFor(store.path);
        const eventId = events[0]!.id;
        const stage = rotationPublicationPath(pending, eventId);
        let retained = false;
        let windows: WindowsPreparation | undefined;
        const src = openRegularFileSync(store.path, constants.O_NOFOLLOW ?? 0);
        try {
            const original = fstatSync(src, { bigint: true });
            const sourceId = fileIdentity(original);
            if (!matchesRotationFile(sourceId, original) || original.size !== BigInt(store.#size) || !sameFile(original, lstatSync(store.path, BIG)))
                throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "Atomic rotation publication needs a uniquely named original file at its validated size.");
            // f24 (Windows only): the build, the architecture, the approval and the check child, before the copy and any witness.
            if (windowsRotationRules()) windows = beginWindowsPreparation(store.path, original, eventId, () => rotationRepairRefusal("ROTATION_FILE_CHANGED", "The history name does not hold the file this rotation was prepared from."));
            const fd = openNewFileAtName(stage, 0o600, "wx+"); // MR-483: never through a link at the name (Windows CREATE_NEW)
            const publication = fileIdentity(fstatSync(fd, BIG));
            try {
                const digest = createHash("sha256"), buffer = Buffer.allocUnsafe(Math.min(store.#size, 1024 * 1024));
                let offset = 0;
                while (offset < store.#size) {
                    const n = readSync(src, buffer, 0, Math.min(buffer.length, store.#size - offset), offset);
                    if (!n) throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The source shortened while preparing the private copy.");
                    const chunk = buffer.subarray(0, n);
                    digest.update(chunk);
                    // Withhold the first byte. A staging file cannot replay as a usable proper prefix.
                    if (offset === 0) chunk[0] = 0;
                    writeFully(fd, chunk);
                    offset += n;
                }
                const source = Object.freeze({ ...sourceId, bytes: offset, sha256: `0x${digest.digest("hex")}` as ContentHash });
                let previous = requiredStoreValue(store.#recordHashes.at(-1), "rotation base record hash");
                for (const [index, event] of events.entries()) {
                    const line = encodeLine(TRELLIS2_FORMAT, previous, event, base.position + index + 1);
                    writeFully(fd, line.bytes);
                    previous = line.recordHash;
                    cut("rotation-private-line");
                }
                const after = fstatSync(src, BIG), target = fstatSync(fd, BIG);
                if (after.size !== original.size || after.ctimeNs !== original.ctimeNs || after.mtimeNs !== original.mtimeNs ||
                    !matchesRotationFile(sourceId, lstatSync(store.path, BIG)) || !matchesRotationFile(publication, lstatSync(stage, BIG)))
                    throw rotationRepairRefusal("ROTATION_FILE_CHANGED", "The original or private publication file changed during preparation.");
                if (target.uid !== original.uid || target.gid !== original.gid) fchownSync(fd, Number(original.uid), Number(original.gid));
                fsyncSync(fd);
                fsyncDirectory(stage);
                // f24: a history file with its own access list is refused; the copy is discarded below.
                windows?.checkCopy(stage);
                const custody = rotationCustodians.get(store.path);
                if (custody && preparingCustody.getStore() === custody && !custody.files && !custody.armed) {
                    custody.files = { source: src, stage: fd };
                    retained = true;
                }
                return { source, publication };
            } catch (error) {
                discardRotationPublication(pending, eventId, publication);
                throw error;
            } finally { if (!retained) closeSync(fd); }
        } finally { windows?.end(); if (!retained) closeSync(src); }
    }

    path;
    #headPath;
    #lockPath;
    #hooks;
    #signer;
    #acceptRollback;
    #allowUnpinned;
    #inspect;
    /** `inspect` without `validateLikeWriter`: pin, attestation and anchor-log problems are recorded for verify(), not thrown. */
    #inspectTolerant;
    #fsync;
    #now;
    #retryAttempts;
    #retryDelayMs;
    #lockTimeoutMs: number;
    #readOnlyFormats;
    /** STEP-1-DESIGN-05-r4 L17: the open's option (StoreOptions.promptBusyOnLiveIncompleteTail), true only when set to true. */
    #promptTail = false;
    #trust;
    #historyId;
    #expectIdentity;
    /** F-11: an accepted rollback found while the constructor loads, before the witness session exists; written once it does. */
    #deferredAccept = false;
    /** Set while the locked accept runs: a reload inside it records no new accept (the locked path judges the pin itself). */
    #accepting = false;
    /** The state came from a snapshot resume (SPEC §7.5); `verify()` then replays in full instead of trusting the cache. */
    #resumed = false;
    #generation: ReplayGeneration | undefined;
    #snapshotStatus: "USED" | "STALE" | "NONE" | undefined = undefined;
    /** A-101.0: why the pin's attestation did not seed a resume at the last load (report-level), if it did not. */
    #resumeRefusal: string | undefined = undefined;
    /** The last journal position this instance knows (its own writes, or what the resume read); a mismatch at the next write compacts. */
    #journalEnd: number | undefined = undefined;
    #journalLines = 0;
    /** SPEC §16.2 step 6: the fence marker found beside the file on open. */
    #migrated: MigratedMarker | undefined = undefined;
    #format: import("./types.ts").HistoryFormat | undefined = undefined;
    #state: import("./state.ts").MutableReplayState | undefined = undefined;
    #runtimeOwners = new StoreRuntimeOwnership();
    #sessionOptions: import("./replay-held-combined-owner.ts").CombinedReplayOptions | undefined = undefined;
    #sessionEntry: SessionEntry102 | undefined = undefined;
    #sessionBorrowDepth = 0;
    #mutableCommand = false;
    #mutableAppendStarted = false;
    #mutableFailed = false;
    #mutablePrimary: unknown;
    #mutableStats = { mutableCommands: 0, mutableCommits: 0, mutableAborts: 0 };
    #pendingGuard() {
        if (!this.#mutableCommand) return;
        if (!this.#mutableFailed) {
            this.#mutableFailed = true;
            this.#mutablePrimary = new EngineError(this.#mutableAppendStarted ? 'WRITE_UNCONFIRMED' : 'READ_UNAVAILABLE', 'session command is not reentrant', { reason: 'SESSION_PENDING_COMMAND', ...(this.#mutableAppendStarted ? { mayHaveCommitted: true } : {}) });
        }
        throw this.#mutablePrimary;
    }
    #checkMutable() { if (this.#mutableCommand && this.#mutableFailed) throw this.#mutablePrimary; }
    #appendWriter<Result>(callback: () => Result): Result {
        return (MUTABLE_SESSION_OPTIONS as { has(value: unknown): boolean }).has(this.#sessionOptions) ? this.#withNativeWriter(callback) : this.withExclusiveWriter(callback);
    }
    #appendCurrent() {
        if (this.#sessionEntry === undefined) return this.#current();
        this.#privateSessionRead(() => undefined);
    }
    #writeSession(raws: readonly CanonicalEvent[]) {
        // Item 13 (ADDENDUM-03, C7 amended): a session command empties the kept bytes at its entry, before the branch that
        // promotes; under I1 there is nothing to empty, and nothing is staged or committed inside the command.
        this.#keptEmpty();
        // Read types in the original admission position, exactly once here.
        const types = raws.map(raw => raw.type);
        const admission = this.#withCurrentState(() => {
            try { return { ok: true, value: this.#admitWrite(false, types, raws) }; }
            catch (error) { return { ok: false, error }; }
        });
        if (!admission.ok) throw admission.error;
        if (checkpointRequiresPromotion(this.#sessionEligible())) {
            this.#promoteSession('UNSUPPORTED_MUTATION');
            return this.#writeNative(raws, admission.value);
        }
        const entry = this.#sessionEntry;
        this.#mutableStats.mutableCommands++;
        this.#mutableCommand = true; this.#mutableAppendStarted = false; this.#mutableFailed = false; this.#mutablePrimary = undefined;
        try {
            const value = (entry as SessionEntry102).owner.withAppend(this.path, (state, confirm, preparedRead) => {
                this.#state = state;
                try {
                    const result = this.#writeNative(raws, admission.value, confirm, preparedRead);
                    this.#checkMutable();
                    return Object.freeze({ ...result });
                } finally { this.#state = undefined; }
            });
            this.#mutableStats.mutableCommits++;
            return value;
        } catch (error) {
            this.#keptEmpty(); // item 13 (C7): a session command that did not return empties the kept bytes
            // A caught nested violation is an earlier causal failure even if the
            // callback later throws a different value (including undefined).
            const primary = this.#mutableFailed ? this.#mutablePrimary : error;
            this.#mutableStats.mutableAborts++; this.#markStale();
            this.#mutableCommand = false;
            try { this.#releaseSession(); } catch (cleanup) { attachSessionCleanup(primary, cleanup); }
            throw primary;
        } finally { this.#mutableCommand = false; this.#state = undefined; }
    }
    #tailStats: {
        tailCommands: number; tailCommits: number; tailAborts: number; tailFallbacks: number;
        lastTailFallbackReason: "SOURCE_NOT_OWNED" | undefined;
        lastTailObservation: (Omit<import("./mem-internal/loaded-session-owner.ts").OriginalTailObservation, "status"> & { status: "SETTLED" }) | (import("./mem-internal/loaded-session-owner.ts").TailReadFacts & { status: "READ_FAILED" }) | undefined;
        lastTailAccepted: Readonly<{ ownerGeneration: number; receiptRevision: number; size: number | undefined; sha256: string | undefined; head: HistoryHead; rows: number }> | undefined;
        lastTailLogicalHead: HistoryHead | undefined; lastTailLogicalRows: number | undefined;
    } = { tailCommands: 0, tailCommits: 0, tailAborts: 0, tailFallbacks: 0,
        lastTailFallbackReason: undefined, lastTailObservation: undefined,
        lastTailAccepted: undefined, lastTailLogicalHead: undefined, lastTailLogicalRows: undefined };
    #tailAcceptedSnapshot(head: HistoryHead) {
        const source = (this.#sessionEntry as SessionEntry102).owner.diagnostics();
        return Object.freeze({ ownerGeneration: this.#sessionStats.sessionsOpened,
            receiptRevision: source.receiptRevision, size: source.currentOriginalSize,
            sha256: source.currentOriginalSha256, head: Object.freeze({ ...head }), rows: source.publishedRows });
    }
    #acceptSessionTail(size: number) {
        // Item 13 (ADDENDUM-03, C7 amended): a session tail empties the kept bytes at its entry and stages nothing (I1).
        this.#keptEmpty();
        forgetRotationBaseJudgements(); // Q: another writer appended
        const entry = this.#sessionEntry;
        let owned;
        try { owned = (entry as SessionEntry102).owner.tailProbe(this.path, size); }
        catch (error) {
            this.#markStale();
            try { this.#releaseSession(); } catch (cleanup) { attachSessionCleanup(error, cleanup); }
            throw error;
        }
        if (!owned) {
            this.#tailStats.tailFallbacks++;
            this.#tailStats.lastTailFallbackReason = 'SOURCE_NOT_OWNED';
            this.#promoteSession('TAIL_SOURCE_NOT_OWNED');
            this.#reload(); // named replacement is replayed by the real ordinary loader
            return;
        }
        this.#tailStats.tailCommands++;
        this.#mutableCommand = true;
        // A tail performs no original-file write, including after a prior append.
        this.#mutableAppendStarted = false;
        this.#mutableFailed = false; this.#mutablePrimary = undefined;
        let contentFailure = false, observed = false, accepted = false, readStarted = false;
        let acceptedHead: HistoryHead | undefined;
        try {
            const previous = this.#withCurrentState(state => Object.freeze({ head: Object.freeze({ ...(state as MutableReplayState).head }), rows: (state as MutableReplayState).events.length }));
            this.#tailStats.lastTailAccepted = this.#tailAcceptedSnapshot(previous.head);
            this.#tailStats.lastTailLogicalHead = previous.head;
            this.#tailStats.lastTailLogicalRows = previous.rows;
            this.#checkMutable();
            (entry as SessionEntry102).owner.withTail(this.path, control => {
                readStarted = true;
                let first = true;
                // Native completeTail owns the ONLY settlement loop/deadline.
                // No RootState borrow or EntityFrame spans its synchronous wait.
                const bytes = completeTail(this.path, () => {
                    const now = first ? size : statSync(this.path).size;
                    first = false;
                    return control.read(now);
                }, this.#writing, this.#promptTail);
                if (bytes.length === 0) return;
                this.#tailStats.lastTailObservation = Object.freeze({ ...control.observation(bytes), status: 'SETTLED' });
                observed = true;
                const tailEnding = endingOf(this.#format, this.#lastLine); // F1C: the file's line ending, from its last known line
                // Match native #extend: raw cache metadata precedes global LF check.
                this.#size += bytes.length;
                this.#lastLine = tightOwnedLastLine(lastLineOf(bytes));
                this.#digest?.update(bytes);
                this.#poolDigest?.update(bytes);
                this.#runOn(bytes);
                let ends;
                try { ends = lineEnds(bytes); }
                catch (error) {
                    contentFailure = true;
                    this.#error = error instanceof EngineError ? error : invalid(messageOf(error), { reason: "READER_FAILURE" });
                    throw this.#error;
                }
                acceptedHead = control.apply(bytes, state => {
                    this.#state = state;
                    try {
                        // Exact original validators/order; NO incompleteMigration postcheck.
                        applyLines(state, this.#recordHashes, bytes, ends, requiredStoreValue(this.#format, "tail format"), this.#hooks, undefined, tailEnding);
                        this.#checkMutable();
                        return Object.freeze({ ...state.head });
                    } catch (error) {
                        contentFailure = true;
                        this.#error = error instanceof EngineError ? error : invalid(messageOf(error), { reason: "READER_FAILURE" });
                        throw this.#error;
                    } finally {
                        this.#tailStats.lastTailLogicalHead = Object.freeze({ ...state.head });
                        this.#tailStats.lastTailLogicalRows = state.events.length;
                        this.#state = undefined;
                    }
                });
                accepted = true;
            }, () => this.#checkMutable());
            this.#checkMutable();
            if (accepted) {
                this.#tailStats.tailCommits++;
                this.#tailStats.lastTailAccepted = this.#tailAcceptedSnapshot(requiredStoreValue(acceptedHead, "accepted tail head"));
            }
        } catch (error) {
            const primary = this.#mutableFailed ? this.#mutablePrimary : error;
            this.#tailStats.tailAborts++;
            this.#keptEmpty(); // C7: a tail that did not get accepted empties the kept bytes
            if (!observed) {
                const facts = readStarted ? (entry as SessionEntry102).owner.tailReadFailure() : undefined;
                this.#tailStats.lastTailObservation = Object.freeze({ status: 'READ_FAILED', ...(facts ?? {
                    previousSize: this.#size, requestedSize: size, bytesRead: 0, readAttempts: 0, prefixVerifiedBytes: 0 }) });
            }
            // Settled native content failures keep raw cache/error as #extend does.
            // Source/read failures instead require a fresh caller-driven reload.
            if (!contentFailure || this.#mutableFailed) this.#markStale();
            if (this.#mutableFailed) this.#error = undefined;
            this.#mutableCommand = false;
            try { this.#releaseSession(); } catch (cleanup) { attachSessionCleanup(primary, cleanup); }
            throw primary;
        } finally { this.#mutableCommand = false; this.#state = undefined; }
    }
    #sessionStats = { sessionsOpened: 0, sessionsReleased: 0, sessionCloseFailures: 0, activeSessionOwners: 0, promotions: 0, lastPromotion: undefined as string | undefined, ordinaryFallbacks: 0, originalRecordHashes: 0 };
    #ownRuntime(state: import("./state.ts").MutableReplayState | undefined) { if (this.#sessionBorrowDepth !== 0 || this.#mutableCommand) return; this.#runtimeOwners.own(state, this.#hooks !== defaultReplayHooks); }
    #borrowRuntime(state: import("./state.ts").MutableReplayState | undefined) {
        if (this.#mutableCommand) return; // private synchronous native write, no escaping State
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "session State cannot escape through an ordinary borrow", { reason: "SESSION_RAW_ESCAPE" });
        this.#runtimeOwners.borrow(state);
    }
    #retireRuntime(state: import("./state.ts").MutableReplayState | undefined) { this.#runtimeOwners.retire(state); }
    #closeSessionEntry(entry: SessionEntry102 | undefined) {
        if (entry === undefined || entry.released) return;
        if (entry.owner.diagnostics().activeBorrows !== 0) throw new EngineError("READ_UNAVAILABLE", "cannot retire an active session borrow", { reason: "SESSION_ACTIVE_BORROW" });
        entry.released = true;
        this.#sessionStats.sessionsReleased++; this.#sessionStats.activeSessionOwners--;
        try { entry.owner.close(); } catch (error) { this.#sessionStats.sessionCloseFailures++; throw error; }
    }
    #releaseSession() {
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "cannot retire an active session borrow", { reason: "SESSION_ACTIVE_BORROW" });
        const entry = this.#sessionEntry; this.#sessionEntry = undefined;
        if (entry !== undefined && !entry.released) this.#keptGiveUp(); // C8, ADDENDUM-03: the release or replacement of a session's owner clears the kept bytes and returns the lease
        this.#closeSessionEntry(entry);
    }
    /** Item 13, tests only (CT23 (b), Astra 192021Z): set by the live seam pendingCommandAtNextPromotionForTests; never set when
     * published. The next promotion finds a pending session command at its real guard; the state is restored after the guard. */
    #pendingAtNextPromotionForTests = false;
    #promoteSession(reason: string) {
        const pendingForTests = this.#pendingAtNextPromotionForTests;
        this.#pendingAtNextPromotionForTests = false;
        const saved = pendingForTests ? { command: this.#mutableCommand, started: this.#mutableAppendStarted, failed: this.#mutableFailed, primary: this.#mutablePrimary } : undefined;
        if (saved !== undefined) { this.#mutableCommand = true; this.#mutableAppendStarted = false; this.#mutableFailed = false; this.#mutablePrimary = undefined; }
        try { this.#pendingGuard(); }
        finally {
            if (saved !== undefined) { this.#mutableCommand = saved.command; this.#mutableAppendStarted = saved.started; this.#mutableFailed = saved.failed; this.#mutablePrimary = saved.primary; }
        }
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "session operation during a synchronous borrow", { reason: "SESSION_ACTIVE_BORROW" });
        this.#sessionOptions = undefined;
        const entry = this.#sessionEntry;
        if (entry === undefined || entry.released) return;
        this.#keptGiveUp(); // C8, ADDENDUM-03: the promotion of a session's owner clears the kept bytes and returns the lease
        this.#sessionEntry = undefined; entry.released = true;
        this.#sessionStats.sessionsReleased++; this.#sessionStats.activeSessionOwners--;
        this.#sessionStats.promotions++; this.#sessionStats.lastPromotion = reason;
        try {
            const promoted = entry.owner.materializeOrdinary();
            this.#state = promoted.loaded;
            this.#ownRuntime(this.#state);
        } catch (error) {
            this.#sessionStats.sessionCloseFailures++;
            this.#state = undefined; this.#markStale();
            throw error;
        }
    }
    #sessionEligible() {
        return this.#sessionOptions !== undefined && this.#trust === "FULL_REPLAY" && this.#hooks === defaultReplayHooks && this.#witnessOff && this.#signer === undefined && this.#expectIdentity === undefined && !this.#acceptRollback && !existsSync(anchorsPathFor(this.path));
    }
    #withCurrentState<Result>(operation: (state: MutableReplayState | undefined) => Result): Result {
        const entry = this.#sessionEntry;
        if (entry === undefined) return operation(this.#state);
        return entry.owner.withRead(state => {
            // Raw State exists in the native field ONLY during this synchronous borrow.
            // No Loaded result or persistent field retains it after finally.
            this.#sessionBorrowDepth++; this.#state = state;
            try { return operation(state); }
            finally { this.#state = undefined; this.#sessionBorrowDepth--; }
        });
    }
    #privateSessionRead<Result>(operation: (state: MutableReplayState | undefined) => Result): Result {
        this.#assertOpen();
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "private session borrow is not reentrant", { reason: "SESSION_ACTIVE_BORROW" });
        if (typeof operation !== "function") throw new EngineError("INVALID_INPUT", "private session callback must be a function");
        this.#syncFile();
        if (this.#error !== undefined) throw this.#error;
        if (this.#sessionEntry === undefined) {
            const state = this.#current();
            this.#sessionBorrowDepth++;
            try { const result = operation(state); if (isThenable(result)) throw new EngineError("INVALID_INPUT", "private read must be synchronous", { field: "operation" }); return result; }
            finally { this.#sessionBorrowDepth--; }
        }
        try {
            return this.#withCurrentState(state => {
                this.#guardPartialRotation(state);
                this.#witness.refreshBinding(state); this.#witness.guardRead(state);
                return operation(state);
            });
        } catch (error) {
            this.#markStale();
            try { this.#releaseSession(); } catch (cleanup) { attachSessionCleanup(error, cleanup); }
            throw error;
        }
    }
    #sessionSnapshot() {
        this.#releaseSession(); // replacement/retry never has a second live session owner
        let previous: SessionLoaded104 | undefined, completed = false;
        const ordinary = () => { this.#sessionStats.ordinaryFallbacks++; return loadBytes(completeTail(this.path, () => readHistoryBytes(this.path), this.#writing, this.#promptTail), this.#hooks); };
        return this.#loaderScope(capture => releaseStoreReader(() => {
            const result = snapshot(this.#headPath, pin => {
                if (previous !== undefined) { const old = previous; previous = undefined; this.#closeSessionEntry(old.session); }
                completeTail(this.path, () => {
                    try { const size = statSync(this.path).size; return size === 0 ? Buffer.alloc(0) : readRange(this.path, size - 1, 1); }
                    catch (error) { if (errnoCode(error) === "ENOENT") return Buffer.alloc(0); throw unavailable("cannot read history", error); }
                }, this.#writing, this.#promptTail);
                let fd: number | undefined, transferred = false, owner: SessionEntry102["owner"] | undefined;
                return releaseStoreReader(() => {
                    try {
                        try { fd = openRegularFile(this.path); }
                        catch (error) { if (errnoCode(error) === "ENOENT") return capture(ordinary()); throw unavailable("cannot read history", error); }
                        const positions = new Set(this.#sessionOptions?.plannedRoots ?? []);
                        for (const position of [pin?.position, pin?.attestation?.head?.position]) if (Number.isSafeInteger(position) && position! >= 0) positions.add(position!);
                        let opened;
                        try { opened = openRoot09Loaded(fd, { ...this.#sessionOptions, plannedRoots: [...positions] }); }
                        catch (error) { if (error instanceof EngineError && error.code === "INVALID_HISTORY") return capture(ordinary()); throw error; }
                        if (opened.kind === "ORDINARY_HANDOFF") return capture(ordinary());
                        owner = opened.owner; transferred = true;
                        const recordHashes = owner.withRead(state => {
                            const rows: ContentHash[] = []; let previousHash: ContentHash | null = null;
                            for (let position = 0; position < state.events.length; position++) { previousHash = chainRecordHash(previousHash, state.events[position], position); rows.push(previousHash); }
                            return rows;
                        });
                        if (recordHashes.length !== opened.replaySource.events) throw sessionConflict();
                        const source = owner.withOriginalSource((_fd, receipt) => receipt);
                        const named = statSync(this.path, { bigint: true });
                        if (!( ["dev", "ino", "size", "mode", "uid", "gid", "nlink", "mtimeNs", "ctimeNs"] as const).every(field => named[field] === source.identity[field])) throw sessionConflict();
                        const entry = { owner, released: false };
                        this.#sessionStats.sessionsOpened++; this.#sessionStats.activeSessionOwners++;
                        this.#sessionStats.originalRecordHashes = recordHashes.length;
                        // SESSION Loaded has no raw State field. Only metadata and its exclusive owner.
                        const loaded: SessionLoaded104 = { kind: "SESSION", format: source.format, recordHashes, size: source.size, lastLine: source.lastLine, digest: source.runningHash, error: undefined, session: entry };
                        previous = loaded;
                        return capture(loaded);
                    } catch (error) {
                        if (owner !== undefined && previous === undefined) { try { owner.close(); } catch (cleanup) { attachSessionCleanup(error, cleanup); } }
                        throw error;
                    }
                }, () => { if (fd !== undefined && !transferred) closeSync(fd); });
            }, this.#retryAttempts, this.#retryDelayMs);
            completed = true; return result;
        }, () => { if (!completed && previous !== undefined) this.#closeSessionEntry(previous.session); }));
    }
    #recordHashes: import("./types.ts").ContentHash[] = [];
    /** Bytes of the file this instance has parsed, and the raw bytes of its last line. */
    #size = 0;
    #lastLine: Buffer | undefined = undefined;
    /** SHA-256 of every byte the cached replay was parsed from (see `Loaded.digest`); `undefined` after this instance wrote. */
    #digest: import("node:crypto").Hash | undefined = undefined;
    // Separate from #digest: local appends are encoded here, not replayed for verify().
    #poolDigest: import("node:crypto").Hash | undefined = undefined;
    /** Item 13 (DESIGN-COMPARE-01 section 2): the kept bytes, a private in-memory copy of exactly the bytes #poolDigest
     * covers, seeded only by a serial pass that matched #poolDigest (C5); never a digest, never handed to anything else. */
    #kept: KeptHistory | undefined = undefined;
    #lastCheck: HistoryCheck | undefined = undefined;
    /** DESIGN-06 finding 5 (PLAN-F5-01 check 3): SHA-256 of every byte this instance's live state stands for: what its load read
     * (a full replay, or a writer's snapshot resume), each tail it parsed and each batch it appended itself. Unlike #digest it
     * keeps running across this instance's own appends. A sealed rotation's source digest must equal it. */
    #runningDigest: import("node:crypto").Hash | undefined = undefined;
    /** The exact count of the bytes #runningDigest has taken in (the two change only together, in #adopt and #runOn). */
    #runningBytes = 0;
    #runOn(bytes: Buffer): void { this.#runningDigest?.update(bytes); this.#runningBytes += bytes.length; }
    #poolProtected = false;
    #boundaryProtected = false;
    #poolIdentity: BigIntStats | undefined = undefined;
    #seedPrefixDigest;
    #error: EngineError | undefined = undefined;
    /** A pin problem tolerated for reading (`allowUnpinned`, `inspect`); every write refuses with it. */
    #pinProblem: EngineError | undefined = undefined;
    /** Set after a failed write: the file may hold more than the state does. */
    #stale = false;
    #writing = false;
    /** The writer lock this instance holds (inside `withExclusiveWriter`). */
    #lockFd: number | undefined = undefined;
    #attesting = Promise.resolve();
    #attestationError: unknown = undefined;
    /** `witness: false`: appends are refused while a prepared rotation is outstanding (checked under the writer lock). */
    #witnessOff = false;
    #closed = false;
    /** Set while a recovered prepared rotation is appended: the pin carries the previous attestation, the owner key signs nothing new. */
    #noAttestation = false;
    #witness;
    constructor(path: string, options: import("./store-contract-104.ts").StoreOptions, sessionOptions?: import("./replay-held-combined-owner.ts").CombinedReplayOptions) {
        historyReadMark("open", "history", path, "store/constructor/entry");
        const absolute = resolve(path);
        try {
            this.path = existsSync(absolute) ? realpathSync(absolute) : join(realpathSync(dirname(absolute)), basename(absolute));
        }
        catch (error) {
            throw unavailable("history directory is unavailable", error);
        }
        this.#headPath = `${this.path}.head`;
        this.#lockPath = `${this.path}.writer-lock`;
        // writer-wait.ts finds this process's holder of the lock by this path, whichever handle holds it.
        registerWriterLockPath(this, this.#lockPath);
        // Item 13, tests only: while the live seam keptStoresForTests is on, a new store seeds its raw pool digest as an
        // execution-pool store does, so a test can protect a store it does not hold (the owner's, for a rotation).
        this.#seedPrefixDigest = options[EXECUTION_PREFIX_DIGEST] === true || keptStoresForTests !== undefined;
        this.#hooks = options.hooks ?? defaultReplayHooks;
        this.#signer = options.signer;
        this.#acceptRollback = options.acceptRollback === true;
        this.#allowUnpinned = options.allowUnpinned === true;
        this.#inspect = options.inspect === true;
        this.#inspectTolerant = this.#inspect && options.validateLikeWriter !== true;
        if (/\.rotation\.pending\.json\.publish-[0-9a-f]{64}(?:\.armed)?$/.test(this.path) || ROTATION_TRIAL_NAME.test(this.path))
            throw rotationRepairRefusal("ROTATION_PRIVATE_FILE", "This file is reserved for rotation publication. Open the named history or use explicit rotation diagnostics.");
        this.#fsync = options.fsync !== false;
        this.#now = options.now ?? (() => Date.now());
        this.#retryAttempts = options.retry?.attempts ?? 3;
        this.#retryDelayMs = options.retry?.delayMs ?? 10;
        this.#lockTimeoutMs = typeof options.lockTimeoutMs === "number" && Number.isSafeInteger(options.lockTimeoutMs) && options.lockTimeoutMs > 0 ? options.lockTimeoutMs : 0;
        this.#readOnlyFormats = options.readOnlyFormats ?? FORMAT_READ_ONLY_DEFAULT;
        this.#promptTail = options.promptBusyOnLiveIncompleteTail === true;
        this.#witnessOff = options.witness === false;
        this.#trust = options.trust ?? "FULL_REPLAY";
        this.#historyId = options.historyId;
        this.#expectIdentity = options.expectIdentity;
        this.#sessionOptions = sessionOptions;
        SESSION_STORE_PORTS.set(this, { read: operation => this.#privateSessionRead(operation), diagnostics: () => Object.freeze({ ...this.#sessionStats, ...this.#mutableStats, ...this.#tailStats, ...(this.#sessionEntry?.owner.diagnostics() ?? {}), currentOwnerGeneration: this.#sessionStats.sessionsOpened, activeBorrowDepth: this.#sessionBorrowDepth, retainedLastLine: this.#lastLine === undefined ? null : Object.freeze({ bytes: this.#lastLine.length, byteOffset: this.#lastLine.byteOffset, backingBytes: this.#lastLine.buffer.byteLength, sha256: createHash("sha256").update(this.#lastLine).digest("hex") }), mode: this.#closed ? "CLOSED" : this.#sessionEntry !== undefined && !this.#sessionEntry.released ? "SESSION" : "ORDINARY", closed: this.#closed }) });
        try {
            this.#reload();
            this.#witness = openWitnessSession({
                path: this.path, inspect: this.#inspect, validateLikeWriter: this.#inspect && !this.#inspectTolerant, signer: () => this.#signer,
                state: () => {
                    historyReadMark("cache", "store-cache", this.path, "store/witnessState/entry");
                    this.#assertOpen();
                    // The witness session reads the file as it is (#syncFile): a pending accept is not tried from inside a witness check.
                    this.#promoteSession("WITNESS_STATE_CALLBACK");
                    this.#syncFile();
                    if (this.#error !== undefined)
                        throw this.#error;
                    this.#guardPartialRotation(this.#state);
                    return this.#state;
                },
                locked: (critical) => this.#witnessLocked(critical),
                completePending: (record) => this.#completePending(record),
                leavesKeyChange: () => leavesKeyChange(this),
                settlesKeyChange: () => settlesKeyChange(this),
            }, options.witness);
            this.#witness.opened();
            if (this.#witness.active)
                this.#borrowRuntime(this.#state);
            // F-11: an accepted rollback found during the load is written only now, through repin's locked path.
            this.#runDeferredAccept();
            SESSIONS.set(this, this.#witness);
            POOL_PREFIX_CHECKS.set(this, () => { this.#poolProtected = true; });
            HISTORY_CHECKS.set(this, () => this.#lastCheck);
            keptStoresForTests?.add(this); // item 13, tests only: listed while the live seam is on
            POOL_BOUNDARY_CHECKS.set(this, () => {
                if (!this.#poolProtected || this.#trust !== "FULL_REPLAY")
                    throw new EngineError("READ_UNAVAILABLE", "boundary validation requires a full-replay protected store");
                this.#poolIdentity = statSync(this.path, { bigint: true });
                this.#boundaryProtected = true;
            });
    EXPERIMENTAL_ORDINARY_MEMORY.set(this,(expected)=>{
      this.#assertOpen();if(this.#error!==undefined)throw this.#error;
      const state=this.#state;
      if(state===undefined||(state.format!==LEGACY_FORMAT&&state.format!==TRELLIS_FORMAT))throw experimentalMemoryUnavailable();
      // Bind the report to the SAME already validated cached pass used by the
      // actual command. #size is replayed bytes, never a fresh path stat.
      if(state.head.hash!==expected.hash||state.head.position!==expected.position||state.head.canonicalTime!==expected.canonicalTime)
        throw new EngineError('HISTORY_CONFLICT','inspect pass changed before its memory report',{reason:'CHANGED_DURING_RUN'});
      return takeExperimentalOrdinaryReport({events:state.events.length,admissions:state.intentAdmissions.size,historyBytes:this.#size});
    });
        }
        catch (error) {
            this.#closed = true;
            this.#generation = undefined;
            const state = this.#state;
            this.#state = undefined;
            releaseStoreReader(() => { throw error; }, () => releaseStoreReader(() => { this.#witness?.close(); }, () => releaseStoreReader(() => this.#releaseSession(), () => this.#retireRuntime(state))));
            throw error;
        }
    }
    readOnlyReason(): "LEGACY" | "FORMAT_1" | "MIGRATED" | undefined {
        historyReadMark("metadata", "store-cache", this.path, "store/readOnlyReason/entry");
        return (this.#formatReadOnly()?.detail as { reason: "LEGACY" | "FORMAT_1" | "MIGRATED" } | undefined)?.reason;
    }
    loadedBy() {
        historyReadMark("metadata", "store-cache", this.path, "store/loadedBy/entry");
        return this.#resumed ? "CHECKPOINT_RESUME" : "FULL_REPLAY";
    }
    get format() {
        historyReadMark("metadata", "store-cache", this.path, "store/format/entry");
        return this.#format;
    }
    // ---- cache maintenance
    #plan: SnapshotPlan | undefined = undefined;
    #adopt(loaded: SnapshotRead102): void {
        // Item 13 (C8, Q13; ADDENDUM-03 C16): every adoption, in both branches, empties the kept bytes; one that holds an error,
        // and one that brings a session's owner, gives the lease back (the chunks stay charged, cleared and idle).
        if (loaded.error !== undefined || loaded.session !== undefined) this.#keptGiveUp(); else this.#keptEmpty();
        this.#generation = "generation" in loaded ? loaded.generation : undefined;
        loaded.lastLine = tightOwnedLastLine(loaded.lastLine);
        if (loaded.session !== undefined) {
            const previous = this.#state;
            this.#releaseSession();
            this.#sessionEntry = loaded.session; this.#state = undefined;
            this.#plan = loaded.plan; this.#format = loaded.format; this.#recordHashes = loaded.recordHashes;
            this.#size = loaded.size; this.#lastLine = loaded.lastLine; this.#digest = loaded.digest; this.#poolDigest = loaded.digest?.copy(); this.#runningDigest = loaded.digest?.copy(); this.#runningBytes = loaded.size;
            this.#error = loaded.error; this.#stale = false; this.#resumed = false;
            this.#snapshotStatus = undefined; this.#resumeRefusal = undefined; resumeRoots.delete(this);
            this.#journalEnd = undefined; this.#journalLines = 0;
            this.#retireRuntime(previous); return;
        }
        this.#releaseSession();
        const previous = this.#state;
        this.#ownRuntime(loaded.state);
        if (this.#witness?.active)
            this.#borrowRuntime(loaded.state);
        this.#plan = loaded.plan;
        this.#format = loaded.format;
        this.#state = loaded.state;
        this.#recordHashes = loaded.recordHashes;
        this.#size = loaded.size;
        this.#lastLine = loaded.lastLine;
        this.#digest = loaded.digest;
        this.#poolDigest = (loaded.poolDigest ?? loaded.digest)?.copy();
        // An absent or empty file: the state stands for no bytes yet, and its own first appends keep the digest running.
        this.#runningDigest = (loaded.runningDigest ?? loaded.poolDigest ?? loaded.digest)?.copy() ?? (loaded.size === 0 ? createHash("sha256") : undefined);
        this.#runningBytes = loaded.size;
        this.#error = loaded.error;
        this.#stale = false;
        this.#resumed = loaded.resumed === true;
        this.#snapshotStatus = loaded.snapshot;
        this.#resumeRefusal = loaded.resumeRefusal;
        if (loaded.resumeRoot === undefined)
            resumeRoots.delete(this);
        else
            resumeRoots.set(this, loaded.resumeRoot);
        this.#journalEnd = loaded.journalEnd;
        this.#journalLines = loaded.journalLines ?? 0;
        const generation = loaded.generation, root = loaded.resumeRoot;
        if (loaded.lazyFailure !== undefined && generation !== undefined && root !== undefined)
            loaded.lazyFailure.notify = error => this.#recordResumeFailure(generation, error, root.position);
        if (previous !== this.#state)
            try {
                this.#retireRuntime(previous);
            }
            catch (error) {
                this.#markStale();
                throw error;
            }
    }
    #recordResumeFailure(generation: ReplayGeneration, error: EngineError, signedThrough: number, position = historyFailurePosition(error)): void {
        // Only a lazy reader can call back after replacement, and its records are all in its own signed prefix.
        const current = generation === this.#generation;
        if (!current || position === undefined || position < this.#recordHashes.length)
            generation.revoke(error);
        if (!current) return;
        this.#markStale();
        if (position === undefined || position <= signedThrough)
            this.#discardSnapshot();
    }
    #detectedHistoryError(error: EngineError | undefined): void {
        const root = resumeRoots.get(this);
        if (error !== undefined && this.#generation !== undefined && root !== undefined)
            this.#recordResumeFailure(this.#generation, error, root.position);
    }
    /** A-33.2: a detected defect invalidates this store's snapshot, during resume or on first access afterwards. */
    #snapshotDiscarded = false;
    #discardSnapshot() {
        this.#snapshotDiscarded = true;
        this.#snapshotStatus = "STALE";
        if (!this.#inspect) {
            for (const file of [`${this.path}.state`, `${this.path}.state.journal`]) {
                try { unlinkSync(file); } catch { /* a cache */ }
            }
        }
    }
    /** Returned-but-unselected private replay states do not outlive this bounded pin retry.
     * Current states are never candidates; custom hooks remain borrowed through #ownRuntime.
     * A parser that throws before returning Loaded is a separate lifetime boundary.
     */
    #loaderScope<T extends SnapshotRead102>(operation: (capture: <L extends SnapshotRead102>(loaded: L) => L) => SnapshotResult102<T> | undefined): SnapshotResult102<T> {
        const candidates = new Set<MutableReplayState>();
        let selected: MutableReplayState | undefined, completed = false;
        return releaseStoreReader(() => {
            const result = operation(loaded => {
                this.#ownRuntime(loaded.state);
                if (loaded.state !== undefined && loaded.state !== this.#state) candidates.add(loaded.state);
                return loaded;
            }) as SnapshotResult102<T>;
            this.#detectedHistoryError(result.loaded.error);
            // A file truncated exactly on LF (or replaced by a different, internally valid chain)
            // can parse successfully and fail the pin check. Locate the actual history mismatch:
            // a changed pin by itself says nothing about the adopted records.
            if (result.loaded.session === undefined && result.loaded.error === undefined && result.status === "ROLLBACK" && this.#generation !== undefined) {
                const firstChanged = this.#recordHashes.findIndex((hash, q) => hash !== result.loaded.recordHashes[q]);
                const root = resumeRoots.get(this);
                if (firstChanged >= 0 && root !== undefined) {
                    const error = pinProblemError(result.status, this.path, this.#headPath, result.pin, result.malformedPin, result.loaded.state);
                    this.#recordResumeFailure(this.#generation, error, root.position, firstChanged);
                    result.loaded.historyRollback = error;
                }
            }
            selected = result.loaded.state;
            completed = true;
            return result;
        }, () => {
            const errors: unknown[] = [];
            for (const state of candidates)
                if (!completed || state !== selected)
                    try {
                        this.#retireRuntime(state);
                    }
                    catch (error) {
                        errors.push(error);
                    }
            // A cleanup failure means the selected candidate cannot be handed to the caller either.
            if (errors.length > 0 && completed && selected !== undefined && candidates.has(selected))
                try {
                    this.#retireRuntime(selected);
                }
                catch (error) {
                    errors.push(error);
                }
            if (errors.length > 0)
                throw new AggregateError(errors, "STORE_DISCARDED_RUNTIME_CLOSE_FAILED");
        });
    }
    /** The loader of `#reload`: a snapshot resume first in `CHECKPOINT_RESUME` mode (format 2 only), else — and as the fallback — a full replay. */
    #snapshot() {
        historyReadMark("validation", "store-cache", this.path, "store/#snapshot/entry");
        if (this.#sessionEligible()) return this.#sessionSnapshot();
        const load = (bytes: Buffer, pin: PinnedHead | undefined): Loaded => {
            if (this.#trust === "CHECKPOINT_RESUME") {
                const reasons: string[] = [], suspects: ReaderPin[] = [];
                const resumed = this.#snapshotDiscarded ? undefined : loadWithSnapshot(this.path, bytes, pin, this.#hooks, this.#signer, reasons, this.#seedPrefixDigest, suspects, !this.#inspect);
                if (resumed !== undefined && !("checkPrefixThrough" in resumed))
                    return resumed;
                // The fallback collects the snapshot's base at the position the pin's attestation signs (an owner-signed root the next resume can use).
                const attested = pin?.attestation?.head?.position;
                const plan = typeof attested === "number" && Number.isSafeInteger(attested) && attested >= 0 ? { baseAt: attested, journal: [] } : undefined;
                const full = loadBytes(bytes, this.#hooks, plan);
                // Discard only when full replay confirms a defect within the candidate prefix.
                const position = historyFailurePosition(full.error);
                const signedThrough = resumeRoots.get(this)?.position ?? resumed?.checkPrefixThrough;
                if (signedThrough !== undefined && position !== undefined && position <= signedThrough)
                    full.discardSnapshot = true;
                if (full.format === TRELLIS2_FORMAT)
                    full.snapshot = this.#snapshotDiscarded || existsSync(`${this.path}.state`) ? "STALE" : "NONE";
                // SPEC §7.5 / A-101.0: FULL_REPLAY with the reason a signed root was not used (report-level).
                // A deliberately unwritten unusable snapshot has no journal to inspect. Derive the same
                // refusal from the fully replayed history so its diagnostic does not disappear on reopen.
                if (reasons.length === 0 && full.state !== undefined && full.error === undefined && pin?.attestation !== undefined && verifyHeadAttestationAt(pin.attestation, full.state)) {
                    const attestation = pin.attestation;
                    const position = attestation.head.position;
                    const epoch = ownerKeyEpochAt(full.state.ownerKeyEpochs, position);
                    const last = full.state.ownerKeyEpochs.at(-1);
                    const key = epoch?.keys.find((candidate) => candidate.keyId === attestation.keyId && candidate.scheme === attestation.scheme);
                    if (epoch !== undefined && last !== undefined && key !== undefined && position <= full.state.head.position &&
                        full.state.eventHistoryHashes[position] === attestation.head.hash && !attestedRootMismatch(attestation, full.state, position) &&
                        ownerKeyInForce(full.state, full.state.head.position, key)) {
                        const refusal = pinRootFailureFor(key, this.#signer, attestation.head.canonicalTime, epoch, last);
                        if (refusal !== undefined)
                            reasons.push(`the pin's attestation of ${position}: ${refusal}`);
                    }
                }
                if (reasons.length > 0)
                    full.resumeRefusal = reasons[0]!;
                // CHECKPOINT-READER-PINS condition 2: a disagreeing cached reader pin is misuse evidence only when the full replay
                // succeeded AND the pin is qualified on the replayed history (owner key at its position, a prefix, the key in force at
                // the head, the reader and class rules of a pin root) AND the replay disproves its stateRoot or projectionHead. A
                // failed replay keeps its own error (chain and canonical pin precedence); an unqualified one is discarded silently.
                if (suspects.length > 0 && full.state !== undefined && full.error === undefined) {
                    const state = full.state, last = state.ownerKeyEpochs.at(-1);
                    for (const suspect of suspects) {
                        const position = suspect.head.position, epoch = ownerKeyEpochAt(state.ownerKeyEpochs, position);
                        const key = epoch?.keys.find((candidate) => candidate.keyId === suspect.keyId && candidate.scheme === suspect.scheme);
                        if (epoch === undefined || last === undefined || key === undefined || position > state.head.position || state.eventHistoryHashes[position] !== suspect.head.hash)
                            continue;
                        // Qualification uses the REPLAYED event's time, never the time the entry claims (Astra-Sec 20261110T205535Z (a)).
                        const actualTime = (state.events[position] as CanonicalEvent).timestamp;
                        if (!verifyHeadAttestationAt(suspect, state) || !ownerKeyInForce(state, state.head.position, key) || pinRootFailureFor(key, this.#signer, actualTime, epoch, last) !== undefined)
                            continue;
                        if (attestedRootMismatch(suspect, state, position)) {
                            full.error = new EngineError("ATTESTED_STATE_ROOT_MISMATCH", `the reader-pin cache of history ${this.path} holds a valid owner attestation of position ${position} (key ${suspect.keyId}) whose stateRoot or projectionHead is not this history's at that position: the owner key signed a state the history does not have`, { reason: "READER_PIN", attestedHead: { hash: suspect.head.hash, position, canonicalTime: suspect.head.canonicalTime }, keyId: suspect.keyId, attestedStateRoot: suspect.stateRoot, stateRoot: rootAt(state, position) });
                            break;
                        }
                        // The roots agree, but the signed head commitment does not: the owner key signed a canonical time this history
                        // does not have at that position. Named misuse, after the same successful replay (ruling (a)).
                        if (suspect.head.canonicalTime !== actualTime) {
                            full.error = new EngineError("ATTESTED_HEAD_COMMITMENT_MISMATCH", `the reader-pin cache of history ${this.path} holds a valid owner attestation of position ${position} (key ${suspect.keyId}) that signs canonical time ${suspect.head.canonicalTime}; this history's event at that position has time ${actualTime}: the owner key signed a head the history does not have`, { reason: "READER_PIN", position, keyId: suspect.keyId, attestedCanonicalTime: suspect.head.canonicalTime, canonicalTime: actualTime, attestedHead: { hash: suspect.head.hash, position, canonicalTime: suspect.head.canonicalTime } });
                            break;
                        }
                    }
                }
                return full;
            }
            return loadBytes(bytes, this.#hooks);
        };
        return this.#loaderScope(capture => snapshot(this.#headPath, rereadable(this.path, (bytes, pin) => capture(load(bytes, pin)), () => this.#writing, this.#promptTail), this.#retryAttempts, this.#retryDelayMs));
    }
    /**
     * Full re-read, then the docs/HISTORY-FORMAT.md §9 comparison against the pinned head
     * (AHEAD is the normal state between pins), the pin's owner attestation and
     * the local anchor log. A rollback, a malformed pin, a missing pin (format 1,
     * events after genesis), a pin without a valid owner attestation of a prefix
     * of the file, and an anchor-log head the file no longer contains fail with
     * ROLLBACK_DETECTED unless accepted; an unreadable anchor log fails with
     * ANCHOR_LOG_UNREADABLE. `allowUnpinned` tolerates all but a file behind its pin
     * and a malformed pin, and `inspect` everything, for reading only.
     */
    #reload() {
        this.#keptEmpty(); // item 13 (C8): the start of every reload
        // Item 13 (Q13, Astra 154907Z): every unsuccessful reload gives the lease back, a throw before or after the adoption and
        // the early error return included; the original exception is kept, the 64 KiB comes back once, the chunks stay charged.
        try {
        this.#guardRotationFence();
        forgetRotationBaseJudgements(); // Q: a reload is change detection (open, replacement, shrink, stale cache)
        historyReadMark("validation", "store-cache", this.path, "store/#reload/entry");
        const { loaded, pin, malformedPin, status } = this.#snapshot();
        this.#adopt(loaded);
        if (this.#sessionEntry !== undefined && existsSync(anchorsPathFor(this.path))) this.#promoteSession("ANCHORS_BEFORE_NATIVE_VALIDATION");
        return this.#withCurrentState(() => {
        this.#pinProblem = undefined;
        if (this.#error !== undefined) {
            if ("discardSnapshot" in loaded && loaded.discardSnapshot) this.#discardSnapshot();
            return;
        }
        // Addendum A-19.4: the configured history identity is the genesis line's own record hash.
        if (this.#historyId !== undefined && this.#recordHashes[0] !== undefined && this.#recordHashes[0] !== this.#historyId) {
            this.#markStale();
            throw new EngineError("HISTORY_IDENTITY_MISMATCH", `history ${this.path} is not the expected history: its genesis line hashes to ${this.#recordHashes[0]}, not ${this.#historyId}`, { expected: this.#historyId, observed: this.#recordHashes[0] });
        }
        this.#guardPartialRotation(this.#state);
        this.#validateOpenedSideFiles(pin, malformedPin, status, "historyRollback" in loaded ? loaded.historyRollback : undefined);
        const state = this.#state;
        // SPEC §7.5: after a full replay in resume mode, the snapshot is rebuilt (under the writer lock when free; never for inspection).
        if (this.#trust === "CHECKPOINT_RESUME" && !this.#resumed && !this.#inspect && state !== undefined && isFormat2(state.format) && this.#snapshotStatus !== undefined)
            this.#rebuildSnapshot(state);
        });
        } catch (error) { this.#keptGiveUp(); throw error; }
        finally { if (this.#error !== undefined) this.#keptGiveUp(); }
    }
    /** Validation shared by initial open/reload and a pooled reuse. */
    #validateOpenedSideFiles(pin: PinnedHead | undefined, malformedPin: EngineError | undefined, status: PinnedHeadStatus, historyRollback?: EngineError): void {
        // KNOWN-ISSUES 98: the caller's expected identity, on the exact state adopted above, before #judge can re-pin it.
        // An empty file is judged too (it is not the expected history): accepting it as it is would delete the pin.
        if (this.#expectIdentity !== undefined) {
            this.#borrowRuntime(this.#state);
            const mismatch = this.#expectIdentity(this.#state);
            if (mismatch !== undefined) {
                this.#markStale();
                throw mismatch;
            }
        }
        try {
            this.#judge(pin, malformedPin, status, historyRollback);
        }
        catch (error) {
            // The refused file is cached now: without this, the next call would find the cache current and use it.
            this.#markStale();
            throw error;
        }
        // SPEC §16.2 step 6: a `.migrated` marker fences the file (read only); one that does not name this file's head fails the open.
        this.#migrated = readMigratedMarker(this.path);
        const state = this.#state;
        if (this.#migrated !== undefined && (state === undefined || this.#migrated.sourceHead.hash !== state.head.hash || this.#migrated.sourceHead.position !== state.head.position)) {
            this.#markStale();
            throw new EngineError("MIGRATION_MARKER_INVALID", `the migration marker ${migratedMarkerPathFor(this.path)} names a source head (position ${this.#migrated.sourceHead.position}) that is not this file's head (${state === undefined ? "empty" : `position ${state.head.position}`})`, { markerPath: migratedMarkerPathFor(this.path), marker: this.#migrated, observedHead: state?.head });
        }
    }
    /** Writes a fresh base at the head when the writer lock is free (a busy writer maintains its own); failures are ignored (the snapshot is a cache). */
    #rebuildSnapshot(state: MutableReplayState): void {
        if (this.#writing) {
            this.#writeSnapshotBase(state);
            return;
        }
        let fd;
        try {
            fd = this.#acquireLock();
        }
        catch {
            return;
        }
        try {
            this.#writeSnapshotBase(state);
        }
        finally {
            this.#releaseLock(fd);
        }
    }
    #writeSnapshotBase(state: MutableReplayState): void {
        try {
            const plan = this.#plan;
            this.#plan = undefined;
            const pin = readPin(this.#headPath);
            const attestation = pin?.attestation;
            const position = attestation?.head?.position;
            const epoch = typeof position === "number" ? ownerKeyEpochAt(state.ownerKeyEpochs, position) : undefined;
            const last = state.ownerKeyEpochs.at(-1);
            const key = epoch?.keys.find((candidate) => candidate.keyId === attestation?.keyId && candidate.scheme === attestation?.scheme);
            const readers = ownerKeysAt(state, state.head.position);
            // The snapshot is shared by all readers. Replacing an existing base requires coverage
            // for every in-force owner reader. With no base, a partial root cannot displace a reader.
            const usable = pin !== undefined && attestation !== undefined && epoch !== undefined && last !== undefined && key !== undefined &&
                verifyHeadAttestationAt(attestation, state) && position !== undefined && position <= state.head.position &&
                state.eventHistoryHashes[position] === attestation.head.hash && !attestedRootMismatch(attestation, state, position) &&
                ownerKeyInForce(state, state.head.position, key) && pinRootFailureFor(key, this.#signer, attestation.head.canonicalTime, epoch, last) === undefined &&
                readers.length > 0 && (!existsSync(`${this.path}.state`) || readers.every((reader) => pinRootFailureFor(key, reader, attestation.head.canonicalTime, epoch, last) === undefined));
            if (usable && plan?.baseRecords !== undefined && plan.baseRoot !== undefined && plan.baseAt === position &&
                plan.journal.length <= SNAPSHOT_JOURNAL_LIMIT && (plan.journal.at(-1)?.position ?? plan.baseAt) === state.head.position) {
                // After a full replay: the base at the attested position, then the journal through the head.
                writeSnapshotBaseRecords(this.path, plan.baseAt, plan.baseRoot, plan.baseRecords, () => cut("base-replaced"), () => cut("before-base-publication"));
                for (const line of plan.journal)
                    appendJournalLine(this.path, line.position, line.type, line.recordHash, line.changes);
                this.#journalLines = plan.journal.length;
            }
            else if (usable && position === state.head.position && attestsExactly(pin, state.head, state)) {
                writeSnapshotBase(this.path, state, () => cut("base-replaced"), () => cut("before-base-publication"));
                this.#journalLines = 0;
            }
            else {
                // Leave the last signed-root cache and its bounded journal untouched. A later open safely
                // falls back to full replay until an acceptable newer root becomes available.
                this.#journalEnd = undefined;
                return;
            }
            this.#journalEnd = state.head.position;
            this.#snapshotDiscarded = false;
            count("snapshotRebuilds");
        }
        catch {
            this.#journalEnd = undefined; /* cache may be torn: do not append until rebuilt */
        }
    }
    /** After a write: one journal line per accepted event, or a compaction when the journal is unknown, out of step or long. */
    #snapshotAfterWrite(state: MutableReplayState, previousHead: number | undefined, written: readonly Readonly<{ position: number; type: CanonicalEvent["type"]; recordHash: ContentHash; changes: readonly RecordChange[] }>[], checkpoint?: { baseAt: number; baseRoot: ContentHash; baseRecords: RecordInput[]; firstWritten: number }): void {
        if (!isFormat2(state.format))
            return;
        cut("before-journal");
        try {
            if (this.#journalEnd === undefined || this.#journalEnd !== previousHead || this.#journalLines + written.length > SNAPSHOT_JOURNAL_LIMIT) {
                const tail = checkpoint === undefined ? [] : written.slice(checkpoint.firstWritten);
                const checkpointAt = checkpoint === undefined ? undefined : checkpoint.baseAt + 1;
                const event = checkpointAt === undefined ? undefined : state.events[checkpointAt];
                const readers = ownerKeysAt(state, state.head.position);
                const coversAllReaders = checkpoint !== undefined && checkpointAt !== undefined && event?.type === "STATE_CHECKPOINT" && readers.length > 0 &&
                    readers.every((reader) => checkpointSignedFor(event, { domain: state.genesis.domain, previousHead: { hash: requiredStoreValue(state.eventHistoryHashes[checkpoint.baseAt], "checkpoint previous hash"), position: checkpoint.baseAt }, keys: ownerKeysAt(state, checkpointAt), algorithm: state.hashAlgorithm }, reader));
                if (checkpoint !== undefined && (coversAllReaders || !existsSync(`${this.path}.state`)) && tail.length > 0 && tail.length <= SNAPSHOT_JOURNAL_LIMIT) {
                    // The checkpoint itself is in the journal. Resume still validates its owner signatures,
                    // threshold, reader key and root; the cache is never a new authority.
                    writeSnapshotBaseRecords(this.path, checkpoint.baseAt, checkpoint.baseRoot, checkpoint.baseRecords, () => cut("base-replaced"));
                    for (const line of tail)
                        appendJournalLine(this.path, line.position, line.type, line.recordHash, line.changes);
                    this.#journalEnd = state.head.position;
                    this.#journalLines = tail.length;
                    count("snapshotRebuilds");
                }
                else
                    this.#writeSnapshotBase(state);
                return;
            }
            for (const line of written)
                appendJournalLine(this.path, line.position, line.type, line.recordHash, line.changes);
            this.#journalEnd = state.head.position;
            this.#journalLines += written.length;
            cut("journal-written");
        }
        catch {
            this.#journalEnd = undefined;
        }
    }
    /** The pin, its attestation and the local anchor log against the file just adopted (see `#reload`). */
    #judge(pin: PinnedHead | undefined, malformedPin: EngineError | undefined, status: PinnedHeadStatus, historyRollback?: EngineError): void {
        // The pin, then its attestation: the first problem found is the one reported.
        let problem;
        let readable = true;
        if (PIN_PROBLEMS.has(status)) {
            problem = historyRollback ?? pinProblemError(status, this.path, this.#headPath, pin, malformedPin, this.#state);
            readable = status === "MISSING";
        }
        else if (pin !== undefined) {
            problem = attestationProblem(pin, this.#state, this.path, this.#headPath);
        }
        const tolerate = (found: EngineError, allowed: boolean): boolean => {
            if (!this.#inspectTolerant && !(allowed && this.#allowUnpinned && !this.#acceptRollback))
                return false;
            this.#pinProblem ??= found;
            return true;
        };
        // `acceptRollback` rewrites the pin, and an anchor log that cannot be read is never accepted, so it is judged
        // before any re-pin (verify and repin --accept-rollback used to re-pin, then fail on the unreadable log).
        // An open that may read past problems (allowUnpinned, as verify's) records it and re-pins nothing; verify() reports it.
        if (this.#acceptRollback && !this.#inspect) {
            const unreadable = anchorLogProblems(this.path, this.#state, this.#format, [localAnchorLog(anchorsPathFor(this.path))]).unreadable;
            if (unreadable !== undefined) {
                if (!this.#allowUnpinned)
                    throw unreadable;
                this.#pinProblem ??= unreadable;
                return;
            }
        }
        if (problem !== undefined && !tolerate(problem, readable)) {
            if (!this.#acceptRollback || this.#inspect)
                throw problem;
            this.#acceptAsIs(pin);
            return;
        }
        if (this.#inspectTolerant)
            return; // verify() reports the anchor logs
        const witness = anchorLogProblems(this.path, this.#state, this.#format, [localAnchorLog(anchorsPathFor(this.path))]);
        if (witness.rollback !== undefined && !tolerate(witness.rollback, true)) {
            if (!this.#acceptRollback || this.#inspect)
                throw witness.rollback;
            if (this.#state !== undefined && !(pin?.rollbackAcceptedAt !== undefined && attestsExactly(pin, this.#state.head, this.#state)))
                this.#acceptAsIs(pin);
        }
        if (witness.unreadable !== undefined) {
            // Only allowUnpinned reads past it (and every write then refuses); acceptRollback cannot accept what it cannot see.
            if (!this.#allowUnpinned)
                throw witness.unreadable;
            this.#pinProblem ??= witness.unreadable;
        }
    }
    /**
     * Accepted rollback (`acceptRollback`): the judgment only records that the file is to be pinned as it is; the write
     * happens in #runDeferredAccept, through the same locked path as repin({ acceptRollback: true }) (F-11, KNOWN-ISSUES 98).
     */
    #acceptAsIs(_pin: PinnedHead | undefined): void {
        if (this.#accepting)
            return; // the locked path re-reads and judges the pin itself
        this.#deferredAccept = true;
    }
    /**
     * The recorded accept, run once the load (or reload) is complete: under the writer lock (taken here, or already held by
     * the operation that synced), the locked repin path resyncs the file, judges the expected identity again (an empty
     * file included), applies the witness guard, re-reads the pin and the anchor log, checks the signer, and only then
     * writes. the live `#test-seams` STORE_ACCEPT seam's `beforeLockedAccept` runs between the open's judgment and that locked path.
     */
    #runDeferredAccept() {
        if (!this.#deferredAccept || this.#accepting)
            return;
        this.#deferredAccept = false;
        try {
            ownSeam(STORE_ACCEPT, "beforeLockedAccept")?.(this.path);
            if (this.#writing)
                this.#lockedRepin(true, true, [localAnchorLog(anchorsPathFor(this.path))]);
            else
                this.withExclusiveWriter(() => this.#lockedRepin(true, true, [localAnchorLog(anchorsPathFor(this.path))]));
        }
        catch (error) {
            // Astra's review of 6ee7876: an accept that did not complete (the lock busy, the witness guard or the identity
            // refusing, any failure) stays pending, and the cached state it was due for is never served: the next use reloads
            // the file, judges it again and retries the accept, or fails as this one did.
            this.#deferredAccept = true;
            this.#markStale();
            throw error;
        }
    }
    #tailIntact() {
        historyReadMark("read", "history", this.path, "store/#tailIntact/entry");
        const last = this.#lastLine;
        if (last === undefined)
            return this.#size === 0;
        try {
            return readRange(this.path, this.#size - last.length, last.length).equals(last);
        }
        catch {
            return false;
        }
    }
    /**
     * Item 13 (DESIGN-COMPARE-01): one full check of [0, #size) under the writer lock, every byte, before the protected work.
     * Usable kept bytes: the exact comparison (C2-C4). None, and keeping allowed: a seeding pass (C5), today's serial pass
     * that reads into the chunks; the kept bytes count only when its digest equals the raw pool digest. Otherwise today's
     * serial code (C10). Undefined on anything but a match: the caller reloads as before, and the kept bytes are emptied.
     */
    #fullPrefixCheck(): Readonly<{ identity: BigIntStats }> | undefined {
        const raw = this.#poolDigest, size = this.#size, began = observationClock();
        // An observation only: whatever fails in it is left out (undefined: not known) and never reaches the check's decision.
        const ran = (how: HistoryCheck["how"], why?: () => KeptHistoryReason): void => {
            this.#lastCheck = undefined;
            try {
                const milliseconds = observationClock() - began, reason = why?.();
                if (Number.isFinite(milliseconds)) this.#lastCheck = Object.freeze({ how, ...(reason === undefined ? {} : { reason }), bytes: size, needBytes: keptHistoryNeedBytes(size), limitBytes: keptHistoryLimitBytes(), milliseconds });
            } catch { /* not known */ }
        };
        // C16 (ADDENDUM-03): a store that has a session's owner neither compares nor seeds: today's serial pass, before the
        // usable fast path and before any account lookup, request or grant; a lease it holds goes back to the reserve.
        const besideOwner = this.#sessionEntry !== undefined;
        if (besideOwner) this.#keptGiveUp();
        let kept = besideOwner ? undefined : this.#kept;
        if (kept !== undefined && kept.usableFor(size)) {
            let matched;
            try { matched = compareKeptHistory(this.path, size, kept); }
            catch { matched = undefined; /* short/replaced/unreadable file: fall back to normal reload */ }
            if (matched === undefined) this.#keptEmpty(); // C4: never repaired from bytes that did not match
            else count("keptMatches");
            ran("compared");
            return matched;
        }
        this.#keptEmpty(); // C8: a covered length unequal to the replayed size
        if (!besideOwner && keptHistoryWanted(size)) {
            kept = this.#kept ??= new KeptHistory();
            const held = kept.holdsLease();
            const prepared = kept.prepare(size);
            // Lane A's arm F: a denied request is counted, and a lease it gave back is counted as a give-up.
            if (!prepared) { count("keptDenied"); if (held && !kept.holdsLease()) count("keptGiveUps"); }
            if (prepared) {
                const epoch = kept.epoch;
                let seeded;
                try { seeded = seedKeptHistory(this.path, size, kept); }
                catch { seeded = undefined; /* short/replaced/unreadable file: fall back to normal reload */ }
                ran("seeded");
                // C5 (amended): exactly the replayed size read, the guard held, the digest equal to the raw pool digest, the same epoch.
                if (seeded !== undefined && raw !== undefined && seeded.digest === raw.copy().digest("hex") && kept.publish(size, seeded.readBytes, epoch)) {
                    count("keptPublished");
                    return { identity: seeded.identity };
                }
                this.#keptEmpty();
                return undefined;
            }
        }
        else this.#keptGiveUp(); // Q13: keeping not allowed for this store now (C16, off, the minimum, a worker thread)
        count("serialPrefixPasses");
        let checked;
        try { checked = hashHistoryPrefix(this.path, size); }
        catch { return undefined; /* short/replaced/unreadable file: fall back to normal reload */ }
        finally { ran("hashed", () => besideOwner ? "owner" : keptHistoryReason(size)); }
        return raw !== undefined && checked.digest === raw.copy().digest("hex") ? { identity: checked.identity } : undefined;
    }
    /** Item 13 (C8): one private method for every emptying; the content stops counting at once, the chunks stay (Q4). */
    #keptEmpty(): void { if (this.#kept?.empty() === true) count("keptEmptied"); }
    /** Item 13 (Q13, ADDENDUM-02 3.3): the store's lease goes back, once: emptied first, the lease's 64 KiB returned, every
     * chunk cleared and listed idle in the reserve, where it stays allocated and charged. */
    #keptGiveUp(): void { if (this.#kept?.giveUp() === true) count("keptGiveUps"); }
    /** Item 13 (C7): staged at the statement that feeds the raw pool digest, from the same buffer; counted only on commit. */
    #keptStage(bytes: Uint8Array, from: number): KeptStage | undefined {
        const kept = this.#kept, held = kept?.holdsLease() === true;
        const staged = kept?.stage(bytes, from);
        // Lane A's arm F: growth the bound refuses gives the whole lease back inside stage(): counted here, once.
        if (held && kept?.holdsLease() === false) count("keptGiveUps");
        if (staged !== undefined) { count("keptStaged"); if (this.#sessionEntry !== undefined) count("keptBesideOwner"); }
        return staged;
    }
    /** C7 (amended): counts only in the same epoch, from the recorded old end, to the store's replayed size now. */
    #keptCommit(staged: KeptStage | undefined): void {
        if (staged === undefined) return;
        if (this.#sessionEntry !== undefined) count("keptBesideOwner"); // CT23 (d): must never happen (I1)
        count(this.#kept?.commit(staged, this.#size) === true ? "keptCommits" : "keptCommitsVoid");
    }
    /** Item 13 (C8): every transition of the store to stale empties the kept bytes at once (15 sites). */
    #markStale(): void {
        this.#stale = true;
        this.#keptEmpty();
    }
    static {
        // Item 13, tests only (inert when published): a store's kept bytes as figures (no byte), with its raw digests.
        ownSeam(TEST_HOOKS, "register")?.("keptHistoryOfStoreForTests", (store: unknown) => {
            if (!(store instanceof FileHistoryStore)) return undefined;
            const running = store.#runningBytes === store.#size ? store.#runningDigest : undefined;
            return Object.freeze({ size: store.#size, kept: store.#kept?.viewForTests(), poolDigest: store.#poolDigest?.copy().digest("hex"), runningDigest: running?.copy().digest("hex") });
        });
        // Item 13, tests only (CT10 g, CT11): an emptying from outside, at a point the test chooses.
        ownSeam(TEST_HOOKS, "register")?.("emptyKeptHistoryForTests", (store: unknown) => {
            if (store instanceof FileHistoryStore) store.#keptEmpty();
        });
        // Item 13, tests only (Astra 180607Z, CT23 (c)): one full check now, outside a tenure, made as if the store had no session's
        // owner: kept bytes beside an owner, as C16 never lets them arise. The check is synchronous, and the owner is back after it,
        // also after an error. During the check there is none: a test callback that it calls must not judge the owner. True on a match.
        ownSeam(TEST_HOOKS, "register")?.("forceFullCheckForTests", (store: unknown) => {
            if (!(store instanceof FileHistoryStore)) return false;
            const owner = store.#sessionEntry;
            store.#sessionEntry = undefined;
            try { return store.#fullPrefixCheck() !== undefined; } finally { store.#sessionEntry = owner; }
        });
        // Item 13, tests only (CT23 (b), Astra 192021Z): the next promotion finds a pending session command at its real guard.
        ownSeam(TEST_HOOKS, "register")?.("pendingCommandAtNextPromotionForTests", (store: unknown) => {
            if (store instanceof FileHistoryStore) store.#pendingAtNextPromotionForTests = true;
        });
        // Item 13, tests only (CT11, replacement of a session's owner): one reload now.
        ownSeam(TEST_HOOKS, "register")?.("reloadForTests", (store: unknown) => {
            if (store instanceof FileHistoryStore) store.#reload();
        });
        // Item 13, tests only: every store made while on is listed, so a test can reach a store it does not hold (the owner's).
        ownSeam(TEST_HOOKS, "register")?.("keptStoresForTests", (on: boolean) => {
            const listed = [...(keptStoresForTests ?? [])];
            keptStoresForTests = on ? (keptStoresForTests ?? new Set()) : undefined;
            return listed;
        });
    }
    /** Experimental: hash the cached prefix before a new pooled operation. */
    #checkPooledPrefix(full = true) {
        historyReadMark("validation", "store-cache", this.path, "store/#checkPooledPrefix/entry");
        this.#assertOpen();
        if (this.#stale || this.#poolDigest === undefined) {
            count("poolReloads");
            this.#reload();
        }
        if (this.#error !== undefined)
            throw this.#error;
        if (this.#poolDigest === undefined)
            throw unavailable("pooled prefix has no replay digest", undefined);
        if (full) {
            // Item 13 (C12): the counters keep their meaning, one full validation and the bytes it covers, whichever path.
            count("poolPrefixHashes");
            count("poolPrefixBytes", this.#size);
            const checked = this.#fullPrefixCheck();
            if (checked === undefined) {
                count("poolReloads");
                this.#reload();
                if (this.#error !== undefined)
                    throw this.#error;
                this.#poolIdentity = statSync(this.path, { bigint: true });
            }
            else {
                this.#poolIdentity = checked.identity;
                this.#sync();
                if (this.#error !== undefined)
                    throw this.#error;
            }
        }
        else {
            let stable = false;
            try {
                stable = cheapCachedPrefix(this.path, this.#size, this.#lastLine, this.#poolIdentity);
            }
            catch { /* reload or refuse below */ }
            if (!stable) {
                count("poolReloads");
                this.#reload();
                if (this.#error !== undefined)
                    throw this.#error;
                this.#poolIdentity = statSync(this.path, { bigint: true });
            }
            else {
                this.#sync();
                if (this.#error !== undefined)
                    throw this.#error;
            }
        }
        // Fresh opens judge pin and local anchor evidence, not only history bytes.
        let pin, malformed;
        try {
            pin = readPin(this.#headPath);
        }
        catch (error) {
            if (!(error instanceof EngineError && error.code === "ROLLBACK_DETECTED"))
                throw error;
            malformed = error;
        }
        const status = malformed !== undefined ? "MALFORMED"
            : pin === undefined ? (pinRequired(this.#state) ? "MISSING" : "UNPINNED") : pinStatus(pin, this.#state, this.#recordHashes);
        // RULING-H2-ACCEPTANCE-01 §4 (Astra-Sec 20261109T165437Z, pooled parity): the pin problem is recomputed from the side files
        // as they are now, exactly as a fresh open (#reload) does, as one transaction: cleared, then judged again. A repaired pin or
        // anchor log is accepted again (allowUnpinned); if the judgment throws, the handle keeps the problem it had.
        const previousPinProblem = this.#pinProblem;
        this.#pinProblem = undefined;
        try {
            this.#validateOpenedSideFiles(pin, malformed, status);
        }
        catch (error) {
            this.#pinProblem = previousPinProblem;
            throw error;
        }
        // A fresh store reconstructs its witness session from the side file.
        // Refresh the signed-binding gate first, before reload updates its reference.
        this.#witness.refreshBinding(this.#state);
        this.#witness.reload();
        this.#witness.opened();
    }
    /** Bring the cache up to date with the file: unchanged → nothing, grown → tail, otherwise full reload. */
    #sync() {
        this.#promoteSession("NATIVE_SYNC");
        historyReadMark("validation", "store-cache", this.path, "store/#sync/entry");
        this.#syncFile();
        // A pending accept (recorded by a reload, or kept after a failed attempt) is tried on every use until it is written.
        this.#runDeferredAccept();
    }
    #syncFile() {
        this.#guardRotationFence();
        this.#pendingGuard();
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "store synchronization during a private borrow is not supported", { reason: "SESSION_ACTIVE_BORROW" });
        historyReadMark("validation", "store-cache", this.path, "store/#syncFile/entry");
        if (this.#stale) {
            this.#reload();
            return;
        }
        let size;
        try {
            size = statSync(this.path).size;
        }
        catch (error) {
            if (errnoCode(error) !== "ENOENT")
                throw unavailable("cannot stat history", error);
            size = 0;
        }
        if (size === this.#size && (size === 0 || this.#tailIntact()))
            return;
        if (size > this.#size && this.#sessionEntry !== undefined && (MUTABLE_SESSION_OPTIONS as { has(value: unknown): boolean }).has(this.#sessionOptions) &&
            this.#sessionEligible() && this.#error === undefined && this.#tailIntact()) {
            this.#acceptSessionTail(size);
            return;
        }
        this.#promoteSession("SOURCE_CHANGED");
        if (size > this.#size && this.#state !== undefined && this.#error === undefined && this.#tailIntact()) {
            this.#extend(size);
            return;
        }
        this.#reload();
    }
    /** Another writer appended: parse only the new bytes onto the live state. */
    #extend(size: number): void {
        this.#promoteSession("tail");
        forgetRotationBaseJudgements(); // Q: another writer appended
        historyReadMark("read", "history", this.path, "store/#extend/entry");
        // The reader race: the appended bytes may end mid-record while another process is still writing them.
        let first = true;
        const bytes = completeTail(this.path, () => {
            const now = first ? size : statSync(this.path).size;
            first = false;
            return readRange(this.path, this.#size, Math.max(0, now - this.#size));
        }, this.#writing, this.#promptTail);
        if (bytes.length === 0)
            return; // nothing new after all (the file was replaced or shrank): the next read reloads it
        size = this.#size + bytes.length;
        this.#size = size;
        const tailEnding = endingOf(this.#format, this.#lastLine); // F1C: the file's line ending, from its last known line
        this.#lastLine = tightOwnedLastLine(lastLineOf(bytes));
        this.#digest?.update(bytes);
        this.#poolDigest?.update(bytes);
        const staged = this.#keptStage(bytes, size - bytes.length);
        this.#runOn(bytes);
        try {
            applyLines(requiredStoreValue(this.#state, "tail state"), this.#recordHashes, bytes, lineEnds(bytes, this.#recordHashes.length), requiredStoreValue(this.#format, "tail format"), this.#hooks, undefined, tailEnding);
            this.#keptCommit(staged); // C7 (a): another writer's tail counts once applyLines has returned
        }
        catch (error) {
            this.#keptEmpty(); // C7: a tail that fails to apply empties the kept bytes
            this.#error = error instanceof EngineError ? error : invalid(messageOf(error), { reason: "READER_FAILURE" });
            this.#detectedHistoryError(this.#error);
        }
    }
    #guardRotationFence() {
        if (!this.#inspectTolerant) assertRotationAuthorityAvailable(this.path);
    }
    #assertOpen() {
        this.#pendingGuard();
        if (this.#closed)
            throw new EngineError("READ_UNAVAILABLE", `history store ${this.path} is closed`);
        this.#guardRotationFence();
    }
    #guardPartialRotation(state: MutableReplayState | undefined) {
        if (!this.#inspectTolerant) assertRotationAuthorityAvailable(this.path, state);
    }
    #current() {
        historyReadMark("cache", "store-cache", this.path, "store/#current/entry");
        this.#assertOpen();
        this.#sync();
        if (this.#error !== undefined)
            throw this.#error;
        this.#guardPartialRotation(this.#state);
        this.#witness.refreshBinding(this.#state);
        this.#witness.guardRead(this.#state);
        return this.#state;
    }
    // ---- reads
    state(): MutableReplayState {
        this.#promoteSession("state");
        historyReadMark("cache", "store-cache", this.path, "store/state/entry");
        if (this.#poolProtected && !this.#writing && completeValidationOf(this))
            return this.withExclusiveWriter(() => this.state());
        const state = this.#current();
        if (state === undefined)
            throw new EngineError("HISTORY_EMPTY", `history ${this.path} has no events`);
        this.#borrowRuntime(state);
        return state;
    }
    head(): HistoryHead | undefined {
        historyReadMark("cache", "store-cache", this.path, "store/head/entry");
        if (this.#sessionEntry !== undefined) return this.#privateSessionRead(state => state === undefined ? undefined : Object.freeze({ ...state.head }));
        return this.#current()?.head;
    }
    readAll(): readonly CanonicalEvent[] {
        this.#promoteSession("readAll");
        historyReadMark("cache", "store-cache", this.path, "store/readAll/entry");
        return Object.freeze(this.#current()?.events.slice() ?? []);
    }
    pinnedHead(): PinnedHead | undefined {
        this.#guardRotationFence();
        historyReadMark("validation", "store-cache", this.path, "store/pinnedHead/entry");
        return readPin(this.#headPath);
    }
    close() {
        this.#pendingGuard();
        if (this.#sessionBorrowDepth !== 0) throw new EngineError("READ_UNAVAILABLE", "cannot close during private synchronous borrow", { reason: "SESSION_ACTIVE_BORROW" });
        if (this.#closed)
            return;
        this.#closed = true;
        this.#keptGiveUp(); // item 13 (Q13): close returns the lease once: its 64 KiB back; the chunks stay charged, cleared and idle
        this.#generation = undefined;
        const state = this.#state;
        this.#state = undefined;
        this.#recordHashes = [];
        this.#lastLine = undefined;
        this.#digest = undefined;
        this.#runningDigest = undefined;
        this.#runningBytes = 0;
        releaseStoreReader(() => { this.#witness?.close(); }, () => releaseStoreReader(() => this.#releaseSession(), () => this.#retireRuntime(state)));
    }
    setSigner(signer: Signer | undefined) {
        this.#assertOpen();
        if (signer !== undefined && (signer === null || typeof signer !== "object" || typeof signer.keyId !== "string" || typeof signer.signHash !== "function")) {
            throw new EngineError("INVALID_INPUT", "setSigner expects a Signer");
        }
        this.#signer = signer;
    }
    attestationFailure() {
        return this.#attestationError;
    }
    attestationsSettled() {
        if (!this.#closed) this.#promoteSession("attestationsSettled");
        return this.#attesting.then(() => this.#witness.sealsSettled());
    }
    flush() {
        if (!this.#closed) this.#promoteSession("flush");
        return this.#attesting.then(() => {
            if (this.#attestationError === undefined)
                return;
            const error = this.#attestationError;
            this.#attestationError = undefined;
            throw error;
        }).then(() => {
            if (!this.#closed) return this.#witness.flush();
            // Closed before the witnesses were asked: never a plain success, which would say that a quorum holds the head.
            if (this.#witness.active && !this.#inspect) throw new EngineError("READ_UNAVAILABLE", `history store ${this.path} was closed before flush() asked its remote witnesses: nothing was sent by this flush. Recorded events stay recorded; await flush() before close(), or open the history again and flush`);
        }).then(() => this.#witness.sealsSettled());
    }
    async checkWitnesses(options = {}) {
        this.#promoteSession("checkWitnesses");
        historyReadMark("validation", "store-cache", this.path, "store/checkWitnesses/entry");
        this.#assertOpen();
        // The witness check is how a refused accept becomes possible again: it reads the file without trying a pending accept
        // (#syncFile), so the accept is not retried against the still unchecked requirement; the next use retries it.
        this.#syncFile();
        if (this.#error !== undefined)
            throw this.#error;
        this.#guardPartialRotation(this.#state);
        this.#witness.refreshBinding(this.#state);
        return this.#witness.check(options);
    }
    witnessStatus() {
        historyReadMark("validation", "store-cache", this.path, "store/witnessStatus/entry");
        this.#assertOpen();
        this.#sync();
        if (this.#error !== undefined)
            throw this.#error;
        this.#guardPartialRotation(this.#state);
        this.#witness.refreshBinding(this.#state);
        return this.#witness.active ? this.#witness.status() : undefined;
    }
    // ---- writes
    /** Refuses a write this instance may not make, before any state is touched; returns the extra pin fields the write must record. */
    #admitWrite(fresh: boolean, types: readonly CanonicalEvent["type"][], raws: readonly CanonicalEvent[]): Partial<PinnedHead> {
        if (this.#inspect)
            throw new EngineError("READ_UNAVAILABLE", `history store ${this.path} was opened for inspection only`);
        if (!fresh) {
            const fence = this.#formatReadOnly();
            if (fence !== undefined)
                throw fence;
        }
        if (this.#pinProblem !== undefined)
            throw this.#pinProblem;
        this.#guardPartialRotation(this.#state);
        if (presentOrRefuse(pendingRotationPathFor(this.path))) refuseUnknownRotationRecord(pendingRotationPathFor(this.path));
        this.#witness.guardWrite(this.#state, types, raws);
        this.#assertLockOwned();
        // A handle with the witnesses off skips the witness session's ROTATION_PENDING guard, so it is checked here, under the
        // writer lock, immediately before the append: while a prepared owner key rotation is outstanding (docs/WITNESS.md
        // §7.1) a bound witness may already hold its head, and an append on its previous head would fork that witness.
        if (this.#witnessOff && presentOrRefuse(pendingRotationPathFor(this.path))) {
            throw new EngineError("WITNESS_UNAVAILABLE", `history ${this.path}: a prepared owner key rotation (${pendingRotationPathFor(this.path)}) is outstanding; this handle has the witnesses off, so it appends nothing until an owner process completes or discards it`, { reason: "ROTATION_PENDING", pendingPath: pendingRotationPathFor(this.path) });
        }
        // The pin was deleted while this instance was open: never re-pin such a file silently.
        if (!fresh && pinRequired(this.#state) && !presentOrRefuse(this.#headPath)) {
            if (!this.#acceptRollback)
                throw pinProblemError("MISSING", this.path, this.#headPath, undefined, undefined, this.#state);
            return { rollbackAcceptedAt: this.#now() };
        }
        return {};
    }
    /**
     * SPEC §16.1: a legacy or format-1 file is read only (`FORMAT_READ_ONLY {reason}`), when `readOnlyFormats` is on.
     * TODO(E3): the `.migrated` fence (SPEC §16.2 step 6): a `<path>.migrated` marker makes the file read only with
     * `{reason: "MIGRATED", target}`, and a marker whose `sourceHead` is not the file's is `MIGRATION_MARKER_INVALID`;
     * this method is the hook point (it runs before every write; `#reload` is the hook point for the open-time check).
     */
    #formatReadOnly() {
        const format = this.#format;
        if (this.#migrated !== undefined) {
            const target = markerTargetPath(this.path, this.#migrated.target);
            return new EngineError("FORMAT_READ_ONLY", `history ${this.path} was migrated to ${target} (marker ${migratedMarkerPathFor(this.path)}): it opens read only (SPEC §16.2); write to the target`, { reason: "MIGRATED", target });
        }
        // Step 5d P0-1 (b): a public (format-2-only) store refuses an older format whatever `readOnlyFormats` says.
        if ((!this.#readOnlyFormats && !isFormat2Only(this)) || format === undefined || format === TRELLIS2_FORMAT)
            return undefined;
        const reason = format === LEGACY_FORMAT ? "LEGACY" : "FORMAT_1";
        return new EngineError("FORMAT_READ_ONLY", `history ${this.path} is a ${reason === "LEGACY" ? "legacy" : "format-1"} file: it opens read only (SPEC §16.1); migrate it to format 2 to write`, { reason });
    }
    /** Validate the batch on the live state (whole batch before any byte), write once, pin. */
    #write(raws: readonly CanonicalEvent[]) {
        this.#pendingGuard();
        if (this.#sessionEntry !== undefined && (MUTABLE_SESSION_OPTIONS as { has(value: unknown): boolean }).has(this.#sessionOptions)) return this.#writeSession(raws);
        this.#promoteSession('write');
        return this.#writeNative(raws);
    }
    #writeNative(raws: readonly CanonicalEvent[], admitted?: Partial<PinnedHead>, confirmOriginal?: (bytes: Buffer) => void, preparedRead?: <Result>(projection: (state: Readonly<MutableReplayState>) => Result) => Result) {
        const fresh = this.#state === undefined;
        const extra = admitted === undefined ? this.#admitWrite(fresh, raws.map((raw) => raw.type), raws) : admitted;
        const format = fresh ? (detectFormat(raws) ?? LEGACY_FORMAT) : requiredStoreValue(this.#format, "write format");
        if (fresh && format !== TRELLIS2_FORMAT && isFormat2Only(this)) {
            throw new EngineError("INVALID_INPUT", `a ${format} genesis: the public store writes format 2 only (SPEC §16.1); the format-1-era writer is test tooling`);
        }
        // CHALLENGE-PROFILE-01: frozen-r2.3 verifies the frozen r2.3 vectors only; a format-2 write under it is refused before any byte.
        if (format === TRELLIS2_FORMAT && challengeProfile() === "frozen-r2.3") {
            throw new EngineError("CHALLENGE_PROFILE_READ_ONLY", "the frozen-r2.3 profile only verifies the 86 frozen r2.3 vectors; format-2 writes use g3 (unset IRONTRELLIS_CHALLENGE_PROFILE)", { profile: "frozen-r2.3" });
        }
        const state = this.#state ?? createReplayState(format);
        // Writer/late-attestation paths can retain State beyond this synchronous call; do not retire their backing here.
        this.#borrowRuntime(state);
        const chunks: Buffer[] = [];
        const hashes: ContentHash[] = [];
        const written: Array<{ position: number; type: CanonicalEvent["type"]; recordHash: ContentHash; changes: readonly RecordChange[] }> = [];
        let checkpointSeed: { baseAt: number; baseRoot: ContentHash; baseRecords: RecordInput[]; firstWritten: number } | undefined;
        const previousHead = this.#state?.head.position;
        let previousHash = this.#recordHashes.at(-1) ?? null;
        let applied = 0;
        let bytes: Buffer;
        const preparedRotation = publishingRotations.get(this), sealedRotation = sealedRotations.get(this);
        let sealedBase = false;
        try {
            // DESIGN-06 finding 5: a sealed record is judged on this writer's own base before its batch is applied, so its
            // publication needs no replay from genesis (checkSealedBatch checks the applied state).
            if (preparedRotation !== undefined && (fresh || assessPendingRotation(state, preparedRotation).status !== "OUTSTANDING")) throw publicationChanged();
            // Q: the same judgement for a /2 record, which is not refused here (its append never was); it only allows the seed.
            if (sealedRotation !== undefined && !fresh) {
                try { sealedBase = preparedRotation !== undefined || assessPendingRotation(state, sealedRotation).status === "OUTSTANDING"; }
                catch { sealedBase = false; }
            }
            for (const raw of raws) {
                const position = state.events.length;
                const seed = format === TRELLIS2_FORMAT && raw.type === "STATE_CHECKPOINT" && position > 0
                    ? { baseAt: state.head.position, baseRoot: rootAt(state, state.head.position),
                        baseRecords: confirmOriginal === undefined ? stateRecordsOf(state).map((entry) => ({ kind: entry.kind, key: entry.key, record: structuredClone(entry.record) })) : requiredStoreValue(preparedRead, "prepared snapshot reader")(() => nativeSnapshotRecords(state)),
                        firstWritten: written.length }
                    : undefined;
                const result = applyStoreWrite(state, raw, this.#hooks, fresh, raws, position);
                if (!result.ok)
                    throw new EngineError(result.code, `event at position ${position} rejected: ${result.reason}`, { position, code: result.code });
                if (seed?.baseRoot !== undefined)
                    checkpointSeed = { ...seed, baseRoot: seed.baseRoot };
                applied += 1;
                const line = encodeLine(format, previousHash, result.event, position);
                chunks.push(line.bytes);
                hashes.push(line.recordHash);
                written.push({ position, type: result.event.type, recordHash: line.recordHash, changes: takeRecordChanges(state) });
                previousHash = line.recordHash;
            }
            bytes = Buffer.concat(chunks);
            if (format === TRELLIS2_FORMAT) {
                // SPEC §5.2 + the control-event reserve, on the file's actual size (the replay step applied the same thresholds
                // to the canonical line bytes event by event; they coincide for a file this store wrote).
                // A-3/A-0.1: judged after each event (B(p) > HARD_BYTES for every event; B(p) > T_B for the reserve class).
                const { maxFileBytes, reservedFileBytes } = capacityLimits();
                let size = this.#size;
                for (let i = 0; i < chunks.length; i += 1) {
                    size += requiredStoreValue(chunks[i], "encoded chunk").length;
                    if (size > maxFileBytes)
                        throw new EngineError("CAPACITY_EXCEEDED", `history file would exceed ${maxFileBytes} bytes, the hard limit; the history is terminal`);
                    if (size > maxFileBytes - reservedFileBytes && RESERVE_CLASS.has(requiredStoreValue(written[i], "written event").type)) {
                        throw new EngineError("CAPACITY_RESERVED", `the last ${reservedFileBytes} bytes below the file cap admit control events only`);
                    }
                }
            }
            else if (this.#size + bytes.length > FILE_CAPS[format])
                throw new EngineError("HISTORY_FILE_LIMIT", `history file would exceed ${FILE_CAPS[format]} bytes`);
        }
        catch (error) {
            // The live state already holds the accepted prefix of the batch; re-read from disk before the next use.
            if (!fresh && applied > 0)
                this.#markStale();
            throw error;
        }
        try {
            // Replay has already advanced the live cache. A pre-append fault must
            // invalidate it just like an append failure before the next operation.
            this.#checkMutable();
            cut("before-append");
            this.#checkMutable();
            // Again, right before the bytes: applying and encoding the batch took time, and a reclaimer may have moved this lock since.
            this.#assertLockOwned();
            if (this.#mutableCommand) this.#mutableAppendStarted = true;
            // Q: an append changes the history; no remembered rotation base judgement survives it.
            forgetRotationBaseJudgements();
            if (preparedRotation) {
                // DESIGN-06 finding 5 (PLAN-F5-01 D): bound to the bytes this state stands for and to the batch it just applied.
                // A digest that does not cover exactly the bytes this state stands for binds nothing (Astra-Sec condition 1).
                const replayed = this.#runningBytes === this.#size ? this.#runningDigest : undefined;
                const baseRecordHash = requiredStoreValue(this.#recordHashes.at(-1), "rotation base record hash");
                publishSealedRotation(this.path, preparedRotation, bytes, () => this.#assertLockOwned(), Object.freeze({
                    replayedDigest: replayed === undefined ? undefined : `0x${replayed.copy().digest("hex")}`, replayedBytes: this.#runningBytes,
                    checkBatch: (fail: () => EngineError) => checkSealedBatch(preparedRotation, bytes, baseRecordHash, hashes, state, fail),
                }));
            }
            else appendBytes(this.path, bytes, this.#fsync);
            // Q: forgotten again after the bytes are down, then seeded before any post-append step reads the state.
            forgetRotationBaseJudgements();
            if (sealedBase && sealedRotation !== undefined) seedSealedBase(this.path, sealedRotation, state);
            cut("line-appended");
            this.#checkMutable();
            confirmOriginal?.(bytes);
        }
        catch (error) {
            if (!fresh)
                this.#markStale();
            this.#keptEmpty(); // item 13 (C7): an append whose outcome is uncertain empties the kept bytes
            // The file could not even be opened: nothing was written, so this is not an unconfirmed write.
            if (error instanceof EngineError)
                throw error;
            throw new EngineError("WRITE_UNCONFIRMED", `append failed: ${messageOf(error)}`, { mayHaveCommitted: true, cause: errnoCode(error) });
        }
        this.#state = state;
        this.#format = format;
        this.#size += bytes.length;
        // These lines were encoded here, not parsed back from the file: verify() re-parses them (and everything else) as before.
        this.#digest = undefined;
        this.#poolDigest?.update(bytes);
        // Item 13 (C7): a prepared rotation empties the kept bytes and stages nothing; any other own append is staged here.
        if (preparedRotation) this.#keptEmpty();
        const staged = preparedRotation ? undefined : this.#keptStage(bytes, this.#size - bytes.length);
        // The running digest is not cleared: the state stands for these bytes too (DESIGN-06 finding 5).
        this.#runOn(bytes);
        this.#recordHashes.push(...hashes);
        this.#lastLine = tightOwnedLastLine(chunks.at(-1));
        const complete = () => {
            this.#pin(state.head, requiredStoreValue(hashes.at(-1), "appended record hash"), extra);
            this.#snapshotAfterWrite(state, previousHead, written, checkpointSeed);
            this.#witness.afterAppend(fresh);
            cut("before-reply");
            this.#checkMutable();
            return state.head;
        };
        // Root frame scopes cover native postapply reads only; applyEvent above is idle.
        let head;
        try { head = preparedRead === undefined ? complete() : preparedRead(complete); }
        catch (error) {
            this.#keptEmpty(); // item 13 (C7): a failure of the pin or of the completion empties the kept bytes
            throw error;
        }
        // C7 (c): the store's own append counts once the completion has returned. Inside a session command nothing is kept
        // (ADDENDUM-03, I1), so nothing was staged here and the commit does nothing.
        this.#keptCommit(staged);
        return head;
    }
    /**
     * The attestation the current pin carries over to a head this writer cannot
     * attest itself (no signer, or one that signs asynchronously): kept only while
     * it is a valid owner signature over a prefix of the history, so a pin never
     * loses the owner's word for the part of the history the owner vouched for
     * (and never carries a forged one forward).
     */
    #carriedAttestation(state: MutableReplayState): HeadAttestation | undefined {
        let current;
        try {
            current = readPin(this.#headPath);
        }
        catch (error) {
            // MR-481: only a malformed pin carries nothing (a missing one is already undefined in readPin); a pin that cannot
            // be read refuses, named, before it is replaced: it is never rewritten without the owner attestation it may carry.
            if (error instanceof EngineError && error.code === "READ_UNAVAILABLE") {
                const cause = (error.detail as { cause?: unknown } | undefined)?.cause;
                throw new EngineError("WRITE_UNCONFIRMED", `the pinned head ${this.#headPath} cannot be read (${String(cause ?? "unknown")}); it was left as it is, never rewritten without the owner attestation it carries (the events are recorded: irontrellis repin rewrites it)`, { mayHaveCommitted: true, cause, path: this.#headPath });
            }
            return undefined;
        }
        const attestation = current?.attestation;
        if (attestation === undefined || !verifyHeadAttestationAt(attestation, state))
            return undefined;
        const head = attestation.head;
        return head.position <= state.head.position && state.eventHistoryHashes[head.position] === head.hash ? attestation : undefined;
    }
    #writePin(head: HistoryHead, recordHash: ContentHash, extra: Partial<PinnedHead> = {}): PinnedHead {
        const state = this.#state;
        const trellis = isTrellis((state as MutableReplayState).format);
        // A signer whose key is not in force at this head (retired by a rotation another writer recorded) never attests it: the pin carries the last valid attestation instead.
        const signer = this.#signerAt(state as MutableReplayState, head);
        const attestation = !trellis ? undefined
            : (signer === undefined ? undefined : attestHeadSync(signer, (state as MutableReplayState).genesis.domain, head, (state as MutableReplayState).hashAlgorithm, attestationCommitment(state as MutableReplayState, head))) ?? this.#carriedAttestation(state as MutableReplayState);
        const pin = Object.freeze({
            hash: head.hash, position: head.position, canonicalTime: head.canonicalTime, recordHash, pinnedAt: this.#now(), ...(attestation === undefined ? {} : { attestation }), ...extra,
        });
        try {
            writeAtomically(this.#headPath, `${JSON.stringify({ version: PINNED_HEAD_VERSION, ...pin })}\n`, this.#fsync, { beforeReplace: "before-pin-replace", replaced: "pin-replaced", synced: "pin-directory-synced" });
        }
        catch (error) {
            throw new EngineError("WRITE_UNCONFIRMED", `pinned head could not be written: ${messageOf(error)}`, { mayHaveCommitted: true, cause: errnoCode(error) });
        }
        return pin;
    }
    /** The configured signer when its key is an owner key in force at `head` (format 1), else `undefined`. */
    #signerAt(state: MutableReplayState, head: HistoryHead): Signer | undefined {
        if (this.#noAttestation)
            return undefined;
        const signer = this.#signer;
        return signer !== undefined && ownerKeyInForce(state, head.position, signer) ? signer : undefined;
    }
    #pin(head: HistoryHead, recordHash: ContentHash, extra: Partial<PinnedHead> = {}): PinnedHead {
        const pin = this.#writePin(head, recordHash, extra);
        const state = this.#state;
        const signer = isTrellis((state as MutableReplayState).format) ? this.#signerAt(state as MutableReplayState, head) : undefined;
        const attestsHead = (attestation: HeadAttestation | undefined): boolean => attestation?.head?.hash === head.hash && attestation.head.position === head.position;
        if (attestsHead(pin.attestation) || signer === undefined || !isTrellis((state as MutableReplayState).format))
            return pin;
        // Asynchronous signer: the pin carries the previous attestation meanwhile (never none when there was one). Once the
        // attestation arrives it replaces the carried one, while the pin is still this head, or a later head of the same
        // history whose carried attestation is older than this one.
        const { domain } = (state as MutableReplayState).genesis;
        const algorithm = (state as MutableReplayState).hashAlgorithm;
        const commitment = attestationCommitment(state as MutableReplayState, head);
        const newer = (current: PinnedHead): boolean => {
            if (current.hash === pin.hash && current.position === pin.position && current.recordHash === pin.recordHash)
                return true;
            const carried = current.attestation?.head?.position;
            return current.position > head.position && (state as MutableReplayState).eventHistoryHashes[current.position] === current.hash && (state as MutableReplayState).eventHistoryHashes[head.position] === head.hash &&
                (typeof carried !== "number" || carried < head.position);
        };
        this.#attesting = this.#attesting
            .then(async () => {
            const attestation = await attestHead(signer, domain, head, algorithm, commitment);
            // A programmatic Signer's answer is verified before it replaces the carried attestation (the reference
            // signers verify their own); a bad one would make the next open a false PIN_ATTESTATION_INVALID. The pin keeps
            // the earlier attestation, and flush() reports SIGNER_FAILED.
            if (!verifyHeadAttestationAt(attestation, state as MutableReplayState)) {
                throw new EngineError("SIGNER_FAILED", `the signer's attestation of head ${head.position} does not verify against the owner key in force; the pin keeps its earlier attestation`, { reason: "ATTESTATION_INVALID", position: head.position });
            }
            // The pin is read, judged and rewritten under the writer lock (another writer may be replacing it meanwhile).
            await this.#underPinLock(() => {
                const current = readPin(this.#headPath);
                if (current === undefined || attestsHead(current.attestation) || !newer(current))
                    return;
                try {
                    writeAtomically(this.#headPath, `${JSON.stringify({ version: PINNED_HEAD_VERSION, ...current, attestation })}\n`, this.#fsync);
                }
                catch (error) {
                    throw new EngineError("WRITE_UNCONFIRMED", `pinned head attestation could not be written: ${messageOf(error)}`, { mayHaveCommitted: true, cause: errnoCode(error) });
                }
            });
        })
            .catch((error) => {
            this.#attestationError = error;
        });
        return pin;
    }
    /**
     * Runs `critical` (synchronous) holding the writer lock: at once when this instance already holds it (a synchronous
     * `withExclusiveWriter` callback on the stack), else acquired with retries for up to `lockTimeoutMs` (at least 5 s).
     * The signature itself is awaited BEFORE this, never under the lock: a person approving a signer's prompt for a minute
     * does not keep other writers out (tested: another store takes the lock while an attestation is pending). Works after `close()` too: a late attestation still lands under the lock.
     */
    async #underPinLock(critical: () => void): Promise<void> {
        if (this.#writing) {
            critical();
            return;
        }
        const deadline = performance.now() + Math.max(this.#lockTimeoutMs, WRITER_LOCK_WAIT_MS);
        for (let delay = 2;; delay = Math.min(delay * 2, 50)) {
            if (!this.#writing) {
                let fd;
                try {
                    fd = this.#acquireLock();
                }
                catch (error) {
                    if (!(error instanceof EngineError && error.code === "STORE_BUSY") || performance.now() > deadline)
                        throw error;
                }
                if (fd !== undefined) {
                    this.#writing = true;
                    this.#lockFd = fd;
                    try {
                        critical();
                        return;
                    }
                    finally {
                        this.#writing = false;
                        this.#lockFd = undefined;
                        this.#releaseLock(fd);
                    }
                }
            }
            else {
                critical();
                return;
            }
            await new Promise((resolve) => setTimeout(resolve, delay));
        }
    }
    #appendAt(event: CanonicalEvent, expected: HistoryHead) {
        return this.#appendAllAt([event], expected);
    }
    #appendAllAt(events: readonly CanonicalEvent[], expected: HistoryHead) {
        if (expected === null || typeof expected !== "object")
            throw new EngineError("INVALID_INPUT", "expected head must be a record");
        if (!Array.isArray(events) || events.length === 0)
            throw new EngineError("INVALID_INPUT", "events must be a non-empty array");
        const observed = this.head();
        if (observed === undefined || expected.hash !== observed.hash || expected.position !== observed.position || expected.canonicalTime !== observed.canonicalTime) {
            throw new StoreConflictError(observed);
        }
        return this.#write(events);
    }
    append(event: CanonicalEvent) {
        return this.#appendWriter(() => {
            const observed = this.head();
            return observed === undefined ? this.#write([event]) : this.#appendAt(event, observed);
        });
    }
    appendAtExpectedHead(event: CanonicalEvent, expected: HistoryHead) {
        return this.#appendWriter(() => this.#appendAt(event, expected));
    }
    appendAllAtExpectedHead(events: readonly CanonicalEvent[], expected: HistoryHead) {
        return this.#appendWriter(() => this.#appendAllAt(events, expected));
    }
    appendAll(events: readonly CanonicalEvent[]) {
        this.#pendingGuard();
        if (!Array.isArray(events))
            throw new EngineError("INVALID_INPUT", "events must be an array");
        return this.#appendWriter(() => {
            if (events.length > 0) {
                this.#appendCurrent();
                return this.#write(events);
            }
            const head = this.head();
            if (head === undefined)
                throw new EngineError("HISTORY_EMPTY", "an empty store needs a genesis batch");
            return head;
        });
    }
    repin(options: import("./store-contract-104.ts").RepinOptions = {}) {
        this.#pendingGuard();
        if (options === null || typeof options !== "object")
            throw new EngineError("INVALID_INPUT", "repin options must be a record");
        const acceptRollback = options.acceptRollback ?? this.#acceptRollback;
        const logs = [localAnchorLog(anchorsPathFor(this.path)), ...(options.anchorLogs ?? [])];
        const written = requiredStoreValue(this.withExclusiveWriter(() => this.#lockedRepin(acceptRollback, false, logs)), "explicit repin result");
        this.#deferredAccept = false; // the file under the lock is pinned now: an accept the open recorded is settled
        return written;
    }
    /**
     * The one re-pin path, under the writer lock: repin(), and the accept an `acceptRollback` open records (`fromOpen`).
     * Resync, the expected identity (an empty file included), the witness guard, the pin and anchor logs read afresh, the
     * signer, then the write. `fromOpen` keeps the open's documented behaviour where repin() differs: an empty file has its
     * pin removed (nothing to attest), and without a configured signer the pin is written unattested.
     */
    #lockedRepin(acceptRollback: boolean, fromOpen: boolean, logs: readonly import("./anchor.ts").AnchorTarget[]) {
        const refused = (finding: EngineError) => {
            const detail = (finding.detail ?? {}) as { readonly reason?: unknown };
            const remedy = finding.code === "ANCHOR_LOG_UNREADABLE" ? "make the anchor log readable again (or archive it deliberately), then repin"
                : "check the file (restore the latest copy if events are missing), then repin with acceptRollback to pin it as it is";
            return new EngineError("REPIN_REFUSED", `repin refused: ${finding.message}. Attesting this head could vouch for a history that was cut or replaced; ${remedy}`, { ...detail, reason: detail.reason ?? finding.code, cause: finding.code });
        };
        if (this.#inspect)
            throw new EngineError("READ_UNAVAILABLE", `history store ${this.path} was opened for inspection only`);
        this.#assertOpen();
        this.#accepting = true;
        try {
            try {
                this.#sync();
            }
            catch (error) {
                if (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "ANCHOR_LOG_UNREADABLE"))
                    throw refused(error);
                throw error;
            }
            if (this.#error !== undefined)
                throw this.#error;
            const state = this.#state;
            // KNOWN-ISSUES 98: the caller's expected identity, on the exact state this lock holds (an empty file is a mismatch).
            if (this.#expectIdentity !== undefined) {
                this.#borrowRuntime(state);
                const mismatch = this.#expectIdentity(state);
                if (mismatch !== undefined) {
                    this.#markStale();
                    throw mismatch;
                }
            }
            if (state === undefined) {
                if (!fromOpen)
                    throw new EngineError("HISTORY_EMPTY", `history ${this.path} has no events`);
                this.#assertLockOwned();
                try {
                    unlinkSync(this.#headPath);
                }
                catch { /* absent already */ }
                return undefined;
            }
            // A signed witness binding another handle recorded is observed before the guard (Astra-Sec's review of the witness
            // series): without it, a stale handle judged the re-pin against the witness requirement it opened with.
            this.#witness.refreshBinding(state);
            // A remote witness that holds a later or another head forbids attesting this one (the owner would vouch for a rolled-back branch).
            this.#witness.guardRead(state);
            this.#assertLockOwned();
            // What the current pin and the anchor logs say, judged afresh under the lock (the open may have tolerated it for reading).
            let pin, malformed;
            try {
                pin = readPin(this.#headPath);
            }
            catch (error) {
                if (!(error instanceof EngineError && error.code === "ROLLBACK_DETECTED"))
                    throw error;
                malformed = error;
            }
            const status = malformed !== undefined ? "MALFORMED"
                : pin === undefined ? (pinRequired(state) ? "MISSING" : "UNPINNED") : pinStatus(pin, state, this.#recordHashes);
            const anchorLog = anchorLogProblems(this.path, state, state.format, logs);
            // An unreadable anchor log is refused on its own, before any rollback is accepted: the single finding below would
            // otherwise pick a pin problem ahead of it, and acceptRollback would tolerate that (a truncated history with an
            // unreadable log was re-pinned).
            if (anchorLog.unreadable !== undefined)
                throw refused(anchorLog.unreadable);
            const finding = PIN_PROBLEMS.has(status) ? pinProblemError(status, this.path, this.#headPath, pin, malformed, state)
                : (pin === undefined ? undefined : attestationProblem(pin, state, this.path, this.#headPath)) ?? anchorLog.rollback ?? anchorLog.unreadable;
            if (finding !== undefined && (!acceptRollback || finding.code === "ANCHOR_LOG_UNREADABLE"))
                throw refused(finding);
            if (isTrellis(state.format) && this.#signer === undefined && !fromOpen)
                throw new EngineError("KEY_UNAVAILABLE", "re-pinning an owner-signed history needs the owner signer");
            if (isTrellis(state.format) && this.#signer !== undefined && this.#signerAt(state, state.head) === undefined) {
                throw new EngineError("KEY_UNAVAILABLE", `the owner signer's key ${this.#signer.keyId} is not an owner key in force at position ${state.head.position} (a rotation retired it); use the current owner key`, { keyId: this.#signer.keyId });
            }
            // Nothing to do when the pin already is the owner's attestation of this head (an accepted rollback stays recorded).
            if (isTrellis(state.format) && attestsExactly(pin, state.head, state) && (finding === undefined || (pin as PinnedHead).rollbackAcceptedAt !== undefined))
                return pin;
            // The open found something to accept, but under the lock there is nothing (the pin was put right meanwhile): no write.
            if (fromOpen && finding === undefined)
                return pin;
            const previous = pin === undefined ? undefined : (({ previousPin: _dropped, ...rest }) => rest)(pin);
            const extra = finding === undefined ? {} : { rollbackAcceptedAt: this.#now(), ...(previous === undefined ? {} : { previousPin: previous }) };
            const written = this.#pin(state.head, requiredStoreValue(this.#recordHashes.at(-1), "repin record hash"), extra);
            this.#pinProblem = undefined;
            return written;
        }
        finally {
            this.#accepting = false;
        }
    }
    // ---- lock
    /** What sits at the lock path: its identity, content and whether it is stale (dead local owner, older than 60 s). */
    #inspectLock() {
        let fd;
        try {
            fd = openRegularFile(this.#lockPath);
        }
        catch (error) {
            // A FIFO, device or directory at the lock path is not a lock this store wrote: held, never reclaimed (#busy says so).
            if (isNotRegularFileError(error))
                return { vanished: false, stale: false, notRegular: true };
            return { vanished: errnoCode(error) === "ENOENT", stale: false };
        }
        let info, text;
        try {
            info = fstatSync(fd, BIG);
            text = readFileSync(fd, "utf8");
        }
        catch {
            return { vanished: false, stale: false };
        }
        finally {
            closeSync(fd);
        }
        let owner;
        try {
            const parsed = JSON.parse(text);
            owner = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : undefined;
        }
        catch {
            owner = undefined;
        }
        const holder = owner === undefined ? undefined : Object.freeze({ pid: owner.pid, hostname: owner.hostname, createdAt: owner.createdAt, ...(Object.hasOwn(owner, "pidNamespace") ? { pidNamespace: owner.pidNamespace } : {}) });
        const view = (stale: boolean, unjudgeable?: "OTHER_PID_NAMESPACE" | "NO_PID_NAMESPACE" | "UNKNOWN_PID_NAMESPACE") => ({ vanished: false, stale, info, text, ...(holder === undefined ? {} : { holder }), ...(unjudgeable === undefined ? {} : { unjudgeable }) });
        // An unreadable lock (e.g. the empty file the reference SDK writes) cannot name its owner; after 60 s we assume a crash.
        if (owner === undefined || typeof owner.pid !== "number" || !(Number.isSafeInteger(owner.pid) && owner.pid > 0)) {
            let age = this.#now() - Number(info.mtimeMs);
            if (typeof owner?.createdAt === "number")
                age = Math.min(age, this.#now() - owner.createdAt);
            return view(age >= LOCK_STALE_MS);
        }
        if (owner.hostname !== hostname())
            return view(false); // liveness is unknowable across hosts: never reclaimed
        // A PID is judged only in its own namespace. A lock recorded in another one, or with none (IronTrellis 1.0.0-rc.2.3 or
        // earlier), is never reclaimed here, however old: its writer may be alive where this process cannot see it.
        if (!Object.hasOwn(owner, "pidNamespace"))
            return view(false, "NO_PID_NAMESPACE");
        if (!lockNamespaceJudgeable(owner.pidNamespace)) {
            const unknown = String(owner.pidNamespace).startsWith("unknown:") || LOCK_PID_NAMESPACE.startsWith("unknown:");
            return view(false, unknown ? "UNKNOWN_PID_NAMESPACE" : "OTHER_PID_NAMESPACE");
        }
        // This host, this namespace: the PID decides at once, whatever the lock's age (a crashed writer no longer blocks the
        // next one, and drops its refusal, for 60 s). Alive, or EPERM (alive, another user): held.
        try {
            process.kill(owner.pid, 0);
            return view(false);
        }
        catch (error) {
            return view(errnoCode(error) === "ESRCH");
        }
    }
    /**
     * Removes the stale lock `view` saw: the lock is first renamed to a
     * name only this process uses, and deleted only if the renamed file is the
     * very file judged stale (same inode, mtime and content). If another process
     * had already replaced it with its own fresh lock, that lock is linked back
     * (never over a newer one) and this process stays out.
     */
    #reclaimLock(view: Readonly<{ vanished: boolean; stale: boolean; notRegular?: boolean; info?: BigIntStats; text?: string; holder?: Readonly<Record<string, unknown>>; unjudgeable?: "OTHER_PID_NAMESPACE" | "NO_PID_NAMESPACE" | "UNKNOWN_PID_NAMESPACE" }>): boolean {
        const aside = `${this.#lockPath}.stale-${process.pid}-${(reclaimCounter += 1)}`;
        try {
            renameSync(this.#lockPath, aside);
        }
        catch (error) {
            return errnoCode(error) === "ENOENT"; // reclaimed by someone else meanwhile: compete for the fresh lock
        }
        let same = false;
        try {
            const info = statSync(aside, BIG);
            same = sameFile(info, view.info) && info.mtimeNs === (view.info as BigIntStats).mtimeNs && readRegularFileSync(aside, "utf8") === view.text; // mtimeNs: the exact field (mtimeMs of a BigIntStats is whole milliseconds)
        }
        catch (error) {
            // f21 round 4 (U1): Windows renames by handle (MoveFileExW opens the file, then renames the open file), so when two
            // reclaimers race, the second can open the lock before the first moves it and then move it on from the first's
            // name: both renames succeed and the file is no longer at this aside. This process holds nothing then, as when its
            // rename meets ENOENT above: it competes for the fresh lock instead of reporting a writer that does not exist.
            if (process.platform === "win32" && errnoCode(error) === "ENOENT")
                return true;
            same = false;
        }
        if (!same) {
            try {
                linkSync(aside, this.#lockPath);
            }
            catch { /* a newer lock is in place; the displaced holder notices before it writes */ }
        }
        try {
            unlinkSync(aside);
        }
        catch { /* best effort */ }
        return same;
    }
    #busy(view: Readonly<{ vanished: boolean; stale: boolean; notRegular?: boolean; info?: BigIntStats; text?: string; holder?: Readonly<Record<string, unknown>>; unjudgeable?: "OTHER_PID_NAMESPACE" | "NO_PID_NAMESPACE" | "UNKNOWN_PID_NAMESPACE" }>, why: string): EngineError {
        if (view.notRegular === true) {
            return new EngineError("STORE_BUSY", `history ${this.path} cannot take its writer lock: ${this.#lockPath} is not a regular file (a FIFO, a device or a directory), so it is not a lock IronTrellis wrote and it is never removed automatically; remove it by hand`, {
                lockPath: this.#lockPath, stale: false, notRegular: true,
            });
        }
        const holder = view.holder === undefined ? (view.text === undefined || view.text === "" ? "" : " (unreadable lock content)")
            : ` (pid ${String(view.holder.pid)} on ${String(view.holder.hostname)}${typeof view.holder.createdAt === "number" ? ` since ${new Date(view.holder.createdAt).toISOString()}` : ""})`;
        const where = view.unjudgeable === "OTHER_PID_NAMESPACE" ? `in another PID namespace (${String(view.holder?.pidNamespace)}; this process is in ${LOCK_PID_NAMESPACE})`
            : view.unjudgeable === "NO_PID_NAMESPACE" ? "by IronTrellis 1.0.0-rc.2.3 or earlier, which did not record its PID namespace"
                : view.unjudgeable === "UNKNOWN_PID_NAMESPACE" ? `where the PID namespace is not known (${String(view.holder?.pidNamespace)}; this process is in ${LOCK_PID_NAMESPACE})` : undefined;
        const advice = where === undefined ? (view.holder === undefined ? "" : `. Nothing was written; run the command again once that writer has finished. If the lock stays, its writer may be gone and its pid in use by another program (after a power loss, for example): when no IronTrellis process on that host is writing this history, remove ${this.#lockPath} by hand`) : `. The lock was written ${where}, so whether its writer is still running cannot be told from here and it is never removed automatically: if no IronTrellis process is writing this history there (another container or an older version), remove ${this.#lockPath} by hand`;
        return new EngineError("STORE_BUSY", `history ${this.path} ${why}: writer lock ${this.#lockPath}${holder}${advice}`, {
            lockPath: this.#lockPath, ...(view.holder === undefined ? {} : { holder: view.holder }), stale: view.stale, ...(view.unjudgeable === undefined ? {} : { unjudgeable: view.unjudgeable }),
        });
    }
    #acquireLock() {
        const deadline = performance.now() + this.#lockTimeoutMs;
        let reclaims = 0, delay = 1, transient = 0;
        for (let attempt = 0;; attempt += 1) {
            let fd;
            try {
                fd = openNewLockFileAtName(this.#lockPath, 0o600); // MR-483: never through a link at the name; a reclaimer's move is contention (EEXIST)
            }
            catch (error) {
                // Windows: a lock another process just released can still be delete-pending, and a scanner can hold it open;
                // creating it then fails with EPERM/EACCES/EBUSY instead of EEXIST. Retried briefly (platform.ts), then reported.
                if (isWindowsTransientError(error) && transient < 200) {
                    transient += 1;
                    sleep(Math.min(1 + transient, 20));
                    continue;
                }
                if (errnoCode(error) !== "EEXIST")
                    throw unavailable(`cannot create writer lock ${this.#lockPath}`, error);
                const view = this.#inspectLock();
                if (view.vanished && attempt < 100)
                    continue; // released meanwhile
                if (view.stale && reclaims < 3) {
                    reclaims += 1;
                    if (this.#reclaimLock(view))
                        continue;
                }
                if (performance.now() < deadline) {
                    sleep(Math.min(delay, 50, Math.max(1, Math.ceil(deadline - performance.now()))));
                    delay *= 2;
                    continue;
                }
                throw this.#busy(view, this.#lockTimeoutMs > 0 ? `still has an active writer after ${this.#lockTimeoutMs} ms` : "already has an active writer");
            }
            try {
                writeFully(fd, Buffer.from(JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: this.#now(), pidNamespace: LOCK_PID_NAMESPACE })));
            }
            catch (error) {
                closeSync(fd);
                try {
                    unlinkSync(this.#lockPath);
                }
                catch { /* best effort */ }
                throw unavailable(`cannot write writer lock ${this.#lockPath}`, error);
            }
            return fd;
        }
    }
    /** The lock path must still be this instance's own lock file (a reclaimer may have displaced it): checked before every append. */
    #assertLockOwned() {
        const fd = this.#lockFd;
        if (fd === undefined)
            return;
        let mine, current;
        try {
            mine = fstatSync(fd, BIG);
            current = statSync(this.#lockPath, BIG);
        }
        catch {
            current = undefined;
        }
        if (!sameFile(mine, current)) {
            throw new EngineError("STORE_BUSY", `history ${this.path}: writer lock ${this.#lockPath} was taken over by another process; nothing was written`, { lockPath: this.#lockPath });
        }
    }
    /** Deletes the lock file only while it is still this instance's own. */
    #releaseLock(fd: number): void {
        let mine;
        try {
            mine = fstatSync(fd, BIG);
        }
        catch {
            mine = undefined;
        }
        try {
            closeSync(fd);
        }
        catch { /* already closed */ }
        for (let attempt = 0; attempt < 5; attempt += 1) {
            let current;
            try {
                current = statSync(this.#lockPath, BIG);
            }
            catch (error) {
                // Missing: a reclaimer may be linking it back this very moment; look again briefly.
                if (errnoCode(error) === "ENOENT" && attempt < 4) {
                    sleep(1);
                    continue;
                }
                return;
            }
            if (sameFile(mine, current)) {
                try {
                    unlinkSync(this.#lockPath);
                }
                catch { /* already gone */ }
            }
            return;
        }
    }
    /**
     * The witness session's locked sections (docs/WITNESS.md §2: head statements are signed under the writer lock, against
     * the state read under it). Waits while another writer, or this instance, holds the lock (up to `lockTimeoutMs`, at
     * least 5 s): the sections are short (no network), and a busy lock is not a witness failure.
     */
    async #witnessLocked<Result>(critical: (state: import("./types.ts").ReplayState | undefined) => Result | Promise<Result>): Promise<Result> {
        historyReadMark("validation", "store-cache", this.path, "store/#witnessLocked/entry");
        const deadline = performance.now() + Math.max(this.#lockTimeoutMs, WRITER_LOCK_WAIT_MS);
        for (let delay = 2;; delay = Math.min(delay * 2, 50)) {
            try {
                return await this.withExclusiveWriter(() => {
                    this.#assertOpen();
                    this.#sync();
                    if (this.#error !== undefined)
                        throw this.#error;
                    this.#guardPartialRotation(this.#state);
                    return critical(this.#state);
                });
            }
            catch (error) {
                if (!(error instanceof EngineError && error.code === "STORE_BUSY") || performance.now() > deadline)
                    throw error;
            }
            await new Promise((resolve) => setTimeout(resolve, delay));
        }
    }
    /**
     * Appends an OUTSTANDING prepared rotation record (docs/reference/witness-operations.md §7.1) under the writer lock: re-judged against the
     * file read under the lock, appended through the normal validated append at exactly its `previousHead`, past the
     * session's ROTATION_PENDING guard, and WITHOUT a new owner attestation (the pin carries the previous one): the
     * recovery signs nothing. `undefined` when the record is not OUTSTANDING there (or this store only inspects).
     */
    async #completePending(record: import("./rotation-pending.ts").PendingRotationRecord) {
        if (this.#inspect)
            return undefined;
        // Reconciliation can follow a network await outside canonical V1/V2.
        // Its signed prepared-event append requires its own fresh prefix check.
        return withCompleteValidation(this, () => this.#witnessLocked((state) => {
            if (state === undefined) return undefined;
            const saved = readPendingRotation(pendingRotationPathFor(this.path));
            if (!saved || canonicalEncode(saved) !== canonicalEncode(record)) return undefined;
            const judged = assessPendingRotation(state, saved);
            if (judged.status !== "OUTSTANDING") return undefined;
            // The staged keys once more, now under the lock: other witnesses' answers and the wait for the lock lie between the look
            // that let this rotation through (witness-session.ts #reconcile) and here, and a rotation to a key nobody holds is for good.
            if (pendingRotationKeysMissing(this.path, saved) !== undefined) return undefined;
            const events = pendingRotationBatch(state, saved);
            const base = saved.previousHead;
            this.#noAttestation = true;
            try {
                return this.#witness.allowingPending(() => withRotationPublication(this, saved, () => this.#appendAllAt(events, base)), saved);
            }
            finally {
                this.#noAttestation = false;
            }
        }));
    }
    withExclusiveWriter<T>(callback: (writer: import("./coordinators.ts").EventStoreWriter) => T): T;
    withExclusiveWriter(callback: (writer: import("./coordinators.ts").EventStoreWriter) => unknown): unknown {
        this.#promoteSession('exclusive');
        return this.#withNativeWriter(callback);
    }
    // One signature, no overload: Node 22.18's type stripping cannot remove an overload of a #private method (f21 round 3).
    #withNativeWriter<T>(callback: (writer: import("./coordinators.ts").EventStoreWriter) => T): T {
        this.#assertOpen();
        if (this.#writing)
            throw new EngineError("STORE_BUSY", "this store instance already holds its writer lock", { lockPath: this.#lockPath });
        const leaveFactsWriterTenure = enterHistoryWriterTenure();
        let fd: number;
        try { fd = this.#acquireLock(); }
        catch (error) { leaveFactsWriterTenure(); throw error; }
        this.#writing = true;
        this.#lockFd = fd;
        // This process now holds the history's writer lock: a coordinator entry refused by it waits for its release.
        const leaveWriterTenure = enterWriterTenure(this.#lockPath);
        let active = true;
        let operating = false;
        const guard = () => {
            if (!active)
                throw new EngineError("WRITER_EXPIRED", "writer capability expired with its callback");
            if (operating)
                throw new EngineError("STORE_BUSY", "writer operation is not reentrant", { lockPath: this.#lockPath });
        };
        const writer: import("./coordinators.ts").EventStoreWriter = Object.freeze({
            readAll: () => { guard(); return this.readAll(); },
            appendAtExpectedHead: (event: CanonicalEvent, expected: HistoryHead) => {
                guard();
                operating = true;
                try {
                    return this.#appendAt(event, expected);
                }
                finally {
                    operating = false;
                }
            },
            appendAllAtExpectedHead: (events: readonly CanonicalEvent[], expected: HistoryHead) => {
                guard();
                operating = true;
                try {
                    return this.#appendAllAt(events, expected);
                }
                finally {
                    operating = false;
                }
            },
            guardInitiation: () => {
                guard();
                // SESSION-WITNESS-GATE: the current state and refusal records, under this lock.
                this.#witness.guardInitiation(this.#current());
            },
        });
        let released = false;
        const release = () => {
            if (released) return;
            released = true;
            active = false;
            this.#writing = false;
            this.#lockFd = undefined;
            if (this.#poolProtected)
                traceH2("UNLOCK");
            try { this.#releaseLock(fd); }
            finally { leaveWriterTenure(); leaveFactsWriterTenure(); }
        };
        let result;
        try {
            if (this.#poolProtected) {
                traceH2("LOCK");
                const boundary = validationBoundaryOf(this);
                const full = !this.#boundaryProtected || boundary !== undefined;
                this.#checkPooledPrefix(full);
                // Ordinary pools keep their existing full check on every tenure. Only
                // the owned composite selects cheap checks outside V1/V2.
                traceH2(full ? "VALIDATE" : "CHEAP_CHECK", boundary ?? "UNCLASSIFIED");
            }
            result = callback(writer);
        }
        catch (error) {
            return releaseStoreReader(() => { throw error; }, release);
        }
        // An async callback keeps the lock until it settles (owner control writes sign under the lock).
        let thenable: boolean;
        try {
            thenable = isThenable(result);
        }
        catch (error) {
            return releaseStoreReader(() => { throw error; }, release);
        }
        if (thenable) {
            try {
                return Promise.resolve(result).then(
                    value => { release(); return value; },
                    error => releaseStoreReader(() => { throw error; }, release),
                ) as unknown as T;
            }
            catch (error) {
                return releaseStoreReader(() => { throw error; }, release);
            }
        }
        release();
        return result;
    }
    // ---- verification
    /**
     * Re-reads the whole file and re-checks every record hash, chain link and
     * prefix hash, then judges the pin, its attestation, the recorded anchors and
     * the anchor logs (the local log `<path>.anchors` when present, plus
     * `options.anchorLogs`). When the cached replay matches the bytes (same size,
     * last line and record hashes) it stands in for the replay; otherwise
     * (stale, failed or out-of-date cache) the file is replayed. A file that is
     * not a valid history throws INVALID_HISTORY; everything else is reported,
     * with `ok` false and a reason in `failures` for each problem.
     */
    verify(options: import("./anchor.ts").VerifyOptions = {}) {
        this.#promoteSession("verify");
        const verified = this.#verify(options, true);
        return releaseStoreReader(() => verified.report, verified.release);
    }
    async verifyWithWitnesses(options: import("./store-contract-104.ts").RemoteVerifyOptions = {}) : Promise<import("./anchor.ts").VerificationReport> {
        this.#promoteSession("verifyWithWitnesses");
        if (options === null || typeof options !== "object")
            throw new EngineError("INVALID_INPUT", "verify options must be a record");
        if (options.remote === false || !this.#witness.active)
            return this.verify(options);
        const { report, state, release } = this.#verify(options, false);
        let failed = false, primary;
        try {
            if (report.failures.some(failure => failure.startsWith("ROTATION_BATCH_INCOMPLETE:"))) return report;
            if (state === undefined || report.format === undefined || !isTrellis(report.format))
                return this.verify(options);
            // KNOWN-ISSUES 98: the file just read must be the expected one before any witness is asked about it.
            if (options.identity !== undefined) {
                this.#borrowRuntime(state);
                if (!options.identity(state))
                    return report;
            }
            const remote = await this.#witness.remoteFindings(state, { allowUnreachable: options.allowUnreachableWitness === true });
            const failures = [...report.failures, ...remote.failures];
            // "No anchor log holds a head" is about the local anchor log; a remote witness that answered OK says otherwise.
            const notes = [...report.notes.filter((note) => !(remote.status === "OK" && note.startsWith("ANCHOR_LOG_NONE:"))), ...remote.notes];
            // Without enough answers, the recorded evidence (side file, this process) still counts; it can only add failures.
            if (remote.status === "UNREACHABLE")
                failures.push(...this.#witness.cachedFindings(state).failures);
            return Object.freeze({
                ...report, ok: failures.length === 0, failures: Object.freeze(failures), notes: Object.freeze(notes),
                remoteWitnessStatus: remote.status, remoteWitnesses: remote.witnesses,
            });
        }
        catch (error) {
            failed = true;
            primary = error;
            throw error;
        }
        finally {
            try {
                release();
            }
            catch (error) {
                if (failed)
                    throw new AggregateError([primary, error], "STORE_OPERATION_AND_CLOSE_FAILED");
                throw error;
            }
        }
    }
    #verify(options: import("./anchor.ts").VerifyOptions, cached: boolean) {
        historyReadMark("validation", "store-cache", this.path, "store/#verify/entry");
        this.#assertOpen();
        const allowUnpinned = options.allowUnpinned ?? this.#allowUnpinned;
        const logs = [localAnchorLog(anchorsPathFor(this.path)), ...(options.anchorLogs ?? [])];
        // A resumed state never stands in for verification: `verify()` is FULL_REPLAY (SPEC §7.5).
        const cache = this.#stale || this.#error !== undefined || this.#resumed ? undefined
            : { format: this.#format, state: this.#state, recordHashes: this.#recordHashes, size: this.#size, lastLine: this.#lastLine, digest: this.#digest?.copy().digest("hex") };
        const { loaded, pin, status } = this.#loaderScope(capture => {
            const load = rereadable(this.path, (bytes) => capture((cache === undefined ? undefined : cachedIfUnchanged(bytes, cache) ?? recheckAgainstCache(bytes, cache)) ?? loadBytes(bytes, this.#hooks)), () => false, this.#promptTail);
            return snapshot(this.#headPath, load, this.#retryAttempts, this.#retryDelayMs);
        });
        this.#ownRuntime(loaded.state);
        if (loaded.error !== undefined) {
            return releaseStoreReader(() => { throw loaded.error; }, () => { if (loaded.state !== this.#state)
                this.#retireRuntime(loaded.state); });
        }
        const state = loaded.state, release = this.#runtimeOwners.lease(state);
        if (state !== this.#state)
            this.#retireRuntime(state);
        const verifyRead = () => {
            const trellis = loaded.format !== undefined && isTrellis(loaded.format);
            const failures: string[] = [], notes: string[] = [];
            try {
                const finding = rotationAuthorityFinding(this.path, state);
                if (finding) failures.push(`ROTATION_BATCH_INCOMPLETE: ${finding}`);
            } catch (error) {
                failures.push(`ROTATION_RECORD_UNREADABLE: ${error instanceof Error ? error.message : "the pending rotation could not be inspected"}`);
            }
            // Pin.
            switch (status) {
                case "ROLLBACK":
                    failures.push(`PIN_ROLLBACK: the history does not contain its pinned head (pinned position ${(pin as PinnedHead).position}, file ${state === undefined ? "empty" : `head position ${state.head.position}`}): events were removed or replaced`);
                    break;
                case "MALFORMED":
                    failures.push(`PIN_MALFORMED: pinned head file is malformed: ${this.#headPath}`);
                    break;
                case "MISSING":
                    (allowUnpinned ? notes : failures).push(`PIN_MISSING: the history has events after genesis but no pinned head (${this.#headPath}); a deleted pin hides truncation${creationOnly(this.path, state) ? `; ${CREATION_ONLY}` : ""}${allowUnpinned ? " (accepted: allowUnpinned)" : ""}`);
                    break;
                case "UNPINNED":
                    notes.push(state === undefined ? "HISTORY_EMPTY: the history has no events"
                        : trellis ? "PIN_UNPINNED: genesis-only history without a pinned head: its creation was not finished, or the file was cut back to its first record; no command can write to it"
                            : "PIN_UNPINNED: legacy history without a pinned head: legacy files predate pinning, so truncation of this file cannot be detected until this engine writes to it");
                    break;
                default:
                    break;
            }
            // Pin attestation (format 1): the owner's word for the pinned history.
            let pinnedAttestation: import("./anchor.ts").VerificationReport["pinnedAttestation"];
            let attestedHead: HistoryHead | undefined;
            if (trellis && state !== undefined && pin !== undefined) {
                const attestation = pin.attestation;
                const genesisOnly = state.events.length <= 1;
                if (attestation === undefined) {
                    pinnedAttestation = "MISSING";
                    (allowUnpinned || genesisOnly ? notes : failures).push(`PIN_ATTESTATION_MISSING: the pinned head carries no owner attestation, so anyone who can write the pin file could have written it${allowUnpinned ? " (accepted: allowUnpinned)" : ""}`);
                }
                else if ((status === "ROLLBACK" || attestationCovers(attestation, pin, state)) &&
                    verifyHeadAttestationAt(attestation, state)) {
                    pinnedAttestation = "VERIFIED";
                    attestedHead = Object.freeze({ hash: attestation.head.hash, position: attestation.head.position, canonicalTime: attestation.head.canonicalTime });
                    if (status !== "ROLLBACK" && attestedRootMismatch(attestation, state, attestedHead.position)) {
                        const root = resumeRoots.get(this);
                        if (!this.#stale && this.#generation !== undefined && root !== undefined && this.#state !== undefined &&
                            root.position === attestedHead.position && this.#recordHashes[root.position] === attestedHead.hash &&
                            !attestedRootMismatch(attestation, this.#state, root.position)) {
                            const error = pinRootMismatchError(attestation, state, this.path, this.#headPath, pin);
                            this.#recordResumeFailure(this.#generation, error, root.position, root.position);
                        }
                        failures.push(`ATTESTED_STATE_ROOT_MISMATCH: the pinned head carries a valid owner attestation of position ${attestedHead.position} whose stateRoot or projectionHead is not this history's at that position: the owner key signed a state this history does not have (PIN)`);
                    }
                    if (status !== "ROLLBACK" && attestedHead.position < pin.position) {
                        notes.push(`PIN_ATTESTED_EARLIER: the owner attested the history up to position ${attestedHead.position}; positions ${attestedHead.position + 1}..${pin.position} were pinned by writers without the owner key`);
                    }
                }
                else {
                    pinnedAttestation = "INVALID";
                    failures.push("PIN_ATTESTATION_INVALID: the pinned head's attestation is not an owner signature over a head of this history");
                }
            }
            if (pin?.rollbackAcceptedAt !== undefined) {
                notes.push(`ROLLBACK_ACCEPTED: a rollback was accepted at ${pin.rollbackAcceptedAt}${previousPinPosition(pin.previousPin) === undefined ? " (there was no readable previous pin)" : ` (the previous pin was at position ${previousPinPosition(pin.previousPin)})`}`);
            }
            // Anchors recorded in the history.
            const anchors = Object.freeze((state?.anchors ?? []).map((anchor: import("./types.ts").ReplayState["anchors"][number]) => Object.freeze({
                head: anchor.head, anchor: anchor.anchor, eventId: anchor.eventId,
                status: (state as MutableReplayState).eventHistoryHashes[anchor.head.position] === anchor.head.hash ? "PREFIX_OK" : "MISMATCH",
            })));
            for (const anchor of anchors)
                if (anchor.status !== "PREFIX_OK")
                    failures.push(`ANCHOR_MISMATCH: anchor ${anchor.eventId} names a head at position ${anchor.head.position} that is not a prefix of this history`);
            // Anchor logs.
            const anchorLog = checkAnchorLogs(logs, state, loaded.format);
            failures.push(...anchorLog.failures);
            notes.push(...anchorLog.notes);
            // A-111.3 (report-level): the pin and anchor-log heads whose signer is AGENT, NONE or LAPSED at its canonicalTime.
            if (state !== undefined && isFormat2(state.format)) {
                const signed = [
                    ...(attestedHead !== undefined && pin?.attestation !== undefined ? [{ what: "the pin's attestation", head: attestedHead, keyId: pin.attestation.keyId }] : []),
                    ...anchorLog.heads.filter((entry) => entry.status === "PREFIX_OK").map((entry) => ({ what: `the ${entry.log} anchor log head`, head: entry.head, keyId: entry.keyId })),
                ];
                for (const entry of signed) {
                    const klass = unqualifiedHeadSigner(state, entry.head.position, entry.head.canonicalTime, entry.keyId);
                    if (klass !== undefined)
                        notes.push(`HEAD_SIGNER_UNQUALIFIED: ${entry.what} at position ${entry.head.position} is signed by ${entry.keyId}, ${klass} at ${entry.head.canonicalTime} under the owner approval policy in force there; it is not a resume root (A-101.0, A-111.3)`);
                }
            }
            if (anchorLog.status === "ROLLBACK" && pin?.rollbackAcceptedAt !== undefined) {
                notes.push("ANCHOR_LOG_AFTER_ACCEPTED_ROLLBACK: an anchor log still holds heads the accepted rollback removed; it keeps failing verification until its log is archived deliberately");
            }
            // Remote witnesses: this synchronous check reports what is already known (this process, the side file) and says it did not ask.
            const remote = cached && trellis && this.#witness.active ? this.#witness.cachedFindings(state) : undefined;
            if (remote !== undefined) {
                failures.push(...remote.failures);
                notes.push(...remote.notes);
            }
            // Format 2 (SPEC §7.5): the snapshot's standing at this handle's open (informational), the root and projection head at the head.
            // A-32.3, A-36.2, A-40.2: informational findings (credential reuse, CONNECTOR attribution, prefix provenance).
            if (state !== undefined)
                notes.push(...verificationNotes(state));
            if (this.#snapshotStatus === "STALE")
                notes.push("SNAPSHOT_STALE: the snapshot could not be used at open (absent signed root, torn files or a root mismatch); the history was replayed in full and the snapshot rebuilt");
            if (this.#resumeRefusal !== undefined)
                notes.push(`FULL_REPLAY: ${this.#resumeRefusal}`);
            const stateRoot = state !== undefined && isFormat2(state.format) ? rootAt(state, state.head.position) : undefined;
            const report = Object.freeze({
                ok: failures.length === 0, failures: Object.freeze(failures), notes: Object.freeze(notes),
                path: this.path, format: loaded.format, head: state?.head, eventCount: state?.events.length ?? 0, chain: "OK",
                ...(stateRoot === undefined ? {} : { stateRoot, projectionHead: projectionHeadAt(state as MutableReplayState, (state as MutableReplayState).head.position) ?? null }),
                ...(this.#snapshotStatus === undefined ? {} : { snapshot: this.#snapshotStatus }),
                ...(pin === undefined ? {} : { pinnedHead: pin }), pinnedHeadStatus: status,
                ...(pinnedAttestation === undefined ? {} : { pinnedAttestation }), ...(attestedHead === undefined ? {} : { attestedHead }),
                ...(pin?.rollbackAcceptedAt === undefined ? {} : { rollbackAcceptedAt: pin.rollbackAcceptedAt }), ...(pin?.previousPin === undefined ? {} : { previousPin: pin.previousPin }),
                anchors, anchorLogStatus: anchorLog.status, anchorLogHeads: anchorLog.heads,
                controlSignatures: trellis ? "VERIFIED" : "NOT_APPLICABLE",
                ...(remote === undefined ? {} : { remoteWitnessStatus: remote.status }),
            });
            return { report, state };
        };
        const runtime = state === undefined ? undefined : entityRuntime(state);
        try {
            const result = runtime === undefined ? verifyRead() : runtime.read(verifyRead);
            return { ...result, release };
        }
        catch (error) {
            const primary = error instanceof EntityFrameError && error.cause instanceof EngineError ? error.cause : error;
            return releaseStoreReader(() => { throw primary; }, release);
        }
    }
}
/** The position a recorded previous pin names, when it is a record with a whole-number position. */
const previousPinPosition = (previous: unknown): number | undefined => {
    if (previous === null || typeof previous !== "object" || Array.isArray(previous))
        return undefined;
    const position = (previous as { position?: unknown }).position;
    return typeof position === "number" && Number.isSafeInteger(position) && position >= 0 ? position : undefined;
};
/**
 * Opens (or prepares, when absent) the history at `path`; reads and replays once; checks the pinned head.
 * A-185.3, TEST-SEAMS-01 (Astra-Sec 131736Z finding 2): the format-2 fence is here, at the writer itself. Without the format-1
 * test mark, the options are copied once (a Proxy, accessor, symbol key or other prototype is refused), `readOnlyFormats: false`
 * is refused and then forced true, replay `hooks` are refused unless inspect-only, and the store is format-2-only (an absent
 * path takes a format-2 first batch only).
 */
export function openHistoryStore(path: string, options = {}) {
    if (hasFormat1TestTooling(options))
        return new FileHistoryStore(path, options);
    return restrictToFormat2(new FileHistoryStore(path, format2StoreOptions(options, [EXECUTION_PREFIX_DIGEST])));
}
// Migration creates a fresh store from a fully checked transcription. Only
// that exact captured batch can replay the existing source prefix. Public
// imports go through the normal new-write check, as do later dispositions.
import { transcribedPrefixEnd } from "./migrate.ts";
const migrationEnds = new WeakMap<readonly CanonicalEvent[], number>();
function applyStoreWrite(state: MutableReplayState, raw: CanonicalEvent, hooks: ReplayHooks,
                         fresh: boolean, batch: readonly CanonicalEvent[], position: number) {
    const end = fresh && position > 0 ? migrationEnds.get(batch) : undefined;
    if (end !== undefined && position <= end && state.shadow?.until === end &&
        state.genesis.migratedFrom?.position === end) {
        return applyEvent(state, raw, hooks);
    }
    return applyForAppend(state, raw, hooks, isGeneratedHookWrite(raw) ? "generated" : "ordinary");
}

/**
 * Creates the file exclusively (mode 0600) and writes the genesis batch;
 * `HISTORY_EXISTS` when the file is there. For a format-1 genesis, an owner key
 * file already at `<path>.owner-key.json` is refused (`KEY_EXISTS`) unless
 * `reuseExistingKey`: a leftover or planted key is never adopted silently.
 */
export function createHistoryStore(path: string, genesis: readonly CanonicalEvent[], options: StoreOptions = {}) {
    if (hasFormat1TestTooling(options))
        return createStore(path, genesis, options, false);
    // A-185.3, TEST-SEAMS-01 (Astra-Sec 131736Z finding 2): the fence of the public create, here at the writer itself. Fail closed
    // (JOB75-01): a genesis whose format is not detected is refused like a legacy or format-1 one. P1-b: the check and the write
    // use one snapshot, and the store is format-2-only before its first write.
    const checked = format2StoreOptions(options, [EXECUTION_PREFIX_DIGEST]);
    const events = genesisSnapshot(genesis), format = detectFormat(events);
    if (format !== TRELLIS2_FORMAT)
        refuseFormat1Writer(format === undefined ? "a genesis of undetected format" : `a ${format} genesis`);
    const end = transcribedPrefixEnd(genesis);
    if (end === undefined) return createStore(path, events, checked, true);
    migrationEnds.set(events, end);
    try { return createStore(path, events, checked, true); }
    finally { migrationEnds.delete(events); }
}
function createStore(path: string, genesis: readonly CanonicalEvent[], options: StoreOptions, format2Only: boolean) {
    historyReadMark("open", "history", path, "store/createStore/entry");
    const store = new FileHistoryStore(path, options);
    // P1-b: the public create marks its store before the genesis write, so the fence holds for that first write too.
    if (format2Only)
        restrictToFormat2(store);
    const keyPath = ownerKeyPathFor(store.path);
    const genesisFormat = Array.isArray(genesis) ? detectFormat(genesis) : undefined;
    if (options.reuseExistingKey !== true && genesisFormat !== undefined && isTrellis(genesisFormat) && presentOrRefuse(keyPath)) {
        throw new EngineError("KEY_EXISTS", `an owner key file already exists for the new history: ${keyPath}; it is not adopted silently (leave it in place and check which history uses it; for a separate new history use a fresh directory, or pass reuseExistingKey to use it)`, { keyPath });
    }
    let fd;
    try {
        // MR-483: the history is created at its name, never through a link there (Windows CREATE_NEW follows one): the name
        // must be the opened file before the genesis is appended by name.
        fd = openNewFileAtName(store.path, 0o600);
    }
    catch (error) {
        if (errnoCode(error) === "EEXIST")
            throw new EngineError("HISTORY_EXISTS", `history already exists: ${store.path}`);
        throw new EngineError("READ_UNAVAILABLE", `cannot create history ${store.path} (nothing was written): ${messageOf(error)}`, { mayHaveCommitted: false, cause: errnoCode(error), path: store.path });
    }
    closeSync(fd);
    try {
        store.appendAll(genesis);
    }
    catch (error) {
        try {
            if (statSync(store.path).size === 0)
                unlinkSync(store.path);
        }
        catch { /* leave it */ }
        throw error;
    }
    return store;
}
// Isolated Task92 test seam; no product entry-point export.
/** A held reader authenticates the parsed source event under its own input budget. */
export function heldLineParser(ledger: OwnerMemoryLedger): typeof parseLine {
  return (text, format, previous, position, ending, first) =>
    parseLine(text, format, previous, position, ending, first, ledger);
}

export { lineFormatOf, readFirstLine, parseLine, loadBytes, pinProblemError };
// Private descriptor-backed inspection ports. Not exported by package root or adapter.
export function parseInspectPin(text: string | undefined, path: string) {
    if (text === undefined)
        return undefined;
    let parsed;
    try {
        parsed = JSON.parse(text);
    }
    catch {
        parsed = undefined;
    }
    if (!isPin(parsed)) {
        const { reason, formatLabel } = labelled(`pinned head file is malformed: ${path}`, parsed !== null && typeof parsed === "object" ? parsed.version : undefined, PINNED_HEAD_VERSION);
        throw new EngineError("ROLLBACK_DETECTED", reason, { reason: "PIN_MALFORMED", pinPath: path, ...(formatLabel === undefined ? {} : { formatLabel }) });
    }
    const { version: _version, ...pin } = parsed as PinnedHead & { version?: unknown };
    return Object.freeze(pin);
}
export function parseInspectMigrated(text: string | undefined, historyPath: string) {
    if (text === undefined)
        return undefined;
    let parsed;
    try {
        parsed = JSON.parse(text);
    }
    catch {
        parsed = undefined;
    }
    const head = (value: unknown) => value !== null && typeof value === "object" && isContentHash((value as { hash?: unknown }).hash) && isU53((value as { position?: unknown }).position) && isU53((value as { canonicalTime?: unknown }).canonicalTime);
    const m = parsed;
    if (m === null || m === undefined || typeof m !== "object" || m.version !== MIGRATED_MARKER_VERSION || typeof m.target !== "string" || !head(m.sourceHead) || !head(m.targetHead) || !isU53(m.migratedAt)) {
        const { reason, formatLabel } = labelled(`the migration marker ${migratedMarkerPathFor(historyPath)} is malformed`, typeof m === "object" && m !== null ? m.version : undefined, MIGRATED_MARKER_VERSION, "file");
        throw new EngineError("MIGRATION_MARKER_INVALID", reason, { markerPath: migratedMarkerPathFor(historyPath), ...(formatLabel === undefined ? {} : { formatLabel }) });
    }
    return Object.freeze({ version: MIGRATED_MARKER_VERSION, target: m.target, sourceHead: m.sourceHead, targetHead: m.targetHead, migratedAt: m.migratedAt });
}
/** An empty history still has to account for every head in its anchor logs. */
export function judgeInspectAnchorLogs(path: string, state: MutableReplayState | undefined, targets: readonly AnchorTarget[], anchorBacking?: import("./anchor.ts").InspectAnchorBacking): void {
    const anchors = anchorLogProblems(path, state, state?.format, targets, (targets: Parameters<typeof checkInspectAnchorFindings>[0], current: Parameters<typeof checkInspectAnchorFindings>[1], format: Parameters<typeof checkInspectAnchorFindings>[2]) => checkInspectAnchorFindings(targets, current, format, anchorBacking));
    if (anchors.rollback !== undefined)
        throw anchors.rollback;
    if (anchors.unreadable !== undefined)
        throw anchors.unreadable;
}
/** Existing strict read-only pin/anchor/migration judgments against a real completed replay. */
export function judgeInspectReplay(path: string, state: MutableReplayState, recordHashAt: (position: number) => ContentHash | undefined, pin: PinnedHead | undefined, malformedPin: EngineError | undefined, logs: readonly AnchorTarget[] | (() => readonly AnchorTarget[]), migratedText: string | undefined, anchorBacking?: import("./anchor.ts").InspectAnchorBacking) {
    // pinStatus reads only pin.position; no full record-hash array is materialized.
    const row = pin === undefined ? [] : Object.defineProperty(Object.create(null), String(pin.position), { get: () => recordHashAt(pin.position) });
    const status = malformedPin !== undefined ? "MALFORMED" : pin === undefined
        ? (pinRequired(state) ? "MISSING" : "UNPINNED") : pinStatus(pin, state, row);
    if (PIN_PROBLEMS.has(status))
        throw pinProblemError(status, path, `${path}.head`, pin, malformedPin, state);
    if (pin !== undefined) {
        const problem = attestationProblem(pin, state, path, `${path}.head`);
        if (problem !== undefined)
            throw problem;
    }
    const targets = typeof logs === "function" ? logs() : logs;
    judgeInspectAnchorLogs(path, state, targets, anchorBacking);
    const migrated = parseInspectMigrated(migratedText, path);
    if (migrated !== undefined && (migrated.sourceHead.hash !== state.head.hash || migrated.sourceHead.position !== state.head.position))
        throw new EngineError("MIGRATION_MARKER_INVALID", `the migration marker ${migratedMarkerPathFor(path)} names a source head (position ${migrated.sourceHead.position}) that is not this file's head (position ${state.head.position})`, { markerPath: migratedMarkerPathFor(path), marker: migrated, observedHead: state.head });
    return Object.freeze({ chain: "OK", pinnedHeadStatus: status, rollback: false });
}

/** Isolated opt-in actual FileHistoryStore. No package/default export changes. */
export function openSessionHistoryStore(path: string, options: StoreOptions = {}, combinedOptions: CombinedReplayOptions = {}) {
    const checked = hasFormat1TestTooling(options) ? options : format2StoreOptions(options, [EXECUTION_PREFIX_DIGEST]);
    const store = new FileHistoryStore(path, checked, combinedOptions);
    return hasFormat1TestTooling(options) ? store : restrictToFormat2(store);
}
/** PRIVATE synchronous owner port; callbacks may not retain State or return promises. */
export function withSessionRead<Result>(store: HistoryStore, operation: (state: Readonly<MutableReplayState> | undefined) => Result): Result {
    const port = SESSION_STORE_PORTS.get(store);
    if (port === undefined) throw new EngineError("INVALID_INPUT", "not a session FileHistoryStore");
    return port.read(operation);
}
export function sessionStoreDiagnostics(store: HistoryStore) {
    const port = SESSION_STORE_PORTS.get(store);
    if (port === undefined) throw new EngineError("INVALID_INPUT", "not a session FileHistoryStore");
    return port.diagnostics();
}

/** Isolated same-owner synchronous noncheckpoint append policy. */
export function openMutableSessionHistoryStore(path: string, options: StoreOptions = {}, combinedOptions: CombinedReplayOptions = {}) {
    const selected = { ...combinedOptions };
    MUTABLE_SESSION_OPTIONS.add(selected);
    return openSessionHistoryStore(path, options, selected);
}
/**
 * MR-477: whether something is at `path` (links followed, as existsSync). Only ENOENT means absent (and ENOTDIR: a
 * component of the path is not a folder, so nothing can be at the name); any other error (EPERM, EACCES, a raw UNKNOWN)
 * refuses, named, before anything is written: a name that cannot be examined is not "absent".
 */
function presentOrRefuse(path: string): boolean {
    try {
        statSync(path);
        return true;
    }
    catch (error) {
        const code = errnoCode(error);
        if (code === "ENOENT" || code === "ENOTDIR") {
            // MR-485: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides; a dangling
            // link is something at the name and refuses, named, before anything is written.
            let named: ReturnType<typeof lstatSync>;
            try {
                named = lstatSync(path);
            }
            catch (inner) {
                const again = errnoCode(inner);
                if (again === "ENOENT" || again === "ENOTDIR")
                    return false;
                throw new EngineError("READ_UNAVAILABLE", `${path} cannot be examined (${String(again ?? "unknown")}); nothing was written`, { mayHaveCommitted: false, cause: again, path });
            }
            if (!named.isSymbolicLink())
                return true;
            throw new EngineError("READ_UNAVAILABLE", `${path} is a symbolic link whose target is missing; nothing was written`, { mayHaveCommitted: false, cause: "DANGLING_LINK", path });
        }
        throw new EngineError("READ_UNAVAILABLE", `${path} cannot be examined (${String(code ?? "unknown")}); nothing was written`, { mayHaveCommitted: false, cause: code, path });
    }
}
