/**
 * Signed counts of refusals that A-23's rate limit did not record one by one (RATE-LIMIT-COUNT-SCOPING-01..03,
 * Astra's reviews 203700Z and 204900Z).
 *
 * A-23's buckets live in the writing process (session-writes.ts `takeToken`), so a rate limit only bites inside one
 * process, typically one drain; a handle opened with `refusalLimiter: "history"` (the hooks, one process per call) takes
 * its tokens from the history's bucket file instead (`takeRefusalTokenLocked`, below). Every refusal it turns away is counted
 * here, in that process's running batch for the actor (`noteRateLimited`). `flushRateCounts` then makes the count
 * durable and signed:
 *
 *  1. under the history store's own writer lock (`<history>.writer-lock`, the lock every append takes; Astra's
 *     requirement 3), so no append, claim or merge runs meanwhile and the history read there is exact:
 *     the process's own batch is appended to the pending file `<history>.refusals.ratelimited` (fsynced); claim files
 *     left by dead processes on this host are appended back to it, each removed only after; then the pending file
 *     alone is reconciled (duplicate ids kept once, ids the history counts dropped, the caps enforced by merging the
 *     oldest batches into one overflow batch, never an id held in any claim file) and rewritten atomically; only then
 *     are up to 16 of this actor's (now durable) batches written to a new claim file FIRST, and the pending file
 *     rewritten without them. Every step is atomic or append-only, and a crash between two steps leaves at most the
 *     SAME ids in two files, which the next flush keeps once: never a loss, and never a merged id beside its originals;
 *  2. without the lock: one signed `REFUSALS_RATE_LIMITED` holding the claimed batches is appended (the store's writer
 *     lock serialises it with every other append);
 *  3. under the writer lock again: the claim file is removed if the write landed; else its batches not counted by the
 *     history read there go back to the pending file (a write reported failed that did land is never put back).
 *
 * A batch id is counted at most once by replay, so a crash after the append and before step 3 never double counts: the
 * next flush finds the id counted and drops it. What can be lost (stated in the docs): a batch of a process that dies
 * before step 1 appends it; a batch whose pending append fails (full disk; reported on stderr); a pending or claim file
 * deleted by hand; a claim file of a process on another host (never adopted: liveness is only checked on this host).
 * A torn last line was never acknowledged. Counts saturate at 2^53−1 (`saturated`, a lower bound); a merged overflow
 * batch keeps the exact sum but only the union of the windows (`merged`). On a 2.0/2.1 history the batches stay pending,
 * unsigned and capped, and `rateCountStatus` reports them as local.
 */
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, join } from "node:path";
import { randomBytes } from "node:crypto";
import { openNewFileAtName, openRegularFileForAppendSync, ownerOnlyModeEnforced, readRegularFileSync, writeAllSync } from "./platform.ts";
import { MAX_RATE_COUNT_BATCHES, RATE_COUNT_BATCH_ID } from "./events.ts";
import type { WriteResult } from "./owner.ts";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { tellOperator, toStandardError } from "./operator-output.ts";
import { EngineError } from "./errors.ts";

export const RATE_COUNT_PENDING_VERSION = "irontrellis-rate-count-pending/1";
export const rateCountPendingPathFor = (historyPath: string): string => `${historyPath}.refusals.ratelimited`;
/**
 * The pending file's bounds (the Coordinator's cap ruling, 235842Z, on Astra's 234745Z finding). Per-actor accounting
 * wins: batches are never merged across actors and an existing actor's batch is never dropped.
 *  - MAX_PENDING_BATCHES is a MERGE TRIGGER, not a limit: above it (or above the byte bound) the oldest batches OF ONE
 *    ACTOR merge into one overflow batch; one batch per actor is always kept, so many distinct actors can exceed it.
 *  - MAX_PENDING_BYTES is the HARD bound for NEW batches: a process's new batch that does not fit (after merging) is not
 *    written; it is kept in memory and retried after the next flush; if it still cannot be written when the process
 *    ends, it is a listed loss (stderr, and the local counters `overflowDroppedBatches` / `overflowDroppedCount` in the
 *    file's header line, shown by status and doctor). Batches already durable (a dead process's claim taken back, a
 *    failed write put back) are never refused by it: that would lose a count that was already safe.
 *  - 2 MiB: a batch line is about 160 bytes plus the actor id (an identifier of at most 128 bytes), so 2 MiB holds about
 *    7,000 actors at the longest id and about 10,000 at typical ones, and a flush rewrites at most 2 MiB.
 */
export const MAX_PENDING_BATCHES = 1024;
export const MAX_PENDING_BYTES = 2 * 1024 * 1024;
let pendingByteBound = MAX_PENDING_BYTES;
/** TEST ONLY (not exported from the package): a smaller byte bound, to reach it without megabytes of batches. */
const setPendingByteBoundForTests = (bytes: number | undefined): void => { pendingByteBound = bytes ?? MAX_PENDING_BYTES; };
const SATURATED = Number.MAX_SAFE_INTEGER;

/** One counted batch (the event's batch record). */
export type RateCountBatch = Readonly<{ batchId: string; count: number; firstAttemptAt: number; lastAttemptAt: number; merged: boolean; saturated: boolean }>;
type PendingLine = RateCountBatch & Readonly<{ version: typeof RATE_COUNT_PENDING_VERSION; actorId: string }>;

// ---------------------------------------------------------------- the running batch of this process

/** `${history}\0${actor}` → the batch this process is counting (`held`: it did not fit the pending file; retried). */
type Running = { batchId: string; count: number; firstAttemptAt: number; lastAttemptAt: number; saturated: boolean; held?: { access: RateCountAccess; historyPath: string; actorId: string } };
const running = new Map<string, Running>();
const newBatchId = (): string => `ratelimit:${randomBytes(16).toString("hex")}`;
const add = (a: number, b: number): { sum: number; saturated: boolean } => (a + b > SATURATED ? { sum: SATURATED, saturated: true } : { sum: a + b, saturated: false });

/** A-23 turned a refusal of `actorId` away at `at`: counted in this process's running batch. */
export function noteRateLimited(historyPath: string, actorId: string, at: number): void {
  const key = `${historyPath}\u0000${actorId}`;
  const batch = running.get(key);
  if (batch === undefined) { running.set(key, { batchId: newBatchId(), count: 1, firstAttemptAt: at, lastAttemptAt: at, saturated: false }); return; }
  const next = add(batch.count, 1);
  batch.count = next.sum; batch.saturated ||= next.saturated;
  batch.firstAttemptAt = Math.min(batch.firstAttemptAt, at); batch.lastAttemptAt = Math.max(batch.lastAttemptAt, at);
}
/**
 * Counts `result` when it is A-23's RATE_LIMITED (for callers that wrote with `countRateLimited: false` and know the answer
 * is final: the bounded write won its race, so the refusal was not spooled).
 */
export function countIfRateLimited(historyPath: string, actorId: string, at: number, result: unknown): void {
  const r = result as { recorded?: unknown; reason?: unknown } | null;
  if (r !== null && typeof r === "object" && r.recorded === false && r.reason === "RATE_LIMITED") noteRateLimited(historyPath, actorId, at);
}
/** How many rate-limited refusals this process holds unflushed for `actorId` (tests, diagnostics). */
export const runningRateCount = (historyPath: string, actorId: string): number => running.get(`${historyPath}\u0000${actorId}`)?.count ?? 0;
/** Whether a flush for `actorId` has anything to do: a running batch here, or a non-empty pending file (one stat). */
export function rateCountsWaiting(historyPath: string, actorId: string): boolean {
  if (runningRateCount(historyPath, actorId) > 0) return true;
  try { return statSync(rateCountPendingPathFor(historyPath)).size > 0; } catch { return false; }
}
/** TEST ONLY: forget this process's running batches. */
const resetRateCountsForTests = (): void => running.clear();

// ---------------------------------------------------------------- files and the lock

const errnoOf = (error: unknown): string | undefined => (error as { code?: string } | null)?.code;
const lineOf = (actorId: string, b: RateCountBatch): string => `${JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, actorId, ...b })}\n`;
const appendDurably = (path: string, text: string): void => {
  const fd = openRegularFileForAppendSync(path, 0o600);
  try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
};
/** Writes `text` to a fresh file beside `path` and renames it over `path` (atomic replace; fsynced first). */
const replaceDurably = (path: string, text: string): void => {
  const temporary = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
  try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, path);
};
/** Absent, or a regular file (never followed through a link). */
const usablePath = (path: string): boolean => {
  try { return lstatSync(path).isFile(); } catch (error) { return errnoOf(error) === "ENOENT"; }
};
const isBatch = (value: unknown): value is PendingLine => {
  const v = value as Record<string, unknown> | null;
  return v !== null && typeof v === "object" && v.version === RATE_COUNT_PENDING_VERSION && typeof v.actorId === "string" && typeof v.batchId === "string" && RATE_COUNT_BATCH_ID.test(v.batchId) &&
    Number.isSafeInteger(v.count) && (v.count as number) >= 1 && Number.isSafeInteger(v.firstAttemptAt) && Number.isSafeInteger(v.lastAttemptAt) &&
    typeof v.merged === "boolean" && typeof v.saturated === "boolean";
};
/**
 * MR-479: the text of a pending or claim file read before it is replaced or removed: only ENOENT is "no batches"; a file
 * that is there but cannot be read refuses, named, and is left as it is (its batches are never dropped by a rewrite).
 */
const readCountsTextStrict = (path: string): string => {
  try { return readRegularFileSync(path, "utf8"); } catch (error) {
    if (errnoOf(error) === "ENOENT") return "";
    throw new EngineError("READ_UNAVAILABLE", `the rate-limit count file ${path} cannot be read (${String(errnoOf(error) ?? "unknown")}); it was left as it is, and nothing was replaced or removed: check it, then flush again`, { path, cause: errnoOf(error) });
  }
};
/** MR-479: readBatches for a file that is about to be replaced or removed (readCountsTextStrict). */
const readBatchesStrict = (path: string): PendingLine[] => batchesOf(readCountsTextStrict(path));
/** MR-479: readHeader for a file that is about to be replaced (readCountsTextStrict). */
const readHeaderStrict = (path: string): RateCountOverflow => headerOf(readCountsTextStrict(path));
/** The batches of a pending or claim file (a torn or foreign line is skipped: it was never acknowledged). */
const readBatches = (path: string): PendingLine[] => {
  let text: string;
  try { text = readRegularFileSync(path, "utf8"); } catch { return []; }
  return batchesOf(text);
};
function batchesOf(text: string): PendingLine[] {
  const out: PendingLine[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    try { const value = JSON.parse(line) as unknown; if (isBatch(value)) out.push(value); } catch { /* torn */ }
  }
  return out;
}
/** The pending file's local overflow counters (its header line; absent = zero). Never signed. */
export type RateCountOverflow = Readonly<{ overflowDroppedBatches: number; overflowDroppedCount: number }>;
const NO_OVERFLOW: RateCountOverflow = Object.freeze({ overflowDroppedBatches: 0, overflowDroppedCount: 0 });
const isHeader = (value: unknown): value is RateCountOverflow & { version: string } => {
  const v = value as Record<string, unknown> | null;
  return v !== null && typeof v === "object" && v.version === RATE_COUNT_PENDING_VERSION && !Object.hasOwn(v, "actorId") &&
    Number.isSafeInteger(v.overflowDroppedBatches) && Number.isSafeInteger(v.overflowDroppedCount);
};
const readHeader = (path: string): RateCountOverflow => {
  let text: string;
  try { text = readRegularFileSync(path, "utf8"); } catch { return NO_OVERFLOW; }
  return headerOf(text);
};
function headerOf(text: string): RateCountOverflow {
  let batches = 0, count = 0;
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    try { const v = JSON.parse(line) as unknown; if (isHeader(v)) { batches += v.overflowDroppedBatches; count = add(count, v.overflowDroppedCount).sum; } } catch { /* torn */ }
  }
  return Object.freeze({ overflowDroppedBatches: batches, overflowDroppedCount: count });
}
const headerLine = (h: RateCountOverflow): string =>
  (h.overflowDroppedBatches === 0 && h.overflowDroppedCount === 0 ? "" : `${JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, ...h })}\n`);
/** The pending file's text: the header line (when a loss was recorded) and the batches. */
const pendingText = (h: RateCountOverflow, batches: readonly PendingLine[]): string => headerLine(h) + batches.map((b) => lineOf(b.actorId, b)).join("");
/**
 * The pending file's size, for its byte bound (the cap ruling). MR-481: only ENOENT is an empty file; a file that is there
 * but cannot be examined refuses, named: the bound is never skipped because a look failed (the batch stays held).
 */
const fileSize = (path: string): number => {
  try { return statSync(path).size; } catch (error) {
    if (errnoOf(error) === "ENOENT") return 0;
    throw new EngineError("READ_UNAVAILABLE", `the rate-limit count file ${path} cannot be examined (${String(errnoOf(error) ?? "unknown")}); nothing was appended to it: check it, then flush again`, { path, cause: errnoOf(error) });
  }
};
const claimPrefix = (pending: string): string => `${basename(pending)}.claimed.`;
/** The claim files beside `pending` (a `.tmp` left by a crashed claim write is not a claim: it was never renamed into place). */
const claimNames = (pending: string): string[] => {
  try { return readdirSync(dirname(pending)).filter((n) => n.startsWith(claimPrefix(pending)) && !n.endsWith(".tmp")); } catch { return []; }
};
/**
 * MR-481: the claim files for the held set (ids never merged): only ENOENT (and ENOTDIR) is "no claims"; a folder that
 * cannot be listed refuses, named, before the pending file is rewritten (a merge must never overlap a held batch).
 */
const claimNamesStrict = (pending: string): string[] => {
  let names: string[];
  try { names = readdirSync(dirname(pending)); } catch (error) {
    if (errnoOf(error) === "ENOENT" || errnoOf(error) === "ENOTDIR") return [];
    throw new EngineError("READ_UNAVAILABLE", `the folder of the rate-limit count file ${pending} cannot be listed (${String(errnoOf(error) ?? "unknown")}); it was left as it is, and nothing was replaced or removed: check it, then flush again`, { path: dirname(pending), cause: errnoOf(error) });
  }
  return names.filter((n) => n.startsWith(claimPrefix(pending)) && !n.endsWith(".tmp"));
};
const claimPathFor = (pending: string): string => join(dirname(pending), `${claimPrefix(pending)}${hostname()}.${process.pid}.${randomBytes(4).toString("hex")}`);
/** A claim file of a process on this host that is no longer alive (pid gone). Other hosts' claims are never adopted. */
const orphaned = (pending: string, name: string): boolean => {
  const rest = name.slice(claimPrefix(pending).length).split(".");
  const pid = Number(rest[rest.length - 2]), host = rest.slice(0, -2).join(".");
  if (host !== hostname() || !Number.isSafeInteger(pid) || pid === process.pid) return false;
  try { process.kill(pid, 0); return false; } catch (error) { return errnoOf(error) === "ESRCH"; }
};
/** Merges `batches` (oldest first) into one overflow batch with a new id: exact sum (or saturated), union window. */
const mergeBatches = (actorId: string, batches: readonly PendingLine[]): PendingLine => {
  let count = 0, saturated = false, first = Number.MAX_SAFE_INTEGER, last = 0;
  for (const b of batches) {
    const next = add(count, b.count);
    count = next.sum; saturated ||= next.saturated || b.saturated;
    first = Math.min(first, b.firstAttemptAt); last = Math.max(last, b.lastAttemptAt);
  }
  return Object.freeze({ version: RATE_COUNT_PENDING_VERSION, actorId, batchId: newBatchId(), count, firstAttemptAt: first, lastAttemptAt: last, merged: true, saturated });
};
/**
 * The pending batches, reconciled: duplicates kept once; batches the history already counts dropped; then the caps,
 * by merging the oldest batches of each actor (oldest first across actors) until both caps hold.
 */
const reconciled = (batches: readonly PendingLine[], counted: (batchId: string) => boolean, held: ReadonlySet<string> = new Set()): PendingLine[] => {
  const seen = new Set<string>(), live: PendingLine[] = [];
  for (const b of batches) { if (seen.has(b.batchId) || counted(b.batchId)) continue; seen.add(b.batchId); live.push(b); }
  const size = (b: PendingLine): number => Buffer.byteLength(lineOf(b.actorId, b));
  let out = live, bytes = live.reduce((n, b) => n + size(b), 0);
  // MAX_PENDING_BATCHES only TRIGGERS merging; merging never crosses actors and never drops a batch.
  while (out.length > MAX_PENDING_BATCHES || bytes > pendingByteBound) {
    // Merge the oldest half of the most frequent actor's batches into one (bounded, deterministic progress).
    const byActor = new Map<string, PendingLine[]>();
    // An id held in a claim file is never merged (it is kept as is; the caps may then hold a little longer).
    for (const b of out) if (!held.has(b.batchId)) byActor.set(b.actorId, [...(byActor.get(b.actorId) ?? []), b]);
    if (byActor.size === 0) break;
    const [actorId, list] = [...byActor.entries()].sort((a, b) => b[1].length - a[1].length)[0]!;
    if (list.length < 2) break; // one batch per actor already: nothing more to merge
    const oldest = [...list].sort((a, b) => a.firstAttemptAt - b.firstAttemptAt).slice(0, Math.max(2, Math.floor(list.length / 2)));
    const merged = mergeBatches(actorId, oldest), gone = new Set(oldest.map((b) => b.batchId));
    bytes += size(merged) - oldest.reduce((n, b) => n + size(b), 0);
    out = [...out.filter((b) => !gone.has(b.batchId)), merged];
  }
  return out;
};

// ---------------------------------------------------------------- the flush

/** What one flush did (for tests, diagnostics and the hook's report). */
export type RateCountFlush = Readonly<{
  /** Batches written in a signed event by this flush (its event id), or none. */
  written: readonly RateCountBatch[]; eventId?: string;
  /** Why nothing was written, when batches stayed pending. */
  pendingReason?: "VERSION_SET" | "WRITE_FAILED" | "DEADLINE" | "LOCK_BUSY" | "PENDING_FULL";
  /** This process's own batch could not be made durable (lost): the count it held. */
  lost?: number;
}>;
type Writes = Readonly<{ recordRateCount: (input: Readonly<{ actorId: string; batches: readonly RateCountBatch[] }>) => Promise<WriteResult> }>;
/**
 * The history the flush works against: `locked` runs a synchronous section holding the store's writer lock (throwing
 * an error with code STORE_BUSY when it cannot get it in time); `counted` reads the history's state (exact inside
 * `locked`, since no append can run there).
 */
export type RateCountAccess = Readonly<{ locked: <T>(critical: () => T) => T; counted: (batchId: string) => boolean }>;

/**
 * Flushes `actorId`'s rate-limit counts for `historyPath` through `writes` (a session handle of the actor, or the hook's
 * connector). At most ONE count event per call. `deadlineMs` bounds the
 * wait for the signed write (the write keeps running; its claim is settled when it ends, or adopted after a crash). With
 * `deadlineMs` ≤ 0 nothing is claimed or written: the own batch is only made durable (a short-lived process, such as a
 * hook whose budget is spent, never leaves a claim behind that it cannot finish).
 */
export async function flushRateCounts(historyPath: string, actorId: string, writes: Writes, access: RateCountAccess,
  options: Readonly<{ deadlineMs?: number }> = {}, ownPending?: <T>(attempt: Promise<T>) => Promise<T>): Promise<RateCountFlush> {
  const pending = rateCountPendingPathFor(historyPath);
  const key = `${historyPath}\u0000${actorId}`;
  const own = running.get(key);
  running.delete(key);
  const writeNow = options.deadlineMs === undefined || options.deadlineMs > 0;
  let waiting = false, unusable = false, ownWritten = false, full = false;
  let claimPath: string | undefined, claimed: PendingLine[] = [], lost: number | undefined;
  try {
    access.locked(() => {
      // A pending path that is not a regular file (a FIFO, a directory) is never replaced or removed: nothing is written.
      if (!usablePath(pending)) {
        unusable = true;
        if (own !== undefined) {
          lost = own.count;
          tellOperator(`irontrellis: ${own.count} rate-limited refusal(s) of ${actorId} are not counted: ${pending} is not a regular file\n`, toStandardError);
        }
        return;
      }
      // Every step below is crash-safe on its own (Astra's 234340Z block: a merge must never leave its originals and its new
      // id both live). A crash between any two steps leaves at most IDENTICAL ids in two places, which dedupe by id removes.
      // 1. Claims of processes that died on this host: their batches are appended to the pending file (same ids), and only
      //    then is the claim removed. A crash in between leaves the same ids in both. (Already durable: never refused by
      //    the byte bound.)
      for (const name of claimNames(pending).filter((n) => orphaned(pending, n))) {
        const path = join(dirname(pending), name), batches = readBatchesStrict(path); // MR-479: an unreadable claim is never removed
        if (batches.length > 0) appendDurably(pending, batches.map((b) => lineOf(b.actorId, b)).join(""));
        try { unlinkSync(path); } catch { /* removed already */ }
      }
      // 2. Reconcile the pending file alone, and REWRITE it atomically (temp, fsync, rename) BEFORE anything is claimed: a
      //    merge replaces its originals with the new id in one rename. An id that also sits in any claim file (a live one,
      //    another host's, or one whose pid was reused) is never merged, so a merge never overlaps a batch held elsewhere.
      const header = readHeaderStrict(pending), before = readBatchesStrict(pending); // MR-479: never rewritten from a failed read
      // MR-481: the held ids are read strictly too: a claim that cannot be listed or read refuses before the rewrite below.
      const held = new Set(claimNamesStrict(pending).flatMap((n) => readBatchesStrict(join(dirname(pending), n)).map((b) => b.batchId)));
      let pool = reconciled(before, access.counted, held);
      if (pool.length !== before.length || pool.some((b, i) => b.batchId !== before[i]!.batchId)) replaceDurably(pending, pendingText(header, pool));
      // 3. This process's own batch, if it fits the byte bound (the cap ruling); else it is held in memory and retried.
      const tryOwn = (): boolean => {
        if (own === undefined || ownWritten) return true;
        const batch: PendingLine = Object.freeze({ version: RATE_COUNT_PENDING_VERSION, actorId, batchId: own.batchId, count: own.count, firstAttemptAt: own.firstAttemptAt, lastAttemptAt: own.lastAttemptAt, merged: false, saturated: own.saturated });
        if (fileSize(pending) + Buffer.byteLength(lineOf(actorId, batch)) > pendingByteBound) return false;
        try { appendDurably(pending, lineOf(actorId, batch)); } catch (error) {
          lost = own.count;
          tellOperator(`irontrellis: ${own.count} rate-limited refusal(s) of ${actorId} could not be made durable and are not counted: ${(error as Error).message}\n`, toStandardError);
          return true;
        }
        ownWritten = true;
        pool = [...pool, batch];
        return true;
      };
      const fitted = tryOwn();
      // 4. Claim only batches already durable in the pending file: the claim exists first, then the pending file is
      //    replaced without them. A crash in between leaves the same ids in both.
      const ofActor = pool.filter((b) => b.actorId === actorId);
      waiting = ofActor.length > 0 || !fitted;
      const mine = writeNow ? ofActor.slice(0, MAX_RATE_COUNT_BATCHES) : [];
      if (mine.length > 0) {
        const mineIds = new Set(mine.map((b) => b.batchId));
        claimPath = claimPathFor(pending);
        replaceDurably(claimPath, mine.map((b) => lineOf(b.actorId, b)).join(""));
        claimed = mine;
        pool = pool.filter((b) => !mineIds.has(b.batchId));
        replaceDurably(pending, pendingText(header, pool));
      }
      // 5. The claim may have made room: try the held own batch once more (durable now; claimed by a later flush).
      if (!fitted && !tryOwn()) full = true;
    });
  } catch (error) {
    if (errnoOf(error) === "STORE_BUSY") {
      // The lock was not had in time: the own batch was not appended; it stays this process's running batch.
      if (own !== undefined && lost === undefined && !running.has(key)) running.set(key, own);
      return Object.freeze({ written: [], pendingReason: "LOCK_BUSY" as const, ...(lost === undefined ? {} : { lost }) });
    }
    // MR-418 (a): any other failure before the own batch was made durable puts it back as well (merged with anything counted
    // meanwhile), so a later flush counts it: a flush refused at its first read (WITNESS_UNAVAILABLE, NOT_CHECKED) and made
    // again (MR-413) must not leave it out.
    if (own !== undefined && !ownWritten && lost === undefined) {
      const later = running.get(key);
      running.set(key, later === undefined ? own : { ...later, count: add(later.count, own.count).sum, saturated: later.saturated || own.saturated || add(later.count, own.count).saturated,
        firstAttemptAt: Math.min(later.firstAttemptAt, own.firstAttemptAt), lastAttemptAt: Math.max(later.lastAttemptAt, own.lastAttemptAt) });
    }
    throw error;
  }
  if (unusable) return Object.freeze({ written: [], pendingReason: "WRITE_FAILED" as const, ...(lost === undefined ? {} : { lost }) });
  if (full && own !== undefined) {
    // The cap ruling: held in memory (merged with anything counted meanwhile) and retried by the next flush; a loss only
    // if this process ends with it still held (recordHeldRateCountLosses, on exit).
    const later = running.get(key);
    running.set(key, later === undefined ? { ...own, held: { access, historyPath, actorId } }
      : { ...later, count: add(later.count, own.count).sum, saturated: later.saturated || own.saturated || add(later.count, own.count).saturated,
        firstAttemptAt: Math.min(later.firstAttemptAt, own.firstAttemptAt), lastAttemptAt: Math.max(later.lastAttemptAt, own.lastAttemptAt), held: { access, historyPath, actorId } });
    holdOnExit();
  }
  if (claimed.length === 0 || claimPath === undefined) {
    return Object.freeze({ written: [], ...(full ? { pendingReason: "PENDING_FULL" as const } : waiting && !writeNow ? { pendingReason: "DEADLINE" as const } : {}), ...(lost === undefined ? {} : { lost }) });
  }
  const batches: RateCountBatch[] = claimed.map(({ batchId, count, firstAttemptAt, lastAttemptAt, merged, saturated }) => Object.freeze({ batchId, count, firstAttemptAt, lastAttemptAt, merged, saturated }));
  const thisClaim = claimPath;
  // Settle the claim when the write ends: removed if it landed, else its batches go back to the pool.
  const settle = (landed: boolean): void => {
    try {
      access.locked(() => {
        const back = landed ? [] : readBatchesStrict(thisClaim).filter((b) => !access.counted(b.batchId)); // MR-479: an unreadable claim stays
        if (back.length > 0) appendDurably(pending, back.map((b) => lineOf(b.actorId, b)).join(""));
        try { unlinkSync(thisClaim); } catch { /* gone */ }
      });
    } catch { /* the claim stays; a later flush adopts it once this process has exited */ }
  };
  const pendingWrite = writes.recordRateCount({ actorId, batches }).then(
    (result) => { settle(true); return { ok: true as const, result }; },
    (error: unknown) => { settle(false); return { ok: false as const, error }; },
  );
  // Retain claim settlement too: a response deadline may expire before the
  // signature, append, and locked restore/removal of the claim have finished.
  const attempt = ownPending === undefined ? pendingWrite : ownPending(pendingWrite);
  const outcome = options.deadlineMs === undefined ? await attempt
    : await Promise.race([attempt, new Promise<"DEADLINE">((resolve) => { setTimeout(() => resolve("DEADLINE"), Math.max(0, options.deadlineMs!)).unref(); })]);
  if (outcome === "DEADLINE") return Object.freeze({ written: [], pendingReason: "DEADLINE" as const, ...(lost === undefined ? {} : { lost }) });
  if (outcome.ok) return Object.freeze({ written: Object.freeze(batches), eventId: outcome.result.eventId, ...(lost === undefined ? {} : { lost }) });
  const reason = (outcome.error as { detail?: { reason?: unknown } } | null)?.detail?.reason === "VERSION_SET" ? "VERSION_SET" as const : "WRITE_FAILED" as const;
  return Object.freeze({ written: [], pendingReason: reason, ...(lost === undefined ? {} : { lost }) });
}

let exitHooked = false;
const holdOnExit = (): void => { if (!exitHooked) { exitHooked = true; process.once("exit", () => { recordHeldRateCountLosses(); }); } };
/**
 * The cap ruling's loss record: for every batch this process still holds because the pending file was full, one last
 * try to write it; if it still does not fit, its count is added to the file's local overflow counters (header line),
 * and a one-line notice goes to stderr. Runs on process exit (synchronous, under the store's writer lock); a lock or
 * store that cannot be had is reported on stderr only.
 */
export function recordHeldRateCountLosses(): void {
  for (const [key, b] of [...running.entries()]) {
    if (b.held === undefined) continue;
    running.delete(key);
    const { access, historyPath, actorId } = b.held, pending = rateCountPendingPathFor(historyPath);
    try {
      access.locked(() => {
        const line = lineOf(actorId, { batchId: b.batchId, count: b.count, firstAttemptAt: b.firstAttemptAt, lastAttemptAt: b.lastAttemptAt, merged: false, saturated: b.saturated });
        if (usablePath(pending) && fileSize(pending) + Buffer.byteLength(line) <= pendingByteBound) { appendDurably(pending, line); return; }
        const h = readHeaderStrict(pending); // MR-479: the full file is never replaced from a failed read
        replaceDurably(pending, pendingText({ overflowDroppedBatches: h.overflowDroppedBatches + 1, overflowDroppedCount: add(h.overflowDroppedCount, b.count).sum }, readBatchesStrict(pending)));
        tellOperator(`irontrellis: ${b.count} rate-limited refusal(s) of ${actorId} are not counted: ${pending} is full (counted as a loss in its header)\n`, toStandardError);
      });
    } catch (error) {
      tellOperator(`irontrellis: ${b.count} rate-limited refusal(s) of ${actorId} are not counted, and the loss could not be recorded: ${(error as Error).message}\n`, toStandardError);
    }
  }
}
/** The pending file's local overflow counters: rate-limited refusals not counted because the file was full (never signed). */
export const rateCountOverflow = (historyPath: string): RateCountOverflow => readHeader(rateCountPendingPathFor(historyPath));

/** The local, unsigned counts waiting for `historyPath` (its pending file and live claims), per actor. */
export function pendingRateCounts(historyPath: string): ReadonlyMap<string, Readonly<{ count: number; batches: number; saturated: boolean }>> {
  const pending = rateCountPendingPathFor(historyPath);
  const names = claimNames(pending);
  const seen = new Set<string>(), out = new Map<string, { count: number; batches: number; saturated: boolean }>();
  for (const b of [...readBatches(pending), ...names.flatMap((n) => readBatches(join(dirname(pending), n)))]) {
    if (seen.has(b.batchId)) continue;
    seen.add(b.batchId);
    const prior = out.get(b.actorId) ?? { count: 0, batches: 0, saturated: false };
    const next = add(prior.count, b.count);
    out.set(b.actorId, { count: next.sum, batches: prior.batches + 1, saturated: prior.saturated || next.saturated || b.saturated });
  }
  return out;
}

/** One actor's signed counts in a history (status, verify, WHY). `atLeast` when a counted batch saturated. */
export type RateCountSummary = Readonly<{ actorId: string; total: number; atLeast: boolean; batches: number; windows: readonly Readonly<{ firstAttemptAt: number; lastAttemptAt: number; count: number; merged: boolean; cause: "RATE_LIMITED" | "COALESCED" }>[] }>;
/** The signed `REFUSALS_RATE_LIMITED` counts of a replayed state, per actor (windows oldest first; never merged into one span). */
export function rateCountsOf(state: Readonly<{ rateCountBatches: ReadonlyMap<string, Readonly<Record<string, unknown>>> }>): readonly RateCountSummary[] {
  const by = new Map<string, { total: number; atLeast: boolean; windows: { firstAttemptAt: number; lastAttemptAt: number; count: number; merged: boolean; cause: "RATE_LIMITED" | "COALESCED" }[] }>();
  for (const b of state.rateCountBatches.values()) {
    const actorId = b.actorId as string, entry = by.get(actorId) ?? { total: 0, atLeast: false, windows: [] };
    const next = add(entry.total, b.count as number);
    entry.total = next.sum; entry.atLeast ||= next.saturated || b.saturated === true;
    entry.windows.push({ firstAttemptAt: b.firstAttemptAt as number, lastAttemptAt: b.lastAttemptAt as number, count: b.count as number, merged: b.merged === true, cause: b.cause === "COALESCED" ? "COALESCED" : "RATE_LIMITED" });
    by.set(actorId, entry);
  }
  return Object.freeze([...by.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([actorId, e]) => Object.freeze({
    actorId, total: e.total, atLeast: e.atLeast, batches: e.windows.length,
    windows: Object.freeze(e.windows.sort((x, y) => x.firstAttemptAt - y.firstAttemptAt).map((w) => Object.freeze(w))),
  })));
}

// ---------------------------------------------------------------- A-23.2's bucket across processes

/**
 * A-23.2's token bucket for every process that opts in (`openLocalRuntime` with `refusalLimiter: "history"`: the hooks,
 * which run one process per tool call; the Coordinator's rulings 20261122T092627Z item 6 and 20261122T170927Z G2, on
 * Astra-Sec 20261122T085224Z section 4 and 20261122T163650Z section 2). Each process's own bucket starts full, so N fresh
 * processes of one actor could record N refusals in a minute; with this they record at most `maxPerMinute` (a burst,
 * then one every 60 s / maxPerMinute) between them, however many there are.
 *
 * The history is the authority; `<history>.refusals.bucket` (`irontrellis-refusal-bucket/1`) is a cache of it. Its entry
 * for an actor, `{tokens, at, refusalEventId, refusalPosition}`, is the bucket left right after that actor's refusal
 * event `refusalEventId` at `refusalPosition` (written in that refusal's own append, below). It is used only while it
 * names the history's LATEST refusal record of the actor, by event id and position, with `at` equal to that record's
 * evaluation time and at most maxPerMinute - 1 tokens (what a take leaves). The refill is computed from that record's
 * time, the history's canonical time, to the writer's evaluation time; an entry time later than the refusal's is never
 * trusted. Any other entry (another refusal named, the same millisecond but an earlier refusal, a full, current or future
 * entry, zero tokens with a far-future time, or none), and an absent or damaged file (not JSON, another version, a bad
 * value, empty, over 1 MiB), is REBUILT from the history: with the actor's latest refusal at `t`, min(maxPerMinute,
 * (now - t) x maxPerMinute / 60 s), as if that refusal had emptied the bucket; with none, full. So a restored, stale or
 * rewritten cache never allows more than the history shows the policy allowed, and never silences recording for longer
 * than one refill interval after the latest refusal. (What it cannot stop: a same-account writer that writes a correctly
 * bound entry with tokens it chooses; that writer can also sign refusals with the session key files beside the history,
 * so it is outside what any limiter of the writer can bound.)
 *
 * - Before anything is signed, the writer reads the file without the lock (`refusalTokensAt`): a bucket empty there is
 *   refused at once (RATE_LIMITED; another process can only have taken more since): nothing is signed, locked or written.
 *   An entry naming a refusal beyond the writer's view of the history (appended since it read) is left to the locked take.
 * - The token itself is taken in the refusal's own append, under the store's writer lock, in the same critical section
 *   (session-writes.ts, appendEvent's `lockedPrecondition`): read again, refilled, one taken, the file replaced (a 0600
 *   temporary file renamed over it, so a reader without the lock never sees it torn) with the entry naming the event being
 *   appended (its id and position), then the event appended. None left there: RATE_LIMITED, nothing
 *   appended. If the store then refuses the append, the entry names an event the history lacks and is rebuilt.
 * - Custody refused (a symbolic link, more than one link, not a regular file, another user's file, any group or other
 *   permission bit; on Windows only the regular-file and link-count checks apply, the directory's ACL standing for the
 *   rest): never trusted, rewritten or re-permissioned; every decision is RATE_LIMITED until the operator removes it, and
 *   `refusalBucketStatus` reports it (status and doctor show it).
 * - A rewrite that fails: no token (RATE_LIMITED). A crash anywhere leaves at worst a torn, empty or stale file: rebuilt.
 * A refusal it turns away is counted like any RATE_LIMITED answer (`noteRateLimited`).
 */
export const REFUSAL_BUCKET_VERSION = "irontrellis-refusal-bucket/1";
export const refusalBucketPathFor = (historyPath: string): string => `${historyPath}.refusals.bucket`;
const MAX_BUCKET_BYTES = 1024 * 1024, BUCKET_FULL_AFTER_MS = 60_000;
/** The actor's latest refusal record in the history (its event id, position and evaluation time), or none. */
export type LatestRefusal = Readonly<{ eventId: string; position: number; evaluationTime: number }> | undefined;
type BucketEntry = Readonly<{ tokens: number; at: number; refusalEventId: string; refusalPosition: number }>;
type BucketFile = Readonly<{ kind: "REFUSED"; why: string }> | Readonly<{ kind: "REBUILD"; absent: boolean }> | Readonly<{ kind: "READ"; actors: ReadonlyMap<string, BucketEntry> }>;
const REBUILD: BucketFile = Object.freeze({ kind: "REBUILD", absent: false }), ABSENT: BucketFile = Object.freeze({ kind: "REBUILD", absent: true });
const nonBlocking = constants.O_NONBLOCK ?? 0, noFollow = constants.O_NOFOLLOW ?? 0;
const isBucketEntry = (value: unknown): value is BucketEntry => {
  const v = value as Record<string, unknown> | null;
  return v !== null && typeof v === "object" && typeof v.tokens === "number" && Number.isFinite(v.tokens) && v.tokens >= 0 && Number.isSafeInteger(v.at) && (v.at as number) >= 0 &&
    typeof v.refusalEventId === "string" && v.refusalEventId.length > 0 && v.refusalEventId.length <= 256 && Number.isSafeInteger(v.refusalPosition) && (v.refusalPosition as number) >= 0;
};
/** The bucket file, read with its custody checked on the descriptor read (never followed through a link, never blocking). */
const readBucketFile = (path: string): BucketFile => {
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | noFollow | nonBlocking); } catch (error) {
    const code = errnoOf(error);
    if (code === "ENOENT") return ABSENT;
    return Object.freeze({ kind: "REFUSED", why: `${path} ${code === "ELOOP" || code === "EMLINK" ? "is a symbolic link" : `cannot be opened (${code ?? "unknown error"})`}` });
  }
  try { return bucketFileOf(path, fd); } finally { closeSync(fd); }
};
/** What the open descriptor `fd` of the bucket file holds, its custody checked first (an empty file: REBUILD). */
const bucketFileOf = (path: string, fd: number): BucketFile => {
  const refused = (why: string): BucketFile => Object.freeze({ kind: "REFUSED", why: `${path} ${why}` });
  let text: string;
  try {
    const s = fstatSync(fd), uid = process.getuid?.();
    if (!s.isFile()) return refused("is not a regular file");
    if (s.nlink !== 1) return refused(`has ${s.nlink} links`);
    if (ownerOnlyModeEnforced() && uid !== undefined && s.uid !== uid) return refused("is not owned by this user");
    if (ownerOnlyModeEnforced() && (s.mode & 0o077) !== 0) return refused(`has mode 0${(s.mode & 0o777).toString(8)}`);
    if (s.size > MAX_BUCKET_BYTES || s.size === 0) return REBUILD;
    text = readFileSync(fd, "utf8");
  } catch { return refused("cannot be read"); }
  try {
    const v = JSON.parse(text) as Record<string, unknown> | null;
    if (v === null || typeof v !== "object" || v.version !== REFUSAL_BUCKET_VERSION || v.actors === null || typeof v.actors !== "object" || Array.isArray(v.actors)) return REBUILD;
    const actors = new Map<string, BucketEntry>();
    for (const [actorId, entry] of Object.entries(v.actors as Record<string, unknown>)) {
      if (!isBucketEntry(entry)) return REBUILD;
      actors.set(actorId, Object.freeze({ tokens: entry.tokens, at: entry.at, refusalEventId: entry.refusalEventId, refusalPosition: entry.refusalPosition }));
    }
    return Object.freeze({ kind: "READ", actors });
  } catch { return REBUILD; }
};
/**
 * The actor's tokens at `at` (see above): its entry, refilled from the latest refusal's own time, while it names that
 * refusal exactly; else rebuilt from the latest refusal (empty at its time, refilling); with none, full.
 */
const bucketAt = (file: BucketFile, actorId: string, at: number, perMinute: number, latest: LatestRefusal): number => {
  if (latest === undefined) return perMinute;
  const since = Math.max(0, at - latest.evaluationTime) * perMinute / 60_000;
  const entry = file.kind === "READ" ? file.actors.get(actorId) : undefined;
  const bound = entry !== undefined && entry.refusalEventId === latest.eventId && entry.refusalPosition === latest.position && entry.at === latest.evaluationTime && entry.tokens <= perMinute - 1;
  return Math.min(perMinute, (bound ? entry.tokens : 0) + since);
};
/**
 * The tokens `actorId` has at `at` in the history's bucket, read without the lock (0 when the file's custody is refused),
 * for a writer whose view of the history ends at position `viewHead`. An entry naming a refusal past that view was
 * written by a process that appended after this writer read the history: this view cannot judge it, so the answer is
 * left to the locked take (maxPerMinute here), which reads the history current under the lock.
 */
export function refusalTokensAt(historyPath: string, actorId: string, at: number, perMinute: number, latest: LatestRefusal, viewHead: number): number {
  const file = readBucketFile(refusalBucketPathFor(historyPath));
  if (file.kind === "REFUSED") return 0;
  const entry = file.kind === "READ" ? file.actors.get(actorId) : undefined;
  if (entry !== undefined && entry.refusalPosition > viewHead) return perMinute;
  return bucketAt(file, actorId, at, perMinute, latest);
}
/**
 * Takes one of `actorId`'s tokens at `at` from the history's bucket; the caller holds the store's writer lock (the
 * refusal's own append) and names the event it is appending (`appending`: its id and position). The file is read through
 * a descriptor opened without following a link, without blocking, created 0600 when absent, its custody checked on it
 * before anything is written; then replaced by rename, the actor's entry naming that event. False when none is left, the custody is
 * refused or the write fails: nothing is then written, and no temporary file is left. Never throws.
 */
export function takeRefusalTokenLocked(historyPath: string, actorId: string, at: number, perMinute: number, latest: LatestRefusal,
  appending: Readonly<{ eventId: string; position: number }>): boolean {
  const path = refusalBucketPathFor(historyPath);
  let fd: number, open = true;
  try { fd = openSync(path, constants.O_RDWR | constants.O_CREAT | noFollow | nonBlocking, 0o600); } catch { return false; }
  try {
    const file = bucketFileOf(path, fd);
    if (file.kind === "REFUSED") return false;
    const tokens = bucketAt(file, actorId, at, perMinute, latest);
    if (tokens < 1) return false;
    const kept = new Map<string, BucketEntry>();
    if (file.kind === "READ") for (const [id, e] of file.actors) if (id !== actorId && at - e.at < BUCKET_FULL_AFTER_MS) kept.set(id, e);
    kept.set(actorId, { tokens: tokens - 1, at, refusalEventId: appending.eventId, refusalPosition: appending.position });
    // Replaced by rename, so a reader without the lock sees the old file or the new one, never a torn one. No fsync: a
    // crash that loses the rename leaves an entry naming an earlier refusal, which is rebuilt (above).
    const temporary = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    const out = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name
    // Every failure after the exclusive create (the write, the close, the rename) removes the temporary file: a failed
    // take leaves nothing beside the bucket (Astra-Sec 20261122T212820Z, G2).
    try {
      try { writeAllSync(out, `${JSON.stringify({ version: REFUSAL_BUCKET_VERSION, actors: Object.fromEntries(kept) })}\n`); } finally { closeSync(out); }
      // f21 round 4 (U4): Windows refuses to replace a file that is open (EPERM), and this descriptor is open on the bucket;
      // its content is read and checked, and the store's writer lock is held, so it is closed before the replace there.
      if (process.platform === "win32") { open = false; closeSync(fd); }
      renameSync(temporary, path);
    } catch (error) { try { unlinkSync(temporary); } catch { /* gone */ } throw error; }
    return true;
  } catch { return false; } finally { if (open) closeSync(fd); }
}
/** What the history's refusal bucket is, for status and doctor: absent, usable, rebuilt from the history (damaged), or refused (custody). */
export type RefusalBucketStatus = Readonly<{ path: string; state: "ABSENT" | "PRESENT" | "DAMAGED" | "CUSTODY_REFUSED"; why?: string }>;
/**
 * The bucket file's state, read as the limiter reads it. CUSTODY_REFUSED is the fail-closed state: every refusal of a
 * process that uses the history's bucket is RATE_LIMITED (counted, not recorded) until the operator removes the file.
 */
export function refusalBucketStatus(historyPath: string): RefusalBucketStatus {
  const path = refusalBucketPathFor(historyPath), file = readBucketFile(path);
  if (file.kind === "REFUSED") return Object.freeze({ path, state: "CUSTODY_REFUSED", why: file.why });
  if (file.kind === "REBUILD") return Object.freeze({ path, state: file.absent ? "ABSENT" : "DAMAGED" });
  return Object.freeze({ path, state: "PRESENT" });
}

// TEST-SEAMS-01 commit 2: test-only setters are module-private; they are handed to the live `#test-seams` (tests run with
// --conditions=irontrellis-test). Published, the seams are inert: nothing is registered and nothing outside can call them.
ownSeam(TEST_HOOKS, "register")?.("resetRateCountsForTests", resetRateCountsForTests);
ownSeam(TEST_HOOKS, "register")?.("setPendingByteBoundForTests", setPendingByteBoundForTests);
