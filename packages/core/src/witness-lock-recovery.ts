/**
 * `irontrellis witness recover-lock`: the checked recovery of the witness side file's lock and its leftovers
 * (WITNESS-STATE-FIX-DESIGN-02 section 4.3; Astra 20261213T001608Z, 20261213T013806Z section 1): report-only by default, acting
 * only with the operator's explicit statement that every writer has stopped. It never removes a lock for its age, never infers
 * ownership from a name, and never removes a live, unproven, ambiguous or foreign holder's file, a link or a non-regular file.
 *
 * It first looks at the whole related set (the preflight), then decides:
 *  - The set must be complete (at most 1000 names) and quiescent: another recovery's claim that is not proven ended keeps
 *    everything (two recoveries never act on one set).
 *  - The lock: only ENDED (its holder is proven to have stopped) is removable. LIVE, UNPROVEN, RETIRING, OTHER_PLACE,
 *    NOT_REGULAR, LEGACY (empty), MALFORMED, NO_PROOF, a record longer than a lock record, and a lock that changed while it was
 *    looked at are kept: nothing establishes who owns them.
 *  - A dependent file (the side file's temporary, a lock temporary, a retirement claim) is removable only with a positive
 *    association: its generation is one whose own lock record in this same set is judged ENDED (the lock, or a lock temporary or
 *    claim carrying that generation's record). A kept lock protects its own generation, and a kept lock without a record (empty,
 *    malformed) protects everything; a name of an older release's pattern has no generation and is kept.
 *  - Windows, every class: kept in this release (no checked removal demonstrated natively yet).
 * The checked method (POSIX): an exclusive claim on the inspected inode (`<lock>.recover-<dev>-<ino>`), complete before its name
 * appears (every byte written to a `.part-` file, then linked), checked after the link (the name holds this claim, byte for
 * byte); on macOS, for a record that names flock, the flock on that inode is held too (EAGAIN: live, kept); then a fresh look
 * must find the very file inspected (no link, regular, same dev and ino, the same bytes, all of them), the claim must still be
 * this recovery's, and only then is the file unlinked and the folder synced. A failed folder sync and a claim that cannot be
 * cleaned up are reported on their own. The report-only inspection opens nothing with delete on close and changes nothing.
 */
import { closeSync, constants, fstatSync, linkSync, lstatSync, openSync, opendirSync, readSync, unlinkSync, writeSync, type BigIntStats } from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { basename, dirname, join } from "node:path";
import { DARWIN_O_EXLOCK, syncDirectorySync } from "./platform.ts";
import { hostPlace, IDENTITY_SHAPE, PLACE_KEYS, placeMatches, processIdentity } from "./process-place.ts";
import { inspectWitnessLock, sameFile, WITNESS_LOCK_RECORD_LIMIT, type FileIdentity, type WitnessLockRecord } from "./witness-state-lock.ts";

export type WitnessRecoveryRole = "lock" | "lock-temporary" | "claim" | "state-temporary" | "recovery-claim" | "unknown";
export type WitnessRecoveryItem = Readonly<{
  name: string; role: WitnessRecoveryRole; kind: string;
  holder?: Readonly<{ pid: number; host: string; since: number }>;
  decision: "REMOVED" | "WOULD_REMOVE" | "KEPT"; reason: string;
  /** REMOVED, but the folder could not be synced: the removal may not survive a crash. */
  syncFailed?: true;
  /** This recovery's own claim could not be removed afterwards (its name). */
  cleanupFailed?: string;
}>;
export type WitnessRecoveryReport = Readonly<{
  statePath: string; lockPath: string; confirmed: boolean; removalSupported: boolean; items: readonly WitnessRecoveryItem[];
  /** More names than one run looks at: nothing was removed (the set is incomplete). */
  truncated: boolean;
  /** Every related name was looked at and judged together. */
  complete: boolean;
}>;

const RECOVERY_CLAIM_VERSION = "irontrellis-witness-recovery-claim/1";
/** A side-file temporary larger than this is kept: it is not verified as a whole. */
const STATE_TEMPORARY_LIMIT = 64 * 1024 * 1024;
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const nonBlocking = constants.O_NONBLOCK ?? 0; // every open by path here is non-blocking (side-files-non-regular.test.mjs)
const MAX_NAMES = 1000;
const errnoOf = (error: unknown): string | undefined => { const code = (error as { code?: unknown } | null)?.code; return typeof code === "string" ? code : undefined; };
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const KEPT_WHY: Readonly<Record<string, string>> = Object.freeze({
  LIVE: "a holder runs: never removed",
  UNPROVEN: "a process with the recorded pid exists here and nothing proves it is another one: never removed",
  RETIRING: "another process is retiring it: never removed",
  OTHER_PLACE: "it was written on another host, boot, container or namespace: run the recovery there",
  NOT_REGULAR: "it is not a regular file (a link, a FIFO, a device or a folder): never removed",
  LEFT_WITHOUT_HANDLE: "no process holds it open (a machine stop)",
  LEGACY: "an empty lock (a release up to 1.0.0-rc.3.1 writes one): nothing says who holds it, so it is not removed here; once every writer of this history on every host has stopped, remove it by hand",
  MALFORMED: "not a lock record: nothing says who holds it, so it is not removed here; once every writer of this history on every host has stopped, remove it by hand",
  NO_PROOF: "its holder recorded no proof this host can check (and its place may never have been established): not removed here; once every writer has stopped, remove it by hand",
  OVERSIZED: "longer than any lock record: not removed",
  CHANGED: "it changed while it was being looked at: run the recovery again",
});

function roleOf(base: string, name: string): WitnessRecoveryRole | undefined {
  const lock = `${base}.lock`;
  if (name === lock) return "lock";
  // A side-file temporary of this release (`.tmp-<generation>`) or of an older one (`.tmp-<pid>-<counter>`).
  if (name.startsWith(`${base}.tmp-`)) return /^\.tmp-(?:[0-9a-f]{32}|\d+-\d+)$/.test(name.slice(base.length)) ? "state-temporary" : "unknown";
  if (!name.startsWith(`${lock}.`)) return undefined;
  const rest = name.slice(lock.length);
  if (/^\.recover-\d+-\d+(?:\.part-\d+-[0-9a-f]{16})?$/.test(rest)) return "recovery-claim"; // its exact form is judged by recoveryClaimKind
  if (/^(?:\.retire-[0-9a-f]{32})+(?:\.new-[0-9a-f]{32})?$/.test(rest)) return /\.new-[0-9a-f]{32}$/.test(rest) ? "lock-temporary" : "claim";
  if (/^\.new-[0-9a-f]{32}$/.test(rest)) return "lock-temporary";
  return "unknown"; // not a name this release writes: reported, never removed (no ownership is inferred from a name)
}

/**
 * The generation a dependent name positively belongs to: `<state>.tmp-<g>`, `<lock>.new-<g>`, `<lock>.retire-<g>` (one level).
 * Nested names and an older release's `.tmp-<pid>-<counter>` have none.
 */
function generationOf(base: string, name: string): string | undefined {
  const lock = `${base}.lock`;
  const m = new RegExp("^(?:" + [base + ".tmp-", lock + ".new-", lock + ".retire-"].map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")([0-9a-f]{32})$").exec(name);
  return m?.[1];
}

type Seen = Readonly<{ identity: FileIdentity; bytes: Buffer; oversized: boolean }>;
/**
 * One look (no follow, regular files only) at what is at `path`: its identity and its bytes, all of them up to `limit` (one byte
 * more marks it oversized). "CHANGED" when the name and the opened file differ; "GONE" when nothing is there.
 */
function look(path: string, limit: number): Seen | "NOT_REGULAR" | "GONE" | "CHANGED" {
  let named: BigIntStats;
  try { named = lstatSync(path, { bigint: true }); } catch (error) { if (errnoOf(error) === "ENOENT") return "GONE"; throw error; }
  if (named.isSymbolicLink() || !named.isFile()) return "NOT_REGULAR";
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | nonBlocking | (process.platform === "win32" ? 0 : NOFOLLOW)); } catch (error) { if (errnoOf(error) === "ENOENT") return "GONE"; if (errnoOf(error) === "ELOOP") return "NOT_REGULAR"; throw error; }
  try {
    const held = fstatSync(fd, { bigint: true });
    if (!held.isFile() || !sameFile(held, named)) return "CHANGED";
    const size = Number(held.size);
    if (size > limit) return { identity: Object.freeze({ dev: held.dev, ino: held.ino }), bytes: Buffer.alloc(0), oversized: true };
    const buffer = Buffer.alloc(Math.min(limit, size) + 1);
    let got = 0;
    for (;;) { const n = readSync(fd, buffer, got, buffer.length - got, got); if (n <= 0 || (got += n) >= buffer.length) break; }
    return { identity: Object.freeze({ dev: held.dev, ino: held.ino }), bytes: Buffer.from(buffer.subarray(0, Math.min(got, limit))), oversized: got > limit || got > size };
  } finally { closeSync(fd); }
}

/** Writes every byte of `data` (a short write continues; a write that makes no progress fails). */
function writeAll(fd: number, data: Buffer): void {
  let done = 0;
  while (done < data.length) {
    const n = writeSync(fd, data, done, data.length - done, done);
    if (!(n > 0)) throw Object.assign(new Error("a write made no progress"), { code: "EIO" });
    done += n;
  }
}

/** This process's recovery claim record. */
function claimRecord(target: FileIdentity): Buffer {
  const identity = processIdentity(process.pid);
  return Buffer.from(JSON.stringify({ version: RECOVERY_CLAIM_VERSION, pid: process.pid, host: hostname(), place: hostPlace(), ...(identity === undefined ? {} : { identity }),
    target: { dev: String(target.dev), ino: String(target.ino) }, createdAt: Date.now() }));
}

type Removal = Readonly<{ failed?: string; syncFailed?: true; cleanupFailed?: string }>;
/** The checked removal (POSIX): claim the inode, hold the flock where the record names one, compare afresh, unlink. */
function removeChecked(lockPath: string, path: string, seen: Seen, flock: boolean, limit: number): Removal {
  const claim = `${lockPath}.recover-${seen.identity.dev}-${seen.identity.ino}`;
  const part = `${claim}.part-${process.pid}-${randomBytes(8).toString("hex")}`;
  const record = claimRecord(seen.identity);
  let claimFd: number;
  try { claimFd = openSync(part, "wx", 0o600); } catch (error) { return { failed: `the recovery claim cannot be made (${errnoOf(error) ?? "error"})` }; }
  let claimId: FileIdentity | undefined, linked = false, flockFd: number | undefined;
  const result: { failed?: string; syncFailed?: true; cleanupFailed?: string } = {};
  try {
    const c = fstatSync(claimFd, { bigint: true });
    claimId = { dev: c.dev, ino: c.ino };
    // Complete before its name appears: every byte, then the link (a partial claim never becomes visible as a claim).
    try { writeAll(claimFd, record); } catch (error) { result.failed = `the recovery claim cannot be written (${errnoOf(error) ?? "error"})`; return result; }
    try { linkSync(part, claim); linked = true; } catch (error) { result.failed = errnoOf(error) === "EEXIST" ? "another recovery is acting on this file" : `the recovery claim cannot be made (${errnoOf(error) ?? "error"})`; return result; }
    const ours = (): boolean => { const now = look(claim, WITNESS_LOCK_RECORD_LIMIT); return typeof now === "object" && !now.oversized && sameFile(claimId!, now.identity) && now.bytes.equals(record); };
    if (!ours()) { linked = false; result.failed = "the recovery claim is not this recovery's after it was made"; return result; }
    if (process.platform === "darwin" && flock) {
      try { flockFd = openSync(path, constants.O_RDONLY | nonBlocking | NOFOLLOW | DARWIN_O_EXLOCK); }
      catch (error) { const code = errnoOf(error); result.failed = code === "EAGAIN" || code === "EWOULDBLOCK" ? "a holder runs (its flock is held): never removed" : `it cannot be claimed (${code ?? "error"})`; return result; }
      if (!sameFile(seen.identity, fstatSync(flockFd, { bigint: true }))) { result.failed = "it changed while it was being checked"; return result; }
    }
    const now = look(path, limit);
    if (now === "GONE") { result.failed = "it is gone (another process removed it): nothing to do"; return result; }
    if (now === "NOT_REGULAR" || now === "CHANGED" || now.oversized || !sameFile(seen.identity, now.identity) || !now.bytes.equals(seen.bytes)) { result.failed = "it changed while it was being checked"; return result; }
    if (!ours()) { linked = false; result.failed = "the recovery claim changed while this recovery acted: never removed"; return result; }
    try { unlinkSync(path); } catch (error) { result.failed = `it could not be removed (${errnoOf(error) ?? "error"})`; return result; }
    if (!syncDirectorySync(dirname(path), { bestEffort: true })) result.syncFailed = true;
    return result;
  } finally {
    if (flockFd !== undefined) { try { closeSync(flockFd); } catch { /* closed */ } }
    // Only this recovery's own names are removed: the part always, the claim while it still holds this claim.
    try { const p = lstatSync(part, { bigint: true }); if (claimId !== undefined && p.isFile() && sameFile(claimId, p)) unlinkSync(part); } catch (error) { if (errnoOf(error) !== "ENOENT") result.cleanupFailed = part; }
    if (linked) {
      try { const c = lstatSync(claim, { bigint: true }); if (claimId !== undefined && c.isFile() && sameFile(claimId, c)) unlinkSync(claim); }
      catch (error) { if (errnoOf(error) !== "ENOENT") result.cleanupFailed = claim; }
    }
    try { closeSync(claimFd); } catch { /* closed */ }
  }
}

/**
 * Another recovery's claim: ENDED only on positive same-place evidence (its pid is gone, ESRCH; or on Linux the pid now names
 * another process); OTHER_PLACE when written elsewhere; LIVE / UNPROVEN while that recovery may still run; MALFORMED when it is
 * not a complete claim (an interrupted one: nothing says whose it is).
 */
function recoveryClaimKind(seen: Seen, name: string): string {
  if (seen.oversized) return "MALFORMED";
  // A complete claim names exactly the inode its file name gives (`.recover-<dev>-<ino>`, or its `.part-` before the link).
  // The exact form the writer emits (Astra 20261213T041451Z item 2): decimal numbers without leading zeros, and a part file's pid
  // is the record's pid. Anything else is not a claim this release wrote (MALFORMED: kept, and it keeps the set).
  const named = /\.recover-(0|[1-9]\d*)-(0|[1-9]\d*)(?:\.part-(0|[1-9]\d*)-[0-9a-f]{16})?$/.exec(name);
  let raw: unknown;
  try { raw = JSON.parse(seen.bytes.toString("utf8")); } catch { return "MALFORMED"; }
  if (!isRecord(raw) || raw.version !== RECOVERY_CLAIM_VERSION) return "MALFORMED";
  const { pid, host, place, identity } = raw;
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0 || typeof host !== "string" || !isRecord(place) || !PLACE_KEYS.every((k) => typeof place[k] === "string")) return "MALFORMED";
  if (identity !== undefined && (typeof identity !== "string" || !IDENTITY_SHAPE.test(identity))) return "MALFORMED";
  const target = (raw as { target?: unknown }).target;
  if (named === null || !isRecord(target) || Object.keys(target).length !== 2 || target.dev !== named[1] || target.ino !== named[2]) return "MALFORMED";
  if (named[3] !== undefined && named[3] !== String(pid)) return "MALFORMED";
  if (host !== hostname() || !placeMatches(place, hostPlace())) return "OTHER_PLACE";
  try { process.kill(pid, 0); } catch (error) { return errnoOf(error) === "ESRCH" ? "ENDED" : "UNPROVEN"; }
  if (typeof identity === "string") { const now = processIdentity(pid); if (now !== undefined && now !== identity) return "ENDED"; }
  return "LIVE";
}

type Entry = { name: string; role: WitnessRecoveryRole; path: string; seen?: Seen; kind: string; why?: string; record?: WitnessLockRecord; flock: boolean; limit: number; generation?: string };

/** Inspects (and, with `confirmAllStopped` on POSIX, removes by the checked method) the lock and its leftovers. */
export function recoverWitnessLock(statePath: string, options: Readonly<{ confirmAllStopped?: boolean }> = {}): WitnessRecoveryReport {
  const lockPath = `${statePath}.lock`, directory = dirname(statePath), base = basename(statePath);
  const confirmed = options.confirmAllStopped === true;
  const removalSupported = process.platform !== "win32";
  const names: string[] = [];
  let truncated = false;
  const dir = opendirSync(directory);
  try {
    for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) {
      if (roleOf(base, entry.name) === undefined) continue;
      if (names.length >= MAX_NAMES) { truncated = true; break; }
      names.push(entry.name);
    }
  } finally { dir.closeSync(); }
  names.sort();
  // The preflight: every name is looked at and classified before anything is decided.
  const entries: Entry[] = [];
  for (const name of names) {
    const role = roleOf(base, name)!, path = join(directory, name);
    const limit = role === "state-temporary" ? STATE_TEMPORARY_LIMIT : WITNESS_LOCK_RECORD_LIMIT;
    const e: Entry = { name, role, path, kind: "", flock: false, limit, ...(generationOf(base, name) === undefined ? {} : { generation: generationOf(base, name)! }) };
    let seen: ReturnType<typeof look>;
    try { seen = look(path, limit); } catch (error) { entries.push({ ...e, kind: "NOT_EXAMINED", why: `it cannot be examined (${errnoOf(error) ?? "error"}): never removed` }); continue; }
    if (seen === "GONE") continue;
    if (seen === "NOT_REGULAR" || seen === "CHANGED") { entries.push({ ...e, kind: seen }); continue; }
    e.seen = seen;
    if (role === "unknown") { entries.push({ ...e, kind: "UNKNOWN_NAME", why: "not a name this release writes: never removed" }); continue; }
    if (seen.oversized) { entries.push({ ...e, kind: role === "state-temporary" ? "TOO_LARGE" : "OVERSIZED", why: role === "state-temporary" ? "too large to verify as a whole: kept" : undefined } as Entry); continue; }
    if (role === "state-temporary") { entries.push({ ...e, kind: "STATE_TEMPORARY" }); continue; }
    if (role === "recovery-claim") { entries.push({ ...e, kind: recoveryClaimKind(seen, name) }); continue; }
    let view: ReturnType<typeof inspectWitnessLock>;
    try { view = inspectWitnessLock(path); } catch (error) { entries.push({ ...e, kind: "NOT_EXAMINED", why: `it cannot be examined (${errnoOf(error) ?? "error"}): never removed` }); continue; }
    if (view === undefined) continue;
    if (view.fd !== undefined) { try { closeSync(view.fd); } catch { /* closed */ } } // the report holds nothing
    if (view.identity !== undefined && !sameFile(seen.identity, view.identity)) { entries.push({ ...e, kind: "CHANGED" }); continue; }
    entries.push({ ...e, kind: view.cause === "RECORD_TOO_LONG" ? "OVERSIZED" : view.kind, ...(view.record === undefined ? {} : { record: view.record }), flock: view.record?.proof === "flock" });
  }
  const lock = entries.find((e) => e.role === "lock");
  // Positive association: generations whose own record is judged ENDED (the lock, a lock temporary or a retirement claim that
  // carries a full lock record of the generation in its name). A kept lock with a record protects its own generation; a kept lock
  // without one (empty, malformed, not regular, changed) protects everything.
  // A retirement claim (Linux) left by a retirer that ended after removing the dead lock names, by its target, the generation it
  // retired: that generation is associated through it (C5), never through its writer's own generation.
  // A retirement claim is validated once, before it associates anything (Astra 20261213T041451Z item 1): its name, its recorded
  // target generation and target identity must agree with the actual parent (the lock that is there: its inode and its
  // generation). A contradictory claim supplies no proof and is kept. With no lock there (C5) only name and target are compared.
  const lockRecordGeneration = lock?.record?.generation, lockIdentity = lock?.seen?.identity;
  const claimProblem = (e: Entry): string | undefined => {
    const target = e.record?.target;
    if (target === undefined || target.generation !== e.generation) return "its recorded target is not the generation its name gives: kept";
    if (lock !== undefined) {
      if (lockIdentity === undefined || target.dev !== String(lockIdentity.dev) || target.ino !== String(lockIdentity.ino)) return "its recorded target is not the lock that is there: kept";
      if (lockRecordGeneration !== target.generation) return "its recorded target generation is not the generation of the lock that is there: kept";
    }
    return undefined;
  };
  const endedGenerations = new Set(entries.filter((e) => e.kind === "ENDED" && e.record !== undefined &&
    (e.role === "claim" ? claimProblem(e) === undefined : e.role === "lock" || e.generation === e.record.generation))
    .map((e) => e.role === "claim" ? e.generation! : e.record!.generation));
  const keptLock = lock !== undefined && lock.kind !== "ENDED" ? lock : undefined;
  const keptGeneration = keptLock?.record?.generation;
  const busyClaim = entries.find((e) => e.role === "recovery-claim" && e.kind !== "ENDED");
  const items: WitnessRecoveryItem[] = [];
  const push = (e: Entry, decision: WitnessRecoveryItem["decision"], reason: string, extra: Removal = {}) => items.push(Object.freeze({
    name: e.name, role: e.role, kind: e.kind, ...(e.record === undefined ? {} : { holder: Object.freeze({ pid: e.record.pid, host: e.record.host, since: e.record.createdAt }) }), decision, reason,
    ...(extra.syncFailed ? { syncFailed: true as const } : {}), ...(extra.cleanupFailed === undefined ? {} : { cleanupFailed: extra.cleanupFailed }),
  }));
  /** Why this entry is kept, or undefined when it is removable. */
  const keptWhy = (e: Entry): string | undefined => {
    if (e.why !== undefined) return e.why;
    if (e.role === "recovery-claim") return e.kind === "ENDED" ? undefined : e.kind === "MALFORMED" ? "an incomplete or unknown recovery claim: nothing says whose it is; once no recovery runs, remove it by hand" : `another recovery may be acting (${e.kind}): never removed`;
    if (e.role === "lock") return e.kind === "ENDED" ? undefined : KEPT_WHY[e.kind] ?? "never removed";
    // A dependent file: removable only when it positively belongs to the ENDED lock's generation.
    if (keptLock !== undefined && (keptGeneration === undefined || keptGeneration === e.generation)) return `its lock is kept (${keptLock.kind}): what depends on it is kept too`;
    if (e.kind !== "STATE_TEMPORARY" && e.kind !== "ENDED") return KEPT_WHY[e.kind] ?? `${e.kind}: never removed`;
    // A retirement claim is associated with the generation its name gives only when its own record says so: its target is that
    // generation, and (while the lock is there) that lock's very inode. Its writer's own generation is another matter.
    if (e.role === "claim") { const problem = claimProblem(e); if (problem !== undefined) return problem; }
    if (e.generation === undefined) return "nothing associates it with a writer proven to have stopped (no generation in its name): kept; once every writer has stopped, remove it by hand";
    if (!endedGenerations.has(e.generation)) return "nothing proves the writer of its generation stopped (no ended lock record of that generation here): kept; once every writer has stopped, remove it by hand";
    return undefined;
  };
  // Dependents first, the lock last: a dependent's removal never leaves the lock's ended generation unexplained.
  const order = [...entries.filter((e) => e.role !== "lock"), ...entries.filter((e) => e.role === "lock")];
  for (const e of order) {
    const kept = keptWhy(e);
    if (kept !== undefined) { push(e, "KEPT", kept); continue; }
    if (!removalSupported) { push(e, "KEPT", "this release has no checked removal on Windows yet: it is kept; stop every writer of this history and keep it until a release that removes it by a checked method"); continue; }
    if (truncated) { push(e, "KEPT", "the set is incomplete (more than 1000 names): nothing is removed; remove unrelated names from this folder, then run it again"); continue; }
    if (busyClaim !== undefined) { push(e, "KEPT", `another recovery's claim is present (${busyClaim.name}, ${busyClaim.kind}): nothing is removed while it may run`); continue; }
    if (!confirmed) { push(e, "WOULD_REMOVE", "removable by the checked method once you confirm that every IronTrellis process and background worker for this history, on every host, has stopped (--confirm-all-stopped)"); continue; }
    const done = removeChecked(lockPath, e.path, e.seen!, e.flock, e.limit);
    if (done.failed === undefined) push(e, "REMOVED", done.syncFailed ? "removed by the checked method; the folder could not be synced, so the removal may not survive a crash" : "removed by the checked method", done);
    else push(e, "KEPT", done.failed, done);
  }
  return Object.freeze({ statePath, lockPath, confirmed, removalSupported, items: Object.freeze(items), truncated, complete: !truncated });
}
