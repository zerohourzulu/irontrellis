/**
 * The witness side file's lock, `<history>.witness.json.lock` (WITNESS-STATE-FIX-DESIGN-02; Astra 20261212T230525Z,
 * 20261213T000307Z, 20261213T001608Z). One writer at a time, for the whole read, change and replace of the side file.
 *
 * The lock is a file at that fixed name that holds a complete version-2 record (generation, host, place, pid, and on Linux the
 * process's exact identity) before any other process can read it:
 *  - Linux and macOS: the record is written to `<lock>.new-<generation>` and linked into place (EEXIST when the name is taken).
 *    On macOS that temporary file is opened write-only with O_EXLOCK, so the inode is flock-held from its creation to the end of
 *    the tenure (the kernel releases it with the descriptor).
 *  - Windows: CREATE_NEW with no sharing and delete on close; the name, regular file and exact identity are checked under that
 *    handle before the first byte of the record is written.
 * A lock found at the name is classified (`inspect`). Nothing ever reads a file time. Only a lock whose holder has provably
 * ENDED is ever removed automatically, and only by a sole retirer: on macOS while holding the flock on that very inode, on
 * Linux while holding a claim for that very generation and inode. Live, unproven, foreign, legacy (empty), malformed and
 * unprovable locks stay held. Windows never retires: delete on close removes a lock when its holder's handle closes.
 * Mixed writers of releases up to 1.0.0-rc.3.1 are unsupported (their 10 s rule); the switch must be quiescent.
 */
import { closeSync, constants, fstatSync, fsync, fsyncSync, linkSync, lstatSync, openSync, readSync, unlinkSync, write, type BigIntStats } from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { EngineError } from "./errors.ts";
import { DARWIN_O_EXLOCK, isWindowsTransientError, openNewFileAtName, syncDirectorySync, windowsInoExact, writeAllSync, WINDOWS_O_EXLOCK, WINDOWS_O_TEMPORARY } from "./platform.ts";
import { hostPlace, IDENTITY_SHAPE, PLACE_KEYS, placeMatches, processIdentity, type Place } from "./process-place.ts";

export const WITNESS_LOCK_VERSION = "irontrellis-witness-lock/2";
/** The acquisition budget (Q7): two seconds, or less when the caller has less. */
export const WITNESS_LOCK_WAIT_MS = 2000;
/** A record is small; anything longer is not one this release wrote. */
export const WITNESS_LOCK_RECORD_LIMIT = 4096;
const MAX_RETIREMENTS = 3;
/** How long a creator looks again at a name that briefly shows nothing right after its link (the pre106 lock race). */
const SETTLE_MS = 250;

export type WitnessLockProof = "procfs" | "flock" | "handle" | "none";
export type WitnessLockRecord = Readonly<{
  version: string; generation: string; proof: WitnessLockProof; host: string; place: Place; pid: number; identity?: string; createdAt: number;
  /** A Linux retirement claim only: the generation and inode it may retire. */
  target?: Readonly<{ generation: string; dev: string; ino: string }>;
}>;
export type FileIdentity = Readonly<{ dev: bigint; ino: bigint }>;
export type WitnessLockClass = "LIVE" | "ENDED" | "UNPROVEN" | "OTHER_PLACE" | "LEGACY" | "MALFORMED" | "NOT_REGULAR" | "LEFT_WITHOUT_HANDLE" | "NO_PROOF" | "RETIRING";
export type WitnessLockView = Readonly<{ kind: WitnessLockClass; record?: WitnessLockRecord; identity?: FileIdentity; text?: string; cause?: string; unexamined?: string }>;
/** A tenure: the descriptor this process holds on its own lock, from admission to release. */
export type WitnessLockTenure = { readonly lockPath: string; readonly generation: string; readonly fd: number; readonly identity: FileIdentity; readonly proof: WitnessLockProof; closed: boolean };

const BIG = { bigint: true } as const;
const errnoOf = (error: unknown): string | undefined => { const code = (error as { code?: unknown } | null)?.code; return typeof code === "string" ? code : undefined; };
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const pause = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const nonBlocking = constants.O_NONBLOCK ?? 0; // every open by path here is non-blocking (side-files-non-regular.test.mjs)
const SHARING = new Set(["EBUSY", "EPERM", "EACCES"]);

/** Same file: dev and ino equal, and (Windows) an exact file id. */
export function sameFile(a: FileIdentity, b: Readonly<{ dev: bigint; ino: bigint }>): boolean {
  return a.dev === b.dev && a.ino === b.ino && windowsInoExact(b.dev, b.ino);
}
/** The name holds exactly this regular file (looked at without following a link). */
export function nameHolds(path: string, identity: FileIdentity): boolean {
  let named: BigIntStats;
  try { named = lstatSync(path, BIG); } catch { return false; }
  return named.isFile() && !named.isSymbolicLink() && sameFile(identity, named);
}

function unreadable(statePath: string, lockPath: string, why: string, cause?: unknown): EngineError {
  return new EngineError("WITNESS_UNREADABLE", `cannot lock witness state ${statePath}: ${why}`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: statePath, lockPath, ...(cause === undefined ? {} : { cause: errnoOf(cause) ?? messageOf(cause) }) });
}

/** What this process can offer as proof of its own tenure's end. */
function ownProof(): WitnessLockProof {
  if (process.platform === "win32") return "handle";
  if (process.platform === "darwin") return "flock";
  if (process.platform === "linux") { const place = hostPlace(); return processIdentity(process.pid) !== undefined && placeMatches(place, place) ? "procfs" : "none"; }
  return "none";
}
function ownRecord(proof: WitnessLockProof, target?: WitnessLockRecord["target"]): WitnessLockRecord {
  const identity = proof === "procfs" ? processIdentity(process.pid) : undefined;
  return Object.freeze({
    version: WITNESS_LOCK_VERSION, generation: randomBytes(16).toString("hex"), proof, host: hostname(), place: hostPlace(), pid: process.pid,
    ...(identity === undefined ? {} : { identity }), createdAt: Date.now(), ...(target === undefined ? {} : { target }),
  });
}

/** A version-2 record, strictly: exact keys, bounded strings, a valid generation, a positive pid, a well-formed identity. */
export function parseWitnessLockRecord(text: string): WitnessLockRecord | undefined {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return undefined; }
  if (!isRecord(raw) || raw.version !== WITNESS_LOCK_VERSION) return undefined;
  const allowed = new Set(["version", "generation", "proof", "host", "place", "pid", "identity", "createdAt", "target"]);
  if (Object.keys(raw).some((key) => !allowed.has(key))) return undefined;
  const { generation, proof, host, place, pid, identity, createdAt, target } = raw;
  if (typeof generation !== "string" || !/^[0-9a-f]{32}$/.test(generation)) return undefined;
  if (proof !== "procfs" && proof !== "flock" && proof !== "handle" && proof !== "none") return undefined;
  if (typeof host !== "string" || host.length === 0 || host.length > 255) return undefined;
  if (!isRecord(place) || Object.keys(place).length !== PLACE_KEYS.length || !PLACE_KEYS.every((k) => typeof place[k] === "string" && (place[k] as string).length <= 256)) return undefined;
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) return undefined;
  if (identity !== undefined && (typeof identity !== "string" || !IDENTITY_SHAPE.test(identity))) return undefined;
  if (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt) || createdAt < 0) return undefined;
  if (target !== undefined && !(isRecord(target) && Object.keys(target).length === 3 && typeof target.generation === "string" && /^[0-9a-f]{32}$/.test(target.generation) &&
    typeof target.dev === "string" && /^\d{1,40}$/.test(target.dev) && typeof target.ino === "string" && /^\d{1,40}$/.test(target.ino))) return undefined;
  return raw as unknown as WitnessLockRecord;
}

/** Reads at most limit + 1 bytes from a descriptor (a longer file is not a record). */
function readBounded(fd: number): Buffer {
  const buffer = Buffer.alloc(WITNESS_LOCK_RECORD_LIMIT + 1);
  let got = 0;
  for (;;) { const n = readSync(fd, buffer, got, buffer.length - got, got); if (n <= 0) break; got += n; if (got >= buffer.length) break; }
  return buffer.subarray(0, got);
}

/**
 * Classifies what is at `path` (a lock, or a Linux claim). On macOS an ENDED view comes with `fd`: the flock this process now
 * holds on that inode, which the caller must close (retireDarwin does). `undefined` means nothing is there (or it changed while
 * being looked at): try to create again.
 */
export function inspectWitnessLock(path: string): (WitnessLockView & { fd?: number }) | undefined {
  let named: BigIntStats;
  try { named = lstatSync(path, BIG); } catch (error) {
    if (errnoOf(error) === "ENOENT") return undefined;
    // Windows: a just-released lock can be delete-pending; looked at again until the deadline, then refused, named (MR-477).
    if (isWindowsTransientError(error)) return { kind: "LIVE", cause: errnoOf(error) ?? "UNKNOWN", unexamined: messageOf(error) };
    throw error;
  }
  if (named.isSymbolicLink() || !named.isFile()) return { kind: "NOT_REGULAR" };
  let fd: number;
  let flocked = false;
  try {
    if (process.platform === "darwin") {
      try { fd = openSync(path, constants.O_RDONLY | nonBlocking | NOFOLLOW | DARWIN_O_EXLOCK); flocked = true; }
      catch (error) {
        const code = errnoOf(error);
        if (code === "EAGAIN" || code === "EWOULDBLOCK") return { kind: "LIVE" };
        if (code !== "ENOTSUP" && code !== "EOPNOTSUPP") throw error;
        fd = openSync(path, constants.O_RDONLY | nonBlocking | NOFOLLOW);
      }
    } else if (process.platform === "win32") {
      try { fd = openSync(path, constants.O_RDONLY | nonBlocking); } catch (error) { if (SHARING.has(errnoOf(error) ?? "")) return { kind: "LIVE", cause: errnoOf(error) ?? "UNKNOWN" }; throw error; }
    } else fd = openSync(path, constants.O_RDONLY | nonBlocking | NOFOLLOW);
  } catch (error) {
    const code = errnoOf(error);
    if (code === "ENOENT") return undefined;
    if (code === "ELOOP") return { kind: "NOT_REGULAR" };
    throw error;
  }
  let keep = false;
  try {
    const held = fstatSync(fd, BIG);
    if (!held.isFile() || !sameFile(held, named)) return undefined;
    const identity: FileIdentity = Object.freeze({ dev: held.dev, ino: held.ino });
    const bytes = readBounded(fd);
    if (bytes.length > WITNESS_LOCK_RECORD_LIMIT) return { kind: "MALFORMED", identity, cause: "RECORD_TOO_LONG" };
    const text = bytes.toString("utf8");
    if (text.length === 0) return { kind: "LEGACY", identity, text };
    const record = parseWitnessLockRecord(text);
    if (record === undefined) return { kind: "MALFORMED", identity, text };
    const view = (kind: WitnessLockClass, cause?: string) => ({ kind, record, identity, text, ...(cause === undefined ? {} : { cause }) });
    if (process.platform === "win32") return view("LEFT_WITHOUT_HANDLE");
    if (process.platform === "darwin") {
      if (!flocked || record.proof !== "flock") return view("NO_PROOF");
      if (record.host !== hostname() || !placeMatches(record.place, hostPlace())) return view("OTHER_PLACE");
      keep = true;
      return { ...view("ENDED"), fd };
    }
    if (process.platform === "linux") return judgeLinux(record, view);
    return view("NO_PROOF");
  } finally {
    if (!keep) { try { closeSync(fd); } catch { /* already closed */ } }
  }
}

/** Linux: ENDED only on positive same-place evidence (ESRCH, or the same pid now names another process). EPERM stays unproven (Q9). */
function judgeLinux(record: WitnessLockRecord, view: (kind: WitnessLockClass, cause?: string) => WitnessLockView): WitnessLockView {
  if (record.proof !== "procfs" || record.identity === undefined) return view("NO_PROOF");
  if (record.host !== hostname() || !placeMatches(record.place, hostPlace())) return view("OTHER_PLACE");
  try { process.kill(record.pid, 0); } catch (error) {
    if (errnoOf(error) === "ESRCH") return view("ENDED", "ESRCH");
    return view("UNPROVEN", errnoOf(error));
  }
  const now = processIdentity(record.pid);
  if (now === undefined) return view("UNPROVEN", "IDENTITY_UNREADABLE");
  return now === record.identity ? view("LIVE") : view("ENDED", "PID_REUSED");
}

/** Removes `path` only while it is exactly this process's own file (the identity look, then the unlink). */
function removeOwn(path: string, identity: FileIdentity | undefined): boolean {
  if (identity === undefined || !nameHolds(path, identity)) return false;
  try { unlinkSync(path); return true; } catch { return false; }
}

type Made = Readonly<{ fd: number; identity: FileIdentity }>;
/**
 * The one step a publication hands to its driver: write `bytes` completely to the candidate's descriptor, then flush it durably.
 * The steps keep the descriptor (they opened it and they close it); the driver only writes and flushes through it, and resumes
 * the steps once both have completed, or throws their error (or a cancellation) into them, where the steps' own cleanup runs.
 */
type Flush = Readonly<{ fd: number; bytes: Buffer }>;
type Steps<T> = Generator<Flush, T, void>;

/** The synchronous driver (every synchronous caller, as before): writeAllSync then fsyncSync, on the calling thread. */
function flushSync<T>(steps: Steps<T>): T {
  let next = steps.next();
  while (next.done !== true) {
    const { fd, bytes } = next.value;
    let failed = false, failure: unknown;
    try { writeAllSync(fd, bytes); fsyncSync(fd); } catch (error) { failed = true; failure = error; }
    next = failed ? steps.throw(failure) : steps.next();
  }
  return next.value;
}

/** writeAllSync's loop, asynchronously, on the same descriptor (the same checks and the same error). */
async function writeAllAsync(fd: number, bytes: Buffer): Promise<void> {
  let offset = 0;
  while (offset < bytes.length) {
    const n = await new Promise<number>((resolve, reject) => { write(fd, bytes, offset, bytes.length - offset, null, (error, written) => { if (error) reject(error); else resolve(written); }); });
    if (!Number.isSafeInteger(n) || n <= 0 || n > bytes.length - offset) {
      throw Object.assign(new Error(`a write returned ${String(n)} with ${bytes.length - offset} of ${bytes.length} bytes still to write`), { code: "EIO" });
    }
    offset += n;
  }
}

/**
 * The asynchronous driver (acquireWitnessLockAsync on POSIX; Astra 20261214T012510Z): the same complete write, then a durable
 * flush (fsync, as fsyncSync), each awaited, so the event loop runs while they are in flight. Nothing is left in flight when the
 * steps resume: their error, a cancellation, the link and every cleanup come after both have completed. A cancellation
 * requested meanwhile is thrown into the steps before the link (before publication); a failure's own error comes first.
 */
async function flushAsync<T>(steps: Steps<T>, cancelled: () => Error | undefined): Promise<T> {
  let next = steps.next();
  while (next.done !== true) {
    const { fd, bytes } = next.value;
    let failed = false, failure: unknown;
    try {
      await writeAllAsync(fd, bytes);
      await new Promise<void>((resolve, reject) => { fsync(fd, (error) => { if (error) reject(error); else resolve(); }); });
    } catch (error) { failed = true; failure = error; }
    const cancel = failed ? undefined : cancelled();
    next = failed ? steps.throw(failure) : cancel !== undefined ? steps.throw(cancel) : steps.next();
  }
  return next.value;
}

/**
 * POSIX: write `text` to `<path>.new-<generation>` (write-only; on macOS with O_EXLOCK), fsync, link it to `path`, check that
 * the name holds it, and remove the temporary name. "EXISTS" when the name is taken; "UNSUPPORTED" when macOS refuses O_EXLOCK
 * as unsupported (the caller then makes a lock with proof none). After a failure only this process's own names are removed.
 * Synchronous (the Linux retirement claim, and every synchronous acquisition).
 */
function publishPosix(path: string, record: WitnessLockRecord, statePath: string, lockPath: string, deadline: number): Made | "EXISTS" | "UNSUPPORTED" | "UNCONFIRMED" {
  return flushSync(publishPosixSteps(path, record, statePath, lockPath, deadline));
}
/** publishPosix's steps: the write and flush of the record are handed to the driver (Flush); everything else runs here. */
function* publishPosixSteps(path: string, record: WitnessLockRecord, statePath: string, lockPath: string, deadline: number): Steps<Made | "EXISTS" | "UNSUPPORTED" | "UNCONFIRMED"> {
  const temp = `${path}.new-${record.generation}`;
  let fd: number;
  try { fd = openNewFileAtName(temp, 0o600, record.proof === "flock" ? DARWIN_O_EXLOCK | nonBlocking : "wx"); }
  catch (error) {
    const code = errnoOf(error);
    if (record.proof === "flock" && (code === "ENOTSUP" || code === "EOPNOTSUPP")) return "UNSUPPORTED";
    throw unreadable(statePath, lockPath, `the lock's temporary file ${temp} cannot be created (${messageOf(error)})`, error);
  }
  let identity: FileIdentity | undefined;
  let done = false;
  try {
    const held = fstatSync(fd, BIG);
    identity = Object.freeze({ dev: held.dev, ino: held.ino });
    yield { fd, bytes: Buffer.from(JSON.stringify(record)) }; // written and flushed by the driver; nothing is published before
    try { linkSync(temp, path); } catch (error) {
      if (errnoOf(error) === "EEXIST") return "EXISTS";
      throw unreadable(statePath, lockPath, `${path} cannot be linked into place (${messageOf(error)}); the side file needs a file system with hard links`, error);
    }
    // The name must hold this very file. A name that briefly shows nothing is looked at again (the pre106 race); another file
    // there is contention. Either way this process's temporary name goes.
    // The look is charged to the caller's monotonic deadline (Astra 20261213T013806Z section 2: a 15 ms budget took 103 ms here).
    const settle = Math.min(performance.now() + SETTLE_MS, deadline);
    let ours = false, seen = false;
    for (let look = 0; ; look += 1) {
      let named: BigIntStats | undefined;
      try { named = lstatSync(path, BIG); } catch (error) { if (errnoOf(error) !== "ENOENT") { seen = true; break; } }
      if (named !== undefined) { seen = true; ours = named.isFile() && !named.isSymbolicLink() && sameFile(identity, named); break; }
      const left = settle - performance.now();
      if (left <= 0) break;
      pause(Math.max(1, Math.min(1 + look, 10, left)));
    }
    if (!ours) {
      // Only this process's own published name, proven by identity. A name never seen in time may still be this process's own
      // link: it cannot be removed by identity now, so it is reported (a lock whose holder ends with this call), never guessed.
      if (removeOwn(path, identity) || seen) return "EXISTS";
      return "UNCONFIRMED";
    }
    done = true;
    return Object.freeze({ fd, identity });
  } finally {
    removeOwn(temp, identity);
    if (!done) { try { closeSync(fd); } catch { /* already closed */ } }
  }
}

/** Windows: CREATE_NEW, no sharing, delete on close; the identity checked before the first byte (Astra 000307Z, Windows). */
function createWindows(path: string, record: WitnessLockRecord, statePath: string, lockPath: string): Made | "EXISTS" {
  let fd: number;
  try { fd = openNewFileAtName(path, 0o600, WINDOWS_O_EXLOCK | WINDOWS_O_TEMPORARY); }
  catch (error) {
    const code = errnoOf(error);
    if (code === "EEXIST" || isWindowsTransientError(error)) return "EXISTS";
    if (code === "ELOOP" && (error as { nameState?: unknown }).nameState === "MISMATCH") return "EXISTS";
    throw unreadable(statePath, lockPath, `the lock ${path} cannot be created and checked (${messageOf(error)}); nothing was written`, error);
  }
  let done = false;
  try {
    const held = fstatSync(fd, BIG);
    if (!windowsInoExact(held.dev, held.ino)) throw unreadable(statePath, lockPath, `the new lock ${path} has no exact file id here; nothing was written`);
    writeAllSync(fd, Buffer.from(JSON.stringify(record)));
    fsyncSync(fd);
    done = true;
    return Object.freeze({ fd, identity: Object.freeze({ dev: held.dev, ino: held.ino }) });
  } finally {
    if (!done) { try { closeSync(fd); } catch { /* closing deletes the file this process created */ } }
  }
}

type Retired = "RETIRED" | "CHANGED" | "HELD" | "FAILED" | "DEPTH";

/** macOS: the caller's descriptor holds the flock on the judged inode; remove the name only while it still holds that inode. */
function retireDarwin(path: string, view: WitnessLockView & { fd?: number }): Retired {
  const fd = view.fd!;
  try {
    const generation = view.record!.generation;
    if (!sameFile(view.identity!, fstatSync(fd, BIG)) || !nameHolds(path, view.identity!)) return "CHANGED";
    try { unlinkSync(path); } catch { return "FAILED"; }
    // The dead holder's temporary name, only when it is the same inode (a crash between its link and the temporary's removal).
    removeOwn(`${path}.new-${generation}`, view.identity);
    syncDirectorySync(dirname(path), { bestEffort: true });
    return "RETIRED";
  } finally {
    try { closeSync(fd); } catch { /* already closed */ }
  }
}

/**
 * Linux: take the claim `<path>.retire-<generation>` (a complete record naming the target generation and inode), reconfirm the
 * whole judgment under it, remove the name, release the claim. A claim already there is judged like a lock: a live retirer
 * means wait; an ENDED one is recovered one level deep with the identical procedure.
 */
function retireLinux(path: string, view: WitnessLockView, statePath: string, lockPath: string, depth: number, deadline: number, settleMs?: number): Retired {
  if (performance.now() > deadline) return "CHANGED"; // the caller's loop then refuses on the same clock
  const judged = view.record!, identity = view.identity!;
  const claimPath = `${path}.retire-${judged.generation}`;
  // The claim's visibility look is bounded like the primary link's (Astra 20261213T043836Z: the full deadline was passed here).
  const settleAt = settleMs === undefined ? deadline : Math.min(deadline, performance.now() + settleMs);
  const made = publishPosix(claimPath, ownRecord("procfs", { generation: judged.generation, dev: String(identity.dev), ino: String(identity.ino) }), statePath, lockPath, settleAt);
  if (made === "UNSUPPORTED" || made === "UNCONFIRMED") return "HELD";
  if (made === "EXISTS") {
    if (depth >= 1) return "DEPTH";
    const claim = inspectWitnessLock(claimPath);
    if (claim === undefined) return "CHANGED";
    if (claim.kind !== "ENDED" || claim.record?.target === undefined) return "HELD";
    // An ended retirer's claim is retired in turn only when its recorded target is this very parent (its generation and inode);
    // a contradictory claim is kept, and so is the lock it names (Astra 20261213T041451Z item 1).
    const target = claim.record.target;
    if (target.generation !== judged.generation || target.dev !== String(identity.dev) || target.ino !== String(identity.ino)) return "HELD";
    const inner = retireLinux(claimPath, claim, statePath, lockPath, depth + 1, deadline, settleMs);
    return inner === "RETIRED" ? "CHANGED" : inner;
  }
  try {
    const now = inspectWitnessLock(path);
    if (now === undefined || now.kind !== "ENDED" || now.record?.generation !== judged.generation || now.record.pid !== judged.pid || now.record.identity !== judged.identity ||
      !sameFile(identity, now.identity!)) return "CHANGED";
    if (!nameHolds(claimPath, made.identity)) return "CHANGED";
    try { unlinkSync(path); } catch { return "FAILED"; }
    removeOwn(`${path}.new-${judged.generation}`, identity);
    syncDirectorySync(dirname(path), { bestEffort: true });
    return "RETIRED";
  } finally {
    removeOwn(claimPath, made.identity);
    try { closeSync(made.fd); } catch { /* already closed */ }
  }
}

const HOLDER = (record: WitnessLockRecord | undefined) => (record === undefined ? undefined : Object.freeze({ pid: record.pid, host: record.host, since: record.createdAt }));
const BUSY_WORDS: Readonly<Record<WitnessLockClass | "NONE", string>> = Object.freeze({
  LIVE: "another process holds it; nothing was written. Once that writer has finished, check the side file (witness status) before you act again",
  ENDED: "its holder has ended, but this process could not remove it in time; nothing was written",
  UNPROVEN: "a process with the recorded pid exists here and nothing proves it is another process; nothing was written",
  OTHER_PLACE: "it was written on another host, boot, container or namespace, or where this process cannot read its place; nothing was written and it is never removed automatically",
  LEGACY: "it is empty, as IronTrellis 1.0.0-rc.3.1 or earlier writes it: this release does not run beside older writers. Stop and drain every older IronTrellis process and background worker for this history, verify none runs, then check it with irontrellis witness recover-lock (it never removes a lock for its age)",
  MALFORMED: "it is not a lock record this release wrote; nothing was written and it is never removed automatically (check it with irontrellis witness recover-lock)",
  NOT_REGULAR: "it is not a regular file (a link, a FIFO, a device or a folder); nothing was written and it is never removed automatically",
  LEFT_WITHOUT_HANDLE: "no process holds it open, which happens when the machine stopped during an update; nothing was written. With every writer stopped, check it with irontrellis witness recover-lock",
  NO_PROOF: "its holder left no proof this process can check; nothing was written and it is never removed automatically (check it with irontrellis witness recover-lock once every writer has stopped)",
  RETIRING: "another process is removing an ended holder's lock; nothing was written",
  NONE: "nothing was written",
});
/** STORE_BUSY reasons, one literal per class (refusal-scan reads the closed set). */
const BUSY_REASON = Object.freeze({
  LIVE: "WITNESS_LOCK_LIVE", ENDED: "WITNESS_LOCK_ENDED", UNPROVEN: "WITNESS_LOCK_UNPROVEN", OTHER_PLACE: "WITNESS_LOCK_OTHER_PLACE", LEGACY: "WITNESS_LOCK_LEGACY",
  MALFORMED: "WITNESS_LOCK_MALFORMED", NOT_REGULAR: "WITNESS_LOCK_NOT_REGULAR", LEFT_WITHOUT_HANDLE: "WITNESS_LOCK_LEFT_WITHOUT_HANDLE", NO_PROOF: "WITNESS_LOCK_NO_PROOF",
  RETIRING: "WITNESS_LOCK_RETIRING", NONE: "WITNESS_LOCK_HELD",
} as const);
function busy(statePath: string, lockPath: string, view: WitnessLockView | undefined, note?: string, extra: Readonly<Record<string, unknown>> = {}): EngineError {
  const kind = view?.kind ?? "NONE";
  const holder = HOLDER(view?.record);
  // createdAt is a safe integer in the record, which can lie outside the dates Date represents: never formatted unchecked.
  const since = (ms: number): string => { const d = new Date(ms); return Number.isNaN(d.getTime()) ? `${ms} (not a valid time)` : d.toISOString(); };
  const who = holder === undefined ? "" : ` (pid ${holder.pid} on ${holder.host} since ${since(holder.since)})`;
  return new EngineError("STORE_BUSY", `witness state ${statePath} is locked by another process (${lockPath})${who}: ${BUSY_WORDS[kind]}${note === undefined ? "" : ` (${note})`}`, {
    lockPath, reason: BUSY_REASON[kind], ...(holder === undefined ? {} : { holder }), ...(view?.cause === undefined ? {} : { cause: view.cause }), ...extra,
  });
}

/**
 * Astra 20261214T064310Z: what an unconfirmed release of the witness lock tells the operator (the caller's generation when known).
 * The late admission and the conflict of a side-file update (witness-state.ts) both say it.
 */
export function releaseUnconfirmed(lockPath: string, generation: string | undefined): string {
  return `Release could not be confirmed.${generation === undefined ? "" : ` This update used generation ${generation}.`} If a file remains at ${lockPath}, its current ownership is unknown. Once all writers have stopped, inspect it with irontrellis witness recover-lock. Check the local state with irontrellis witness status --no-remote --json before acting again.`;
}
/**
 * This process won the lock after its budget had passed (a slow create): it is released at once, never attributed to another
 * process. When the release fails, the name may remain: its reason and cause, the generation and path, and (Astra
 * 20261214T064310Z) the unconfirmed release said as such (who owns a file later seen there is unknown).
 */
function lateAdmission(statePath: string, lockPath: string, generation: string, released: Readonly<{ released: boolean; reason?: string; cause?: string }>): EngineError {
  const tail = released.released ? "it was released at once; nothing was written"
    : `nothing was written; the release of the lock it took reported ${released.reason ?? "unknown"}${released.cause === undefined ? "" : ` (${released.cause})`}. ${releaseUnconfirmed(lockPath, generation)}`;
  return new EngineError("STORE_BUSY", `this process took the witness state lock ${lockPath} for ${statePath} only after its budget had passed (admitted after the budget): ${tail}`, {
    lockPath, reason: "WITNESS_LOCK_ADMITTED_LATE", generation, released: released.released,
    ...(released.released ? {} : { stranded: lockPath, ...(released.reason === undefined ? {} : { cleanupReason: released.reason }), ...(released.cause === undefined ? {} : { cleanupCause: released.cause }) }),
  });
}

/** One acquisition: its attempts share one monotonic deadline (min(WITNESS_LOCK_WAIT_MS, budgetMs)). */
/** The longest synchronous look after a link in one asynchronous attempt: it never yields while its publication is unresolved. */
const ASYNC_SETTLE_MS = 10;
function acquisition(statePath: string, options: Readonly<{ budgetMs?: number; tryOnce?: boolean; settleMs?: number }>) {
  const lockPath = `${statePath}.lock`;
  // A zero (or negative) budget is one attempt, admitted like a try-once (never zero attempts).
  const tryOnce = options.tryOnce === true || (options.budgetMs !== undefined && options.budgetMs <= 0);
  const deadline = performance.now() + Math.max(0, Math.min(WITNESS_LOCK_WAIT_MS, options.budgetMs ?? WITNESS_LOCK_WAIT_MS));
  let proof = ownProof(), retirements = 0, delay = 1, attempts = 0;
  let last: WitnessLockView | undefined, retiring: WitnessLockView | undefined;
  const fail = (): never => {
    if (last?.unexamined !== undefined) throw unreadable(statePath, lockPath, `the lock ${lockPath} cannot be examined (${last.unexamined})`);
    throw busy(statePath, lockPath, last, tryOnce ? "tried once, as a best-effort update does" : undefined);
  };
  /**
   * One attempt (a publication, and on an ended lock its retirement, which tryOnce never does): the tenure, or undefined when
   * the caller may wait and try again. The first attempt always runs, whatever the budget (a zero budget is one attempt).
   */
  const attemptSteps = function* (): Steps<WitnessLockTenure | undefined> {
    for (;;) {
      if (attempts > 0 && performance.now() > deadline) return fail();
      attempts += 1;
      const record = ownRecord(proof);
      // tryOnce: one look after the link, no visibility wait (its deadline is now).
      const made = process.platform === "win32" ? createWindows(lockPath, record, statePath, lockPath) : yield* publishPosixSteps(lockPath, record, statePath, lockPath, tryOnce ? performance.now() : options.settleMs === undefined ? deadline : Math.min(deadline, performance.now() + options.settleMs));
      if (made === "UNSUPPORTED") { proof = "none"; attempts -= 1; continue; }
      if (made === "UNCONFIRMED") {
        throw busy(statePath, lockPath, last, `this process linked its lock but could not see it within the budget; if ${lockPath} appears, it is this process's ended lock (generation ${record.generation}): check it with irontrellis witness recover-lock`,
          { stranded: lockPath, generation: record.generation });
      }
      if (made !== "EXISTS") {
        const tenure: WitnessLockTenure = { lockPath, generation: record.generation, fd: made.fd, identity: made.identity, proof: record.proof, closed: false };
        // Admission is checked on the same clock, even after an uncontested slow create (Astra 001608Z, 2); one try is admitted.
        // Astra 20261213T053524Z: the caller's positive budget holds even for an uncontested create (Q7); only a zero budget is one
        // admitted attempt. A late admission is this process's own lock: released at once, and a failed release is reported.
        if (!tryOnce && performance.now() > deadline) throw lateAdmission(statePath, lockPath, record.generation, releaseWitnessLock(tenure));
        return tenure;
      }
      let view: (WitnessLockView & { fd?: number }) | undefined;
      try { view = inspectWitnessLock(lockPath); } catch (error) {
        throw unreadable(statePath, lockPath, `the lock ${lockPath} cannot be examined (${messageOf(error)})`, error);
      }
      if (view === undefined) { if (tryOnce) return fail(); continue; }
      // An ended lock whose retirement this process already found held (a live or depth-limited retirer) keeps that finding
      // once the retirement budget is spent (Linux L4: it was reported as plain ENDED).
      last = view.kind === "ENDED" && retiring !== undefined && retiring.record?.generation === view.record?.generation && retirements >= MAX_RETIREMENTS ? retiring : view;
      if (view.kind === "ENDED") {
        if (!tryOnce && retirements < MAX_RETIREMENTS && performance.now() <= deadline) {
          retirements += 1;
          const outcome = process.platform === "darwin" ? retireDarwin(lockPath, view) : retireLinux(lockPath, view, statePath, lockPath, 0, deadline, tryOnce ? 0 : options.settleMs);
          if (outcome === "RETIRED" || outcome === "CHANGED") continue;
          if (outcome === "HELD") last = retiring = { ...view, kind: "RETIRING" };
          if (outcome === "DEPTH") last = retiring = { ...view, kind: "RETIRING", cause: "CLAIM_DEPTH" };
          if (outcome === "FAILED") last = { ...view, cause: "CLEANUP_FAILED" };
        } else if (view.fd !== undefined) { try { closeSync(view.fd); } catch { /* already closed */ } }
      }
      return tryOnce ? fail() : undefined;
    }
  };
  /** One attempt, its candidate written and flushed synchronously (every synchronous caller). */
  const attempt = (): WitnessLockTenure | undefined => flushSync(attemptSteps());
  /**
   * The same attempt with the POSIX candidate's write and flush awaited (Astra 20261214T012510Z): the same file, the same checks,
   * cleanup and errors, the same clock (the flush is charged to the original deadline, so a slow one ends as a late admission).
   * `cancelled` is asked after the flush, before the link. Windows and the Linux retirement claim stay synchronous.
   */
  const attemptAsync = (cancelled: () => Error | undefined): Promise<WitnessLockTenure | undefined> => flushAsync(attemptSteps(), cancelled);
  /** How long to wait before the next attempt (0: the budget is spent; the next attempt refuses). */
  const waitMs = (): number => { const left = deadline - performance.now(); if (left <= 0) return 0; const d = Math.max(1, Math.min(delay, left)); delay = Math.min(delay * 2, 50); return d; };
  return { attempt, attemptAsync, waitMs };
}

/**
 * A cancellation that arrived once the lock was won, whose release was not confirmed (Astra 20261214T064310Z, 1): STORE_BUSY and
 * the cancellation stay primary; the release's reason, its bounded cause and the generation are in the detail. Nothing was
 * written (publication unchanged, durability none, in the update's outcome). The release ran once; nothing closes again.
 */
export function cancelledReleaseUnconfirmed(statePath: string, tenure: WitnessLockTenure, release: Readonly<{ released: boolean; reason?: string; cause?: string }>): EngineError {
  return new EngineError("STORE_BUSY", `witness state ${statePath}: The update was cancelled. Nothing was written. Lock release could not be confirmed.`, {
    reason: BUSY_REASON.NONE, lockPath: tenure.lockPath, cancelled: true, released: false, generation: tenure.generation,
    ...(release.reason === undefined ? {} : { cleanupReason: release.reason }), ...(release.cause === undefined ? {} : { cleanupCause: release.cause }),
  });
}
/** What a cancelled acquisition knows of its own lock: it was won, and whether its release was confirmed. */
const ACQUISITION_OUTCOMES = new WeakMap<object, Readonly<{ acquired: true; released: boolean }>>();
export const acquisitionOutcomeOf = (error: unknown): Readonly<{ acquired: true; released: boolean }> | undefined =>
  (error !== null && typeof error === "object" ? ACQUISITION_OUTCOMES.get(error) : undefined);

/**
 * Takes the lock for `statePath`, waiting at most min(WITNESS_LOCK_WAIT_MS, budgetMs) on one monotonic clock that every wait,
 * transient error, retirement and claim level is charged to. This synchronous form blocks while it waits: for a synchronous
 * boundary only. `tryOnce`: exactly one attempt (no wait, no retirement, no visibility wait), for a best-effort update.
 * Throws STORE_BUSY (not acquired) or WITNESS_UNREADABLE.
 */
export function acquireWitnessLock(statePath: string, options: Readonly<{ budgetMs?: number; tryOnce?: boolean }> = {}): WitnessLockTenure {
  const a = acquisition(statePath, options);
  for (;;) {
    const tenure = a.attempt();
    if (tenure !== undefined) return tenure;
    const d = a.waitMs();
    if (d > 0) pause(d);
  }
}

/**
 * The same acquisition, yielding to the event loop between attempts (timers, never a blocking wait), on the same deadline. No
 * lock or claim of this process is held across a wait. `signal` ends the wait early (STORE_BUSY, nothing taken).
 * On POSIX the lock candidate's write and flush are awaited too (Astra 20261214T012510Z), on the one descriptor that made it; a
 * cancellation during them is honoured once they have completed, before the name is linked. The other steps of an attempt (the
 * open and its identity check, the link, the look at the name, the removals and the close) and a Linux retirement claim stay
 * synchronous, as on Windows the whole create does.
 */
export async function acquireWitnessLockAsync(statePath: string, options: Readonly<{ budgetMs?: number; signal?: AbortSignal }> = {}): Promise<WitnessLockTenure> {
  // Each attempt's synchronous look after the link is bounded (ASYNC_SETTLE_MS); an unseen name is reported stranded.
  const a = acquisition(statePath, { ...options, settleMs: ASYNC_SETTLE_MS });
  const cancelled = () => busy(statePath, `${statePath}.lock`, undefined, "the wait was cancelled");
  const aborted = (): boolean => options.signal?.aborted === true;
  for (;;) {
    // Cancellation is checked before every attempt, the first one included, and once the lock is won: a cancelled acquisition
    // never goes on (Astra 20261213T040711Z item 2), and a lock it won anyway is released untouched.
    if (aborted()) throw cancelled();
    const tenure = await a.attemptAsync(() => (aborted() ? cancelled() : undefined));
    if (tenure !== undefined) {
      if (aborted()) {
        // Astra 20261214T064310Z (1): the release's result is kept: an unsuccessful one is reported (the cancellation stays
        // primary), and the update's outcome keeps what this acquisition knows (it won the lock, and whether it released it).
        const release = releaseWitnessLock(tenure);
        const error = release.released ? cancelled() : cancelledReleaseUnconfirmed(statePath, tenure, release);
        ACQUISITION_OUTCOMES.set(error, Object.freeze({ acquired: true, released: release.released }));
        throw error;
      }
      return tenure;
    }
    const d = a.waitMs();
    if (aborted()) throw cancelled();
    if (d > 0) await new Promise<void>((resolve) => { setTimeout(resolve, d); });
  }
}

/** Whether the name still holds this tenure's own lock (the identity look). */
export function witnessLockHeld(tenure: WitnessLockTenure): boolean {
  return !tenure.closed && nameHolds(tenure.lockPath, tenure.identity);
}

/**
 * Ends a tenure: the identity look, then (POSIX) unlink while the descriptor is still held, then close; on Windows the close
 * deletes the file. A failed look removes nothing. The descriptor is closed once, on every path, and never again (it is marked
 * closed after that one attempt, whatever its result).
 * Windows (Astra 20261214T062238Z, P3): the close IS the release, so released is true only once the close succeeded; a failed
 * close is RELEASE_FAILED with its bounded cause (the release is unconfirmed: the lock may remain). A finding made before the
 * close (WITNESS_LOCK_LOST) stands as the primary one. POSIX: the unlink is the release; the close after it is as before.
 */
export type WitnessLockReleaseReason = "ALREADY_RELEASED" | "WITNESS_LOCK_LOST" | "RELEASE_FAILED";
/** A cause as a release reports it: the error's code, or its message cut to a bounded length. */
const RELEASE_CAUSE_LIMIT = 200;
const boundedCause = (error: unknown): string => { const cause = errnoOf(error) ?? messageOf(error); return cause.length > RELEASE_CAUSE_LIMIT ? cause.slice(0, RELEASE_CAUSE_LIMIT) : cause; };
type WitnessLockRelease = Readonly<{ released: boolean; reason?: WitnessLockReleaseReason; cause?: string }>;
/**
 * The release's steps before its close: the identity look, then the platform's release. POSIX: the unlink. Windows: none here;
 * `closeDecides` (the close is the release: delete on close).
 */
function releaseBeforeClose(tenure: WitnessLockTenure): Readonly<{ outcome: WitnessLockRelease; closeDecides: boolean }> {
  if (!nameHolds(tenure.lockPath, tenure.identity)) return { outcome: { released: false, reason: "WITNESS_LOCK_LOST" }, closeDecides: false };
  if (process.platform === "win32") return { outcome: { released: true }, closeDecides: true };
  try { unlinkSync(tenure.lockPath); return { outcome: { released: true }, closeDecides: false }; }
  catch (error) { return { outcome: { released: false, reason: "RELEASE_FAILED", cause: boundedCause(error) }, closeDecides: false }; }
}
export function releaseWitnessLock(tenure: WitnessLockTenure): Readonly<{ released: boolean; reason?: WitnessLockReleaseReason; cause?: string }> {
  if (tenure.closed) return { released: false, reason: "ALREADY_RELEASED" };
  let before: ReturnType<typeof releaseBeforeClose>;
  let closeFailure: { error: unknown } | undefined;
  try { before = releaseBeforeClose(tenure); }
  finally {
    try { closeSync(tenure.fd); } catch (error) { closeFailure = { error }; }
    tenure.closed = true;
  }
  // Windows: released only once the close succeeded; a failed close leaves the release unconfirmed (the lock may remain).
  if (before.closeDecides && closeFailure !== undefined) return { released: false, reason: "RELEASE_FAILED", cause: boundedCause(closeFailure.error) };
  return before.outcome;
}
