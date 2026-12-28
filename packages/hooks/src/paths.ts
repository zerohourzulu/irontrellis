/**
 * Where the hook keeps its state, and how it writes private files.
 *
 * Default layout (`irontrellis-hook init` without `--history`): everything the
 * owner controls lives OUTSIDE the project, in
 *
 *   ~/.irontrellis/projects/<first 16 hex of sha256(project path)>/   (0700)
 *     history.jsonl                  the signed history (+ .head, .writer-lock, .anchors)
 *     history.jsonl.owner-key.json   the owner key (0600)
 *     history.jsonl.sessions/<sha256(host session id)>.json    session keys (0600)
 *     history.jsonl.handovers/<sha256(host session id)>.json   handover records (0600)
 *
 * The project keeps only `irontrellis-hook.json`, which records the history
 * path. Everything else shares the history path as a prefix, so an explicit
 * `--history` moves all of it, and one prefix check covers it.
 */
import { randomBytes } from "node:crypto";
import { HookError } from "./hook-error.ts";
/** The refusal's path as its field (MR-185, the form failure-text.ts withFields reads), never part of its sentence. */
const pathField = <E extends Error>(error: E, path: string): E => Object.defineProperty(error, "refusalFields", { value: Object.freeze({ path }), enumerable: false });
import { readSync as readSyncOf, closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, readdirSync, readlinkSync, openSync, readFileSync, renameSync, unlinkSync, realpathSync, statSync, type BigIntStats, type Stats } from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { readRegularFileSync, replaceFileSync, writeAllSync } from "@ramex-labs/irontrellis/platform";

import { DEFAULT_HISTORY_NAME, STATE_HOME_ENV, canonicalProject, defaultStateDir, defaultStateHome, sha256Hex } from "./state-paths.ts";

// Moved to state-paths.ts (the start step's plan uses them; AS-2), and exported here as before.
export { DEFAULT_HISTORY_NAME, STATE_HOME_ENV, canonicalProject, defaultStateDir, defaultStateHome, sha256Hex };


/** The per-user record of each unconfigured project's install-route choice (route.ts): `<state home>/route-choices.json`. */
export const CHOICE_FILE_NAME = "route-choices.json";
export const choiceFile = (env: Readonly<Record<string, string | undefined>> = {}): string => join(defaultStateHome(env), CHOICE_FILE_NAME);
/**
 * The plugin's runtime pin (`irontrellis-hook pin-runtime`, and every init): two lines, the absolute node and the realpath
 * of this package's launcher, which the plugin's launch.sh runs instead of looking anything up on PATH.
 */
export const RUNTIME_PIN_NAME = "plugin-runtime";
export const runtimePinFile = (env: Readonly<Record<string, string | undefined>> = {}): string => join(defaultStateHome(env), RUNTIME_PIN_NAME);
export function readRuntimePin(env: Readonly<Record<string, string | undefined>> = {}): Readonly<{ node: string; launcher: string }> | undefined {
  let text: string;
  try { text = readRegularFileSync(runtimePinFile(env), "utf8"); } catch { return undefined; }
  return parseRuntimePin(text);
}
export function parseRuntimePin(text: string): Readonly<{ node: string; launcher: string }> | undefined {
  const [node, launcher] = text.split("\n");
  return node !== undefined && launcher !== undefined && isAbsolute(node) && isAbsolute(launcher) ? { node, launcher } : undefined;
}
/** Per host session, the route a session was admitted under (route.ts): a config that vanishes later is refused, not "undecided". */
export const routeSessionFile = (env: Readonly<Record<string, string | undefined>>, hostSessionId: string): string => join(defaultStateHome(env), "route-sessions", sessionFileName(hostSessionId));

/**
 * The names beside which a history's key files and side files are looked for: the configured one, and the real file's name when that
 * differs (the owner's commands write beside the real file). `unresolved`: the configured name is a link, or can't be looked at, and
 * where it leads can't be determined, so files beside the real file are unknown (never taken as none). A history that is no link
 * has its files in that same folder. Its real name, asked from the system itself, differs in capitals, in a short (8.3) name on
 * Windows, or through a linked folder; when the system gives none, the configured name is enough. A missing history: as configured.
 */
export function historyNames(history: string): Readonly<{ names: readonly string[]; unresolved: boolean }> {
  const named = (real: string | undefined, unresolved: boolean) => Object.freeze({ names: Object.freeze(real === undefined || real === history ? [history] : [history, real]), unresolved });
  let plain = false;
  try { plain = !lstatSync(history).isSymbolicLink(); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return named(undefined, false);
  }
  if (plain) {
    try { return named(realpathSync.native(history), false); } catch { return named(undefined, false); }
  }
  const real = realpathLooseChecked(history);
  return named(real, real === undefined);
}
export const ownerKeyPath = (history: string): string => `${history}.owner-key.json`;
export const sessionsDir = (history: string): string => `${history}.sessions`;
/** The hook's own connector session key (docs/API.md §2: agent `hooks:<host>`, admitted by init under the owner key). */
export const connectorKeyFile = (history: string): string => `${history}.connector.json`;
export const CONNECTOR_KEY_VERSION = "irontrellis-hook-connector-key/1";
export const handoversDir = (history: string): string => `${history}.handovers`;
/** File name for a host session id: sha256 hex, so distinct ids never collide and no path character survives. */
export const sessionFileName = (hostSessionId: string): string => `${sha256Hex(hostSessionId)}.json`;

export class PrivateFileError extends Error {
  readonly code = "PRIVATE_FILE_REFUSED" as const;
  /** MR-185/MR-190: the file or directory refused, a named field (never in the message). */
  readonly path: string | undefined;
  constructor(message: string, path?: string) {
    super(message); this.name = "PrivateFileError"; this.path = path;
    if (path !== undefined) Object.defineProperty(this, "refusalFields", { value: Object.freeze({ path }), enumerable: false });
  }
}

const O_NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/**
 * MR-476: whether a symbolic link or junction lies on `p` (the name itself or a folder above it), each examined by its own lstat
 * from the root down (so a junction is named before anything needs to go through it). POSIX: the system's own links (root's, in a
 * root folder not writable by others: macOS /var, /tmp) are not counted.
 */
function linkOnPath(p: string): boolean {
  const absolute = resolve(p), prefixes: string[] = [];
  for (let current = absolute; ;) { prefixes.unshift(current); const up = dirname(current); if (up === current) break; current = up; }
  let holder: Stats | undefined;
  for (const prefix of prefixes) {
    let s: Stats;
    try { s = lstatSync(prefix); } catch { return false; }
    if (s.isSymbolicLink()) {
      const system = process.platform !== "win32" && s.uid === 0 && holder !== undefined && holder.uid === 0 && (Number(holder.mode) & 0o022) === 0;
      if (!system) return true;
    }
    holder = s;
  }
  return false;
}
/**
 * MR-476: a raw errno met on a private path as a refusal, never an internal error. Windows does not follow a junction a standard
 * user made for that user (Redirection Guard): what is below it fails with a raw errno, UNKNOWN (or EPERM/EACCES at the reparse
 * point), while lstat of the junction itself still reads it. So UNKNOWN (and on Windows EPERM or EACCES) with a link or junction on
 * the path is refused as reached through one, and without one as a path that cannot be examined (MR-477: on Windows EPERM or
 * EACCES with no link established is that UNKNOWN too, never undefined). Undefined: anything else (POSIX EPERM/EACCES among them:
 * a permission error there is not blamed on a link).
 */
function rawErrnoRefusal(path: string, error: unknown, what: "directory" | "file"): PrivateFileError | undefined {
  const e = error as { code?: unknown; syscall?: unknown } | null;
  if (e === null || typeof e !== "object" || typeof e.syscall !== "string") return undefined;
  // Builder review: EPERM or EACCES is blamed on a link only on Windows (Redirection Guard); elsewhere it is not.
  if (e.code !== "UNKNOWN" && !(process.platform === "win32" && (e.code === "EPERM" || e.code === "EACCES"))) return undefined;
  if (linkOnPath(path)) return new PrivateFileError(what === "directory" ? "a private directory is reached through a symbolic link or junction; refusing to write into it" : "a private file is reached through a symbolic link or junction; refusing to write it", path);
  return unexamined(path, what);
}
const unexamined = (path: string, what: "directory" | "file"): PrivateFileError => new PrivateFileError(what === "directory" ? "a private directory cannot be examined (the system would not look at it); refusing to write into it" : "a private file cannot be examined (the system would not look at it); refusing to write it", path);
/**
 * The lstat of a private path. MR-477 (Astra HIGH at fc9d587a): undefined ONLY when it is absent (ENOENT); any other failure of
 * the lstat refuses, named, before anything is created or written: a link or junction on the path as one (rawErrnoRefusal),
 * anything else as a path that cannot be examined. Only a non-file-system error is thrown as it is.
 */
function examine(path: string, what: "directory" | "file"): Stats | undefined {
  try { return lstatSync(path); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    const mapped = rawErrnoRefusal(path, error, what);
    if (mapped !== undefined) throw mapped;
    if (typeof (error as { syscall?: unknown } | null)?.syscall === "string") throw unexamined(path, what);
    throw error;
  }
}

/**
 * Create `dir` (and parents) with mode 0700 and refuse it when it is a symlink or not a directory. MR-476: the name is examined
 * first (lstat reads a link or junction itself; a stat through one, as mkdir's own, fails on Windows with a raw errno), and is
 * created only when absent.
 */
export function ensurePrivateDir(dir: string): void {
  let st = examine(dir, "directory");
  if (st === undefined) {
    try { mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch (error) { throw rawErrnoRefusal(dir, error, "directory") ?? error; }
    st = examine(dir, "directory");
    if (st === undefined) throw unexamined(dir, "directory");
  }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new PrivateFileError("a private directory is not a plain directory (symlink or file); refusing to write into it", dir);
}

/**
 * Write a private file (0600) without following symlinks: the text goes to a
 * fresh temporary file opened with O_CREAT|O_EXCL|O_NOFOLLOW ("wx"), which is
 * then renamed over `path` (on Windows the rename retries the sharing
 * violations of a scanner or a concurrent reader: platform.ts in the core).
 * An existing `path` that is a symlink or not a
 * regular file is refused rather than replaced.
 */
/**
 * MR-483 item 4 (the CREATE_NEW finding): a NEW file is the file AT its name. POSIX O_EXCL never follows a link at the final name;
 * Windows CREATE_NEW (Node's O_CREAT|O_EXCL there, with no O_NOFOLLOW) follows one to a missing target and CREATES the target. So,
 * before a byte is written, the name (examined without following) must be a regular file with the opened file's identity (dev,
 * ino); otherwise the descriptor is closed and the open refused, NAMING the file Windows may have created at the link's target
 * (never removed through the link: the operator removes it). EEXIST and the other open errors are the open's own.
 */
export function openNewFileAtName(path: string, mode = 0o600): number {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW, mode);
  let atName = false;
  try {
    const opened = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    atName = named.isFile() && named.dev === opened.dev && named.ino === opened.ino;
  } catch (error) { closeSync(fd); throw error; }
  if (atName) return fd;
  closeSync(fd);
  throw notTheNewFile(path);
}

/** MR-483: the refusal when the name does not hold the new file. Only a link there is called a link, and only it names a target
 * (Windows CREATE_NEW may have made an empty file there); in a plain race another file is there, and it says so. */
function notTheNewFile(path: string): PrivateFileError {
  let link = false, target: string | undefined;
  try { link = lstatSync(path).isSymbolicLink(); } catch { link = false; }
  if (link) { try { target = resolve(dirname(path), readlinkSync(path)); } catch { target = undefined; } }
  return new PrivateFileError(link
    ? `a new private file is not the file at its name (a link is there); nothing was written${target === undefined ? "" : `; Windows may have created an empty file at ${target} (named from the link; check it before removing anything)`}`
    : "a new private file is not the file at its name (another file is there, or it cannot be examined); nothing was written", path);
}

/** How long a lock create looks again at a name that holds nothing: a reclaimer that moved the new lock aside links it back at once. */
const LOCK_SETTLE_MS = 250;
const sleepSync = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
/**
 * The pre106 lock race, as the core's openNewLockFileAtName: a lock at a fixed name that a reclaimer may move aside and link back
 * (withLockFile below). After the exclusive create the name is examined without following: this file there, the lock is this
 * copy's; a link there is refused as openNewFileAtName refuses it; nothing there is examined again for up to LOCK_SETTLE_MS (the
 * reclaimer links it back at once); another file there, or still nothing, is CONTENTION: the descriptor is closed, nothing was
 * written, and the error is EEXIST, which withLockFile reads as "another copy holds it".
 * One difference from the core's openNewLockFileAtName, kept on purpose (MR-491 item 2): the core also looks again when the name
 * cannot be examined for a moment on Windows (a sharing violation or a delete-pending name: isWindowsTransientError), because the
 * history store's writer lock is taken on Windows by every command; this one looks again on ENOENT only, and any other error at the
 * name ends the create, closed, with that error (withLockFile then refuses, named).
 */
function openNewLockFileAtName(path: string, mode = 0o600): number {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW, mode);
  let opened: BigIntStats;
  try { opened = fstatSync(fd, { bigint: true }); } catch (error) { closeSync(fd); throw error; }
  const settle = performance.now() + LOCK_SETTLE_MS; // MR-491 item 2: a monotonic clock, as core's (a wall-clock step never stretches or cuts the look)
  for (let look = 0; ; look += 1) {
    let named: BigIntStats | undefined;
    try { named = lstatSync(path, { bigint: true }); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") { closeSync(fd); throw error; }
    }
    if (named !== undefined) {
      if (named.isFile() && named.dev === opened.dev && named.ino === opened.ino) return fd;
      if (named.isSymbolicLink()) { closeSync(fd); throw notTheNewFile(path); }
      break; // another file is at the name
    }
    if (performance.now() >= settle) break;
    sleepSync(Math.min(1 + look, 10));
  }
  closeSync(fd);
  throw Object.assign(new Error(`EEXIST: lock file ${path} is held by another copy (this copy's new lock file was moved aside or replaced before it could be checked); nothing was written`), { code: "EEXIST", path });
}

export function writePrivateFile(path: string, text: string): void {
  ensurePrivateDir(dirname(path));
  // MR-477 (Astra HIGH at fc9d587a): only ENOENT means "absent". Before, an lstat failure that was not mapped (POSIX EPERM/EACCES,
  // Windows EPERM/EACCES with no link established, EIO, ...) was taken as "absent" and the file was written.
  const existing = examine(path, "file");
  if (existing !== undefined && (existing.isSymbolicLink() || !existing.isFile())) throw new PrivateFileError("a private file is a symlink or not a regular file; refusing to write it", path);
  const tmp = join(dirname(path), `.${basename(path)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = openNewFileAtName(tmp); // MR-483: the temporary file AT its name (its name is random; the check costs one lstat)
  try {
    writeAllSync(fd, text);
    fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    try { unlinkSync(tmp); } catch { /* best effort */ }
    throw error;
  }
  closeSync(fd);
  try {
    replaceFileSync(tmp, path);
  } catch (error) {
    try { unlinkSync(tmp); } catch { /* best effort */ }
    throw error;
  }
}

/**
 * This process's PID namespace, recorded in a lock file's token exactly as the core's writer lock records it: the
 * /proc/self/ns/pid link on Linux, `none:darwin` / `none:win32` on macOS and Windows, else `unknown:<platform>`. A token's
 * PID is judged only when it records this same value and that value is known; an unknown one never is.
 */
const PID_NAMESPACE: string = (() => {
  if (process.platform === "darwin" || process.platform === "win32") return `none:${process.platform}`;
  if (process.platform !== "linux") return `unknown:${process.platform}`;
  try { return readlinkSync("/proc/self/ns/pid"); } catch { return "unknown:linux"; }
})();
/**
 * Whether a token's PID may be judged here: it records this process's own PID namespace value, and that value is known (a
 * Linux PID namespace, or macOS / Windows). Two `unknown:` values are never judged, even when identical: two processes that
 * cannot read their namespace may still be in different ones. The same rule as the core's writer lock.
 */
export const pidNamespaceJudgeable = (recorded: unknown, ours: string = PID_NAMESPACE): boolean =>
  recorded === ours && (/^pid:\[\d+\]$/.test(ours) || ours === "none:darwin" || ours === "none:win32");
/**
 * Whether a lock file's token names a process that is gone: a positive PID on this host, in this PID namespace, that no
 * longer exists (ESRCH). Anything else (an older token without the fields, another host or namespace, a live or
 * unknowable process) is not judged here; the lock's age decides, as before.
 */
const ownerIsDead = (token: string | undefined): boolean => {
  if (token === undefined) return false;
  let owner: unknown;
  try { owner = JSON.parse(token); } catch { return false; }
  if (owner === null || typeof owner !== "object" || Array.isArray(owner)) return false;
  const o = owner as Record<string, unknown>;
  if (!Object.hasOwn(o, "pidNamespace") || !pidNamespaceJudgeable(o.pidNamespace) || o.hostname !== hostname()) return false;
  if (typeof o.pid !== "number" || !Number.isSafeInteger(o.pid) || o.pid <= 0) return false;
  try { process.kill(o.pid, 0); return false; } catch (error) { return (error as NodeJS.ErrnoException).code === "ESRCH"; }
};

/**
 * Run `run` holding an exclusive lock file (created with O_EXCL, 0600; removed afterwards). Two copies of the guard running
 * the same event (the plugin and the settings hook, or the hook installed twice) serialize on it. `waitMs` 0: when the lock
 * is held, `run` is skipped and `held` returned (the other copy is doing the same work). A lock older than `staleMs` is from
 * a process that died and is taken over by rename: the copy whose rename moves the stale lock (checked by its token) takes it
 * over; one that finds it moved a fresh lock instead puts it back (link, never overwriting). A lock whose token names a
 * process on this host, in this PID namespace, that is gone is taken over at once, whatever its age (a SessionStart killed
 * while admitting no longer blocks the restarted session for `staleMs`). The lock is removed at the end only while it
 * still holds this copy's token. A copy that runs past `staleMs` can still lose its lock to a takeover: unlike the core's
 * writer lock (never reclaimed when its writer cannot be judged), these locks guard short, repeatable sections (one
 * session's admission, one handover file) that finish well inside `staleMs`, so any lock older than that is taken over
 * whoever holds it, by design (docs/reference/operator-monitoring-incidents.md, writer locks, has the same note).
 */
export async function withLockFile<T, H>(lockPath: string, run: () => Promise<T> | T, options: Readonly<{ waitMs: number; staleMs?: number; held?: () => H;
  /** STEP-1-DESIGN-05-r3 section 3.1: the caller's live remaining time (both clocks), asked at every retry, after every wake and before the work; never more than waitMs. */
  left?: () => number }>): Promise<T | H> {
  ensurePrivateDir(dirname(lockPath));
  const deadline = Date.now() + options.waitMs, staleMs = options.staleMs ?? 30_000;
  const timedOut = (): boolean => Date.now() >= deadline || (options.left !== undefined && options.left() <= 0);
  const token = `${JSON.stringify({ pid: process.pid, nonce: randomBytes(8).toString("hex"), hostname: hostname(), pidNamespace: PID_NAMESPACE })}\n`;
  const readToken = (file: string): string | undefined => { try { return readRegularFileSync(file, "utf8"); } catch { return undefined; } };
  for (;;) {
    try {
      // MR-483: a fixed name: on Windows a link planted there would take the token to its target (CREATE_NEW); refused, named.
      const fd = openNewLockFileAtName(lockPath); // MR-483 at the name; a reclaimer's move of the new lock is contention (EEXIST)
      try { writeAllSync(fd, token); } finally { closeSync(fd); }
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      let age: number | undefined;
      try { age = Date.now() - lstatSync(lockPath).mtimeMs; } catch (error) {
        // Released meanwhile (ENOENT): try again. MR-481: a lock that cannot be examined is refused, not retried without end.
        const code = (error as { code?: unknown } | null)?.code;
        if (code === "ENOENT") continue;
        throw new PrivateFileError(`a lock file cannot be examined (${typeof code === "string" ? code : "unknown"})`, lockPath);
      }
      const seen = readToken(lockPath);
      if (age > staleMs || ownerIsDead(seen)) {
        const aside = `${lockPath}.stale.${randomBytes(8).toString("hex")}`;
        let moved = true;
        // Another copy moved it first (ENOENT): try again. One that cannot be moved (on Windows a program that has it open is
        // enough) is waited for like a held lock: the same pause, and the same end when the time is up.
        try { renameSync(lockPath, aside); } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") continue; moved = false; }
        if (moved) {
          if (readToken(aside) !== seen) { try { linkSync(aside, lockPath); } catch { /* a newer lock exists: leave it */ } }
          try { unlinkSync(aside); } catch { /* best effort */ }
          continue;
        }
      }
      if (timedOut()) {
        if (options.held !== undefined) return options.held();
        throw new PrivateFileError("timed out waiting for a lock file (another copy of the hook holds it)", lockPath);
      }
      await new Promise((r) => setTimeout(r, Math.max(1, Math.min(20, options.left === undefined ? 20 : options.left()))));
    }
  }
  // Work that is already out of time is not begun (section 3.1): the lock is let go and the wait fails as it would have.
  if (options.left !== undefined && options.left() <= 0) {
    if (readToken(lockPath) === token) { try { unlinkSync(lockPath); } catch { /* best effort */ } }
    if (options.held !== undefined) return options.held();
    throw new PrivateFileError("timed out waiting for a lock file (another copy of the hook holds it)", lockPath);
  }
  try { return await run(); } finally { if (readToken(lockPath) === token) { try { unlinkSync(lockPath); } catch { /* best effort */ } } }
}

/**
 * Read a settings or config file only when it is a regular file (through symlinks, so a dotfile manager's link is fine): it
 * is opened non-blocking and checked with fstat, so a FIFO or a device planted in its place is refused instead of hanging
 * the hook. Throws the open error (ENOENT, EACCES, …) or NOT_A_REGULAR_FILE / TOO_LARGE.
 */
export function readRegularFile(path: string, limit = 4_194_304): string {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    // f22 step 6 (MR-185 in the hook): the path is a field of the refusal, never part of its sentence.
    if (!st.isFile()) throw pathField(new HookError("the file is not a regular file", "NOT_A_REGULAR_FILE"), path);
    if (st.size > limit) throw pathField(new HookError(`the file is larger than ${limit} bytes`, "TOO_LARGE"), path);
    return readFileSync(fd, "utf8");
  } finally { closeSync(fd); }
}

/**
 * MR-479 (Astra HIGH at 62a18e8c): a STRICT read of a small private JSON file, for a writer that replaces the file from what it
 * read. Three results: missing (ENOENT only: start empty), loaded (the parsed value), refused (anything else: the name cannot
 * be examined; a link, not a regular file or too large; it cannot be opened or read; not JSON). A file that could not be loaded
 * is never taken as empty, so a writer never replaces it. `stage`: "examine" when its lstat failed, "load" otherwise.
 */
export type StrictJson = Readonly<{ kind: "missing" } | { kind: "loaded"; value: unknown } | { kind: "refused"; stage: "examine" | "load"; why: string; code?: string }>;
export function readPrivateJsonStrict(path: string, limit = 65_536): StrictJson {
  const codeOf = (error: unknown): string => String((error as { code?: unknown } | null)?.code ?? "unknown");
  let st;
  try { st = lstatSync(path); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { kind: "missing" };
    return { kind: "refused", stage: "examine", code: codeOf(error), why: `it cannot be examined (${codeOf(error)})` };
  }
  if (st.isSymbolicLink()) return { kind: "refused", stage: "load", why: "it is a symbolic link" };
  if (!st.isFile()) return { kind: "refused", stage: "load", why: "it is not a regular file" };
  if (st.size > limit) return { kind: "refused", stage: "load", why: `it is larger than ${limit} bytes` };
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | O_NOFOLLOW); } catch (error) { return { kind: "refused", stage: "load", code: codeOf(error), why: `it cannot be opened (${codeOf(error)})` }; }
  try {
    let text: string;
    try {
      if (!fstatSync(fd).isFile()) return { kind: "refused", stage: "load", why: "it is not a regular file" };
      text = readFileSync(fd, "utf8");
    } catch (error) { return { kind: "refused", stage: "load", code: codeOf(error), why: `it cannot be read (${codeOf(error)})` }; }
    try { return { kind: "loaded", value: JSON.parse(text) }; } catch { return { kind: "refused", stage: "load", why: "it is not valid JSON" }; }
  } finally { closeSync(fd); }
}

/** Read a small private JSON file; undefined when absent, a symlink, not a regular file, too large or not JSON. */
export function readPrivateJson(path: string, limit = 65_536): unknown {
  let st;
  try { st = lstatSync(path); } catch { return undefined; }
  if (st.isSymbolicLink() || !st.isFile() || st.size > limit) return undefined;
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | O_NOFOLLOW); } catch { return undefined; }
  try { if (!fstatSync(fd).isFile()) return undefined; return JSON.parse(readFileSync(fd, "utf8")); } catch { return undefined; } finally { closeSync(fd); }
}

/** Remove a private file if it is a regular file; symlinks and anything else are left alone. */
export function removePrivateFile(path: string): boolean {
  let st;
  try { st = lstatSync(path); } catch { return false; }
  if (!st.isFile()) return false;
  try { unlinkSync(path); return true; } catch { return false; }
}

/**
 * Where the file system takes `raw` (relative to `base`): its components walked in order, each symlink followed before the
 * next `..` is applied, as the kernel resolves a path (independent review A, RA-01: `link/../x` with `link` a symlink is the
 * x beside the link's target, not the x beside the link, which a lexical `resolve` gives). A missing component is taken as
 * written. At most 40 links are followed; past that, and on win32 (where the system collapses `..` before it looks at the
 * file system), the lexical path through `realpathLoose`.
 */
export function physicalPath(raw: string, base: string): string {
  if (process.platform === "win32") return realpathLoose(resolve(base, raw));
  return posixPhysicalPath(raw, base);
}
/**
 * MR-461 (ii): physicalPath, but on win32 undefined when the path's existing part cannot be resolved (realpathLooseChecked);
 * POSIX never (a component the OS cannot resolve fails the operation itself). `realpath` is a seam for tests.
 */
export function physicalPathChecked(raw: string, base: string, realpath?: (path: string) => string, cache?: ResolveCache): string | undefined {
  if (process.platform === "win32") return cache === undefined ? realpathLooseChecked(resolve(base, raw), realpath) : realpathLooseCached(resolve(base, raw), cache, realpath);
  // MR-481: POSIX too: a component whose look fails other than "not there" (ENOENT, ENOTDIR) leaves where the path leads unknown.
  return posixPhysicalPath(raw, base, cache, true);
}

/** MR-461 (performance): what one hook call learnt from the file system. Made per call and dropped after it: never reused across calls. */
export type ResolveCache = {
  /** A real directory's entries: by exact name, and the lower-case names present; null: the directory could not be listed. */
  listings: Map<string, Readonly<{ exact: Map<string, boolean>; folded: Set<string> }> | null>;
  /** A root's real path; null: it exists and could not be resolved. */
  roots: Map<string, string | null>;
  /** POSIX: a path's link target, or null (not a link, or missing). */
  lstats: Map<string, string | null>;
  /** POSIX: the real path of a path (realpathLooseChecked); null: unknown (MR-483: kept as unknown, never a lexical path). */
  reals: Map<string, string | null>;
  /** POSIX: the paths that a look found missing, and where the walk through a base folder ended. */
  missing: Set<string>;
  /** POSIX: of these, the paths whose own look said that nothing is there (ENOENT), and what a walk came to below one. */
  gone: Set<string>;
  bases: Map<string, Walked>;
};
/** Where a walk stands and the links it followed; "loop": past the link budget; undefined: unknown. */
type Walked = Readonly<{ cur: string; links: number }> | "loop" | undefined;
export const newResolveCache = (): ResolveCache => ({ listings: new Map(), roots: new Map(), lstats: new Map(), reals: new Map(), missing: new Set(), gone: new Set(), bases: new Map() });
const WIN32_DEVICE_NAME = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)(?:\..*)?$/i;
/**
 * A name a directory listing answers for exactly. Anything else (an 8.3 short form with ~digit, a trailing dot or space that
 * Windows drops, a stream or reserved character, a device name) is resolved the plain way, by the system.
 */
const listedName = (name: string): boolean => name !== "" && name !== "." && name !== ".." && !/~[0-9]/.test(name) && !/[. ]$/.test(name) && !/[:*?"<>|\\/\x00-\x1f]/.test(name) && !WIN32_DEVICE_NAME.test(name);
function listingOf(dir: string, cache: ResolveCache): Readonly<{ exact: Map<string, boolean>; folded: Set<string> }> | null {
  if (cache.listings.has(dir)) return cache.listings.get(dir) ?? null;
  let listing: { exact: Map<string, boolean>; folded: Set<string> } | null = { exact: new Map(), folded: new Set() };
  try {
    for (const d of readdirSync(dir, { withFileTypes: true })) { listing.exact.set(d.name, d.isSymbolicLink()); listing.folded.add(d.name.toLowerCase()); }
  } catch { listing = null; }
  cache.listings.set(dir, listing);
  return listing;
}
/**
 * MR-461 (performance), win32: realpathLooseChecked with the call's cache, the same answer with far fewer system calls. From the
 * root (resolved by the system once per call) each component is looked up in its real parent's listing (one listing per
 * directory per call): an entry spelled exactly as the component, and not a link, is the parent's real path joined with that
 * name (what the system resolver gives for a component that is not a reparse point); a component with no entry in any case ends
 * the existing part, and the rest is appended as written. Every other case (a link or junction, a name the listing cannot answer for, a directory that cannot be
 * listed, a UNC or device path, a root that cannot be resolved) is resolved by realpathLooseChecked itself: nothing is decided
 * on a guess.
 */
function realpathLooseCached(p: string, cache: ResolveCache, realpath: (path: string) => string = process.platform === "win32" ? realpathSync.native : realpathSync): string | undefined {
  const abs = resolve(p);
  if (/^[\\/]{2}/.test(abs)) return realpathLooseChecked(p, realpath);
  const parts: string[] = [];
  let root = abs;
  for (let parent = dirname(root); parent !== root; parent = dirname(root)) { parts.push(basename(root)); root = parent; }
  parts.reverse();
  if (!cache.roots.has(root)) { let r: string | null; try { r = realpath(root); } catch { r = null; } cache.roots.set(root, r); }
  let real = cache.roots.get(root) ?? null;
  if (real === null) return realpathLooseChecked(p, realpath);
  for (let i = 0; i < parts.length; i += 1) {
    const name = parts[i]!;
    if (!listedName(name)) return realpathLooseChecked(p, realpath);
    const list = listingOf(real, cache);
    if (list === null) return realpathLooseChecked(p, realpath);
    // Only an exact-spelling entry is taken from the listing. A name that differs from an entry only in case (a folder may be
    // case-sensitive on Windows too) is the system resolver's to answer; a name with no entry in any case ends the existing part.
    const link = list.exact.get(name);
    if (link === undefined) {
      if (list.folded.has(name.toLowerCase())) return realpathLooseChecked(p, realpath);
      return join(real, ...parts.slice(i));
    }
    if (link) return realpathLooseChecked(p, realpath);
    real = join(real, name);
  }
  return real;
}
function posixPhysicalPath(raw: string, base: string, cache?: ResolveCache): string;
function posixPhysicalPath(raw: string, base: string, cache: ResolveCache | undefined, strict: true): string | undefined;
function posixPhysicalPath(raw: string, base: string, cache?: ResolveCache, strict = false): string | undefined {
  // The base folder and then the path in it, as text, not with join/resolve: those collapse `..` lexically, which is the mistake
  // this function avoids. The way through the base is walked once per call: a long command can hold thousands of words.
  let from: Walked = { cur: "/", links: 0 };
  if (!isAbsolute(raw)) {
    from = cache?.bases.has(base) ? cache.bases.get(base) : posixWalk(resolve(base), from, cache, strict);
    cache?.bases.set(base, from);
  }
  const walked = typeof from === "object" ? posixWalk(raw, from, cache, strict) : from;
  if (walked === undefined) return undefined;
  // MR-483 item 3: past the link budget (a loop), a strict caller gets realpathLooseChecked's answer (unknown stays unknown).
  if (walked === "loop") return strict ? realpathLooseChecked(resolve(base, raw)) : realpathLoose(resolve(base, raw));
  const cur = walked.cur;
  // MR-483 item 3: the end of the walk, and the cache, keep UNKNOWN for a strict caller (realpathLoose would give the lexical path).
  if (cache === undefined) return strict ? realpathLooseChecked(cur) : realpathLoose(cur);
  const real = realOfWalked(cur, cache);
  return real !== null ? real : strict ? undefined : resolve(cur);
}
/** realpathLooseChecked of a path that was walked: below a missing name it is the real path of the folder above, and the name. */
function realOfWalked(cur: string, cache: ResolveCache): string | null {
  const names: string[] = [];
  let at = cur;
  while (!cache.reals.has(at) && cache.missing.has(at)) { names.push(basename(at)); at = dirname(at); }
  if (!cache.reals.has(at)) cache.reals.set(at, realpathLooseChecked(at) ?? null);
  const above = cache.reals.get(at) ?? null, real = above === null ? null : names.length === 0 ? above : join(above, ...names.reverse());
  cache.reals.set(cur, real);
  return real;
}
/** Whether nothing can be at a path that the system calls too long: one name of it is too long, or it lies below one that is not there. */
export function tooLongToBeThere(path: string, cache: ResolveCache): boolean {
  if (process.platform === "win32") return false;
  if (notThere("ENAMETOOLONG", path)) return true;
  const walked = posixWalk(path, { cur: "/", links: 0 }, cache, true);
  return typeof walked === "object" && cache.gone.has(walked.cur);
}
function posixWalk(path: string, from: Readonly<{ cur: string; links: number }>, cache: ResolveCache | undefined, strict: boolean): Walked {
  const queue = path.split("/").filter((s) => s !== "");
  let { cur, links } = from;
  while (queue.length > 0) {
    const segment = queue.shift()!;
    if (segment === ".") continue;
    if (segment === "..") { cur = dirname(cur); continue; }
    const next = cur === "/" ? `/${segment}` : `${cur}/${segment}`;
    let link: string | undefined;
    const known = cache?.lstats.get(next);
    if (known !== undefined) link = known ?? undefined;
    else {
      try { if (lstatSync(next).isSymbolicLink()) link = readlinkSync(next); } catch (error) {
        // Missing (notThere: ENOENT, ENOTDIR, a component too long to exist): taken as written. MR-481: any other failure is not
        // "missing": strict callers get undefined.
        // A path past the system's limit is missing only below one that a look of its own found missing: a long command is tried as
        // one path too, and gets the answer that a shorter one gets. Below a folder that is there it stays unknown.
        const code = (error as { code?: unknown } | null)?.code, below = code === "ENAMETOOLONG" && cache?.gone.has(cur) === true;
        if (strict && !below && !notThere(code, next)) return undefined;
        if (below || code === "ENOENT") cache?.gone.add(next);
        if (below || notThere(code, next)) cache?.missing.add(next);
      }
      cache?.lstats.set(next, link ?? null);
    }
    if (link !== undefined) {
      if ((links += 1) > 40) return "loop";
      if (isAbsolute(link)) cur = "/";
      queue.unshift(...link.split("/").filter((s) => s !== ""));
      continue;
    }
    cur = next;
  }
  return { cur, links };
}

/**
 * The real path of `p`, resolving symlinks in the longest existing prefix (the rest is appended as is). On win32 the
 * native resolver is used, which also expands 8.3 short names (`C:\\PROJEC~1\\IRONTR~1` → `…\\.irontrellis`): the
 * JavaScript `realpathSync` leaves them as written, so a short name would slip past the protected-path check. A dangling
 * symlink is followed to where it points (a write through it creates its target), at most 40 links deep.
 */
/** The platform this module was loaded on: the system's own errors follow it (a test may force process.platform later). */
const HOST_PLATFORM = process.platform;
/**
 * MR-481: whether a failed look at `path` means nothing is there: ENOENT; ENOTDIR (a component is not a folder); ENAMETOOLONG only
 * when no file of that name can exist. On Windows that is always so (Node uses long-path names, so the system says it only past
 * its 32,767-character limit). On POSIX only when the system calls one name of it too long (nameTooLong): a whole path past
 * PATH_MAX made of short components can name a real file (reached from a deep folder by relative steps), so it is unknown.
 */
function notThere(code: unknown, path: string): boolean {
  if (code === "ENOENT" || code === "ENOTDIR") return true;
  if (code !== "ENAMETOOLONG") return false;
  return HOST_PLATFORM === "win32" || path.split("/").some(nameTooLong);
}
/** Whether the system itself calls this one name too long, asked with nothing before it. No system refuses one of up to 255 bytes;
 * past that it isn't counted here: macOS counts characters, and has files whose names take more bytes. */
function nameTooLong(name: string): boolean {
  if (Buffer.byteLength(name) <= 255) return false;
  try { lstatSync("/" + name); return false; } catch (error) { return (error as { code?: unknown } | null)?.code === "ENAMETOOLONG"; }
}
export function realpathLoose(p: string): string {
  return realpathLooseChecked(p) ?? resolve(p);
}
/**
 * MR-461 (ii): realpathLoose, but undefined (not the lexical path) when the longest existing part of `p` exists and still
 * cannot be resolved: then where the path leads is not known. `realpath` is a seam for tests (default: the platform's own).
 */
export function realpathLooseChecked(p: string, realpath: (path: string) => string = process.platform === "win32" ? realpathSync.native : realpathSync): string | undefined {
  const abs = resolve(p);
  const real = realpath;
  let head = abs, links = 0;
  // MR-483 (r13 itrunner, RA-14), WINDOWS ONLY (Coordinator ruling): a look that fails other than "not there" BLOCKS the walk: the
  // answer is unknown unless a link on the way up explains it. A standard Windows user cannot go through a junction it made
  // (Redirection Guard: the looks below it fail, and the account cannot traverse it either), but the junction itself can be read:
  // it is followed by its text, as before batch 7. Reaching an examinable folder while still blocked is unknown, never lexical.
  // POSIX keeps batch 7: a failed look is unknown at once (an unreadable folder below a link could hold another link that a lexical
  // remainder would never see).
  const windows = process.platform === "win32";
  let blocked = false;
  const codeOf = (error: unknown): unknown => (error as { code?: unknown } | null)?.code;
  const tail: string[] = [];
  for (;;) {
    let there: boolean;
    try { statSync(head); there = true; } catch (error) {
      if (!notThere(codeOf(error), head)) { if (!windows) return undefined; blocked = true; }
      there = false;
    }
    if (there) {
      if (blocked) return undefined;
      try { return tail.length === 0 ? real(head) : join(real(head), ...tail.reverse()); } catch { return undefined; }
    }
    try {
      if (links < 40 && lstatSync(head).isSymbolicLink()) { head = resolve(dirname(head), readlinkSync(head)); links += 1; blocked = false; continue; }
    } catch (error) {
      if (!notThere(codeOf(error), head)) { if (!windows) return undefined; blocked = true; }
    }
    const parent = dirname(head);
    if (parent === head) return blocked ? undefined : abs;
    tail.push(basename(head));
    head = parent;
  }
}

/** Core's age at which a lock that names no process can be taken as a crashed writer's (store.ts LOCK_STALE_MS). */
export const CORE_LOCK_STALE_MS = 60_000;
/**
 * The history's writer lock, OBSERVED as Core judges it (STEP-1-DESIGN-05-r3 L14 (a), Astra's P1): at the path Core uses (the
 * history's real path, or while the file is not there its folder's real path with the file's name, then ".writer-lock"), read
 * without blocking and without following a link. The hook removes no lock, takes none and holds none.
 * - "free": no lock; or a lock that names a valid process id of this host and this (judgeable) PID namespace whose process is gone
 *   (Core removes such a lock at once); or a lock that names no valid process id and is at least Core's 60 s old (by the lesser of
 *   its modification time's age and its createdAt's, from one observation and one clock).
 * - "busy": a lock that names a valid process id, in every other case (alive, may not be asked, another host, another, unknown
 *   or unrecorded namespace), whatever its age.
 * - "unresolved": a lock that names no valid process id and is younger than 60 s; one that cannot be opened or read, is too
 *   large, is no regular file, or cannot be judged; a path that cannot be told.
 */
export function observeWriterLock(history: string, now: number = Date.now()): "free" | "busy" | "unresolved" {
  let lock: string;
  try {
    const absolute = resolve(history);
    let real: string;
    try { real = realpathSync(absolute); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return "unresolved";
      real = join(realpathSync(dirname(absolute)), basename(absolute));
    }
    lock = `${real}.writer-lock`;
  } catch { return "unresolved"; }
  let fd: number;
  try { fd = openSync(lock, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0)); } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? "free" : "unresolved";
  }
  let text: string, mtimeMs: number;
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 65_536) return "unresolved";
    mtimeMs = st.mtimeMs;
    const buffer = Buffer.alloc(65_537);
    let n = 0;
    for (let got = 1; got > 0 && n <= 65_536;) { got = readFileSyncAt(fd, buffer, n); n += got; }
    if (n > 65_536) return "unresolved";
    text = buffer.subarray(0, n).toString("utf8");
  } catch { return "unresolved"; } finally { try { closeSync(fd); } catch { /* closed */ } }
  let owner: Record<string, unknown> | undefined;
  try { const parsed: unknown = JSON.parse(text); owner = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : undefined; } catch { owner = undefined; }
  if (owner === undefined || typeof owner.pid !== "number" || !Number.isSafeInteger(owner.pid) || owner.pid <= 0) {
    let age = now - mtimeMs;
    if (typeof owner?.createdAt === "number") age = Math.min(age, now - owner.createdAt);
    return age >= CORE_LOCK_STALE_MS ? "free" : "unresolved";
  }
  if (owner.hostname !== hostname() || !Object.hasOwn(owner, "pidNamespace") || !pidNamespaceJudgeable(owner.pidNamespace)) return "busy";
  try { process.kill(owner.pid, 0); return "busy"; } catch (error) { return (error as NodeJS.ErrnoException).code === "ESRCH" ? "free" : "busy"; }
}
const readFileSyncAt = (fd: number, buffer: Buffer, at: number): number => readSyncOf(fd, buffer, at, buffer.length - at, null);
