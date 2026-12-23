/**
 * Portable file-system helpers (docs/PLATFORMS.md): the few places where
 * Windows semantics differ from POSIX in ways that matter to IronTrellis.
 *
 *  - Replacing a file by rename (`write temp + fsync + rename`) fails on
 *    Windows with EPERM, EACCES or EBUSY while any handle is open on the
 *    target (libuv's MoveFileExW replace; probe P1 of f24: even handles that
 *    share deletion block it), or while it is delete-pending. For the short
 *    holds of an antivirus scanner, a search indexer or a backup agent those
 *    failures are transient: `replaceFileSync` retries them with a bounded
 *    backoff on win32 only. A file this process keeps open, the history during
 *    a key rotation, cannot be replaced that way at all: its publication goes
 *    through the helper below (f24). On POSIX a rename does not fail that way,
 *    so the same codes are real errors there and are thrown at once.
 *  - Directories cannot be fsynced on Windows (opening one for fsync fails
 *    with EPERM or EISDIR; NTFS journals its metadata itself), so
 *    `syncDirectorySync` skips the step on win32 and nowhere else.
 *  - File modes are synthetic on Windows (a readable file reports 0o666, a
 *    directory 0o777; `chmod` only toggles the read-only bit), so checks that
 *    refuse a group- or world-readable secret cannot mean anything there:
 *    `ownerOnlyModeEnforced` is false on win32, and the operator restricts
 *    the files with NTFS ACLs instead (docs/PLATFORMS.md §3, `icacls`).
 *  - A FIFO or a device planted where a history or one of its side files is
 *    expected blocks a plain open(2) (a FIFO until a writer or reader
 *    appears) or never ends a read: `openRegularFileSync`,
 *    `readRegularFileSync`, `openRegularFileForAppendSync` and the async
 *    `openRegularFileForAppend` open without
 *    blocking (O_NONBLOCK) and check the descriptor with fstat, so anything
 *    but a regular file is refused at once (code `ENOTREGULAR`).
 *  - `path.isAbsolute` accepts `\dir\file` on Windows, which is relative to
 *    the current drive; `isFullyQualifiedPath` requires a drive letter or a
 *    UNC prefix there.
 *
 * Every helper reads `process.platform` when it is called (not when the
 * module loads) and takes an explicit `platform`, so the win32 branches are
 * unit-tested on any host.
 */
import * as childProcess from "node:child_process";
import * as fs from "node:fs";
import { closeSync, constants, fstatSync, fsyncSync, openSync, readFileSync, readSync, renameSync, writeSync } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import * as os from "node:os";
import { dirname as dirnamePath, join as joinPath, posix as posixPath, resolve as resolvePath, win32 as win32Path } from "node:path";
import { dedicatedBuffer } from "./staging-buffer.ts";
import { EngineError } from "./errors.ts";

/** The platform the helpers act for; `process.platform` unless a caller (a test) names another. */
export type PlatformOption = Readonly<{ platform?: NodeJS.Platform }>;

const platformOf = (options?: PlatformOption): NodeJS.Platform => options?.platform ?? process.platform;
const errnoOf = (error: unknown): string | undefined => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
};
const sleepSync = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

/** The error codes Windows returns while another handle blocks a rename, create or delete (sharing violation, delete pending). */
export const WINDOWS_TRANSIENT_ERROR_CODES: readonly string[] = Object.freeze(["EPERM", "EACCES", "EBUSY"]);

/** True for a transient Windows sharing or delete-pending failure (`WINDOWS_TRANSIENT_ERROR_CODES`) on win32; always false elsewhere. */
export function isWindowsTransientError(error: unknown, options?: PlatformOption): boolean {
  return platformOf(options) === "win32" && WINDOWS_TRANSIENT_ERROR_CODES.includes(errnoOf(error) ?? "");
}

/** How long `replaceFileSync` keeps retrying a transient Windows failure, in total (milliseconds). */
export const REPLACE_RETRY_BUDGET_MS = 3000;

export type TransientRetryOptions = PlatformOption & Readonly<{
  /** Total time spent waiting between attempts before the last error is thrown (default `REPLACE_RETRY_BUDGET_MS`). */
  budgetMs?: number;
  /** For tests: the wait between attempts (default a blocking sleep). */
  sleep?: (ms: number) => void;
}>;

/**
 * Runs `operation` and returns its value with the number of attempts made. On win32 a transient sharing or delete-pending
 * failure (`isWindowsTransientError`: EPERM, EACCES, EBUSY, typically an antivirus or indexer holding the file for a
 * moment) is retried with an exponential backoff (5 ms doubling to 250 ms) for at most `budgetMs` in total, then the last
 * error is thrown. Elsewhere there is exactly one attempt (f21, SPEC-F21-02 section 3 "The bounded retry").
 */
export function retryTransientSync<T>(operation: () => T, options: TransientRetryOptions = {}): Readonly<{ value: T; attempts: number }> {
  const sleep = options.sleep ?? sleepSync;
  const budget = options.budgetMs ?? REPLACE_RETRY_BUDGET_MS;
  let waited = 0;
  for (let attempt = 1, delay = 5; ; attempt += 1, delay = Math.min(delay * 2, 250)) {
    try {
      return { value: operation(), attempts: attempt };
    } catch (error) {
      if (!isWindowsTransientError(error, options) || waited >= budget) throw error;
      const pause = Math.min(delay, budget - waited);
      sleep(pause);
      waited += pause;
    }
  }
}

export type ReplaceFileOptions = PlatformOption & Readonly<{
  /** Total time spent waiting between attempts before the last error is thrown (default `REPLACE_RETRY_BUDGET_MS`). */
  budgetMs?: number;
  /** For tests: the rename to call (default `fs.renameSync`) and the wait between attempts (default a blocking sleep). */
  rename?: (from: string, to: string) => void;
  sleep?: (ms: number) => void;
}>;

/**
 * `renameSync(from, to)`, replacing `to` when it exists: the commit step of a
 * write-to-temporary-file-then-rename. On win32, EPERM/EACCES/EBUSY (another
 * handle on `to` or `from`, typically an antivirus or indexer scan) are retried
 * with an exponential backoff (5 ms doubling to 250 ms) for at most `budgetMs`
 * in total, then the last error is thrown. Elsewhere there is exactly one
 * attempt. Returns the number of attempts made.
 */
export function replaceFileSync(from: string, to: string, options: ReplaceFileOptions = {}): number {
  const rename = options.rename ?? renameSync;
  return retryTransientSync(() => { rename(from, to); }, options).attempts;
}

/** The write call `writeAllSync` uses; tests pass one that returns short, or 0. */
export type WriteCall = (fd: number, buffer: Uint8Array, offset: number, length: number) => number;
/**
 * Writes every byte of `data` to `fd` (4ge R10, Astra-Sec F4): a short write continues from where it stopped, and a
 * write that returns 0 (or anything not a positive whole number) is an error (`EIO`), never success with bytes
 * missing. Durable writes (a temporary file, then fsync and rename) use it instead of a single `writeSync`.
 */
export function writeAllSync(fd: number, data: string | Uint8Array, write: WriteCall = writeSync): void {
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  let offset = 0;
  while (offset < bytes.length) {
    const n = write(fd, bytes, offset, bytes.length - offset);
    if (!Number.isSafeInteger(n) || n <= 0 || n > bytes.length - offset) {
      throw Object.assign(new Error(`a write returned ${String(n)} with ${bytes.length - offset} of ${bytes.length} bytes still to write`), { code: "EIO" });
    }
    offset += n;
  }
}

export type SyncDirectoryOptions = PlatformOption & Readonly<{
  /** Swallow every error (the step is an optimisation for that caller); by default errors propagate. */
  bestEffort?: boolean;
}>;

/**
 * fsyncs `directory` so a name created, renamed or removed in it survives a
 * crash. Skipped on win32, where a directory cannot be opened for fsync and
 * NTFS journals directory changes itself. Elsewhere any error propagates
 * unless `bestEffort`. Returns false when it did not sync (win32, or a
 * best-effort failure).
 */
export function syncDirectorySync(directory: string, options: SyncDirectoryOptions = {}): boolean {
  if (platformOf(options) === "win32") return false;
  let fd: number | undefined;
  try {
    fd = openSync(directory, "r");
    fsyncSync(fd);
    return true;
  } catch (error) {
    if (options.bestEffort === true) return false;
    throw error;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* already closed */ }
    }
  }
}

/**
 * Whether POSIX permission bits mean anything here: false on win32, where
 * `stat().mode` is synthesised from the read-only attribute and access is
 * governed by ACLs. Checks that refuse a secret file readable (or a policy
 * file writable) by group or others apply only when this is true; on Windows
 * the operator restricts those files with `icacls` (docs/PLATFORMS.md §3).
 */
export function ownerOnlyModeEnforced(options?: PlatformOption): boolean {
  return platformOf(options) !== "win32";
}

// ---------------------------------------------------------------- Windows work files (f21, SPEC-F21-02, MR-171, MR-174)
// The one place for the Windows rules of the work-file code, the recovery pass, inspect's scratch folder and the held walk
// Every branch asks `windowsFileRules`, the same switch as `ownerOnlyModeEnforced`.

/** True where the Windows work-file rules apply (win32): ACL privacy, delete-on-close bodies, retried removals, final paths. */
export function windowsFileRules(options?: PlatformOption): boolean {
  return !ownerOnlyModeEnforced(options);
}

/** libuv's UV_FS_O_TEMPORARY (FILE_FLAG_DELETE_ON_CLOSE). Node does not export it on Windows; never used elsewhere (0x40 is O_CREAT on Linux). */
export const WINDOWS_O_TEMPORARY = 0x40;
/** libuv's UV_FS_O_EXLOCK (no sharing). Only recovery's claim uses it: on the creating open it makes the name removal fail EBUSY (probe P3). */
export const WINDOWS_O_EXLOCK = 0x10000000;
/**
 * macOS's O_EXLOCK (sys/fcntl.h: 0x20; Node does not export it): an open that takes an exclusive flock(2) on the file at once, with
 * O_NONBLOCK failing EAGAIN while another descriptor holds it. Only the witness side file's lock uses it (witness-state-lock.ts),
 * and only on darwin (0x20 is another flag elsewhere). Its holder passes no access mode: openNewFileAtName adds O_WRONLY.
 */
export const DARWIN_O_EXLOCK = 0x20;
/** The first Windows build that removes the name of an open file (Windows 10 version 1709). */
export const WINDOWS_POSIX_DELETE_BUILD = 16299;

/** True when `release` (default `os.release()`, "10.0.<build>") names a Windows build older than 16299. */
export function windowsBuildTooOld(release: string = os.release()): boolean {
  const build = Number(/^\d+\.\d+\.(\d+)/.exec(release)?.[1]);
  return Number.isSafeInteger(build) && build < WINDOWS_POSIX_DELETE_BUILD;
}

/** The tokens Core sets directly on Windows, each for one cause (SPEC-F21-02 section 7.3; EACCOUNT: MR-220 N1; ENOFOLLOW: MR-453). */
export type WindowsWorkToken = "ENOTSUP" | "ENOSYS" | "EBUSY" | "EPERM" | "EACCOUNT" | "ENOFOLLOW";
/**
 * A work-file refusal raised by the Windows helpers below, in the shape of Core's work-file refusals (code READ_UNAVAILABLE,
 * detail {reason: WORK_SPACE_UNAVAILABLE, token}), so every caller and the public mapping see the cause. The message holds
 * no path and no system text.
 */
export class WindowsWorkRefusal extends Error {
  readonly code = "READ_UNAVAILABLE";
  readonly detail: Readonly<{ reason: "WORK_SPACE_UNAVAILABLE"; token: WindowsWorkToken }>;
  constructor(token: WindowsWorkToken) {
    super("WORK_SPACE_UNAVAILABLE");
    this.name = "WindowsWorkRefusal";
    this.detail = Object.freeze({ reason: "WORK_SPACE_UNAVAILABLE" as const, token });
  }
}
/** The token of a `WindowsWorkRefusal`, else undefined. */
export const windowsWorkToken = (error: unknown): WindowsWorkToken | undefined => (error instanceof WindowsWorkRefusal ? error.detail.token : undefined);

// MR-453, MR-455: a work parent or TEMP reached through a junction or link. Windows does not let a standard user's process follow
// some junctions (on the Windows test machine, one that account made itself; one an administrator made is followed): lstat and
// realpath of a path through it fail, and Node reports only UNKNOWN (errno -4094). Node gives no more specific error, and an
// UNKNOWN, or a denial, has other causes too, so ENOFOLLOW is given only on positive evidence, and only on Windows: Node's lstat
// reports a link (a junction or a symbolic link) at the failing path or a folder above it, so the failing operation is at or below
// that link. Its text says the account may not be able to follow it (likely, not proven). A failure with no link seen (an UNKNOWN
// from the lstat itself included) keeps the token it had (OTHER, EACCES), whose Windows next step names a link as one possible
// cause. A junction to a volume-name path is not reported as a link by Node's lstat (probe P9), so it is never seen as one here.
const errorCode = (error: unknown): unknown => (error as { code?: unknown } | null)?.code;
const notFollowed = (cause: unknown): WindowsWorkRefusal => {
  const error = new WindowsWorkRefusal("ENOFOLLOW");
  Object.defineProperty(error, "cause", { value: cause, configurable: true });
  return error;
};
/** MR-453, MR-455: whether Node's lstat positively reports a link (a junction or a symbolic link) at `target` or a folder above
 * it. A folder whose lstat fails (UNKNOWN included) is no evidence either way and is passed over. At most 64 levels; the path
 * module of this host. */
export function windowsLinkOnPath(target: string): boolean {
  let current = resolvePath(target);
  for (let level = 0; level < 64; level++) {
    try { if (fs.lstatSync(current).isSymbolicLink()) return true; }
    catch { /* not evidence: an lstat that fails shows no link */ }
    const up = dirnamePath(current);
    if (up === current) return false;
    current = up;
  }
  return false;
}
/** MR-455: whether a failure to read or resolve `target` (UNKNOWN, EACCES or EPERM) is likely Windows not following a link: only
 * when a link is positively seen at `target` or above it. Never on POSIX. */
export function windowsLinkNotFollowed(error: unknown, target: string): boolean {
  if (!windowsFileRules()) return false;
  const code = errorCode(error);
  return (code === "UNKNOWN" || code === "EACCES" || code === "EPERM") && windowsLinkOnPath(target);
}
/** MR-453: lstat of a work parent; a failure that is likely a link Windows did not follow is the ENOFOLLOW refusal, any other
 * failure is thrown as it was. POSIX: plain lstat. */
export function lstatWorkParent(target: string): fs.BigIntStats {
  try { return fs.lstatSync(target, { bigint: true }); }
  catch (error) { if (windowsLinkNotFollowed(error, target)) throw notFollowed(error); throw error; }
}
/** MR-453, MR-455: the token of a work parent that Windows does not report where it was reached (f21 G2): ENOFOLLOW when it is
 * itself a link or a folder above it is one (seen by lstat), else EACCES (not a folder, an 8.3 short name, a subst or mapped
 * drive, a UNC path). */
export function windowsParentToken(target: string, stat: Readonly<{ isDirectory(): boolean; isSymbolicLink(): boolean }>): "ENOFOLLOW" | "EACCES" {
  return stat.isSymbolicLink() || (stat.isDirectory() && windowsLinkOnPath(target)) ? "ENOFOLLOW" : "EACCES";
}
/** MR-453: before TEMP's final path is taken on Windows, a TEMP that Windows likely will not resolve because of a link on its path
 * is the ENOFOLLOW refusal. Any other failure is left to the caller's own realpath, unchanged. */
export function checkWorkPathFollowed(target: string): void {
  try { fs.realpathSync.native(target); }
  catch (error) { if (windowsLinkNotFollowed(error, target)) throw notFollowed(error); }
}

/**
 * A removal on the work-file path through `retryTransientSync`: on win32 a transient failure that outlasts the budget
 * becomes `WindowsWorkRefusal("EBUSY")`; elsewhere one attempt, its error unchanged. Returns the attempts made.
 */
export function removeWithRetrySync(remove: () => void, options: TransientRetryOptions = {}): number {
  let first: string | undefined;
  const attempt = (): void => { try { remove(); } catch (error) { first ??= errnoOf(error); throw error; } };
  try { return retryTransientSync(attempt, options).attempts; }
  catch (error) {
    if (!isWindowsTransientError(error, options)) throw error;
    // MR-212 L4: a denial (EPERM or EACCES) at the first attempt and at the last, with no sharing violation at either, is not
    // "busy": it keeps its own kind (the EPERM refusal), so the operator is not sent to the antivirus step. Only the first and
    // the last attempts are looked at (MR-220 N4).
    const refusal = first !== "EBUSY" && errnoOf(error) !== "EBUSY" ? new WindowsWorkRefusal("EPERM") : new WindowsWorkRefusal("EBUSY");
    throw Object.defineProperty(refusal, "cause", { value: error, configurable: true });
  }
}

/**
 * Whether Windows reports `path` at the same place it was reached by: `realpathSync.native` equals the resolved
 * path, ignoring letter case, and both are drive-letter paths. False for a junction or symbolic link anywhere on the path
 * (also one Node's lstat does not report, such as a junction to a volume-name target, probe P9), a subst or mapped drive,
 * an 8.3 short name, or a UNC or device path.
 */
export function windowsFinalPathIs(path: string, expected: string = path): boolean {
  let final: string;
  try { final = fs.realpathSync.native(path); } catch { return false; }
  const reported = win32Path.resolve(final), wanted = win32Path.resolve(expected);
  // MR-212 L2: a drive-letter path only. A UNC or device path (\\server\share\…, \\?\…) is refused even when Windows
  // reports it unchanged: a network share is not a local disk (SPEC-F21-02 section 6).
  return DRIVE_LETTER_PATH.test(reported) && DRIVE_LETTER_PATH.test(wanted) && reported.toLowerCase() === wanted.toLowerCase();
}
const DRIVE_LETTER_PATH = /^[A-Za-z]:\\/;

// Section 3A: making a work folder private with icacls.exe and checking it.
const OWNER_RIGHTS = "S-1-3-4", SYSTEM = "S-1-5-18", ADMINISTRATORS = "S-1-5-32-544";
// MR-220 N1: icacls writes LOCAL SERVICE and NETWORK SERVICE as LS and NS (VM probe), so the read-back maps them back.
const ALIASES: Readonly<Record<string, string>> = Object.freeze({ OW: OWNER_RIGHTS, SY: SYSTEM, BA: ADMINISTRATORS, LS: "S-1-5-19", NS: "S-1-5-20" });
const ACL_NOTE = "acl";
/** The largest read-back note accepted (and the largest `acl` the recovery pass removes). */
export const WINDOWS_ACL_NOTE_MAX_BYTES = 4096;
/**
 * How the caller charges the few bytes section 3A reads (the whoami output, a read-back note) to its memory ledger: the
 * buffers are shown for the duration of `use`, which reads and decodes them (MR-191 item 1). Without one they are not charged.
 */
export type WindowsScratch = <T>(buffers: readonly Uint8Array[], use: () => T) => T;
const unscoped: WindowsScratch = (_buffers, use) => use();
// MR-198 (integration with f22's ratchet): a check that fails here gives its cause as a plain sentence (a string, not an
// Error), so the "throw new Error" count of core does not rise; the refusal itself is WindowsWorkRefusal("EPERM").
const notPrivate = (cause?: unknown): WindowsWorkRefusal => {
  const error = new WindowsWorkRefusal("EPERM");
  if (cause !== undefined) Object.defineProperty(error, "cause", { value: cause, configurable: true });
  return error;
};
let userSid: string | undefined;

/** %SystemRoot%\\System32\\<name>; SystemRoot must be a drive-qualified path. */
function systemProgram(name: string): Readonly<{ file: string; root: string }> {
  const root = process.env.SystemRoot ?? process.env.SYSTEMROOT;
  if (typeof root !== "string" || !/^[A-Za-z]:\\/.test(root)) throw notPrivate("SystemRoot is not a drive-qualified path");
  return { file: win32Path.join(root, "System32", name), root };
}
/** One run of a System32 program: no shell, no window, 15 s, an environment of SystemRoot only, every argument separate.
 * Its output is not read through Node (only whoami's, written to a file descriptor the caller gives). */
function runSystemProgram(name: string, args: readonly string[], stdoutFd?: number): void {
  const { file, root } = systemProgram(name);
  const result = childProcess.spawnSync(file, args, { shell: false, windowsHide: true, timeout: 15000, env: { SystemRoot: root }, stdio: ["ignore", stdoutFd ?? "ignore", "ignore"] });
  if (result.error !== undefined || result.status !== 0 || result.signal !== null) throw notPrivate(result.error ?? `${name} exited ${String(result.status)} ${String(result.signal)}`);
}
/** A small note file, held by `fd`, read whole from offset 0 into a dedicated buffer and decoded inside the caller's scratch. */
function readHeldNote(fd: number, encoding: "utf16le" | "latin1", max: number, scratch: WindowsScratch): string {
  const s = fs.fstatSync(fd);
  if (!s.isFile() || s.size > max) throw notPrivate("the note is not a small file");
  const bytes = dedicatedBuffer(s.size);
  return scratch([bytes], () => {
    for (let got = 0; got < bytes.length;) {
      const n = fs.readSync(fd, bytes, got, bytes.length - got, got);
      if (n <= 0) throw notPrivate("the note ended early");
      got += n;
    }
    return bytes.toString(encoding);
  });
}
/** Removes a note if it is there (bounded retry: a scanner may hold it for a moment). */
function removeNote(note: string): void {
  if (fs.lstatSync(note, { throwIfNoEntry: false }) !== undefined) removeWithRetrySync(() => fs.unlinkSync(note));
}
/** An icacls note (written by name, in a folder already set private) read whole; then removed, whether or not it could be read. */
function readNote(note: string, encoding: "utf16le" | "latin1", max: number, scratch: WindowsScratch): string {
  try {
    const fd = fs.openSync(note, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try { return readHeldNote(fd, encoding, max, scratch); } finally { closeSync(fd); }
  } finally { removeNote(note); }
}
/** The identities a work folder can be restricted to, by the shape of the SID whoami prints for the process (MR-212 H1,
 * MR-220 N1): a local or domain account (S-1-5-21-a-b-c-rid; a domain group has the same shape, but whoami /user prints the
 * account), a Microsoft Entra ID account (S-1-12-1-a-b-c-d), a virtual service account (S-1-5-80-a-b-c-d-e), an application
 * pool identity (S-1-5-82-a-b-c-d-e), LOCAL SERVICE (S-1-5-19) or NETWORK SERVICE (S-1-5-20). Since H1 the id is read
 * through the held descriptor, so this rule no longer guards against a planted id; it names the identities this works for.
 * Any other id (SYSTEM, a well-known group) is refused with its own cause, EACCOUNT. */
export const WINDOWS_ACCOUNT_SID = /^S-1-(?:(?:5-21|12-1)(?:-[0-9]{1,10}){4}|5-(?:80|82)(?:-[0-9]{1,10}){5}|5-19|5-20)$/;
/** whoami's output, written through `fd` and read back through it. */
function whoamiThrough(fd: number, scratch: WindowsScratch): string {
  runSystemProgram("whoami.exe", ["/user", "/fo", "csv", "/nh"], fd);
  return readHeldNote(fd, "latin1", WINDOWS_ACL_NOTE_MAX_BYTES, scratch);
}
/** This process's user SID, from `whoami.exe /user /fo csv /nh` once per process (MR-191 item 2; forgotten on any section 3A
 * failure). MR-212 H1: the note in `folder` (a folder just made by this process, not yet private) is created with no sharing
 * (0x10000000), whoami writes through that descriptor and its output is read back through the same descriptor from offset
 * 0, so no other process can open, rename or replace the note meanwhile; it is never reopened by name. Then it is closed and
 * removed. The id must be a user account's. */
export function windowsUserSid(folder: string, scratch: WindowsScratch = unscoped): string {
  if (userSid !== undefined) return userSid;
  const note = joinPath(folder, ACL_NOTE);
  let line: string;
  try {
    const fd = fs.openSync(note, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | WINDOWS_O_EXLOCK, 0o600);
    try { line = whoamiThrough(fd, scratch).trim(); } finally { closeSync(fd); }
  } finally { removeNote(note); }
  const fields = line.split(",").map((field) => field.trim().replace(/^"(.*)"$/, "$1"));
  const sids = fields.filter((field) => /^S-1-[0-9-]+$/.test(field));
  if (sids.length !== 1) throw notPrivate("whoami.exe gave no single SID");
  if (!WINDOWS_ACCOUNT_SID.test(sids[0]!)) throw new WindowsWorkRefusal("EACCOUNT");
  return (userSid = sids[0]!);
}
/** MR-212 H1: any section 3A failure forgets the cached id, so the next open asks whoami again. */
const forgetUserSid = (): void => { userSid = undefined; };
type Ace = Readonly<{ type: string; flags: string; rights: string; sid: string }>;
type Acl = Readonly<{ protectedList: boolean; aces: readonly Ace[] }>;
/** One SDDL line of an icacls /save note, parsed. */
function parseSddl(line: string): Acl {
  const sddl = /^D:([A-Z]*)((?:\([^()]*\))+)$/.exec(line);
  if (sddl === null) throw notPrivate("the read-back note holds no access list");
  const aces = [...sddl[2]!.matchAll(/\(([^()]*)\)/g)].map((match) => {
    const parts = match[1]!.split(";");
    if (parts.length !== 6 || parts[3] !== "" || parts[4] !== "") throw notPrivate("an unexpected access entry");
    return Object.freeze({ type: parts[0]!, flags: parts[1]!, rights: parts[2]!, sid: ALIASES[parts[5]!] ?? parts[5]! });
  });
  return Object.freeze({ protectedList: sddl[1]!.includes("P"), aces: Object.freeze(aces) });
}
/**
 * The read-back: `icacls <target> /save <note> [/T]` (UTF-16LE, no byte-order mark, probe P6: name and SDDL lines in pairs;
 * with /T one pair for the target and one for each object below it, names relative to the target's parent). Returns the
 * pairs, the note removed.
 */
function savedAclLines(target: string, note: string, tree: boolean, scratch: WindowsScratch): string[] {
  runSystemProgram("icacls.exe", tree ? [target, "/save", note, "/T"] : [target, "/save", note]);
  const lines = readNote(note, "utf16le", tree ? 16 * WINDOWS_ACL_NOTE_MAX_BYTES : WINDOWS_ACL_NOTE_MAX_BYTES, scratch).split(/\r?\n/);
  if (lines.at(-1) === "") lines.pop();
  if (lines.length < 2 || lines.length % 2 !== 0) throw notPrivate("the read-back note has an unexpected layout");
  return lines;
}
function readBack(target: string, note: string, tree: boolean, scratch: WindowsScratch): ReadonlyMap<string, Acl> {
  const lines = savedAclLines(target, note, tree, scratch);
  const out = new Map<string, Acl>();
  for (let i = 0; i < lines.length; i += 2) out.set(lines[i]!.toLowerCase(), parseSddl(lines[i + 1]!));
  return out;
}

/** LA is machine-relative. Accept it as this user only if this system
 * serializes the full numeric caller SID alone as LA. The empty object
 * is created inside the newly restricted folder and stays open for the
 * observation. Its handle owns deletion. Never edit an existing file. */
function callerWritesAsLA(folder: string, sid: string, scratch: WindowsScratch): boolean {
  if (process.platform !== "win32" || !WINDOWS_ACCOUNT_SID.test(sid)) return false;
  const parent = fs.lstatSync(folder, { bigint: true });
  const root = fs.realpathSync.native(folder);
  if (!parent.isDirectory() || parent.isSymbolicLink() || !sameFolder(root, parent) || !windowsFinalPathIs(root)) return false;
  const name = "id", path = joinPath(root, name), note = joinPath(root, ACL_NOTE);
  const fd = openNewFileAtName(path, 0o600, WINDOWS_O_TEMPORARY);
  try {
    const held = fs.fstatSync(fd, { bigint: true });
    const present = (): boolean => {
      const named = fs.lstatSync(path, { bigint: true });
      return sameFolder(folder, parent) && sameFolder(root, parent) && sameFileIdentity(held, named) && named.dev === parent.dev &&
        named.isFile() && !named.isSymbolicLink() && named.nlink === 1n && named.size === 0n;
    };
    if (!present()) return false;
    runSystemProgram("icacls.exe", [path, "/inheritance:r", "/grant:r", `*${sid}:F`]);
    if (!present()) return false;
    // Use the same save operation and parser as the work folder. This
    // separate read must have exactly one protected, explicit grant.
    const lines = savedAclLines(path, note, false, scratch);
    if (lines.length !== 2 || lines[0]!.toLowerCase() !== name || !present()) return false;
    const probe = parseSddl(lines[1]!);
    const grant = probe.aces[0];
    return probe.protectedList && probe.aces.length === 1 && grant?.type === "A" &&
      grant.flags === "" && grant.rights === "FA" && grant.sid === "LA";
  } finally { closeSync(fd); }
}

/** One observation for a single verification, shared by the run and
 * its parent only. Preserve every entry and every permission. */
function callerTrustees(folder: string, sid: string, scratch: WindowsScratch) {
  let confirmed: boolean | undefined;
  return (acl: Acl | undefined): Acl | undefined => {
    if (!acl?.aces.some(ace => ace.sid === "LA")) return acl;
    confirmed ??= callerWritesAsLA(folder, sid, scratch);
    if (!confirmed) return acl;
    return { protectedList: acl.protectedList, aces: acl.aces.map(ace =>
      ace.sid === "LA" ? { ...ace, sid } : ace) };
  };
}

/** Exactly the four entries of section 3A (pinned from probe P6): protected, all allow, none inherited, OICI. */
function exactlyPrivate(acl: Acl | undefined, sid: string): boolean {
  if (acl === undefined) return false;
  const wanted = new Map([[sid, "FA"], [SYSTEM, "FA"], [ADMINISTRATORS, "FA"], [OWNER_RIGHTS, "RC"]]);
  if (!acl.protectedList || acl.aces.length !== 4) return false;
  for (const ace of acl.aces) {
    if (ace.type !== "A" || ace.flags !== "OICI" || wanted.get(ace.sid) !== ace.rights) return false;
    wanted.delete(ace.sid);
  }
  return wanted.size === 0;
}
/** A caller's folder: every entry allows, and names only this user, SYSTEM, Administrators or owner rights (inherited entries accepted). */
function onlyPrivateNames(acl: Acl | undefined, sid: string): boolean {
  return acl !== undefined && acl.aces.length > 0 && acl.aces.every((ace) => ace.type === "A" && [sid, SYSTEM, ADMINISTRATORS, OWNER_RIGHTS].includes(ace.sid));
}
const sameFolder = (path: string, identity: Readonly<{ dev: bigint; ino: bigint }>): boolean => {
  const now = fs.lstatSync(path, { bigint: true, throwIfNoEntry: false });
  return now !== undefined && now.isDirectory() && !now.isSymbolicLink() && now.dev === identity.dev && now.ino === identity.ino;
};
/** MR-212 L6: at most `limit` names of `folder`, read one at a time (a caller's parent may hold any number). */
function firstNames(folder: string, limit: number): string[] {
  const stream = fs.opendirSync(folder, { bufferSize: 1 });
  const names: string[] = [];
  try {
    while (names.length < limit) { const entry = stream.readSync(); if (entry === null) break; names.push(entry.name); }
    return names;
  } finally { stream.closeSync(); }
}
/** Removes the note and the folder just made (by identity) after a failure; what cannot be removed is left for the next pass. */
function dropFolder(folder: string, identity: Readonly<{ dev: bigint; ino: bigint }>): void {
  const note = joinPath(folder, ACL_NOTE);
  try { if (fs.lstatSync(note, { throwIfNoEntry: false }) !== undefined) fs.unlinkSync(note); } catch { /* left for the next pass */ }
  try { if (sameFolder(folder, identity)) fs.rmdirSync(folder); } catch { /* left for the next pass */ }
}

/**
 * Section 3A's "set" for a folder this process has just made (mkdtemp): drop what it inherited and allow full control to
 * this user, SYSTEM and Administrators, and read-permissions only to owner rights. One icacls run (and, once per process,
 * whoami). On failure the folder is removed and `WindowsWorkRefusal("EPERM")` is thrown. The caller reads it back
 * (`makeWindowsFolderPrivate` or `verifyWindowsRun`) before anything is put in it.
 */
export function setWindowsFolderPrivate(folder: string, scratch: WindowsScratch = unscoped): void {
  const identity = fs.lstatSync(folder, { bigint: true });
  try {
    const sid = windowsUserSid(folder, scratch);
    runSystemProgram("icacls.exe", [folder, "/inheritance:r", "/grant:r", `*${sid}:(OI)(CI)F`, `*${SYSTEM}:(OI)(CI)F`, `*${ADMINISTRATORS}:(OI)(CI)F`, `*${OWNER_RIGHTS}:(OI)(CI)(RC)`]);
  } catch (error) {
    forgetUserSid();
    dropFolder(folder, identity);
    throw error instanceof WindowsWorkRefusal ? error : notPrivate(error);
  }
}
/** Section 3A for a folder made to hold others (a W, E, I or F parent): set, then read back alone and require exactly the
 * four entries. Two icacls runs plus two for LA only. */
export function makeWindowsFolderPrivate(folder: string, scratch: WindowsScratch = unscoped): void {
  setWindowsFolderPrivate(folder, scratch);
  const identity = fs.lstatSync(folder, { bigint: true });
  try {
    const acl = readBack(folder, joinPath(folder, ACL_NOTE), false, scratch).get(win32Path.basename(folder).toLowerCase());
    const sid = windowsUserSid(folder, scratch);
    const normalize = callerTrustees(folder, sid, scratch);
    if (!exactlyPrivate(normalize(acl), sid) || !sameFolder(folder, identity)) throw notPrivate("the folder's access list is not the four entries");
  } catch (error) {
    forgetUserSid();
    dropFolder(folder, identity);
    throw error instanceof WindowsWorkRefusal ? error : notPrivate(error);
  }
}
/**
 * The read-back before a run folder is used (MR-174(2); no verdict is cached, MR-191 item 2): the run's list must be exactly
 * the four entries; the parent's list exactly the four too when this open made it (`parentMade`), else (a caller's parent,
 * or an E, I or F parent made earlier) every entry allows and names only this user, SYSTEM, Administrators or owner rights.
 * When the parent holds nothing but the run, one `icacls <parent> /save <run>\\acl /T` reads both (the note's own line is
 * ignored); otherwise the parent and the run are read back one after the other. The run is set already
 * (`setWindowsFolderPrivate`). On failure the note is removed and `WindowsWorkRefusal("EPERM")` is thrown; the caller
 * removes the run (and a parent it made) by identity.
 */
export function verifyWindowsRun(parent: string, run: string, parentMade: boolean, scratch: WindowsScratch = unscoped): void {
  try {
    const sid = windowsUserSid(run, scratch);
    const parentName = win32Path.basename(parent).toLowerCase(), runName = win32Path.basename(run).toLowerCase(), note = joinPath(run, ACL_NOTE);
    const children = firstNames(parent, 2);
    let parentAcl: Acl | undefined, runAcl: Acl | undefined;
    const tree = children.length === 1 && children[0]!.toLowerCase() === runName ? readBack(parent, note, true, scratch) : undefined;
    if (tree !== undefined && [...tree.keys()].every((name) => name === parentName || name === parentName + "\\" + runName || name === parentName + "\\" + runName + "\\" + ACL_NOTE)) {
      parentAcl = tree.get(parentName); runAcl = tree.get(parentName + "\\" + runName);
    } else {
      parentAcl = readBack(parent, note, false, scratch).get(parentName);
      runAcl = readBack(run, note, false, scratch).get(runName);
    }
    const normalize = callerTrustees(run, sid, scratch);
    parentAcl = normalize(parentAcl);
    runAcl = normalize(runAcl);
    if (!(parentMade ? exactlyPrivate(parentAcl, sid) : onlyPrivateNames(parentAcl, sid))) throw notPrivate("the parent folder admits another account");
    if (!exactlyPrivate(runAcl, sid)) throw notPrivate("the run folder's access list is not the four entries");
  } catch (error) {
    forgetUserSid();
    const note = joinPath(run, ACL_NOTE);
    try { if (fs.lstatSync(note, { throwIfNoEntry: false }) !== undefined) fs.unlinkSync(note); } catch { /* left for the next pass */ }
    throw error instanceof WindowsWorkRefusal ? error : notPrivate(error);
  }
}

// ---------------------------------------------------------------- Windows rotation publication helper (f24, SPEC-F24-06)
// On Windows only: a key rotation with signed dispositions replaces the open history by one POSIX-semantics rename made by a
// short-lived Windows PowerShell child (design A2). The two texts are constants, pinned by sha256 in the tests; the child gets
// constant arguments, the System32 working folder and an environment built here and nowhere else. Never used off Windows.

/** The one helper text (SPEC-F24-06): modes check, publish, approval and request, read from IRX_MODE. */
/**
 * MR-280, MR-281 (SPEC-F26B-03): what the helper found about file ids in this process.
 *  - per checked object (the 32-bit dev and the 64-bit index Node stat'ed): the full volume serial and the id check;
 *  - per 32-bit dev: whether its filesystem gives tagged ids (ReFS, Dev Drive) or the NTFS form (a dev seen with both counts as
 *    tagged). On a tagged volume the 64-bit id libuv reads is Windows' packing of the 128-bit id, exact for the measured tags
 *    3 to 7 (measured on ReFS, Windows 11 25H2, 2 and 3 Dec 2026).
 */
export type WindowsIdVerdict = Readonly<{ vol64: string; tagged: boolean; check: number }>;
const windowsIdVerdicts = new Map<string, WindowsIdVerdict>();
const windowsDevForms = new Map<string, "tagged" | "ntfs">();
export function noteWindowsIdVerdict(dev: string, ino: string, verdict: WindowsIdVerdict): void {
  windowsIdVerdicts.set(dev + ":" + ino, Object.freeze({ ...verdict }));
  if (verdict.check === 0 || verdict.check === 2) windowsDevForms.set(dev, verdict.tagged || windowsDevForms.get(dev) === "tagged" ? "tagged" : "ntfs");
}
export function windowsIdVerdict(dev: bigint | string, ino: bigint | string): WindowsIdVerdict | undefined { return windowsIdVerdicts.get(String(dev) + ":" + String(ino)); }
/** The tags of the 64-bit id that decode exactly (measured): its top 4 bits. */
export const WINDOWS_EXACT_ID_TAGS: readonly number[] = Object.freeze([3, 4, 5, 6, 7]);
/**
 * MR-281 1, a PARTIAL narrowing for ReFS and Dev Drive (Astra's P9 review and her patch review, 10 Dec 2026): may an in-process
 * check treat this 64-bit id as exact? Not Windows: yes. A 32-bit device on which the helper has read only plain-form ids
 * ("ntfs"): yes. A device on which the helper has read a ReFS-form (tagged) id: no, for every id on it, the helper-checked one
 * included (Windows does not promise that the 64-bit id identifies a file there). A device this process has no reading for: any
 * id whose top 4 bits are below 8, as before (on NTFS those bits are the top of the MFT sequence number, so this refuses only a
 * sequence number of 0x8000 or more; P14: "only 0" refused about 6% of new files on a long-used NTFS volume). This classifies id
 * FORMS, not file systems: the helper does not read the file system's name, and the classification is keyed by the 32-bit device
 * number, so on a device with no helper reading a ReFS or Dev Drive id whose top 4 bits are 0 to 7 is still accepted (known issue
 * 128). Callers count a non-exact id as a different file.
 */
export function windowsInoExact(dev: bigint, ino: bigint, platform: string = process.platform): boolean {
  if (platform !== "win32") return true;
  // MR-308 (audit M5): the helper's verdict for this very object decides first: a failed packing check is never exact.
  const own = windowsIdVerdicts.get(dev.toString() + ":" + ino.toString());
  if (own !== undefined && own.check !== 0) return false;
  const tag = Number(ino >> 60n), form = windowsDevForms.get(dev.toString());
  if (form === "ntfs") return true;
  if (form === "tagged") return false;
  return tag < 8;
}
/** The helper's Info() check, mirrored for tests: 0 exact, 2 a tag outside the measured set, 3 not the 128-bit id's packing. */
export function windowsIdPackingCheck(index: bigint, fileIdLow: bigint, fileIdHigh: bigint): 0 | 2 | 3 {
  if (fileIdHigh === 0n) return fileIdLow === index ? 0 : 3;
  let tag = 3n;
  while (tag < 16n && (fileIdHigh >> (4n * tag)) !== 0n) tag += 1n;
  if (tag > 7n) return 2;
  if (fileIdLow >= (1n << (60n - 4n * tag))) return 3;
  return ((tag << 60n) | (fileIdLow << (4n * tag)) | fileIdHigh) === index ? 0 : 3;
}
/** MR-281 1: one identity comparison for the in-process checks: same dev, same index, and the index exact on Windows. */
export function sameFileIdentity(a: Readonly<{ dev: bigint; ino: bigint }>, b: Readonly<{ dev: bigint; ino: bigint }>, platform: string = process.platform): boolean {
  return a.dev === b.dev && a.ino === b.ino && windowsInoExact(a.dev, a.ino, platform);
}
export const WINDOWS_ROTATION_HELPER_TEXT = "$PSModuleAutoLoadingPreference='None'\n$ErrorActionPreference='Stop'\nfunction Q($c,$e){ exit ($c*100000+$e) }\n$lm=[string]$ExecutionContext.SessionState.LanguageMode\nif($lm -ne 'FullLanguage'){ if($lm -eq 'ConstrainedLanguage'){ Q 20 1 }; if($lm -eq 'RestrictedLanguage'){ Q 20 2 }; Q 20 3 }\n# MR-308: after the language-mode check, Q also prints the raw NTSTATUS of a failed native call (diagnostics).\n$global:nt=0\nfunction Q($c,$e){ if($global:nt -ne 0){ try{ [Console]::Out.WriteLine('nt '+('{0:x8}' -f $global:nt)); [Console]::Out.Flush() }catch{} }; exit ($c*100000+$e) }\n$global:err=0\n$mode=$env:IRX_MODE\ntry{\n$M=[Runtime.InteropServices.Marshal]\n$ab=[AppDomain]::CurrentDomain.DefineDynamicAssembly([Reflection.AssemblyName]::new('irx'),[Reflection.Emit.AssemblyBuilderAccess]::Run)\n$tb=$ab.DefineDynamicModule('irx').DefineType('K','Public,Class')\nfunction Def($name,$ret,$ps,$lib='kernel32.dll'){\n $m=$tb.DefinePInvokeMethod($name,$lib,'Public,Static,PinvokeImpl','Standard',$ret,[Type[]]$ps,'Winapi','Unicode')\n $m.SetImplementationFlags(128)\n}\nDef 'CreateFileW' ([IntPtr]) @([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])\nDef 'CloseHandle' ([bool]) @([IntPtr])\nDef 'GetLastError' ([uint32]) @()\nDef 'NtSetInformationFile' ([int]) @([IntPtr],[IntPtr],[IntPtr],[uint32],[int]) 'ntdll.dll'\nDef 'NtCreateFile' ([int]) @([IntPtr],[uint32],[IntPtr],[IntPtr],[IntPtr],[uint32],[uint32],[uint32],[uint32],[IntPtr],[uint32]) 'ntdll.dll'\nDef 'RtlNtStatusToDosError' ([uint32]) @([int]) 'ntdll.dll'\nDef 'GetFileInformationByHandle' ([bool]) @([IntPtr],[IntPtr])\nDef 'GetFileInformationByHandleEx' ([bool]) @([IntPtr],[int],[IntPtr],[uint32])\nDef 'SetFileInformationByHandle' ([bool]) @([IntPtr],[int],[IntPtr],[uint32])\nDef 'ConvertStringSecurityDescriptorToSecurityDescriptorW' ([bool]) @([string],[uint32],[IntPtr],[IntPtr]) 'advapi32.dll'\nDef 'LocalFree' ([IntPtr]) @([IntPtr])\nDef 'GetVolumeInformationByHandleW' ([bool]) @([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr],[IntPtr],[IntPtr],[uint32])\nDef 'WTSQuerySessionInformationW' ([bool]) @([IntPtr],[int],[int],[IntPtr],[IntPtr]) 'wtsapi32.dll'\nDef 'WTSFreeMemory' ([void]) @([IntPtr]) 'wtsapi32.dll'\n$T=$tb.CreateType()\n$buf=$M::AllocHGlobal(1024)\n}catch{ Q 20 0 }\n$ps=[IntPtr]::Size\nfunction Z(){ for($i=0;$i -lt 1024;$i+=8){ $M::WriteInt64($buf,$i,0) } }\nfunction Open($p,$acc){\n $h=$T::CreateFileW($p,$acc,7,[IntPtr]::Zero,3,2097152,[IntPtr]::Zero)\n if($h.ToInt64() -eq -1){ $global:err=$T::GetLastError(); return $null }\n return $h\n}\nfunction Own($p){\n $h=Open $p 131200\n if($h -eq $null){ if($global:err -eq 2){ return $null }; return '||0' }\n $sh=[Microsoft.Win32.SafeHandles.SafeFileHandle]::new($h,$true)\n $rp='0'; $vi='||1'\n try{\n  $i=Info $h\n  if($i -ne $null){ $vi=$i[0]+'|'+$i[1]+'|'+$i[4]; if((([int64]$i[3]) -band 1024) -ne 0){ $rp='1' } }\n  $fs=[IO.FileStream]::new($sh,[IO.FileAccess]::Read)\n  $ow=$fs.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier])\n  return ($ow.Value+'|'+(Nm $ow)+'|'+$rp+'|'+$vi)\n }catch{ return ('||'+$rp+'|'+$vi) }finally{ $sh.Dispose() }\n}\n# MR-308 (audit H1, design A): the history opened RELATIVE to the verified folder handle, with data-read, read-attributes and DELETE\n# access and NO delete sharing: while it is held no other process can rename, delete or replace the history (each needs DELETE on it).\n# 1114241 = DELETE|SYNCHRONIZE|FILE_READ_ATTRIBUTES|FILE_READ_DATA; share 3 = READ|WRITE; FILE_OPEN; 2097248 = FILE_OPEN_REPARSE_POINT|\n# FILE_NON_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT; OBJ_CASE_INSENSITIVE (64). x64 layouts (the helper runs on x64 only).\nfunction OpenRel($root,$name){\n $nb=[Text.Encoding]::Unicode.GetBytes($name)\n $us=$M::AllocHGlobal(16); $nm=$M::AllocHGlobal($nb.Length+2); $M::Copy($nb,0,$nm,$nb.Length); $M::WriteInt16($nm,$nb.Length,0)\n $M::WriteInt64($us,0,0); $M::WriteInt16($us,0,$nb.Length); $M::WriteInt16($us,2,$nb.Length+2); $M::WriteIntPtr($us,8,$nm)\n $oa=$M::AllocHGlobal(48); for($i=0;$i -lt 48;$i+=8){ $M::WriteInt64($oa,$i,0) }\n $M::WriteInt32($oa,0,48); $M::WriteIntPtr($oa,8,$root); $M::WriteIntPtr($oa,16,$us); $M::WriteInt32($oa,24,64)\n $io=$M::AllocHGlobal(16); $M::WriteInt64($io,0,0); $M::WriteInt64($io,8,0); $hp=$M::AllocHGlobal(8); $M::WriteInt64($hp,0,0)\n $st=$T::NtCreateFile($hp,1114241,$oa,$io,[IntPtr]::Zero,0,3,1,2097248,[IntPtr]::Zero,0)\n $h=$M::ReadIntPtr($hp)\n $M::FreeHGlobal($hp); $M::FreeHGlobal($io); $M::FreeHGlobal($oa); $M::FreeHGlobal($us); $M::FreeHGlobal($nm)\n if($st -ne 0){ $global:nt=$st; $global:err=$T::RtlNtStatusToDosError($st); return $null }\n return $h\n}\nfunction OpenDir($p){\n $h=$T::CreateFileW($p,128,7,[IntPtr]::Zero,3,35651584,[IntPtr]::Zero)\n if($h.ToInt64() -eq -1){ $global:err=$T::GetLastError(); return $null }\n return $h\n}\nfunction Info($h){\n Z\n if(-not $T::GetFileInformationByHandle($h,$buf)){ $global:err=$T::GetLastError(); return $null }\n $vol=$M::ReadInt64($buf,28) -band 4294967295\n $hi=$M::ReadInt64($buf,44) -band 4294967295\n $lo=$M::ReadInt64($buf,48) -band 4294967295\n $id=([uint64]$hi -shl 32) -bor [uint64]$lo\n $xc=1\n if($T::GetFileInformationByHandleEx($h,18,[IntPtr]($buf.ToInt64()+512),24)){\n  $fl=[BitConverter]::ToUInt64([BitConverter]::GetBytes($M::ReadInt64($buf,520)),0)\n  $fh=[BitConverter]::ToUInt64([BitConverter]::GetBytes($M::ReadInt64($buf,528)),0)\n  if($fh -eq 0){ if($fl -eq $id){ $xc=0 }else{ $xc=3 } }\n  else{\n   $tg=3; while($tg -lt 16 -and ($fh -shr (4*$tg)) -ne 0){ $tg++ }\n   if($tg -gt 7){ $xc=2 }\n   elseif($fl -ge ([uint64]1 -shl (60-4*$tg))){ $xc=3 }\n   elseif(((([uint64]$tg) -shl 60) -bor ($fl -shl (4*$tg)) -bor $fh) -eq $id){ $xc=0 }else{ $xc=3 }\n  }\n }\n $v64=''; $tagged=0\n if($xc -ne 1){ $v64=([BitConverter]::ToUInt64([BitConverter]::GetBytes($M::ReadInt64($buf,512)),0)).ToString(); if($M::ReadInt64($buf,528) -ne 0){ $tagged=1 } }\n return ,@($vol.ToString(),$id.ToString(),$M::ReadInt64($buf,4),$M::ReadInt32($buf,0),$xc,$v64,$tagged)\n}\nfunction RenameH($h,$base,$rootH){\n $b=[Text.Encoding]::Unicode.GetBytes($base)\n $root=4; if($ps -eq 8){ $root=8 }\n $lenOff=$root+$ps; $nameOff=$lenOff+4\n $sz=$nameOff+$b.Length+8\n $p=$M::AllocHGlobal($sz)\n for($i=0;$i -lt $sz;$i++){ $M::WriteByte($p,$i,0) }\n $M::WriteInt32($p,0,3)\n $M::WriteIntPtr($p,$root,$rootH)\n $M::WriteInt32($p,$lenOff,$b.Length)\n $M::Copy($b,0,[IntPtr]($p.ToInt64()+$nameOff),$b.Length)\n $io=$M::AllocHGlobal(16)\n $st=$T::NtSetInformationFile($h,$io,$p,[uint32]($nameOff+$b.Length+4),65)\n $ok=($st -eq 0)\n if(-not $ok){ $global:nt=$st; $global:err=$T::RtlNtStatusToDosError($st) }\n $M::FreeHGlobal($io)\n $M::FreeHGlobal($p)\n return $ok\n}\nfunction SetCre($h,$ft){\n Z; $M::WriteInt64($buf,0,$ft)\n if(-not $T::SetFileInformationByHandle($h,0,$buf,40)){ $global:err=$T::GetLastError(); return $false }\n Z\n if(-not $T::GetFileInformationByHandleEx($h,0,$buf,40)){ $global:err=$T::GetLastError(); return $false }\n return ($M::ReadInt64($buf,0) -eq $ft)\n}\nfunction VolOk($h){\n Z\n if(-not $T::GetVolumeInformationByHandleW($h,[IntPtr]::Zero,0,[IntPtr]::Zero,[IntPtr]::Zero,$buf,[IntPtr]::Zero,0)){ return $false }\n $flags=$M::ReadInt32($buf,0)\n Z\n $remote=$T::GetFileInformationByHandleEx($h,13,$buf,116)\n return ((($flags -band 1024) -ne 0) -and (-not $remote))\n}\nfunction Busy($e){ return (@(32,33,1224) -contains $e) }\nfunction Trial($dir){\n $r=[guid]::NewGuid().ToString('N').Substring(0,8)\n $an='.rotation.pending.json.trial-'+$env:IRX_PID+'-'+$r+'-a'; $bn='.rotation.pending.json.trial-'+$env:IRX_PID+'-'+$r+'-b'\n $a=$dir+'\\'+$an; $b=$dir+'\\'+$bn\n $sh=[IO.FileShare]'ReadWrite, Delete'\n $fa=$null;$fb=$null;$hb=$null;$ha=$null;$cls=0;$e=0;$rh=OpenDir $dir\n try{\n  $fa=[IO.FileStream]::new($a,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::DeleteOnClose)\n  $fb=[IO.FileStream]::new($b,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::DeleteOnClose)\n  $hb=[IO.FileStream]::new($b,[IO.FileMode]::Open,[IO.FileAccess]::Read,$sh)\n  $ha=Open $a 65920\n  if($ha -eq $null){ $e=$global:err; if(Busy $e){$cls=22}elseif($e -eq 5){$cls=26}else{$cls=23} }\n  else{\n   $i1=Info $ha\n   if(-not (RenameH $ha $bn $rh)){ $e=$global:err; if(Busy $e){$cls=22}elseif($e -eq 5){$cls=26}else{$cls=23} }\n   elseif(-not (SetCre $ha $i1[2])){ $e=$global:err; $cls=23 }\n  }\n }catch{ $x=$_.Exception; while($x.InnerException -ne $null){ $x=$x.InnerException }; $e=$x.HResult -band 65535; if(Busy $e){$cls=22}elseif($e -eq 5){$cls=26}else{$cls=23} }\n if($ha -ne $null){ [void]$T::CloseHandle($ha) }\n if($rh -ne $null){ [void]$T::CloseHandle($rh) }\n foreach($s in @($hb,$fb,$fa)){ if($s -ne $null){ $s.Close() } }\n return ,@($cls,$e)\n}\nfunction Hx($s){ $o=''; foreach($x in [Text.Encoding]::UTF8.GetBytes([string]$s)){ $o+=$x.ToString('x2') }; return $o }\nfunction KeyName($sid,$path){\n $o=''; foreach($x in [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+[char]10+$path))){ $o+=$x.ToString('x2') }; return $o\n}\n$BA='S-1-5-32-544'; $SY='S-1-5-18'\nfunction Trusted($k){\n $a=$k.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner, Access')\n $o=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value\n if($o -ne $BA -and $o -ne $SY){ return $false }\n foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){\n  $id=$r.IdentityReference.Value\n  if($r.AccessControlType -eq 'Allow' -and $id -ne $BA -and $id -ne $SY -and (([int64]$r.RegistryRights) -band 1343029286) -ne 0){ return $false }\n }\n return $true\n}\n$HK=$null\nfunction Store(){\n $script:HK=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')\n $k=$null\n foreach($p in @('SOFTWARE\\IronTrellis','SOFTWARE\\IronTrellis\\WindowsHelper','SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals')){\n  $k=$script:HK.OpenSubKey($p)\n  if($k -eq $null){ return ,@('absent',$p,$null) }\n  if(-not (Trusted $k)){ return ,@('untrusted',$p,$null) }\n }\n return ,@('trusted','',$k)\n}\nfunction Snap($s){\n $h=@{}; foreach($v in $s.GetValueNames()){ $h[$v]=[string]$s.GetValue($v) }\n return $h\n}\nfunction Same($a,$b){\n if($a.Count -ne $b.Count){ return $false }\n foreach($k in $a.Keys){ if(-not $b.ContainsKey($k) -or $b[$k] -cne $a[$k]){ return $false } }\n return $true\n}\n# H2: the approval step writes a row value by value, so a row counts only when two whole reads (names and values) agree; else it\n# is 'unsettled', which every caller treats as it treats 'untrusted' (fail closed).\nfunction Rec($ak,$name){\n $s=$ak.OpenSubKey($name)\n if($s -eq $null){ return $null }\n if(-not (Trusted $s)){ return 'untrusted' }\n for($i=0;$i -lt 5;$i++){ $a=Snap $s; $b=Snap $s; if(Same $a $b){ return $a }; [Threading.Thread]::Sleep(20) }\n return 'unsettled'\n}\n$me=''; $mg=''; $cn=''; $now=0\nfunction Ident(){\n $script:me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value\n $script:cn=[Environment]::MachineName\n $script:now=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()\n try{ $script:mg=[string]([Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')).OpenSubKey('SOFTWARE\\Microsoft\\Cryptography').GetValue('MachineGuid') }catch{ $script:mg='' }\n}\nfunction Mine($r){\n if($r -eq $null -or $r -is [string]){ return $false }\n if($r['version'] -ne '1' -or $mg -eq '' -or $r['machine'] -ne $mg -or $r['computer'] -ne $cn){ return $false }\n if(-not [string]::Equals($r['path'],$env:IRX_SCOPE,[StringComparison]::Ordinal)){ return $false }\n return ($r['account'] -eq $me -or $r['account'] -eq '*')\n}\nfunction Valid($r){\n if(-not (Mine $r)){ return $false }\n # MR-396: a prompt's grant (it has a request id) authorizes only as the covering approval the parent accepted.\n if($r['request'] -and $r['id'] -ne $env:IRX_COVER_ID){ return $false }\n if($r['tomb'] -or $r['helper'] -ne $env:IRX_HELPER_SHA){ return $false }\n if(-not $r['vol64'] -or $r['vol64'] -ne $env:IRX_VOL64 -or -not $r['dir'] -or $r['dir'] -ne $env:IRX_DIR_ID){ return $false }\n if($r['kind'] -eq 'always'){ return $true }\n if($r['kind'] -ne 'once'){ return $false }\n return ($r['vol'] -eq $env:IRX_HIST_VOL -and $r['fid'] -eq $env:IRX_HIST_ID -and [int64]$r['expires'] -gt $now)\n}\nfunction Cover($r){\n if(-not $env:IRX_COVER_ID -or -not (Mine $r)){ return $false }\n if($r['id'] -ne $env:IRX_COVER_ID){ return $false }\n if($r['tomb'] -and [int64]$r['tomb'] -le [int64]$env:IRX_PREP_AT){ return $false }\n return $true\n}\nfunction Gate(){\n Ident\n $s=Store\n if($s[0] -ne 'trusted'){ return 0 }\n $a=Rec $s[2] (KeyName $me $env:IRX_SCOPE); $b=Rec $s[2] (KeyName '*' $env:IRX_SCOPE)\n if((Valid $a) -or (Valid $b)){ return 1 }\n if((Cover $a) -or (Cover $b)){ return 2 }\n return 0\n}\nfunction Nm($sid){ try{ return $sid.Translate([Security.Principal.NTAccount]).Value }catch{ return '' } }\nif($mode -eq 'approval'){\n $o=[Console]::Out\n function L($t,$k,$v){ $o.WriteLine($t+' '+(Hx $k)+' '+(Hx $v)) }\n try{\n  Ident\n  $id=[Security.Principal.WindowsIdentity]::GetCurrent()\n  L 'me' 'sid' $me; L 'me' 'name' $id.Name\n  $sess=[Diagnostics.Process]::GetCurrentProcess().SessionId\n  L 'me' 'session' $sess; L 'me' 'interactive' ([Environment]::UserInteractive)\n  Z; $st=-1\n  if($T::WTSQuerySessionInformationW([IntPtr]::Zero,$sess,8,$buf,[IntPtr]($buf.ToInt64()+16))){ $p=$M::ReadIntPtr($buf,0); $st=$M::ReadInt32($p); $T::WTSFreeMemory($p) }\n  L 'me' 'connect' $st\n  L 'me' 'machine' $mg; L 'me' 'computer' $cn; L 'me' 'now' $now\n  $sp=$env:IRX_SCOPE; if($env:IRX_SCOPE_OPEN){ $sp=$env:IRX_SCOPE_OPEN }\n  $vh=Open $sp 128\n  if($vh -ne $null){ $vi=Info $vh; [void]$T::CloseHandle($vh); if($vi -ne $null){ L 'id' 'check' $vi[4]; L 'id' 'vol64' $vi[5]; L 'id' 'tagged' $vi[6]; L 'id' 'vol' $vi[0]; L 'id' 'ino' $vi[1] } }\n  $pd=[Environment]::GetFolderPath('CommonApplicationData')\n  L 'me' 'programdata' $pd\n  $s=Store\n  L 'store' 'state' $s[0]; L 'store' 'key' $s[1]\n  $also=@()\n  if($env:IRX_ALSO){ try{ if($env:IRX_ALSO -match '^S-1-[0-9-]+$'){ $also=@($env:IRX_ALSO) } else { $also=@(([Security.Principal.NTAccount]::new($env:IRX_ALSO)).Translate([Security.Principal.SecurityIdentifier]).Value) } }catch{ $also=@() } }\n  foreach($a in $also){ L 'me' 'also' $a }\n  if($s[0] -eq 'trusted'){\n   $n=0\n   foreach($w in (@($me,'*')+$also)){\n    $kn=KeyName $w $env:IRX_SCOPE; $r=Rec $s[2] $kn\n    if($r -is [string]){ L 'store' 'state' 'untrusted'; L 'store' 'key' ('SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals\\'+$kn) }\n    elseif($r -ne $null){ foreach($k in $r.Keys){ L ('r'+$n) $k $r[$k] }; L ('r'+$n) 'key' $kn; $n++ }\n   }\n  }\n  $rd=$pd+'\\IronTrellis\\operator-records'\n  foreach($f in @(($pd+'\\IronTrellis'),$rd)){\n   if([IO.Directory]::Exists($f)){\n    $rp=0; try{ if(([int][IO.File]::GetAttributes($f) -band 1024) -ne 0){ $rp=1 } }catch{ }\n    try{ $ow=[IO.Directory]::GetAccessControl($f,[Security.AccessControl.AccessControlSections]'Owner').GetOwner([Security.Principal.SecurityIdentifier]); L 'folder' $f ($ow.Value+'|'+(Nm $ow)+'|'+$rp) }catch{ L 'folder' $f ('||'+$rp) }\n   }\n  }\n  if([IO.Directory]::Exists($rd)){\n   $mine=$me+'.jsonl'\n   $ow=Own ($rd+'\\'+$mine)\n   if($ow -ne $null){ L 'file' $mine $ow }\n   $all=$null\n   try{ $all=[IO.Directory]::GetFiles($rd,'*.jsonl') }catch{ L 'list' 'unlisted' '1' }\n   if($all -ne $null){\n    $n=0\n    foreach($fi in $all){\n     $nm=[IO.Path]::GetFileName($fi)\n     if($nm -ieq $mine){ continue }\n     if($n -ge 256){ break }; $n++\n     $ow=Own $fi\n     if($ow -eq $null){ $ow='||0' }\n     L 'file' $nm $ow\n    }\n   }\n  }\n  $o.Flush()\n }catch{ Q 24 0 }\n exit 0\n}\nif($mode -eq 'request'){\n # MR-388: the helper keeps its own limit on Windows' answer (IRX_REQ_LIMIT_MS, below the parent's backstop). Windows is asked in a\n # second runspace (Process.Start with the runas verb returns only once Windows' prompt was answered or closed). If that call has\n # not returned in time the request is abandoned: its argument file is deleted (a late Yes cannot act on it: the step reads the\n # file, and checks it again just before it writes) and the helper ends with class 29, 1460 (ERROR_TIMEOUT), not killed.\n $lim=0\n if(-not [int]::TryParse([string]$env:IRX_REQ_LIMIT_MS,[ref]$lim) -or $lim -lt 1){ Q 31 0 }\n $box=[hashtable]::Synchronized(@{})\n try{\n  $rs=[runspacefactory]::CreateRunspace(); $rs.Open()\n  $ask=[powershell]::Create(); $ask.Runspace=$rs\n  [void]$ask.AddScript({ param($b,$step,$sarg,$root)\n   try{\n    $psi=[Diagnostics.ProcessStartInfo]::new()\n    $psi.FileName=$root+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'\n    $psi.Arguments='-NoProfile -NonInteractive -NoLogo -Command '+[char]34+$step+[char]34+' '+$sarg\n    $psi.UseShellExecute=$true\n    $psi.Verb='runas'\n    $psi.WorkingDirectory=$root+'\\System32'\n    $b.p=[Diagnostics.Process]::Start($psi)\n   }catch{\n    $x=$_.Exception; while($x.InnerException -ne $null){ $x=$x.InnerException }\n    if($x -is [ComponentModel.Win32Exception]){ $b.e=($x.NativeErrorCode -band 65535) }else{ $b.e=-1 }\n   }\n  }.ToString()).AddArgument($box).AddArgument($env:IRX_STEP).AddArgument($env:IRX_STEP_ARG).AddArgument($env:SystemRoot)\n  $ar=$ask.BeginInvoke()\n }catch{ Q 24 0 }\n if(-not $ar.AsyncWaitHandle.WaitOne($lim)){\n  if($env:IRX_ARG_FILE){ try{ [IO.File]::Delete($env:IRX_ARG_FILE) }catch{ } }\n  [Environment]::Exit(2901460)\n }\n if($box.ContainsKey('e')){ if($box.e -ge 0){ Q 29 $box.e }; Q 24 0 }\n if($box.p -ne $null){ $box.p.WaitForExit() }\n exit 0\n}\nif($mode -eq 'record-create'){\n # MR-308 (audit M3): the created file's identity, read on the handle that created it, for the writer to bind its open to.\n function Made($mh){ $mi=Info $mh; if($mi -eq $null){ Q 24 $global:err }; $mo=[Console]::Out; $mo.WriteLine('made '+(Hx 'vol')+' '+(Hx $mi[0])); $mo.WriteLine('made '+(Hx 'ino')+' '+(Hx $mi[1])); $mo.WriteLine('made '+(Hx 'check')+' '+(Hx $mi[4])); $mo.Flush() }\n # MR-283: the file is made with its own security at once: owned by this process's user (an elevated create would otherwise\n # give it to Administrators, and the same account working without elevation could not append), and append-only for its\n # owner through OWNER RIGHTS (which also takes away the owner's implicit right to change the DACL).\n # A create that gives its own security is refused (5) for a non-elevated token under the folder's inheritable\n # OWNER RIGHTS entry; such a token already owns what it makes, so it creates with the folder's inherited security instead\n # (owner this user; OWNER RIGHTS append-only; Users read). Only an elevated token, whose default owner is Administrators, gives its own.\n $wi=[Security.Principal.WindowsIdentity]::GetCurrent(); $u=$wi.User.Value\n if($wi.Owner -ne $null -and $wi.Owner.Value -eq $u){\n  $h=$T::CreateFileW($env:IRX_RECORD,128,7,[IntPtr]::Zero,1,2097280,[IntPtr]::Zero)\n  if($h.ToInt64() -eq -1){ Q 24 $T::GetLastError() }\n  Made $h\n  [void]$T::CloseHandle($h)\n  exit 0\n }\n $pp=$M::AllocHGlobal(8)\n if(-not $T::ConvertStringSecurityDescriptorToSecurityDescriptorW('O:'+$u+'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)(A;;0x12019d;;;OW)',1,$pp,[IntPtr]::Zero)){ Q 24 1 }\n $sd=$M::ReadIntPtr($pp); $sa=$M::AllocHGlobal(24); $M::WriteInt64($sa,0,24); $M::WriteIntPtr($sa,8,$sd); $M::WriteInt64($sa,16,0)\n $h=$T::CreateFileW($env:IRX_RECORD,128,7,$sa,1,2097280,[IntPtr]::Zero)\n $e=$T::GetLastError(); [void]$T::LocalFree($sd); $M::FreeHGlobal($sa); $M::FreeHGlobal($pp)\n if($h.ToInt64() -eq -1){ Q 24 $e }\n Made $h\n [void]$T::CloseHandle($h)\n exit 0\n}\nif($mode -ne 'check' -and $mode -ne 'publish'){ Q 24 0 }\n$g=0\ntry{ $g=Gate }catch{ $g=0 }\nif($g -eq 0){ Q 28 0 }\n$ha=$null;$cre=0\nif($mode -eq 'publish'){\n try{ [void][Diagnostics.Process]::GetProcessById([int]$env:IRX_PID) }catch{ Q 24 0 }\n $ha=Open $env:IRX_ARMED 65920\n if($ha -eq $null){ $e=$global:err; if(Busy $e){ Q 22 $e }; Q 21 $e }\n $ia=Info $ha\n if($ia -eq $null){ Q 21 $global:err }\n if($ia[4] -ne 0){ Q 36 $ia[4] }\n if($ia[5] -ne $env:IRX_VOL64){ Q 21 0 }\n if($ia[0] -ne $env:IRX_ARMED_VOL -or $ia[1] -ne $env:IRX_ARMED_ID){ Q 21 0 }\n if($g -eq 2 -and $ia[1] -ne $env:IRX_COVER_FILE){ Q 28 0 }\n $cre=[int64]$env:IRX_SEALED_CRE\n if($ia[2] -ne $cre){ Q 21 0 }\n}\n$dir=$env:IRX_DIR\n# MR-336 (SPEC-H1-01 addendum): the guard's scope by mode. The check child (preparation, and before arming) opens the history\n# with read-attributes only and full sharing, as before the guard: it exits before anything is replaced, so a guard there\n# protects nothing and would only refuse a rotation whenever another program holds the history without delete sharing.\n# The publish child takes the guard: the history opened RELATIVE to the verified folder handle, with data-read,\n# read-attributes and DELETE access and NO delete sharing, held from its identity check until just before its own rename.\nif($mode -eq 'check'){\n $hh=Open $env:IRX_HIST 128\n if($hh -eq $null){ Q 25 $global:err }\n}else{\n $rootH=OpenDir $dir\n if($rootH -eq $null){ Q 24 $global:err }\n $id=Info $rootH\n if($id -eq $null -or $id[0] -ne $env:IRX_DIR_VOL -or $id[1] -ne $env:IRX_DIR_ID){ Q 25 0 }\n if($id[4] -ne 0){ Q 36 $id[4] }\n if($id[5] -ne $env:IRX_VOL64){ Q 25 0 }\n # 1114241 = DELETE|SYNCHRONIZE|FILE_READ_ATTRIBUTES|FILE_READ_DATA; share 3 = READ|WRITE (see OpenRel).\n $hh=OpenRel $rootH $env:IRX_BASE\n # MR-337: access denied (5) is class 26, as the rename reports it; busy is 22; anything else is 25.\n if($hh -eq $null){ $e=$global:err; if(Busy $e){ Q 22 $e }; if($e -eq 5){ Q 26 5 }; Q 25 $e }\n}\n$ih=Info $hh\nif($ih -eq $null){ Q 25 $global:err }\nif($ih[4] -ne 0){ Q 36 $ih[4] }\nif(-not $env:IRX_VOL64 -or $ih[5] -ne $env:IRX_VOL64){ Q 25 0 }\nif($ih[0] -ne $env:IRX_HIST_VOL -or $ih[1] -ne $env:IRX_HIST_ID){ Q 25 0 }\nif(($ih[3] -band 1) -ne 0){ Q 26 0 }\nif(-not (VolOk $hh)){ Q 23 0 }\n$tr=Trial $dir\nif($tr[0] -ne 0){ Q $tr[0] $tr[1] }\nif($mode -eq 'check'){ exit 0 }\n# The guard is released only now: our own replace needs DELETE on the target, which the guard's sharing denies. (KI: an outside\n# replacement landing between this close and the rename is not detected.)\n[void]$T::CloseHandle($hh)\nif(-not (RenameH $ha $env:IRX_BASE $rootH)){\n $e=$global:err\n if(Busy $e){ Q 22 $e }\n if($e -eq 5){ Q 26 5 }\n Q 24 $e\n}\nif(-not (SetCre $ha $cre)){ Q 27 $global:err }\nexit 0\n";
/** The elevated approval step: run from a terminal opened as administrator; writes only under HKLM, and creates the
 * operator-record folders only when neither exists. Its one argument is "h" followed by hex. */
export const WINDOWS_APPROVAL_STEP_TEXT = "& { param($h)\n$PSModuleAutoLoadingPreference='None'\n$ErrorActionPreference='Stop'\nfunction Q($c){ exit $c }\nif([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){ Q 20 }\ntry{\n[IO.Directory]::SetCurrentDirectory([Environment]::SystemDirectory)\n$M=[Runtime.InteropServices.Marshal]\n$ab=[AppDomain]::CurrentDomain.DefineDynamicAssembly([Reflection.AssemblyName]::new('irx'),[Reflection.Emit.AssemblyBuilderAccess]::Run)\n$tb=$ab.DefineDynamicModule('irx').DefineType('K','Public,Class')\nfunction Def($name,$ret,$ps,$lib){\n $m=$tb.DefinePInvokeMethod($name,$lib,'Public,Static,PinvokeImpl','Standard',$ret,[Type[]]$ps,'Winapi','Unicode')\n $m.SetImplementationFlags(128)\n}\nDef 'CreateDirectoryW' ([bool]) @([string],[IntPtr]) 'kernel32.dll'\nDef 'LocalFree' ([IntPtr]) @([IntPtr]) 'kernel32.dll'\nDef 'ConvertStringSecurityDescriptorToSecurityDescriptorW' ([bool]) @([string],[uint32],[IntPtr],[IntPtr]) 'advapi32.dll'\nDef 'AuditQuerySystemPolicy' ([bool]) @([IntPtr],[uint32],[IntPtr]) 'advapi32.dll'\nDef 'AuditFree' ([void]) @([IntPtr]) 'advapi32.dll'\n$T=$tb.CreateType()\n}catch{ Q 20 }\n$id=[Security.Principal.WindowsIdentity]::GetCurrent()\nif(-not ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){ Q 30 }\nif(-not ($h -is [string])){ Q 31 }\nfunction Unhex($s){ $b=[byte[]]::new($s.Length/2); for($i=0;$i -lt $b.Length;$i++){ $b[$i]=[Convert]::ToByte($s.Substring(2*$i,2),16) }; return ,$b }\n# MR-308 (audit L2): \"p\" + hex of the path of a file holding the argument (in the caller's private TEMP), so a history path up to\n# the validator's 32,000 characters fits; \"h\" + hex: the argument itself, as before, up to 4,096 bytes.\n$ap=$null\nif($h -match '^p([0-9a-f]{2}){1,2048}$'){\n $ap=[Text.Encoding]::UTF8.GetString((Unhex $h.Substring(1)))\n if($ap -notmatch '^[A-Za-z]:\\\\' -or $ap -match '[\\x00-\\x1f]'){ Q 31 }\n try{ $fi=[IO.FileInfo]::new($ap); if(-not $fi.Exists -or $fi.Length -lt 1 -or $fi.Length -gt 131072 -or (([int]$fi.Attributes -band 1024) -ne 0)){ Q 31 }; $bytes=[IO.File]::ReadAllBytes($ap) }catch{ Q 31 }\n}elseif($h -match '^h([0-9a-f]{2}){1,4096}$'){ $bytes=Unhex $h.Substring(1) }\nelse{ Q 31 }\n$f=@{}\nforeach($line in [Text.Encoding]::UTF8.GetString($bytes).Split([char]10)){\n if($line -eq ''){ continue }\n $i=$line.IndexOf('='); if($i -lt 1){ Q 31 }\n $f[$line.Substring(0,$i)]=$line.Substring($i+1)\n}\nif($f['kind'] -notmatch '^(once|always|revoke)$'){ Q 31 }\nif($f['account'] -notmatch '^(\\*|@|S-1-[0-9-]{1,180})$' -or $f['requester'] -notmatch '^S-1-[0-9-]{1,180}$'){ Q 31 }\nif($f['account'] -eq '@'){ try{ $f['account']=([Security.Principal.NTAccount]::new($f['accountName'])).Translate([Security.Principal.SecurityIdentifier]).Value }catch{ Q 35 } }\nif($f['accountName'] -match '[\\x00-\\x1f]' -or $f['accountName'].Length -gt 256){ Q 31 }\nif($f['path'] -notmatch '^[A-Za-z]:\\\\' -or $f['path'] -match '[\\x00-\\x1f]' -or $f['path'].Length -gt 32000){ Q 31 }\nif($f['helper'] -notmatch '^[0-9a-f]{64}$' -or $f['version'] -notmatch '^[0-9A-Za-z.+-]{1,64}$' -or $f['method'] -notmatch '^(already elevated|request)$'){ Q 31 }\nif($f['kind'] -eq 'once' -and ($f['vol'] -notmatch '^[0-9]{1,20}$' -or $f['fid'] -notmatch '^[0-9]{1,20}$')){ Q 31 }\nif($f['kind'] -ne 'revoke' -and ($f['vol64'] -notmatch '^[0-9]{1,20}$' -or $f['dir'] -notmatch '^[0-9]{1,20}$')){ Q 31 }\n# MR-388: the request id of the prompt that asked for this approval (none from approve-helper): written into the record.\nif($f.ContainsKey('request') -and $f['request'] -notmatch '^[0-9a-f]{32}$'){ Q 31 }\n$BA='S-1-5-32-544'; $SY='S-1-5-18'\nfunction Trusted($k){\n $a=$k.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner, Access')\n $o=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value\n if($o -ne $BA -and $o -ne $SY){ return $false }\n foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){\n  $sid=$r.IdentityReference.Value\n  if($r.AccessControlType -eq 'Allow' -and $sid -ne $BA -and $sid -ne $SY -and (([int64]$r.RegistryRights) -band 1343029286) -ne 0){ return $false }\n }\n return $true\n}\n$SDDL='O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)'\nfunction Sec(){ $s=[Security.AccessControl.RegistrySecurity]::new(); $s.SetSecurityDescriptorSddlForm($SDDL); return $s }\n# MR-388: a request abandoned by its helper (Windows did not answer in time) has no argument file any more: write nothing.\nif($ap -ne $null -and -not [IO.File]::Exists($ap)){ Q 37 }\ntry{\n $hk=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')\n $k=$hk.OpenSubKey('SOFTWARE',$true)\n foreach($n in @('IronTrellis','WindowsHelper','Approvals')){\n  $c=$k.OpenSubKey($n,$true)\n  if($c -eq $null){ $c=$k.CreateSubKey($n,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,(Sec)) }\n  elseif(-not (Trusted $c)){ Q 32 }\n  $k=$c\n }\n $o=''; foreach($b in [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($f['account']+[char]10+$f['path']))){ $o+=$b.ToString('x2') }\n $r=$k.OpenSubKey($o,$true)\n if($r -ne $null -and -not (Trusted $r)){ Q 32 }\n $now=[string][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()\n $method='already elevated'\n if($f['method'] -eq 'request'){\n  $pol=$hk.OpenSubKey('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System')\n  $lua=[string]$pol.GetValue('EnableLUA','1'); $cpa=[string]$pol.GetValue('ConsentPromptBehaviorAdmin','5'); $fat=[string]$pol.GetValue('FilterAdministratorToken','0')\n  if($id.User.Value -ne $f['requester']){ $method='credentials, another account' }\n  elseif($lua -eq '0' -or $cpa -eq '0' -or ($id.User.Value -match '-500$' -and $fat -ne '1')){ $method='Windows did not ask for credentials on this machine' }\n  elseif($cpa -eq '2' -or $cpa -eq '5'){ $method='consent' }\n  else{ $method='credentials, same account' }\n }\n if($f['kind'] -eq 'revoke'){\n  if($r -eq $null -or -not $r.GetValue('id')){ Q 33 }\n  $r.SetValue('tomb',$now); $r.SetValue('tombBy',$id.Name); $r.SetValue('tombBySid',$id.User.Value); $r.SetValue('tombMethod',$method)\n } else {\n  $audit='unknown'\n  try{\n   $g=[Guid]::new('0cce922b-69ae-11d9-bed3-505054503030').ToByteArray(); $gp=$M::AllocHGlobal(16); $M::Copy($g,0,$gp,16); $pp=$M::AllocHGlobal(8)\n   if($T::AuditQuerySystemPolicy($gp,1,$pp)){ $p=$M::ReadIntPtr($pp); $info=$M::ReadInt32($p,16); $T::AuditFree($p); if(($info -band 1) -ne 0){ $audit='on, event not found' } else { $audit='off' } }\n   if($audit -ne 'off' -and $audit -ne 'unknown'){\n    $q=[Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',[Diagnostics.Eventing.Reader.PathType]::LogName,'*[System[(EventID=4688)]] and *[EventData[Data[@Name=''NewProcessId'']=''0x'+$PID.ToString('x')+''']]')\n    $q.ReverseDirection=$true\n    $ev=([Diagnostics.Eventing.Reader.EventLogReader]::new($q)).ReadEvent()\n    if($ev -ne $null){ $audit='on, event found, record id '+$ev.RecordId }\n   }\n  }catch{ }\n  # MR-388: checked again before the old grant is archived (the audit read above can take a while).\n  if($ap -ne $null -and -not [IO.File]::Exists($ap)){ Q 37 }\n  if($r -ne $null -and $r.GetValue('id')){\n   $old=$r.CreateSubKey('history\\'+[string]$r.GetValue('id')+'-'+$now,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,(Sec))\n   foreach($n in $r.GetValueNames()){ $old.SetValue($n,[string]$r.GetValue($n)) }\n  }\n  if($r -eq $null){ $r=$k.CreateSubKey($o,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,(Sec)) }\n  $rid=[byte[]]::new(16); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rid); $rs=''; foreach($b in $rid){ $rs+=$b.ToString('x2') }\n  $mg=[string]$hk.OpenSubKey('SOFTWARE\\Microsoft\\Cryptography').GetValue('MachineGuid')\n  $v=@{ version='1'; id=$rs; kind=$f['kind']; account=$f['account']; accountName=$f['accountName']; path=$f['path']; machine=$mg; computer=[Environment]::MachineName; helper=$f['helper']; approver=$id.Name; approverSid=$id.User.Value; method=$method; at=$now; itVersion=$f['version']; audit=$audit; auditAt=$now }\n  $v['vol64']=$f['vol64']; $v['dir']=$f['dir']\n  if($f['request']){ $v['request']=$f['request'] }\n  if($f['kind'] -eq 'once'){ $v['vol']=$f['vol']; $v['fid']=$f['fid']; $v['expires']=[string]([int64]$now+604800000) }\n  if($ap -ne $null -and -not [IO.File]::Exists($ap)){ Q 37 }\n  # H2: the row is marked revoked (tomb) before its first value changes and the mark goes only after the id, so every state a\n  # reader can see mid-write is a revoked row: never counted, however often it is read.\n  $r.SetValue('tomb',[string]$now)\n  foreach($n in $v.Keys){ if($n -ne 'id'){ $r.SetValue($n,[string]$v[$n]) } }\n  foreach($n in $r.GetValueNames()){ if(-not $v.ContainsKey($n) -and $n -notmatch '^tomb'){ $r.DeleteValue($n) } }\n  $r.SetValue('id',[string]$v['id'])\n  foreach($n in $r.GetValueNames()){ if($n -match '^tomb'){ $r.DeleteValue($n) } }\n }\n}catch{ Q 34 }\ntry{\n $pd=[Environment]::GetFolderPath('CommonApplicationData'); $it=$pd+'\\IronTrellis'; $rd=$it+'\\operator-records'\n if(-not [IO.Directory]::Exists($it) -and -not [IO.Directory]::Exists($rd)){\n  function MkDir($p,$sddl){\n   $pp=$M::AllocHGlobal(8)\n   if(-not $T::ConvertStringSecurityDescriptorToSecurityDescriptorW($sddl,1,$pp,[IntPtr]::Zero)){ return $false }\n   $sd=$M::ReadIntPtr($pp); $sa=$M::AllocHGlobal(24); $M::WriteInt64($sa,0,24); $M::WriteIntPtr($sa,8,$sd); $M::WriteInt64($sa,16,0)\n   $ok=$T::CreateDirectoryW($p,$sa); [void]$T::LocalFree($sd); return $ok\n  }\n  if(MkDir $it 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)'){\n   [void](MkDir $rd 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a3;;;BU)(A;OIIO;FR;;;BU)(A;OIIO;0x12019d;;;CO)(A;OIIO;0x12019d;;;OW)')\n  }\n }\n}catch{ }\nQ 0\n}";
/** The helper's time limit and the request's. */
export const WINDOWS_HELPER_TIMEOUT_MS = 15000;
/** MR-388: the backstop on the request child (a kill at this limit is recorded "unavailable", never a decline). */
export const WINDOWS_REQUEST_TIMEOUT_MS = 130000;
/** MR-388: the request helper's OWN limit on Windows' answer, 10 s below the backstop: the helper's timer starts only once
 * PowerShell has started (usually 1-3 s, longer under a scanner), and after its limit it still deletes the argument file and exits,
 * so the margin keeps the helper's own end (a clear "Windows has not answered") ahead of the backstop. */
export const WINDOWS_PROMPT_REQUEST_LIMIT_MS = 120000;
/** One run of the helper or the approval step: the exit status (null after a kill or a start failure), the signal and the
 * start error's code. Output is never read through Node: approval mode writes to the note descriptor the caller gives. */
export type WindowsHelperRun = Readonly<{ status: number | null; signal: string | null; error?: string }>;
/** %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe, and the System32 folder. */
export function windowsPowerShell(): Readonly<{ file: string; root: string; cwd: string }> {
  const { file, root } = systemProgram("WindowsPowerShell\\v1.0\\powershell.exe");
  return { file, root, cwd: win32Path.join(root, "System32") };
}
/** The helper child. `values` are the IRX_* variables; TEMP and TMP name `privateTemp` (made private by the caller). */
export function runWindowsHelper(text: string, values: Readonly<Record<string, string>>, privateTemp: string, options: Readonly<{ timeoutMs?: number; stdoutFd?: number }> = {}): WindowsHelperRun {
  let program: Readonly<{ file: string; root: string; cwd: string }>;
  try { program = windowsPowerShell(); } catch { return { status: null, signal: null, error: "EPERM" }; }
  const env = { ...values, SystemRoot: program.root, PSModulePath: win32Path.join(program.root, "System32", "WindowsPowerShell", "v1.0", "Modules"), TEMP: privateTemp, TMP: privateTemp };
  const result = childProcess.spawnSync(program.file, ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", text], { shell: false, windowsHide: true, timeout: options.timeoutMs ?? WINDOWS_HELPER_TIMEOUT_MS, cwd: program.cwd, env, stdio: ["ignore", options.stdoutFd ?? "ignore", "ignore"] });
  return { status: result.status, signal: result.signal, ...(result.error === undefined ? {} : { error: errnoOf(result.error) ?? "UNKNOWN" }) };
}
/** From a terminal opened as administrator: the approval step with its one argument ("h" + hex), and TEMP and TMP set to the
 * caller's private folder (PowerShell's own policy-test files go there, never to the Windows folder). Its exit status says what it did. */
export function runWindowsApprovalStep(hexArgument: string, privateTemp: string): WindowsHelperRun {
  let program: Readonly<{ file: string; root: string; cwd: string }>;
  try { program = windowsPowerShell(); } catch { return { status: null, signal: null, error: "EPERM" }; }
  const result = childProcess.spawnSync(program.file, ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", WINDOWS_APPROVAL_STEP_TEXT, hexArgument], { shell: false, windowsHide: true, timeout: WINDOWS_HELPER_TIMEOUT_MS, cwd: program.cwd, env: { SystemRoot: program.root, TEMP: privateTemp, TMP: privateTemp }, stdio: "ignore" });
  return { status: result.status, signal: result.signal, ...(result.error === undefined ? {} : { error: errnoOf(result.error) ?? "UNKNOWN" }) };
}
/** The rotation's preparation: the protection flag and the explicit (not inherited) entries of `target`'s access list, read back with f21's
 * icacls note in `noteFolder` (a folder made private by section 3A). Entries are "type;flags;rights;sid", sorted. */
export function windowsExplicitAcl(target: string, noteFolder: string, scratch: WindowsScratch = unscoped): Readonly<{ protectedList: boolean; explicit: readonly string[] }> {
  const acl = readBack(target, joinPath(noteFolder, ACL_NOTE), false, scratch).get(win32Path.basename(target).toLowerCase());
  if (acl === undefined) throw notPrivate("the read-back note names another file");
  return { protectedList: acl.protectedList, explicit: acl.aces.filter((ace) => !ace.flags.includes("ID")).map((ace) => `${ace.type};${ace.flags};${ace.rights};${ace.sid}`).sort() };
}

/**
 * An absolute path that does not depend on the current directory or drive.
 * POSIX: `path.posix.isAbsolute`. win32: a drive-letter path (`C:\x`, `C:/x`) or a
 * UNC or device path (`\\server\share\x`, `\\?\C:\x`); `\x` (relative to the
 * current drive) and `C:x` (relative to drive C's current directory) are not.
 */
export function isFullyQualifiedPath(path: string, options?: PlatformOption): boolean {
  if (typeof path !== "string" || path.length === 0) return false;
  if (platformOf(options) !== "win32") return posixPath.isAbsolute(path);
  return /^[A-Za-z]:[\\/]/.test(path) || (/^[\\/]{2}[^\\/]/.test(path) && win32Path.isAbsolute(path));
}

/** The error code the regular-file helpers throw for a FIFO, a device, a socket or a directory. */
export const NOT_REGULAR_FILE = "ENOTREGULAR";
/** True for the regular-file helpers' `NOT_REGULAR_FILE` error. */
export const isNotRegularFileError = (error: unknown): boolean => errnoOf(error) === NOT_REGULAR_FILE;
const notRegular = (path: string): Error => Object.assign(new Error(`${path} is not a regular file`), { code: NOT_REGULAR_FILE, path });
const nonBlocking = constants.O_NONBLOCK ?? 0;
/** fstat the descriptor just opened; close it and throw `NOT_REGULAR_FILE` unless it is a regular file. */
const keepIfRegular = (fd: number, path: string): number => {
  let regular = false;
  try { regular = fstatSync(fd).isFile(); } finally { if (!regular) closeSync(fd); }
  if (!regular) throw notRegular(path);
  return fd;
};

/**
 * Opens `path` read-only, only if it is a regular file. The open does not block (O_NONBLOCK, which a regular file
 * ignores) and the check is fstat on the descriptor that is then read, so nothing can be swapped in between.
 * `extraFlags` adds flags such as O_NOFOLLOW. Throws the open error (ENOENT, EACCES, …) or `NOT_REGULAR_FILE`.
 */
export function openRegularFileSync(path: string, extraFlags = 0): number {
  return keepIfRegular(openSync(path, constants.O_RDONLY | nonBlocking | extraFlags), path);
}

/** The whole of the regular file at `path` (see `openRegularFileSync`); a string when `encoding` is given. */
export function readRegularFileSync(path: string): Buffer;
export function readRegularFileSync(path: string, encoding: BufferEncoding): string;
export function readRegularFileSync(path: string, encoding?: BufferEncoding): Buffer | string {
  const fd = openRegularFileSync(path);
  try { return encoding === undefined ? readFileSync(fd) : readFileSync(fd, encoding); } finally { closeSync(fd); }
}

/**
 * Opens `path` for appending (created with `mode` when absent), only if it is a regular file. Without blocking: a FIFO
 * with no reader fails the open with ENXIO, reported as `NOT_REGULAR_FILE` like any other non-regular file. `readWrite`
 * opens it for reading too (O_RDWR, no O_APPEND), for a caller that truncates it.
 */
export function openRegularFileForAppendSync(path: string, mode = 0o600, options: Readonly<{ readWrite?: boolean; create?: boolean }> = {}): number {
  const access = options.readWrite === true ? constants.O_RDWR : constants.O_WRONLY | constants.O_APPEND;
  let fd: number;
  try {
    fd = openSync(path, access | (options.create === false ? 0 : constants.O_CREAT) | nonBlocking, mode);
  } catch (error) {
    if (errnoOf(error) === "ENXIO") throw notRegular(path);
    throw error;
  }
  return keepIfRegular(fd, path);
}

/**
 * `openRegularFileForAppendSync` for an async writer: a `FileHandle` opened for appending (created with `mode` when
 * absent) without blocking, checked with fstat on the same handle and closed when it is not a regular file. A FIFO with
 * no reader fails the open with ENXIO, reported as `NOT_REGULAR_FILE`.
 */
export async function openRegularFileForAppend(path: string, mode = 0o600): Promise<FileHandle> {
  let handle: FileHandle;
  try {
    handle = await open(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | nonBlocking, mode);
  } catch (error) {
    if (errnoOf(error) === "ENXIO") throw notRegular(path);
    throw error;
  }
  let regular = false;
  try { regular = (await handle.stat()).isFile(); } finally { if (!regular) await handle.close(); }
  if (!regular) throw notRegular(path);
  return handle;
}

/** The code `appendSideLogLine` refuses a side log with. */
export const SIDE_LOG_NOT_PRIVATE = "SIDE_LOG_NOT_PRIVATE";
/**
 * A-42 side-log custody, the one helper of the gateway and the hooks (moved here from the gateway's records.ts so the
 * hooks use it too: the Coordinator's ruling 20261122T092627Z items 5 and 6; Astra-Sec 20261122T085224Z finding 3). A side
 * log holds rendered requests, whatever a tool mapping put in a resource (paths, commands, identifiers, a secret given as
 * an argument): sensitive local data. So `value` is appended as one JSON line only to a private file, checked on the
 * descriptor that is written, never by name only:
 * - opened without following a symbolic link (O_NOFOLLOW: a link at the path is refused, ELOOP, whatever it points to)
 *   and without blocking (O_NONBLOCK: a FIFO with no reader is refused, ENXIO); created owner-only (0600) when absent;
 * - then it must be a regular file (a FIFO with a reader, a device: refused), with one link (a hard link to it elsewhere:
 *   refused), owned by this user, with no group or other permission bit (0644: refused). An existing file is never
 *   re-permissioned (lines already in it may have been read); the operator fixes or removes it.
 * Refused: nothing is written; the error has `code` SIDE_LOG_NOT_PRIVATE and `detail` "<path> <why>". Windows has no
 * O_NOFOLLOW and synthetic mode bits: there the link and mode checks do not apply (a link at the path is followed; making
 * one needs this account or the symbolic-link privilege), the regular-file and single-link checks do, and the file's
 * privacy is its directory's ACL, which the operator sets as for every secret file (docs/PLATFORMS.md §3).
 */
export async function appendSideLogLine(path: string, value: unknown): Promise<void> {
  const refused = (why: string): never => { const detail = `${path} ${why}`; throw Object.assign(new Error(detail), { code: SIDE_LOG_NOT_PRIVATE, path, detail }); };
  let handle: FileHandle;
  try { handle = await open(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0) | nonBlocking, 0o600); }
  catch (error) {
    if (errnoOf(error) === "ELOOP" || errnoOf(error) === "EMLINK") return refused("is a symbolic link");
    if (errnoOf(error) === "ENXIO") return refused("is a FIFO or device, not a regular file");
    throw error;
  }
  try {
    const s = await handle.stat(), uid = process.getuid?.();
    if (!s.isFile()) refused("is not a regular file");
    if (s.nlink !== 1) refused(`has ${s.nlink} links; it must have exactly one`);
    if (uid !== undefined && s.uid !== uid) refused("is not owned by this user");
    if (ownerOnlyModeEnforced() && (s.mode & 0o077) !== 0) refused(`has mode 0${(s.mode & 0o777).toString(8)}; it must be owner-only (0600)`);
    await handle.appendFile(`${JSON.stringify(value)}\n`);
  } finally { await handle.close(); }
}

/** MR-464 (P1): the one name for standard input. On every platform `readInputFileSync` reads it from descriptor 0. */
export const STDIN_INPUT = "/dev/stdin";
/**
 * MR-464 (P1): an input the operator names on the command line, as `readInputFileSync` takes it: `/dev/stdin` unchanged, any
 * other name resolved against the working directory. Every caller resolves through this, never `path.resolve` itself: on
 * Windows `path.resolve("/dev/stdin")` is `<drive>:\\dev\\stdin`, which is no longer standard input. A file named
 * `dev/stdin` under the working directory is given by a relative name and is read as that file.
 */
export function resolveInputPath(path: string): string {
  return path === STDIN_INPUT ? STDIN_INPUT : resolvePath(path);
}
/**
 * MR-483: a new file at `path` (`flags`: "wx" or an O_CREAT|O_EXCL set; `mode`), decided on the opened object before a byte
 * is written. POSIX O_EXCL never follows a link; Windows CREATE_NEW follows a final-component symbolic link to a missing
 * target and creates that target (Node has no O_NOFOLLOW there). So the name, examined without following (lstat), must be a
 * regular file with the opened file's identity (dev, ino, exact); otherwise (a link at the name, or a name that cannot be
 * examined) the descriptor is closed, nothing is written, and the open fails with ELOOP. When a link is at the name, the
 * refusal names its target (resolved against the link's folder, `strayTarget`): Windows has already made an EMPTY file
 * there, which the operator may remove; it is never removed through the link here.
 */
export function openNewFileAtName(path: string, mode = 0o600, flags: "wx" | "wx+" | number = "wx"): number {
  // Exclusive creates only (a FIFO is never opened: O_CREAT|O_EXCL fails on any existing name).
  const fd = flags === "wx" ? openSync(path, "wx", mode) : flags === "wx+" ? openSync(path, "wx+", mode)
    : openSync(path, flags | constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, mode);
  let held: fs.BigIntStats, named: fs.BigIntStats;
  try { held = fstatSync(fd, { bigint: true }); named = fs.lstatSync(path, { bigint: true }); } catch (error) { closeSync(fd); throw notTheNewFile(path, { state: "UNEXAMINED", cause: error }); }
  if (named.isFile() && named.dev === held.dev && named.ino === held.ino) return fd;
  closeSync(fd);
  throw notTheNewFile(path, named.isSymbolicLink() ? { state: "LINK" } : { state: "MISMATCH", seen: named });
}
/** The decisive observation of the name right after an exclusive create (batch 15; EMPTY-LEASE-DESIGN-03.md section 1). */
type NameObservation = { state: "LINK" } | { state: "MISMATCH"; seen: fs.BigIntStats } | { state: "UNEXAMINED"; cause: unknown };
const kindOf = (s: fs.BigIntStats): string => s.isFile() ? "file" : s.isDirectory() ? "directory" : s.isSymbolicLink() ? "link" : s.isFIFO() ? "fifo" : s.isSocket() ? "socket" : s.isCharacterDevice() || s.isBlockDevice() ? "device" : "other";
/**
 * MR-483: the refusal when the name does not hold the new file (ELOOP). Batch 15 (design-03 section 1): `nameState` is the
 * decisive observation itself; this function never looks at the name again.
 * - "UNEXAMINED": the look at the name (any errno, ENOENT included) or the new descriptor's fstat threw. That error is kept as
 *   `cause`, and its code as the closed token `causeCode`.
 * - "MISMATCH": the look saw something other than the new file; `observed` = { dev, ino, kind } of it, for diagnosis only.
 * - "LINK": the look saw a symbolic link. Its target is read once (readlink) and named as `strayTarget` when that works (Windows
 *   CREATE_NEW may have made an empty file there); when it fails the state stays LINK, `targetError` keeps readlink's error,
 *   and the refusal says the target could not be read.
 */
function notTheNewFile(path: string, observed: NameObservation): Error {
  const notNew = `ELOOP: ${path} is not the new file (the name cannot be examined, or another file is at it); nothing was written`;
  if (observed.state === "UNEXAMINED") {
    const code = errnoOf(observed.cause), causeCode = code !== undefined && /^[A-Z][A-Z0-9_]{1,31}$/.test(code) ? code : undefined;
    return Object.assign(new Error(notNew), { code: "ELOOP", path, nameState: "UNEXAMINED", cause: observed.cause, ...(causeCode === undefined ? {} : { causeCode }) });
  }
  if (observed.state === "MISMATCH") return Object.assign(new Error(notNew), { code: "ELOOP", path, nameState: "MISMATCH", observed: { dev: observed.seen.dev, ino: observed.seen.ino, kind: kindOf(observed.seen) } });
  let stray: string | undefined, targetError: unknown;
  try { stray = resolvePath(dirnamePath(resolvePath(path)), fs.readlinkSync(path)); } catch (error) { targetError = error; }
  if (stray === undefined) return Object.assign(new Error(`ELOOP: ${path} is a symbolic link (its target could not be read); nothing was written`), { code: "ELOOP", path, nameState: "LINK", targetError });
  return Object.assign(new Error(`ELOOP: ${path} is a symbolic link; Windows may have created an empty file at ${stray} (named from the link; check it before removing anything); nothing was written`), { code: "ELOOP", path, nameState: "LINK", strayTarget: stray });
}
/** How long a lock create looks again at a name that holds nothing: a reclaimer that moved the new lock aside links it back at once. */
const LOCK_SETTLE_MS = 250;
/**
 * The pre106 lock race: `openNewFileAtName` for a LOCK at a fixed name, which other processes may touch while this one creates it.
 * A reclaimer of a stale lock moves the name aside, compares it and links a live lock back (the store's writer lock), or removes a
 * lock it judged stale (the witness-state lock). After the exclusive create, the name is examined without following:
 * - this file is there: the lock is this process's;
 * - a symbolic link is there, or the name cannot be examined: refused exactly as `openNewFileAtName` refuses (ELOOP, MR-483);
 * - nothing is there: a reclaimer has moved it aside and links it back at once, so the name is examined again, for up to
 *   LOCK_SETTLE_MS;
 * - another file is there, or still nothing: CONTENTION. The descriptor is closed, nothing was written, and the error is EEXIST,
 *   which every lock caller already reads as "another process holds it": examine the lock, reclaim it when stale, then wait or
 *   report it busy. It is never ELOOP and never names a stray target, since no link is there.
 * A reclaimer slower than LOCK_SETTLE_MS can link the new file back after this process gave up: an empty lock that no one holds,
 * which the callers judge as an unreadable lock (held until it is old enough to be stale).
 */
export function openNewLockFileAtName(path: string, mode = 0o600): number {
  const fd = openSync(path, "wx", mode);
  let held: fs.BigIntStats;
  try { held = fstatSync(fd, { bigint: true }); } catch (error) { closeSync(fd); throw notTheNewFile(path, { state: "UNEXAMINED", cause: error }); }
  const settle = performance.now() + LOCK_SETTLE_MS;
  for (let look = 0; ; look += 1) {
    let named: fs.BigIntStats | undefined;
    try { named = fs.lstatSync(path, { bigint: true }); } catch (error) {
      // Nothing at the name (or, on Windows, a name that a rename holds for a moment): look again.
      if (errnoOf(error) !== "ENOENT" && !isWindowsTransientError(error)) { closeSync(fd); throw notTheNewFile(path, { state: "UNEXAMINED", cause: error }); }
    }
    if (named !== undefined) {
      if (named.isFile() && named.dev === held.dev && named.ino === held.ino) return fd;
      if (named.isSymbolicLink()) { closeSync(fd); throw notTheNewFile(path, { state: "LINK" }); }
      break; // another file is at the name
    }
    if (performance.now() >= settle) break;
    sleepSync(Math.min(1 + look, 10));
  }
  closeSync(fd);
  throw Object.assign(new Error(`EEXIST: ${path} is held by another process (this process's new lock file was moved aside or replaced before it could be checked); nothing was written`), { code: "EEXIST", path, contended: true });
}
/**
 * MR-464 (P1): whether a named input is there to read: on Windows `/dev/stdin` always is (descriptor 0); otherwise the path
 * exists. MR-481: only ENOENT (and ENOTDIR: a component of the path is not a folder) mean "no file there"; a name that
 * cannot be examined (EACCES, EPERM, ELOOP, a raw UNKNOWN) refuses, named, as READ_UNAVAILABLE: it is never read as "no
 * file" (a caller such as --log-key would then take the path itself as the input's text).
 */
export function inputPathExists(path: string): boolean {
  if (path === STDIN_INPUT && process.platform === "win32") return true;
  try { fs.statSync(path); return true; } catch (error) {
    const code = errnoOf(error);
    if (code === "ENOENT" || code === "ENOTDIR") {
      // MR-483: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides; a dangling link
      // refuses, named (it is never "no file", which a caller such as --log-key would read as "the path is the text").
      let named: fs.Stats;
      try { named = fs.lstatSync(path); } catch (inner) {
        const again = errnoOf(inner);
        if (again === "ENOENT" || again === "ENOTDIR") return false;
        throw new EngineError("READ_UNAVAILABLE", `${path} cannot be examined (${String(again ?? "unknown")}); it was not read`, { path, cause: again });
      }
      if (!named.isSymbolicLink()) return true;
      throw new EngineError("READ_UNAVAILABLE", `${path} is a symbolic link whose target is missing; it was not read`, { path, cause: "DANGLING_LINK" });
    }
    throw new EngineError("READ_UNAVAILABLE", `${path} cannot be examined (${String(code ?? "unknown")}); it was not read`, { path, cause: code });
  }
}

/** How much `readInputFileSync` reads from a pipe or device before it refuses (`INPUT_TOO_LARGE`). */
export const INPUT_PIPE_LIMIT_BYTES = 64 * 1024 * 1024;

/**
 * An input the operator names explicitly on the command line (a policy, a checklist, an export view, a key-event
 * bundle, a list of keys): a regular file is read whole, as before; a pipe or device (`/dev/stdin`, `<(…)`) is read
 * until its end, at most `limit` bytes (`INPUT_TOO_LARGE` beyond that). The operator asked for that read, so it may
 * block on the pipe's writer. Never use this for a file IronTrellis finds by itself next to a history: those are
 * regular files only (`readRegularFileSync`).
 */
export function readInputFileSync(path: string, limit = INPUT_PIPE_LIMIT_BYTES): Buffer {
  // `/dev/stdin` is read from descriptor 0 itself: when this process's stdin is a socket (a process manager, Node's own
  // child_process), Linux refuses to open it again by that name (ENXIO).
  const stdin = path === STDIN_INPUT;
  const fd = stdin ? 0 : openSync(path, constants.O_RDONLY); // fifo-guard: operator-named input, may be a pipe
  try {
    if (fstatSync(fd).isFile()) return readFileSync(fd);
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.alloc(Math.min(1 << 20, limit + 1 - total));
      let n: number;
      try {
        n = readSync(fd, chunk, 0, chunk.length, null);
      } catch (error) {
        // A non-blocking descriptor with nothing to read yet (a stdin another process set O_NONBLOCK on): wait, read again.
        if (errnoOf(error) === "EAGAIN") { sleepSync(10); continue; }
        throw error;
      }
      if (n === 0) break;
      chunks.push(chunk.subarray(0, n));
      total += n;
      if (total > limit) throw Object.assign(new Error(`${path} gave more than ${limit} bytes; a pipe or device is read up to ${limit} bytes: pass a regular file instead`), { code: "INPUT_TOO_LARGE", path, limit });
    }
    return Buffer.concat(chunks, total);
  } finally {
    if (!stdin) closeSync(fd);
  }
}
