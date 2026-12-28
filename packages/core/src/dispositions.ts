/**
 * The disposition log (decisions 4ge and 4gf; OVERRIDES-DESIGN-02; Astra 142113Z, 142645Z).
 *
 * Every override, accept or force path records the operator's disposition here BEFORE it takes effect (an `intent` line),
 * and records what happened afterwards (an `outcome` line). The log is an append-only JSON-lines file, one chain per
 * file: each line names the sha256 of the line before it (`prev`), so a change to, or removal of, a line is evident
 * against a head held elsewhere. It does not show the whole log being replaced or cut back unless the head is compared
 * with one kept elsewhere (a printed head, or the signed OVERRIDE_DISPOSITION_RECORDED event of a format-2.3 history).
 *
 * Writing (`appendIntent`, `appendOutcome`, `repairTornTail`) happens under an exclusive lock file `<log>.lock`, always
 * taken AFTER the history's own writer lock when there is one. The lock file is created whole (written to a unique
 * temporary file, then hard-linked into place) and names its holder: pid, host and a random token. A held lock is taken
 * over ONLY when its holder is provably dead (same host, and no process has its pid), and only under a second guard file
 * `<log>.lock.reclaim`, so two writers cannot both take it over. A live holder, a holder on another host, or a lock that
 * cannot be read is never taken over, however old: the writer waits, then refuses, naming the lock and its holder. A
 * writer removes only its own lock (same token). Under the lock the tail is read and verified, `prev` is computed, and
 * the line is written with one O_APPEND write and fsync'd. A short write is truncated back and refused; a torn tail (a
 * last line without its newline, or a line that does not parse or link) blocks every append until `repairTornTail`
 * quarantines it. If a disposition cannot be recorded, the caller must refuse the override: no record, no override.
 *
 * Identity, in plain words: `operator` is what this machine reports (OS user, uid, host), never a verified person; a line
 * is signed only when a key is at hand (`key`), and otherwise says `key: null` with `keyUnavailable`.
 *
 * An intent is ABANDONED when it has no outcome and the process that wrote it is provably gone (same host, its pid no
 * longer exists), or when the operator names it to `reconcile` with a reason (for an intent written on another host, or
 * one whose pid now belongs to another process). Only abandoned intents are reconciled; an intent of a live or
 * unverifiable process stays open. Each outcome is re-checked under the lock: an intent gets at most one outcome.
 *
 * Reconciliation (`reconcile`) closes an abandoned intent (a crash, a kill). It uses `reconciled-done` or
 * `reconciled-not-applied` ONLY when the caller's path-specific evidence attributes the effect to this very intent (for
 * example a format-2.3 event carrying its intentId) or establishes that it was not applied; anything less, including a
 * history head that moved or stayed put, gives `reconciled-unknown`. Read-only paths close as `unknown-read-only`.
 */
import { randomBytes, createHash } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { hostname, userInfo } from "node:os";
import { dirname } from "node:path";
import { canonicalEncode, isProtocolString } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { tellOperator, toStandardError } from "./operator-output.ts";
import { hardLink, noHardLinksProbe } from "./hard-links.ts";
import { openNewFileAtName, syncDirectorySync, windowsInoExact, writeAllSync } from "./platform.ts";
import type { Signer } from "./signer.ts";
import type { SameAppendDisposition } from "./owner.ts";
import { suiteFor } from "./crypto/suites.ts";
import { parseStrictJson } from "./strict-json.ts";
import type { WitnessDisclosureRequest } from "./witness-disclosure.ts";
import { normalizeWitnessConfig, normalizeWitnessUrl } from "./witness-client.ts";
import { verifyWitnessReceipt, type WitnessReceipt } from "./transparency/receipt.ts";
import type { CanonicalEvent, ControlAuthorization, ContentHash, HexSignature, HistoryHead, SignatureScheme } from "./types.ts";

export const DISPOSITION_LOG_SCHEMA = "irontrellis-disposition-log/1";
/** At most 200 characters (the founder's "about 25 English words", 4gf). */
export const REASON_MAX_CHARS = 200;
const LOCK_WAIT_MS = 5000;
const MAX_LOG_BYTES = 64 * 1024 * 1024;
const GENESIS_PREV = "0x" + "0".repeat(64);

export type DispositionOperator = Readonly<{ osUser: string | null; uid: number | null; host: string | null; reportedBy: "machine" }>;
export type DispositionKeyRole = "owner" | "witness" | "session" | "agent";
const DISPOSITION_KEY_ROLES: readonly DispositionKeyRole[] = Object.freeze(["owner", "witness", "session", "agent"]);
/** The signature schemes a line's key may name (the format's SIGNATURE_SCHEMES). */
const SIGNATURE_SCHEME_NAMES: readonly SignatureScheme[] = Object.freeze(["eip191-personal-sign-keccak256", "ed25519"]);
export type DispositionHistoryRef = Readonly<{ path?: string; historyId?: string; head?: Readonly<{ position: number; hash: string }> }>;
export type RecordedArg = Readonly<{ name: string; value?: string }>;

export type IntentInput = Readonly<{
  /** The path id, e.g. "verify --accept-missing-anchor-entries" (from the notice catalog). */
  path: string;
  /** True for paths that change nothing lasting (the read-only verify relaxations). */
  readOnly: boolean;
  noticeId: string;
  noticeSha256: string;
  /** 4ge R7 (Astra-Sec MEDIUM, D1): the full notice text shown, checked against noticeSha256 before the line is written. */
  noticeText: string;
  reason: string;
  /** Already redacted by `recordedArgs`. */
  args: readonly RecordedArg[];
  history?: DispositionHistoryRef;
  supersedes?: string;
  /** Which config file, environment variable or other source chose the override, when not the command line. */
  source?: Readonly<Record<string, string>>;
}>;

export type OutcomeResult = "done" | "failed" | "not-applied" | "reconciled-done" | "reconciled-not-applied" | "reconciled-unknown" | "unknown-read-only";

export type DispositionLine = Readonly<Record<string, unknown> & { schema: string; seq: number; kind: string; at: number; prev: string }>;

export type LogView = Readonly<{
  lines: readonly DispositionLine[];
  /** sha256 of each complete line's bytes (the chain's `prev` of the line after it), in order. */
  lineHashes: readonly string[];
  /** sha256 of the last complete line whose chain verifies from the first line (GENESIS_PREV when empty). */
  lastVerifiedHead: string;
  count: number;
  /** Present when the file ends in a torn or unlinkable tail; appends are refused until it is repaired. */
  torn?: Readonly<{ offset: number; bytes: number; why: string }>;
}>;

// ---------------------------------------------------------------- reason, args, identity

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH |PGP )?PRIVATE KEY/,
  /AGE-SECRET-KEY-1[0-9A-Z]{20,}/,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/,
  /\bnpm_[A-Za-z0-9]{20,}/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*\S{6,}/i,
];

/** Checks an operator's disposition comment; returns it trimmed. Refuses empty, too long, control characters or a secret. */
export function checkReason(reason: unknown): string {
  if (typeof reason !== "string" || reason.trim() === "") {
    throw new EngineError("DISPOSITION_REASON_REQUIRED", "a disposition comment is required: say briefly why you are choosing this (at most 200 characters)");
  }
  // NFC, so the count and the signed bytes do not depend on how the terminal composed the characters.
  const text = reason.trim().normalize("NFC");
  if ([...text].length > REASON_MAX_CHARS) {
    throw new EngineError("DISPOSITION_REASON_TOO_LONG", `the disposition comment has ${[...text].length} characters; at most ${REASON_MAX_CHARS} (about 25 words)`);
  }
  if (!isProtocolString(text)) {
    throw new EngineError("DISPOSITION_REASON_INVALID", "the disposition comment is not well-formed Unicode");
  }
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(text)) {
    throw new EngineError("DISPOSITION_REASON_INVALID", "the disposition comment must be one line of text, without control characters");
  }
  // 4ge R7 (Astra-Sec LOW; spec draft 04): the Unicode Bidi_Control set can make a comment display differently from its
  // bytes, so it is refused, naming the character. Joiners (U+200C, U+200D) stay allowed.
  const bidi = /[؜‎‏‪-‮⁦-⁩]/u.exec(text);
  if (bidi !== null) {
    const cp = `U+${bidi[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;
    throw new EngineError("DISPOSITION_REASON_INVALID", `the disposition comment holds ${cp}, a character that changes the direction text is displayed in; remove it (it can make a comment read differently from what is recorded)`, { codePoint: cp });
  }
  if (SECRET_PATTERNS.some((rx) => rx.test(text))) {
    throw new EngineError("DISPOSITION_REASON_SECRET", "the disposition comment looks like it holds a secret (a key, token or password); it is kept permanently, so rephrase it without the secret");
  }
  return text;
}

/**
 * A comment as it is DISPLAYED (4ge R7): any Unicode format character (category Cf) other than the joiners U+200C and
 * U+200D is shown as \u{XXXX}, so what is read on screen is what is recorded. The recorded bytes are never changed.
 */
export function displayComment(text: string): string {
  return text.replace(/\p{Cf}/gu, (ch) => (ch === "‌" || ch === "‍" ? ch : `\\u{${ch.codePointAt(0)!.toString(16).toUpperCase()}}`));
}

const sha12 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex").slice(0, 12);

/** Strips userinfo and the query string from a URL; returns the value unchanged when it is not a URL. */
export function scrubUrl(value: string): string {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return value;
  try {
    const u = new URL(value);
    u.username = ""; u.password = ""; u.search = ""; u.hash = "";
    return u.toString();
  } catch {
    return `<redacted:${sha12(value)}>`;
  }
}

/**
 * The arguments as recorded: option names always; values only for options in `safe` (paths, ids, counts), URLs scrubbed;
 * Registration tokens are recorded by presence alone. Other nonpublic values are recorded as `<redacted:sha256 prefix>`. Positionals are treated as safe (history paths), URLs scrubbed.
 */
export function recordedArgs(options: Readonly<Record<string, string | boolean | undefined>>, positionals: readonly string[], safe: ReadonlySet<string>): RecordedArg[] {
  const out: RecordedArg[] = [];
  for (const name of Object.keys(options).sort()) {
    const value = options[name];
    if (value === undefined || value === false) continue;
    if (value === true || name === "token") { out.push({ name: `--${name}` }); continue; }
    out.push({ name: `--${name}`, value: safe.has(name) ? scrubUrl(value) : `<redacted:${sha12(value)}>` });
  }
  for (const p of positionals) out.push({ name: "(argument)", value: scrubUrl(p) });
  return out;
}

/** What this machine reports about who is running this. Never a verified identity. */
export function reportedOperator(): DispositionOperator {
  let osUser: string | null = null, uid: number | null = null;
  try {
    const info = userInfo();
    osUser = info.username;
    uid = info.uid >= 0 ? info.uid : null;
  } catch { /* unknown on this platform or sandbox */ }
  let host: string | null = null;
  try { host = hostname(); } catch { /* unknown */ }
  return Object.freeze({ osUser, uid, host, reportedBy: "machine" });
}

// ---------------------------------------------------------------- encoding and the chain

const stable = (value: unknown): string => {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj).filter((k) => obj[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stable(obj[k])}`).join(",")}}`;
};
const sha256Of = (bytes: Buffer | string): string => `0x${createHash("sha256").update(bytes).digest("hex")}`;

/** Reads and verifies the whole log (missing file = empty). Never throws for a torn tail: it reports it. */
export function readDispositionLog(logPath: string): LogView {
  let raw: Buffer;
  try {
    const st = lstatSync(logPath);
    if (!st.isFile()) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `disposition log ${logPath} is not a regular file`);
    if (st.size > MAX_LOG_BYTES) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `disposition log ${logPath} is larger than ${MAX_LOG_BYTES} bytes`);
    const fd = openSync(logPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const size = fstatSync(fd).size;
      raw = Buffer.alloc(size);
      let off = 0;
      while (off < size) { const n = readSync(fd, raw, off, size - off, off); if (n === 0) break; off += n; }
      raw = raw.subarray(0, off);
    } finally { closeSync(fd); }
  } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") return Object.freeze({ lines: [], lineHashes: [], lastVerifiedHead: GENESIS_PREV, count: 0 });
    if (error instanceof EngineError) throw error;
    throw new EngineError("DISPOSITION_LOG_UNREADABLE", `cannot read disposition log ${logPath}: ${(error as Error).message}`);
  }
  return parseLog(raw);
}

/** Verifies the bytes of a log (the chain from its first line); reports a torn or unlinkable tail. */
function parseLog(raw: Buffer): LogView {
  const lines: DispositionLine[] = [], lineHashes: string[] = [];
  let head = GENESIS_PREV, offset = 0;
  while (offset < raw.length) {
    const nl = raw.indexOf(0x0a, offset);
    if (nl === -1) return Object.freeze({ lines, lineHashes, lastVerifiedHead: head, count: lines.length, torn: { offset, bytes: raw.length - offset, why: "the last line has no newline (a write was interrupted)" } });
    const bytes = raw.subarray(offset, nl);
    let line: DispositionLine;
    try {
      line = JSON.parse(bytes.toString("utf8")) as DispositionLine;
    } catch {
      return Object.freeze({ lines, lineHashes, lastVerifiedHead: head, count: lines.length, torn: { offset, bytes: raw.length - offset, why: `line ${lines.length + 1} is not JSON` } });
    }
    if (line === null || typeof line !== "object" || line.schema !== DISPOSITION_LOG_SCHEMA || line.prev !== head || line.seq !== lines.length + 1) {
      return Object.freeze({ lines, lineHashes, lastVerifiedHead: head, count: lines.length, torn: { offset, bytes: raw.length - offset, why: `line ${lines.length + 1} does not link to the line before it` } });
    }
    lines.push(line);
    head = sha256Of(bytes);
    lineHashes.push(head);
    offset = nl + 1;
  }
  return Object.freeze({ lines, lineHashes, lastVerifiedHead: head, count: lines.length });
}

// ---------------------------------------------------------------- the lock

const sleep = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
export const pidAlive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as { code?: string }).code === "EPERM"; }
};

type LockHolder = Readonly<{ pid?: unknown; hostname?: unknown; createdAt?: unknown; token?: unknown }>;
type LockState = Readonly<{ holder: LockHolder | undefined; ino: bigint; dev: bigint }> | undefined;

/** MR-411: errors thrown by a covered hard link itself (not by the temporary file's open or write), for the no-hard-links check. */
const linkFailures = new WeakSet<object>();
const linkFailed = (error: unknown): boolean => error !== null && typeof error === "object" && linkFailures.has(error);
const markLinkFailure = (error: unknown): void => { if (error !== null && typeof error === "object") linkFailures.add(error); };

/** Creates `path` with `content` only if nothing is there (a hard link from a unique temporary file). */
function createWhole(path: string, content: string, token: string): boolean {
  const tmp = `${path}.${token}.tmp`;
  const fd = openNewFileAtName(tmp, 0o600, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0));
  try { writeAllSync(fd, content); fsyncSync(fd); } finally { closeSync(fd); }
  try {
    hardLink(tmp, path);
    return true;
  } catch (error) {
    if ((error as { code?: string }).code === "EEXIST") return false;
    markLinkFailure(error);
    throw error;
  } finally { try { unlinkSync(tmp); } catch { /* already gone */ } }
}

/** The lock's holder and inode; undefined when there is no lock; holder undefined when its content can't be read.
 * beforeOpen: tests only (AppendOptions.testLockOpen), called just before the open; throw to make the open fail. */
function lockState(path: string, beforeOpen?: (path: string) => void): LockState {
  let fd: number;
  try { beforeOpen?.(path); fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") return undefined;
    throw error;
  }
  try {
    const st = fstatSync(fd, { bigint: true }); // MR-267: the lock's identity is compared exactly (bigint)
    const buf = Buffer.alloc(4096);
    const n = st.isFile() ? readSync(fd, buf, 0, buf.length, 0) : 0;
    let holder: LockHolder | undefined;
    try { const v = JSON.parse(buf.subarray(0, n).toString("utf8")); holder = v !== null && typeof v === "object" ? v : undefined; } catch { holder = undefined; }
    return { holder, ino: st.ino, dev: st.dev };
  } finally { closeSync(fd); }
}

/** Provably dead: written on this host, by a pid that no longer exists. Anything else may be alive. */
const holderDead = (h: LockHolder | undefined): boolean =>
  h !== undefined && h.hostname === hostname() && typeof h.pid === "number" && Number.isSafeInteger(h.pid) && h.pid > 0 && h.pid !== process.pid && !pidAlive(h.pid);

const describeHolder = (h: LockHolder | undefined): string =>
  h === undefined ? "a holder this process cannot read" : `pid ${String(h.pid)} on host ${String(h.hostname)} since ${typeof h.createdAt === "number" ? new Date(h.createdAt).toISOString() : "an unknown time"}`;

/** EPERM/EBUSY on a lock file: on Windows, a file whose delete is pending (or that another process has open for its own check). */
const transientLockError = (error: unknown): boolean => { const code = (error as { code?: string }).code; return code === "EPERM" || code === "EBUSY"; };

/** An error's own errno code (EIO, EPERM, ...), else a fixed word: a refusal names the code, never a caught error's text. */
const errnoOf = (error: unknown): string => {
  const code = error !== null && typeof error === "object" ? (error as { code?: unknown }).code : undefined;
  return typeof code === "string" && /^E[A-Z0-9]{1,30}$/.test(code) ? code : "an unexpected error";
};

/** A lock (or take-over guard) file this process made and could not remove after its work: it stays, holding this process's
 * pid and token, until this process removes it at its next acquisition of the same log or ends (another writer then takes it over
 * as a dead holder's lock or guard). */
export type RetainedLock = Readonly<{ lockPath: string; cause: string }>;
/**
 * What one use of a log's lock left behind, when anything: the lock itself (`lockRetained`) and any take-over guard
 * (`guardsRetained`: `<log>.lock.reclaim`, or that guard's own guard `<log>.lock.reclaim.reclaim`). The result of every lock holder
 * below carries these fields when they apply; a returned line carries them as non-enumerable properties, so its bytes and hash
 * are unchanged. A refusal names them in its message and detail; a file newly kept is also said on stderr (keepRetained).
 */
export type RetainedLocks = Readonly<{ lockRetained?: RetainedLock; guardsRetained?: readonly RetainedLock[] }>;
const retainedLocks = new Map<string, Readonly<{ token: string; ino: bigint | undefined; cause: string }>>();

/** The cause kept for a file that still carries this process's token but is not provably the file it made. */
const ID_NOT_CONFIRMED = "its file id could not be confirmed";

/** The lock this process could not remove after its last acquisition of `logPath`'s lock, if it is still kept. */
export function retainedDispositionLock(logPath: string): RetainedLock | undefined {
  const lockPath = `${logPath}.lock`, kept = retainedLocks.get(lockPath);
  return kept === undefined ? undefined : Object.freeze({ lockPath, cause: kept.cause });
}

/** Every lock file of `logPath` this process keeps now (the lock and its take-over guards); undefined when none. */
export function retainedDispositionLocks(logPath: string): RetainedLocks | undefined {
  const guard = `${logPath}.lock.reclaim`;
  const lock = retainedDispositionLock(logPath);
  const guards = [guard, `${guard}.reclaim`].flatMap((path) => { const kept = retainedLocks.get(path); return kept === undefined ? [] : [Object.freeze({ lockPath: path, cause: kept.cause })]; });
  if (lock === undefined && guards.length === 0) return undefined;
  return Object.freeze({ ...(lock === undefined ? {} : { lockRetained: lock }), ...(guards.length === 0 ? {} : { guardsRetained: Object.freeze(guards) }) });
}

/** A returned line with what its lock use kept, as non-enumerable properties (the line's fields, bytes and hash are unchanged). */
function lineWithRetained(line: DispositionLine, retained: RetainedLocks | undefined): DispositionLine & RetainedLocks {
  if (retained === undefined) return line;
  const named: Record<string, unknown> = { ...line };
  for (const [key, value] of Object.entries(retained)) Object.defineProperty(named, key, { value, enumerable: false });
  return Object.freeze(named) as DispositionLine & RetainedLocks;
}

/** In words, for a message: each file kept, and until when. */
const retainedWords = (r: RetainedLocks): string => [...(r.lockRetained === undefined ? [] : [r.lockRetained]), ...(r.guardsRetained ?? [])]
  .map((k) => `the lock file ${k.lockPath} could not be removed (${k.cause}) and stays, held by this process (pid ${process.pid}), until this process takes this log's lock again or ends`).join("; ");

/** Records a lock file as kept by this process. A file newly kept is also said on stderr, so the operator learns of it whatever the
 * caller does with the result (other writers of the log wait for it and are refused until it goes). Never throws. */
function keepRetained(path: string, token: string, ino: bigint | undefined, cause: string): void {
  const earlier = retainedLocks.get(path);
  retainedLocks.set(path, Object.freeze({ token, ino, cause }));
  if (earlier?.token === token) return;
  tellOperator(`irontrellis: the disposition log lock file ${path} could not be removed (${cause}); it stays, held by this process (pid ${process.pid}), until this process takes that log's lock again or ends. Other writers of the log wait for it and are refused meanwhile\n`, toStandardError); /* the result, the refusal and retainedDispositionLocks() still name it */
}

/** Removes `path` only if it is still the lock instance `token` names (same token, same inode; inode unknown: the token and an exact
 * id). Never throws: a transient error is retried briefly; a failure that remains (transient or not) is returned as its errno code,
 * and the file is recorded as retained by this process (keepRetained), so an outcome already reached, or the error that ended the
 * work, is never replaced by a release failure. A file that still carries `token` but is not provably that instance (another inode,
 * or on Windows an id that is not exact) is not removed, and is kept the same way (ID_NOT_CONFIRMED), never reported released: other
 * writers still see it held by this live process. Undefined: removed, or no longer this instance (gone, or another token). */
function removeIfOurs(path: string, token: string, ino: bigint | undefined, step?: (stage: string, path: string) => void): string | undefined {
  let cause = "";
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      step?.("release", path);
      const st = lockState(path);
      if (st !== undefined && st.holder?.token === token) {
        if ((ino !== undefined && st.ino !== ino) || !windowsInoExact(st.dev, st.ino)) { cause = ID_NOT_CONFIRMED; break; }
        try { unlinkSync(path); } catch (error) { if ((error as { code?: string }).code !== "ENOENT") throw error; }
      }
      if (retainedLocks.get(path)?.token === token) retainedLocks.delete(path);
      return undefined;
    } catch (error) {
      cause = errnoOf(error);
      if (!transientLockError(error)) break;
      sleep(5);
    }
  }
  keepRetained(path, token, ino, cause);
  return cause;
}

/** `held` is a lock (or guard) this process kept after an earlier acquisition: try to remove it now. True: removed (try again at
 * once); a string: still kept, with its errno code; undefined: not one this process kept. */
function clearOwnRetained(path: string, held: LockState, step?: (stage: string, path: string) => void): true | string | undefined {
  const kept = retainedLocks.get(path);
  if (kept === undefined || held === undefined || held.holder?.token !== kept.token || held.holder?.pid !== process.pid) return undefined;
  return removeIfOurs(path, kept.token, kept.ino, step) ?? true;
}

/** Names what this use of the lock kept on the error that ended it; the error itself (its code, its class) stands. Appended to its
 * message and, for an EngineError, added to its detail: lockRetained (the cause) and retainedLockPath (the kept lock); lockPath too,
 * as a refusal gives it, only when the detail has none (a lockPath the work's own error gives names its own lock and stays);
 * guardsRetained. Never throws. */
function nameRetained(error: unknown, lock: string, lockCause: string | undefined, guards: readonly RetainedLock[] | undefined): unknown {
  if (lockCause === undefined && guards === undefined) return error;
  try {
    if (!(error instanceof Error)) return error;
    error.message = `${error.message}; ${retainedWords({ ...(lockCause === undefined ? {} : { lockRetained: { lockPath: lock, cause: lockCause } }), ...(guards === undefined ? {} : { guardsRetained: guards }) })}`;
    // Added to the error's own detail object (never replacing it, so its code and closed reason stand); a missing or frozen
    // detail keeps the message's words only.
    const detail = error instanceof EngineError ? error.detail : undefined;
    if (detail !== null && typeof detail === "object" && !Array.isArray(detail) && !Object.isFrozen(detail)) {
      if (lockCause !== undefined && !Object.hasOwn(detail, "lockRetained")) {
        Object.assign(detail, { lockRetained: lockCause, retainedLockPath: lock });
        if (!Object.hasOwn(detail, "lockPath")) Object.assign(detail, { lockPath: lock });
      }
      // The work's own guardsRetained, if it has one, stays; this use's kept guards then go under retainedGuards.
      if (guards !== undefined) { if (Object.hasOwn(detail, "guardsRetained")) Object.assign(detail, { retainedGuards: guards }); else Object.assign(detail, { guardsRetained: guards }); }
    }
  } catch { /* the error stands as it was */ }
  return error;
}

/** Tests only (#test-seams): a lock-step hook for the lock holders that take no AppendOptions (an AppendOptions.testLockStep wins). */
let lockStepForTests: ((stage: string, path: string) => void) | undefined;
ownSeam(TEST_HOOKS, "register")?.("setDispositionLockStepForTests", (fn: ((stage: string, path: string) => void) | undefined) => { lockStepForTests = fn; });

/**
 * A take-over guard left by a writer that is gone (same host, its pid no longer exists: it could not remove its guard and then
 * ended, or it ended inside its take-over) is removed under a second guard, `<guard>.reclaim`, made the same way. Only the holder of
 * that second guard removes such a guard, and only after checking that it is still that same file (id and token): a guard whose
 * writer is gone changes only by that removal, so a live writer's new guard is never removed. True: removed, or gone meanwhile (try
 * again at once); a string: why not (the second guard is held, or a step failed transiently). Other storage failures refuse.
 */
function clearDeadGuard(logPath: string, lock: string, guard: string, seen: NonNullable<LockState>, lockHolder: LockHolder | undefined, content: string, token: string,
  step: ((stage: string, path: string) => void) | undefined, keptGuard: (path: string, cause: string) => void): true | string {
  const second = `${guard}.reclaim`;
  const left = `its holder (${describeHolder(lockHolder)}) is gone, and the take-over guard ${guard} was left by ${describeHolder(seen.holder)}, which is gone too`;
  let made = false;
  try { made = createWhole(second, content, token); } catch (error) {
    { const probe = linkFailed(error) ? noHardLinksProbe(error, second) : undefined; if (probe?.text !== undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: ${probe.text}. Nothing was recorded`, { logPath, lockPath: lock, reason: "NO_HARD_LINKS", errno: (error as { code?: string }).code, ...(probe.probeLeft.length === 0 ? {} : { probeLeft: probe.probeLeft }) }); if (probe !== undefined && probe.probeLeft.length > 0 && error instanceof Error) Object.assign(error, { probeLeft: probe.probeLeft }); }
    if (!(process.platform === "win32" && linkFailed(error) && transientLockError(error))) {
      throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: ${left}, but the guard's own take-over guard ${second} could not be created (${errnoOf(error)}); nothing was removed. Nothing was recorded`,
        { logPath, lockPath: lock, guardPath: second, cause: errnoOf(error) });
    }
    return `${left}, but the guard's own take-over guard ${second} could not be created (${errnoOf(error)}; on Windows, a guard being deleted by another writer)`;
  }
  if (!made) {
    let s: LockState;
    try { step?.("guard2-state", second); s = lockState(second); } catch (error) { if (!transientLockError(error)) throw error; s = undefined; }
    const own = clearOwnRetained(second, s, step);
    if (own === true) return true;
    if (own !== undefined) { keptGuard(second, own); return `${left}; the guard's own take-over guard ${second} is this process's own, kept after an earlier take-over because it could not be removed (${own})`; }
    return `${left}; the guard's own take-over guard ${second} is held by ${describeHolder(s?.holder)}`
      + (s !== undefined && holderDead(s.holder) ? `; that writer is gone too: check that no IronTrellis process uses this log, then remove ${guard} and ${second}` : "");
  }
  let secondIno: bigint | undefined, removed = false, transient: string | undefined;
  try {
    step?.("guard2-state", second);
    secondIno = lockState(second)?.ino;
    step?.("guard-recheck", guard);
    const again = lockState(guard);
    if (again === undefined) removed = true;
    else if (again.ino === seen.ino && again.dev === seen.dev && windowsInoExact(again.dev, again.ino) && again.holder?.token === seen.holder?.token) {
      step?.("guard-unlink", guard);
      try { unlinkSync(guard); } catch (error) { if ((error as { code?: string }).code !== "ENOENT") throw error; }
      removed = true;
    }
  } catch (error) {
    if (!transientLockError(error)) throw error;
    transient = (error as { code?: string }).code;
  } finally { const kept = removeIfOurs(second, token, secondIno, step); if (kept !== undefined) keptGuard(second, kept); }
  if (removed) return true;
  return transient !== undefined
    ? `${left}, but removing that guard failed ${transient} (on Windows, a file being deleted or checked by another process)`
    : `${left}, but that guard could not be removed: its file id is not exact, or it changed while it was checked`;
}

function withLogLock<T>(logPath: string, critical: () => T, waitMs = LOCK_WAIT_MS, testLockOpen?: (path: string) => void, testLockStep?: (stage: string, path: string) => void,
  onRetained?: (retained: RetainedLocks) => void): T {
  testLockStep ??= lockStepForTests;
  const lock = `${logPath}.lock`, guard = `${lock}.reclaim`;
  const token = randomBytes(16).toString("hex");
  const content = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), token });
  const deadline = Date.now() + waitMs;
  const busy = (why: string, extra: Record<string, unknown> = {}) => new EngineError("DISPOSITION_LOG_BUSY", `disposition log ${logPath} is locked (${lock}): ${why}. Nothing was recorded`, { logPath, lockPath: lock, ...extra });
  // Astra final pass M4: every immediate retry (the lock went before it could be read, a dead holder's lock was removed, or it went
  // while it was checked) keeps to the bound: past it, one last try, then a refusal. So churn never loops past the bound, and a name
  // that just became free is tried once before refusing.
  let lastTry = false;
  const retryNow = (why: string): void => { if (Date.now() > deadline) { if (lastTry) throw busy(why); lastTry = true; } };
  // A take-over guard this acquisition could not remove (or found still kept by this process). What is named (to the caller through
  // onRetained when the work succeeds, else on the refusal or the work's error) is read at the end of this call, after its every
  // removal: a guard removed later in the same call (this process's own kept guard, cleared on a later turn of the wait) is gone and
  // never named as kept.
  let guardsKept: RetainedLock[] | undefined;
  const keptGuard = (path: string, cause: string): void => {
    guardsKept = [...(guardsKept ?? []).filter((g) => g.lockPath !== path), Object.freeze({ lockPath: path, cause })];
  };
  const guardsStillKept = (): readonly RetainedLock[] | undefined => {
    const still = (guardsKept ?? []).filter((g) => retainedLocks.has(g.lockPath));
    return still.length === 0 ? undefined : Object.freeze(still);
  };
  let ino: bigint | undefined;
  try {
    for (let delay = 1; ino === undefined; delay = Math.min(delay * 2, 50)) {
      let created: boolean;
      try { created = createWhole(lock, content, token); } catch (error) {
        // MR-411: a disk without hard links (confirmed by a probe beside the lock) gets a plain refusal; the errno stays in detail.
        { const probe = linkFailed(error) ? noHardLinksProbe(error, lock) : undefined; if (probe?.text !== undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: ${probe.text}. Nothing was recorded`, { logPath, lockPath: lock, reason: "NO_HARD_LINKS", errno: (error as { code?: string }).code, ...(probe.probeLeft.length === 0 ? {} : { probeLeft: probe.probeLeft }) }); if (probe !== undefined && probe.probeLeft.length > 0 && error instanceof Error) Object.assign(error, { probeLeft: probe.probeLeft }); }
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: ${(error as Error).message}`, { logPath });
      }
      if (created) {
        let made: LockState = undefined, readError: unknown;
        try { testLockStep?.("created", lock); made = lockState(lock); } catch (error) { readError = error; }
        if (made !== undefined) { ino = made.ino; break; }
        // Nothing ran under this lock: take it back by its token (its id is unknown) before refusing, so it is never left behind
        // silently; if it cannot be removed, the refusal names it (and this process removes it at its next try).
        const kept = removeIfOurs(lock, token, undefined, testLockStep);
        const keptText = kept === undefined ? "" : `; the lock could not be removed (${kept}) and stays until this process takes this log's lock again or ends`;
        if (readError === undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `the lock ${lock} vanished right after it was created${keptText}`, { logPath, ...(kept === undefined ? {} : { lockPath: lock, lockRetained: kept }) });
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: the lock ${lock} was created but cannot be read back (${errnoOf(readError)})${keptText}. Nothing was recorded`,
          { logPath, lockPath: lock, cause: errnoOf(readError), ...(kept === undefined ? {} : { lockRetained: kept }) });
      }
      let held: LockState;
      try { held = lockState(lock, testLockOpen); } catch (error) {
        // MR-366: on Windows, opening the lock fails EPERM (or EBUSY) while its holder is deleting it (a delete pending until
        // the holder's handle closes). That is "held or being removed": wait within the same bound. At the bound, refuse naming
        // the lock file, so a real permission denial still surfaces and the wait never loops.
        const code = (error as { code?: string }).code;
        if (code !== "EPERM" && code !== "EBUSY") throw error;
        if (Date.now() > deadline) throw new EngineError("DISPOSITION_LOG_BUSY", `disposition log ${logPath} is locked (${lock}): the lock file cannot be opened (${code}); its holder may be removing it, or this account may not be allowed to read it. Nothing was recorded`, { logPath, lockPath: lock, cause: code });
        sleep(delay);
        continue;
      }
      if (held === undefined) { retryNow("the lock kept appearing and going while this writer tried to take it"); continue; }
      // This process's own lock, kept after an earlier acquisition because it could not be removed then: remove it now.
      const own = clearOwnRetained(lock, held, testLockStep);
      if (own === true) { retryNow("this process's own earlier lock was removed, but another lock kept taking its place"); continue; }
      let why = own !== undefined
        ? `held by this process's own earlier lock, which could not be removed after its earlier work (${own}); it stays until it can be removed or this process ends`
        : `held by ${describeHolder(held.holder)}; not taken over: the holder may be alive, or cannot be checked from this host`;
      if (holderDead(held.holder)) {
        // Take over a dead holder's lock only under the guard, after checking it is still that same lock.
        // createWhole answers false only when a guard is there (EEXIST): that is contention. Any other failure to make the guard
        // (its temporary file's write or fsync, or the link) is a storage failure, never reported as a guard someone holds.
        let guarded = false, guardWhy: string | undefined;
        try { guarded = createWhole(guard, content, token); } catch (error) {
          { const probe = linkFailed(error) ? noHardLinksProbe(error, guard) : undefined; if (probe?.text !== undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: ${probe.text}. Nothing was recorded`, { logPath, lockPath: lock, reason: "NO_HARD_LINKS", errno: (error as { code?: string }).code, ...(probe.probeLeft.length === 0 ? {} : { probeLeft: probe.probeLeft }) }); if (probe !== undefined && probe.probeLeft.length > 0 && error instanceof Error) Object.assign(error, { probeLeft: probe.probeLeft }); }
          // On Windows a guard name being deleted by another writer answers EPERM/EBUSY until its handle closes: wait within the bound.
          if (!(process.platform === "win32" && linkFailed(error) && transientLockError(error))) {
            throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot lock disposition log ${logPath}: its holder (${describeHolder(held.holder)}) is gone, but the take-over guard ${guard} could not be created (${errnoOf(error)}); the dead holder's lock was not touched. Nothing was recorded`,
              { logPath, lockPath: lock, guardPath: guard, cause: errnoOf(error) });
          }
          guardWhy = `its holder (${describeHolder(held.holder)}) is gone, but the take-over guard ${guard} could not be created (${errnoOf(error)}; on Windows, a guard being deleted by another writer)`;
        }
        if (guarded) {
          let guardIno: bigint | undefined, removed = false, gone = false, transient: string | undefined;
          try {
            testLockStep?.("guard-state", guard);
            guardIno = lockState(guard)?.ino;
            testLockStep?.("recheck", lock);
            const again = lockState(lock);
            if (again === undefined) gone = true;
            else if (again.ino === held.ino && again.dev === held.dev && windowsInoExact(again.dev, again.ino) && again.holder?.token === held.holder?.token) {
              testLockStep?.("unlink", lock);
              try { unlinkSync(lock); } catch (error) { if ((error as { code?: string }).code !== "ENOENT") throw error; }
              removed = true;
              testLockStep?.("unlinked", lock);
            }
          } catch (error) {
            if (!transientLockError(error)) throw error;
            transient = (error as { code?: string }).code;
          } finally {
            // Never throws; a guard it cannot remove is kept, named (keptGuard), and removed by this process at its next take-over.
            const keptG = removeIfOurs(guard, token, guardIno, testLockStep);
            if (keptG !== undefined) keptGuard(guard, keptG);
          }
          // MR-395: try again at once only when the dead holder's lock really went; a lock that could not be removed (on Windows
          // an id that is not exact, or the lock changed while it was checked) goes to the wait bound like any held lock.
          if (removed || gone) { retryNow(`its holder (${describeHolder(held.holder)}) is gone and its lock was removed, but another lock kept taking its place`); continue; }
          why = transient !== undefined
            ? `its holder (${describeHolder(held.holder)}) is gone, but taking its lock over failed ${transient} (on Windows, a file being deleted or checked by another process)`
            : `its holder (${describeHolder(held.holder)}) is gone, but its lock could not be taken over: its file id is not exact, or it changed while it was checked`;
        } else if (guardWhy !== undefined) {
          why = guardWhy;
        } else {
          let g: LockState;
          try { testLockStep?.("guard-state", guard); g = lockState(guard); } catch (error) { if (!transientLockError(error)) throw error; g = undefined; }
          // This process's own guard, kept after an earlier take-over because it could not be removed then: remove it and try again.
          const ownGuard = clearOwnRetained(guard, g, testLockStep);
          if (ownGuard === true) { retryNow(`its holder (${describeHolder(held.holder)}) is gone; this process's own earlier take-over guard was removed, but another kept taking its place`); continue; }
          if (ownGuard !== undefined) {
            keptGuard(guard, ownGuard);
            why = `its holder (${describeHolder(held.holder)}) is gone, but the take-over guard ${guard} is this process's own, kept after an earlier take-over because it could not be removed (${ownGuard}); it stays until it can be removed or this process ends`;
          } else if (g !== undefined && holderDead(g.holder)) {
            // A guard left by a writer that is gone too: taken over under the guard's own guard (clearDeadGuard), then try again.
            const cleared = clearDeadGuard(logPath, lock, guard, g, held.holder, content, token, testLockStep, keptGuard);
            if (cleared === true) { retryNow(`its holder (${describeHolder(held.holder)}) is gone; a take-over guard left by a writer that is gone too was removed, but another kept taking its place`); continue; }
            why = cleared;
          } else {
            why = `its holder (${describeHolder(held.holder)}) is gone, but the take-over guard ${guard} is held by ${describeHolder(g?.holder)}`;
          }
        }
      }
      if (Date.now() > deadline) throw busy(why, { holder: held.holder, ...(own === undefined ? {} : { lockRetained: own }) });
      sleep(delay);
    }
  } catch (error) { throw nameRetained(error, lock, undefined, guardsStillKept()); }
  // The work's own outcome (its value, or the error that ended it) always stands: a release that fails after it never replaces it.
  // The lock is then kept (removeIfOurs records it), named to the caller (onRetained) when the work succeeded and on the work's error
  // when it failed, and removed by this process at its next acquisition of this log's lock; other writers see it held by this live
  // process until it ends.
  let result: T;
  try {
    result = critical();
  } catch (error) {
    const keptLock = removeIfOurs(lock, token, ino, testLockStep);
    throw nameRetained(error, lock, keptLock, guardsStillKept());
  }
  const kept = removeIfOurs(lock, token, ino, testLockStep), guards = guardsStillKept();
  // Named once, with everything this call still keeps.
  if (kept !== undefined || guards !== undefined) {
    onRetained?.(Object.freeze({ ...(kept === undefined ? {} : { lockRetained: Object.freeze({ lockPath: lock, cause: kept }) }), ...(guards === undefined ? {} : { guardsRetained: guards }) }));
  }
  return result;
}

// ---------------------------------------------------------------- appending

export type AppendOptions = Readonly<{
  /** Signs the line when a key is at hand; `role` says what kind of key it is. */
  signer?: Readonly<{ signer: Signer; role: DispositionKeyRole }>;
  /** Why no key signs the line (shown as "not signed: no key at hand (<why>)"). */
  keyUnavailable?: string;
  now?: () => number;
  /** How long to wait for another appender's lock (default 5 s). */
  lockWaitMs?: number;
  /** Tests only (MR-366): called just before the wait loop opens the lock to read its holder; throw to make that open fail. */
  testLockOpen?: (path: string) => void;
  /** Tests only: called before each lock-file step of a take-over or release ("guard-state", "recheck", "unlink", "unlinked",
   *  "release"), and before the new lock is first read back ("created"); throw to make that step fail. */
  testLockStep?: (stage: string, path: string) => void;
  /** Tests only: replaces the single write, to exercise the short-write path. */
  testWrite?: (fd: number, bytes: Buffer) => number;
  /** Tests only: the pid an intent records as its writer (to stand for a process that has since exited). */
  testPid?: number;
  /** Tests only: called before each step of an append's rollback ("truncate", then "fsync"); throw to make it fail. */
  testRollback?: (step: "truncate" | "fsync") => void;
  /** Tests only: called before creating ("create"), clearing ("clear") the write-pending marker or writing its evidence ("evidence"); throw to fail it. */
  testMarker?: (step: "create" | "clear" | "evidence") => void;
  /** Tests only: called before each folder fsync that a durability step depends on; throw to make that fsync fail. */
  testDirSync?: (what: string) => void;
  /** Tests only: replaces each write of a repair's backup file (to make it short, or fail). */
  testBackupWrite?: (fd: number, bytes: Buffer) => number;
  /** Tests only: called at each stage of a repair, to stop it there as a crash would. */
  testStage?: (stage: RepairStage) => void;
}>;

export type RepairStage = "backup-written" | "tail-quarantined" | "log-cut" | "record-written";

/**
 * The write-pending marker: written durably BEFORE every normal append and removed only after the line is fsync'd. While
 * it exists, every append is refused (fail closed without needing any write after a failure); `repairTornTail` checks
 * the log against it and clears it. It names the size of the log before the attempt and the sha256 of the attempted line.
 */
const writePendingPath = (logPath: string): string => `${logPath}.write-pending`;

const repairBackupPath = (logPath: string): string => `${logPath}.repair-backup`;

/** Whether `path` exists. Only ENOENT means absent; any other error refuses (an unknown state is not "absent"). */
function existsStrict(path: string, logPath: string): boolean {
  try { lstatSync(path); return true; } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") return false;
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot check ${path} (${(error as Error).message}); nothing was recorded or changed`, { logPath });
  }
}

/**
 * Folder durability. Recovery depends on directory entries (the write-pending marker, the repair backup, the quarantined
 * tail, a newly created log) surviving a crash, so the fsync of their folder is REQUIRED for every step that moves the
 * log to its next state: if it fails, the step is refused and nothing further is changed. `syncDirectorySync`'s
 * `bestEffort` (which swallows any error from opening or fsyncing the folder) is used ONLY where losing the entry is
 * harmless: removing the marker after a confirmed write or rollback (if the removal is lost, later appends refuse until
 * repair checks the log: fail closed), and the lock files (a lock that vanishes in a crash is simply gone). On Windows,
 * Node cannot fsync a folder (`syncDirectorySync` returns false there): the guarantee is narrowed to what NTFS's own
 * metadata journal gives, which is not checked here.
 */
function syncFolderStrict(dir: string, logPath: string, what: string, options: AppendOptions): void {
  try { options.testDirSync?.(what); syncDirectorySync(dir); } catch (error) {
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `could not make ${what} durable: the fsync of folder ${dir} failed (${(error as Error).message})`, { logPath });
  }
}

/**
 * Publishes `bytes` at `path` atomically: a unique temporary file in the same folder, written in full, fsync'd, read back
 * and compared, then hard-linked to `path` (which must not exist; `replace` renames over it instead) and the folder
 * fsync'd. Directory durability: on the filesystems IronTrellis supports (ext4, XFS, APFS), an fsync of the folder after
 * the link or rename makes the new name durable; elsewhere the name may be lost in a crash, but never a partial file
 * under it. A partial temporary file can be left by a crash; it never carries the final name.
 */
export function publishAtomic(path: string, bytes: Buffer, logPath: string, opts: Readonly<{ replace?: boolean; testWrite?: ((fd: number, bytes: Buffer) => number) | undefined; options?: AppendOptions }> = {}): void {
  const tmp = `${dirname(path)}/.${path.slice(dirname(path).length + 1)}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    const fd = openNewFileAtName(tmp, 0o600, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0));
    try {
      let off = 0;
      while (off < bytes.length) {
        const n = opts.testWrite !== undefined ? opts.testWrite(fd, bytes.subarray(off)) : writeSync(fd, bytes, off, bytes.length - off);
        if (n <= 0) throw new Error(`short write: ${off} of ${bytes.length} bytes`);
        off += n;
      }
      fsyncSync(fd);
    } finally { closeSync(fd); }
    if (!readWhole(tmp).equals(bytes)) throw new Error(`${tmp} does not read back as written`);
    if (opts.replace === true) renameSync(tmp, path);
    else { try { hardLink(tmp, path); } catch (error) { if ((error as { code?: string }).code !== "EEXIST") markLinkFailure(error); throw error; } }
    try { syncFolderStrict(dirname(path), logPath, path, opts.options ?? {}); } catch (error) {
      // Not durable: take the name back, so nothing depends on an entry that a crash could lose.
      try { unlinkSync(path); } catch { /* best effort */ }
      throw error;
    }
  } catch (error) {
    // MR-411: as in withLogLock, a confirmed disk without hard links gets the plain cause; the errno stays in detail.
    { const probe = linkFailed(error) ? noHardLinksProbe(error, path) : undefined; if (probe?.text !== undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `could not write ${path}: ${probe.text}; nothing was recorded or changed`, { logPath, reason: "NO_HARD_LINKS", errno: (error as { code?: string }).code, ...(probe.probeLeft.length === 0 ? {} : { probeLeft: probe.probeLeft }) }); if (probe !== undefined && probe.probeLeft.length > 0 && error instanceof Error) Object.assign(error, { probeLeft: probe.probeLeft }); }
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `could not write ${path} (${(error as Error).message}); nothing was recorded or changed`, { logPath });
  } finally { try { unlinkSync(tmp); } catch { /* renamed, or never made */ } }
}

function refuseIfRepairPending(logPath: string): void {
  if (existsStrict(writePendingPath(logPath), logPath)) {
    throw new EngineError("DISPOSITION_LOG_UNCONFIRMED", `disposition log ${logPath} has a write that was not confirmed (${writePendingPath(logPath)}); nothing more is recorded until \`irontrellis dispositions repair\` checks it. Nothing was recorded`, { logPath });
  }
  if (existsStrict(repairBackupPath(logPath), logPath)) {
    throw new EngineError("DISPOSITION_LOG_REPAIR_PENDING", `disposition log ${logPath} has an interrupted repair (${repairBackupPath(logPath)} is still there); run \`irontrellis dispositions repair\` again to finish it. Nothing was recorded`, { logPath });
  }
}

function appendLine(logPath: string, body: Record<string, unknown>, options: AppendOptions, check?: (view: LogView) => void, onRetained?: (retained: RetainedLocks) => void): DispositionLine {
  return withLogLock(logPath, () => {
    refuseIfRepairPending(logPath);
    const view = readDispositionLog(logPath);
    if (view.torn !== undefined) {
      throw new EngineError("DISPOSITION_LOG_TORN", `disposition log ${logPath} ends in a torn or unlinkable tail at byte ${view.torn.offset} (${view.torn.why}); nothing more is recorded until \`irontrellis dispositions repair\` quarantines it`, { logPath, torn: view.torn });
    }
    check?.(view);
    return appendLineLocked(logPath, view, body, options, "normal");
  }, options.lockWaitMs, options.testLockOpen, options.testLockStep, onRetained);
}

/**
 * Writes one line; the caller holds the lock and has verified `view` (the log as it is now). A NORMAL append first
 * publishes the write-pending marker; a REPAIR append does not (the repair backup or the existing marker already keeps
 * every other append out, and the repair is idempotent).
 */
function appendLineLocked(logPath: string, view: LogView, body: Record<string, unknown>, options: AppendOptions, mode: "normal" | "repair"): DispositionLine {
  const signer = options.signer;
  const unsigned: Record<string, unknown> = {
    schema: DISPOSITION_LOG_SCHEMA, seq: view.count + 1, at: (options.now ?? Date.now)(), prev: view.lastVerifiedHead, ...body,
    key: signer === undefined ? null : { id: signer.signer.keyId, role: signer.role, scheme: signer.signer.scheme },
    ...(signer === undefined ? { keyUnavailable: options.keyUnavailable ?? "no key at hand" } : {}),
  };
  let line: Record<string, unknown> = unsigned;
  if (signer !== undefined) {
    if (signer.signer.signHashSync === undefined) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", "the key for this disposition cannot sign synchronously; nothing was recorded", { logPath });
    const sig: HexSignature = signer.signer.signHashSync(sha256Of(stable(unsigned)) as ContentHash);
    line = { ...unsigned, sig };
  }
  const bytes = Buffer.from(`${stable(line)}\n`, "utf8");
  const created = !existsStrict(logPath, logPath);
  const marker = writePendingPath(logPath);
  if (mode === "normal") {
    let sizeBefore = 0;
    try { sizeBefore = created ? 0 : lstatSync(logPath).size; } catch (error) { throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot check ${logPath} (${(error as Error).message}); nothing was recorded`, { logPath }); }
    options.testMarker?.("create");
    publishAtomic(marker, Buffer.from(`${JSON.stringify({ markerId: randomBytes(16).toString("hex"), at: unsigned.at, pid: process.pid, host: hostname(), sizeBefore, attemptedLineSha256: sha256Of(bytes.subarray(0, bytes.length - 1)) })}\n`, "utf8"), logPath, { options });
  }
  const clearMarker = (): void => {
    if (mode !== "normal") return;
    try { options.testMarker?.("clear"); unlinkSync(marker); syncDirectorySync(dirname(logPath), { bestEffort: true }); } catch { /* left: later appends refuse until repair checks it (fail closed) */ }
  };
  let fd: number;
  try {
    // O_NONBLOCK: a FIFO planted at the log path must not hang the override (the fstat below then refuses it).
    fd = openSync(logPath, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0), 0o600);
  } catch (error) {
    clearMarker();
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot open disposition log ${logPath} for writing: ${(error as Error).message}; nothing was recorded`, { logPath });
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) { clearMarker(); throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} is not a regular file`, { logPath }); }
    // MR-483: the log is appended at its name, never through a link there (Windows has no O_NOFOLLOW and follows one): the
    // name, examined without following, must be the opened file before a byte is written.
    let atName: ReturnType<typeof lstatSync> | undefined;
    try { atName = lstatSync(logPath, { bigint: true }); } catch { atName = undefined; }
    const held = fstatSync(fd, { bigint: true });
    if (atName === undefined || !atName.isFile() || atName.dev !== held.dev || atName.ino !== held.ino) {
      clearMarker();
      throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} is not the file at its name (a link there, or the name cannot be examined); nothing was recorded`, { logPath, cause: "ELOOP" });
    }
    const before = st.size;
    let written = 0;
    try {
      written = options.testWrite !== undefined ? options.testWrite(fd, bytes) : writeSync(fd, bytes, 0, bytes.length);
      if (written !== bytes.length) throw new Error(`short write: ${written} of ${bytes.length} bytes`);
      fsyncSync(fd);
    } catch (error) {
      const cause = (error as Error).message;
      // Roll back, and say so only when the rollback is CONFIRMED: cut, synced, and the size checked.
      let rollbackError: string | undefined;
      // f21 round 3: on Windows a descriptor opened O_APPEND has no right to set the file's end (ftruncate fails EPERM), so
      // the cut goes through a second descriptor on the same file (checked by its identity), opened for reading and writing.
      let cutFd = fd;
      try {
        if (process.platform === "win32") {
          cutFd = openSync(logPath, constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
          const a = fstatSync(fd, { bigint: true }), b = fstatSync(cutFd, { bigint: true });
          // MR-198: said as the rollback error itself (no plain Error, f22's core ratchet).
          // MR-281 1: the cut needs an exact id on Windows (both descriptors; a tag outside the measured set counts as replaced).
          if (a.dev !== b.dev || a.ino !== b.ino || !windowsInoExact(a.dev, a.ino)) rollbackError = "the log was replaced before the cut";
        }
        if (rollbackError === undefined) {
          options.testRollback?.("truncate");
          ftruncateSync(cutFd, before);
          options.testRollback?.("fsync");
          fsyncSync(cutFd);
          const size = fstatSync(cutFd).size;
          if (size !== before) rollbackError = `the log is ${size} bytes after the cut, not ${before}`;
        }
      } catch (rb) { rollbackError = (rb as Error).message; }
      finally { if (cutFd !== fd) try { closeSync(cutFd); } catch { /* the rollback's own outcome stands */ } }
      if (rollbackError === undefined) {
        clearMarker();
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `could not record the disposition in ${logPath} (${cause}); the log was cut back to its last verified line and nothing was recorded`, { logPath });
      }
      // The marker written BEFORE the attempt stays: later appends are refused whatever else fails now.
      const kept = mode === "normal"
        ? `The marker ${marker}, written before the attempt, stays until then`
        : `The repair's backup or marker stays until then`;
      try { options.testMarker?.("evidence"); writeNewFile(`${marker}.why`, Buffer.from(`${JSON.stringify({ writeError: cause, rollbackError })}\n`, "utf8")); } catch { /* the marker alone keeps writes refused */ }
      throw new EngineError("DISPOSITION_LOG_UNCONFIRMED", `could not record the disposition in ${logPath} (${cause}), and the rollback could not be confirmed (${rollbackError}): the log may now hold a partial or complete line of uncertain durability. Nothing more is written to this log until it is checked: run \`irontrellis dispositions repair\`. ${kept}`, { logPath, marker });
    }
  } finally { closeSync(fd); }
  if (created) {
    // A new log's folder entry must be durable before the line is acknowledged; if not, the write is not confirmed.
    try { syncFolderStrict(dirname(logPath), logPath, `the new log ${logPath}`, options); } catch (error) {
      throw new EngineError("DISPOSITION_LOG_UNCONFIRMED", `the line was written to the new log ${logPath}, but its folder entry could not be made durable (${(error as Error).message}). Nothing more is written to this log until it is checked: run \`irontrellis dispositions repair\`. ${mode === "normal" ? `The marker ${marker}, written before the attempt, stays until then` : "The repair's backup or marker stays until then"}`, { logPath, marker });
    }
  }
  clearMarker();
  return Object.freeze(line) as DispositionLine;
}

/** Records the intent BEFORE the override takes effect. Returns the intentId. If this throws, refuse the override. */
export function appendIntent(logPath: string, input: IntentInput, options: AppendOptions = {}): Readonly<{ intentId: string; line: DispositionLine } & RetainedLocks> {
  const reason = checkReason(input.reason);
  if (typeof input.path !== "string" || input.path === "" || typeof input.noticeId !== "string" || input.noticeId === "" || !/^0x[0-9a-f]{64}$/.test(input.noticeSha256)) {
    throw new EngineError("DISPOSITION_INPUT_INVALID", "a disposition intent needs a path, a notice id and the notice's sha256");
  }
  if (typeof input.noticeText !== "string" || input.noticeText === "" || sha256Of(input.noticeText) !== input.noticeSha256) {
    throw new EngineError("DISPOSITION_INPUT_INVALID", `a disposition intent carries the full text of the notice shown, and its sha256 must be the noticeSha256 (${input.noticeSha256}); nothing was recorded`);
  }
  const intentId = randomBytes(16).toString("hex");
  let retained: RetainedLocks | undefined;
  const line = appendLine(logPath, {
    kind: "intent", intentId, path: input.path, readOnly: input.readOnly === true, noticeId: input.noticeId, noticeSha256: input.noticeSha256, noticeText: input.noticeText,
    reason, args: input.args, operator: reportedOperator(), process: { pid: options.testPid ?? process.pid },
    ...(input.history === undefined ? {} : { history: input.history }), ...(input.supersedes === undefined ? {} : { supersedes: input.supersedes }),
    ...(input.source === undefined ? {} : { source: input.source }),
  }, options, undefined, (r) => { retained = r; });
  // The line is recorded; a lock (or guard) that could not be released afterwards is named here, never thrown.
  return Object.freeze({ intentId, line, ...retained });
}

/** The registration request about to be handed to the witness transport. The line never contains a credential. */
export function armWitnessRegistration(logPath: string, disposition: SameAppendDisposition, historyId: ContentHash, head: HistoryHead,
  target: Readonly<{ url: string; verifierKey: string }>, sendsToken: boolean, deadline: number, options: AppendOptions): DispositionLine & RetainedLocks {
  if (disposition.path !== "witness add --allow-offline" || !/^[a-f0-9]{32}$/.test(disposition.intentId))
    throw new EngineError("DISPOSITION_INPUT_INVALID", "Expected an offline witness registration intent.");
  const { url, verifierKey } = normalizeWitnessConfig({ url: target.url, verifierKey: target.verifierKey });
  let retained: RetainedLocks | undefined;
  const line = appendLine(logPath, { kind: "witness-registration-armed", intentId: disposition.intentId, historyId, head, url, verifierKey,
    method: "POST", endpoint: "/v1/histories", disclosed: sendsToken ? ["genesis", "registration credential"] : ["genesis"], deadline }, options, view => {
    const intent = view.lines.find(l => l.kind === "intent" && l.intentId === disposition.intentId);
    const history = intent?.history as DispositionHistoryRef | undefined;
    const args = intent?.args as readonly RecordedArg[] | undefined;
    const destinations = Array.isArray(args) ? args.filter(arg => arg?.name === "(argument)") : [];
    if (!Array.isArray(args) || destinations.length !== 1 || destinations[0]?.value?.replace(/\/+$/, "") !== url ||
        !args.some(arg => arg?.name === "--verifier-key" && arg.value === verifierKey) ||
        args.some(arg => arg?.name === "--token") !== sendsToken)
      throw new EngineError("DISPOSITION_INPUT_INVALID", "The witness destination, verifier key or credential disclosure differs from the intent.");
    if (!intent || stable(intentSameAppend(view, disposition.intentId)?.disposition) !== stable(disposition) ||
        history?.historyId !== historyId || history.head?.position !== head.position || history.head.hash !== head.hash ||
        view.lines.some(l => l.intentId === disposition.intentId && (l.kind === "witness-registration-armed" || l.kind === "outcome")))
      throw new EngineError("DISPOSITION_INPUT_INVALID", "The registration requires its original open intent and head, with no prior dispatch.");
  }, (r) => { retained = r; });
  return lineWithRetained(line, retained);
}

/** Check every original intent while the journal is locked, including both paths of a compound request. */
export function checkDisclosureIntents(view: LogView, request: WitnessDisclosureRequest, prior?: DispositionLine) {
  const ids = request.dispositions.map(d => d.intentId);
  const target = request.destination;
  const flags: Record<string, string | boolean | undefined> = {
    "allow-insecure-http": true, "allow-offline": ids.length === 2, "verifier-key": target.verifierKey,
    token: request.disclosure.registrationCredentialPresent, name: target.name, mode: request.changes.mode,
    "timeout-ms": target.timeoutMs?.toString(), "cache-ms": request.changes.cacheMs?.toString(),
    quorum: request.changes.quorum?.toString(), "max-unwitnessed": request.changes.maxUnwitnessedEvents?.toString(),
    "require-on-open": request.changes.requireOnOpen,
  };
  const wanted = recordedArgs(flags, [], new Set(Object.keys(flags)));
  for (const approved of request.dispositions) {
    const intent = view.lines.find(line => line.kind === "intent" && line.intentId === approved.intentId);
    const history = intent?.history as DispositionHistoryRef | undefined;
    const args = intent?.args as RecordedArg[] | undefined;
    const destinations = Array.isArray(args) ? args.filter(arg => arg.name === "(argument)") : [];
    if (!intent || intent.readOnly !== false || history?.historyId !== request.historyId ||
        history.head?.position !== request.originalHead.position || history.head.hash !== request.originalHead.hash ||
        intent.path !== approved.path || intent.at !== approved.intentAt || intent.reason !== approved.reason ||
        intent.noticeId !== approved.noticeId || intent.noticeSha256 !== approved.noticeSha256 ||
        !args || destinations?.length !== 1 || normalizeWitnessUrl(destinations[0]!.value!) !== target.url ||
        stable(args.filter(arg => Object.hasOwn(flags, arg.name.slice(2)))) !== stable(wanted))
      throw new EngineError("DISPOSITION_INPUT_INVALID", "Witness disclosure differs from its original intent or destination.");
  }
  const used = view.lines.filter(line => line.kind === "witness-registration-armed" && (ids.includes(String(line.intentId)) ||
    (Array.isArray(line.intentIds) && line.intentIds.some(id => ids.includes(id))) || line.attemptId === request.attemptId));
  if (view.torn || view.lines.some(line => line.kind === "outcome" && ids.includes(String(line.intentId))) ||
      (prior ? used.length !== 1 || stable(used[0]) !== stable(prior) : used.length !== 0))
    throw new EngineError("DISPOSITION_INPUT_INVALID", "Witness disclosure requires its intact original open intents and one dispatch.");
}

/** Keep every covered intent open through an operation on the already armed request. The history writer is held first. */
export function withArmedWitnessDisclosure<T>(logPath: string, request: WitnessDisclosureRequest,
  approvals: readonly ControlAuthorization[], body: () => T, onRetained?: (retained: RetainedLocks) => void): T {
  return withLogLock(logPath, () => {
    refuseIfRepairPending(logPath);
    const view = readDispositionLog(logPath);
    const armed = view.lines.find(line => line.kind === "witness-registration-armed" && line.attemptId === request.attemptId);
    if (!armed || stable(armed.disclosure) !== stable(request) || stable(armed.approvals) !== stable(approvals))
      throw new EngineError("DISPOSITION_INPUT_INVALID", "The original armed witness disclosure or its approvals changed.");
    checkDisclosureIntents(view, request, armed);
    return body();
  }, undefined, undefined, undefined, onRetained);
}

/** The caller holds the history writer. Start the transport before either lock is released. */
export function startWitnessDisclosureContact<T>(logPath: string, request: WitnessDisclosureRequest,
  approvals: readonly ControlAuthorization[], options: AppendOptions, prior: DispositionLine | undefined,
  recheck: () => void, start: () => Promise<T>): { armed: DispositionLine; reply: Promise<T> } & RetainedLocks {
  let retained: RetainedLocks | undefined;
  const out = withLogLock(logPath, () => {
    refuseIfRepairPending(logPath);
    const view = readDispositionLog(logPath);
    checkDisclosureIntents(view, request, prior);
    recheck();
    const armed = prior ?? appendLineLocked(logPath, view, { kind: "witness-registration-armed",
      intentId: request.dispositions[0]!.intentId, intentIds: request.dispositions.map(d => d.intentId), attemptId: request.attemptId,
      historyId: request.historyId, head: request.originalHead, url: request.destination.url, verifierKey: request.destination.verifierKey,
      method: "GET", endpoint: "/v1/witness", deadline: request.deadline, disclosure: request,
      approvals: approvals.map(({ keyId, signature }) => ({ keyId, signature })) }, options, "normal");
    recheck();
    return { armed, reply: start() };
  }, options.lockWaitMs, options.testLockOpen, options.testLockStep, (r) => { retained = r; });
  return retained === undefined ? out : { ...out, ...retained };
}

const receiptLimit = 4 * 1024 * 1024 + 1024;
function registrationReceiptPath(historyPath: string, line: DispositionLine): string {
  if (line.kind !== "witness-registration-armed" || typeof line.intentId !== "string" || !/^[a-f0-9]{32}$/.test(line.intentId))
    throw new EngineError("DISPOSITION_INPUT_INVALID", "Invalid registration intent identifier.");
  return `${historyPath}.witness-registration.${line.intentId}.json`;
}

function matchesRegistration(receipt: WitnessReceipt, armed: DispositionLine, genesis: CanonicalEvent): boolean {
  return typeof armed.verifierKey === "string" && receipt?.witness?.verifierKey === armed.verifierKey &&
    Object.keys(receipt).every(k => ["version", "witness", "entry", "index", "checkpoint", "inclusionProof"].includes(k)) &&
    Object.keys(receipt.witness).every(k => k === "origin" || k === "verifierKey") &&
    verifyWitnessReceipt(receipt, [armed.verifierKey]).ok && receipt.entry.kind === "REGISTERED" &&
    receipt.entry.historyId === armed.historyId && canonicalEncode(receipt.entry.genesis) === canonicalEncode(genesis);
}

/** Save the verified receipt before waiting for binding signatures. Publication cannot replace earlier evidence. */
export function saveWitnessRegistration(historyPath: string, armed: DispositionLine, genesis: CanonicalEvent, receipt: WitnessReceipt): void {
  const path = registrationReceiptPath(historyPath, armed);
  if (!matchesRegistration(receipt, armed, genesis)) throw new EngineError("DISPOSITION_INPUT_INVALID", "The registration receipt differs from the armed witness or genesis.");
  const bytes = Buffer.from(JSON.stringify({ version: 1, armedSha256: sha256Of(stable(armed)), receipt }) + "\n");
  if (bytes.length > receiptLimit) throw new EngineError("DISPOSITION_INPUT_INVALID", "The witnessed registration receipt exceeds the file limit.");
  publishAtomic(path, bytes, path, {});
}

/** Inspect evidence beside the selected history without opening a network connection. */
export function inspectWitnessRegistration(historyPath: string, armed: DispositionLine, historyId: string, genesis: CanonicalEvent) {
  const path = registrationReceiptPath(historyPath, armed);
  let bytes: Buffer;
  try { bytes = readWhole(path, receiptLimit); } catch (error) {
    return { status: (error as NodeJS.ErrnoException).code === "ENOENT" ? "NO_RECEIPT" as const : "UNREADABLE" as const, path };
  }
  try {
    const saved = parseStrictJson(bytes.toString("utf8")) as { version: number; armedSha256: string; receipt: WitnessReceipt };
    if (Object.keys(saved).length === 3 && armed.historyId === historyId && saved.version === 1 && saved.armedSha256 === sha256Of(stable(armed)) &&
        matchesRegistration(saved.receipt, armed, genesis)) return { status: "VERIFIED" as const, path, sha256: sha256Of(bytes) };
  } catch { /* Malformed or inconsistent evidence is reported separately from a missing receipt. */ }
  return { status: "INVALID" as const, path };
}

/** Records what happened to an intent. `details` names the evidence (new head, event ids, error code). */
export function appendOutcome(logPath: string, intentId: string, result: OutcomeResult, details: Readonly<Record<string, unknown>> = {}, options: AppendOptions = {}): DispositionLine & RetainedLocks {
  if (!/^[0-9a-f]{32}$/.test(intentId)) throw new EngineError("DISPOSITION_INPUT_INVALID", "an outcome needs the intent's id");
  // Checked under the lock: the intent exists and has no outcome yet (an intent gets at most one).
  let retained: RetainedLocks | undefined;
  const line = appendLine(logPath, { kind: "outcome", intentId, result, details }, options, (view) => {
    if (!view.lines.some((l) => l.kind === "intent" && l.intentId === intentId)) {
      throw new EngineError("DISPOSITION_INTENT_UNKNOWN", `disposition log ${logPath} has no intent ${intentId}; nothing was recorded`, { logPath, intentId });
    }
    const prior = view.lines.find((l) => l.kind === "outcome" && l.intentId === intentId);
    if (prior !== undefined) {
      throw new EngineError("DISPOSITION_OUTCOME_EXISTS", `intent ${intentId} already has an outcome (${String(prior.result)}, line ${prior.seq}); nothing was recorded`, { logPath, intentId, seq: prior.seq });
    }
  }, (r) => { retained = r; });
  // The outcome is recorded; a lock that could not be released afterwards is named on the line returned, never thrown.
  return lineWithRetained(line, retained);
}

/**
 * 4ge R7 (Astra-Sec HIGH 1): an intent's same-append disposition, rebuilt from its line in the hash-chained log, with the
 * sha256 of that line's bytes. A migration plan stores only the intent id and this hash; a resume rebuilds the
 * disposition from the log and signs nothing the plan file supplies. Undefined when the log has no such intent.
 */
export function intentSameAppend(view: LogView, intentId: string): Readonly<{ disposition: SameAppendDisposition; lineSha256: string }> | undefined {
  const index = view.lines.findIndex((l) => l.kind === "intent" && l.intentId === intentId);
  if (index < 0) return undefined;
  const line = view.lines[index]!;
  const op = (line.operator ?? {}) as { osUser?: string | null; uid?: number | null; host?: string | null };
  return Object.freeze({
    disposition: Object.freeze({
      intentId: String(line.intentId), path: String(line.path), noticeId: String(line.noticeId), noticeSha256: String(line.noticeSha256),
      reason: String(line.reason), intentAt: line.at, operator: Object.freeze({ osUser: op.osUser ?? null, uid: op.uid ?? null, host: op.host ?? null }),
    }) as SameAppendDisposition,
    lineSha256: view.lineHashes[index]!,
  });
}

export function startAnchorContact<T>(journal: string, request: import("./anchor-disclosure.ts").AnchorDisclosure,
  approvals: readonly ControlAuthorization[], prior: DispositionLine | undefined, recheck: () => void, send: () => Promise<T>, signer: Signer, archiveTicket?: unknown):
  { armed: DispositionLine; reply: Promise<T> } & RetainedLocks {
  let retained: RetainedLocks | undefined;
  const out = withLogLock(journal, () => {
    refuseIfRepairPending(journal);
    const view = readDispositionLog(journal), ids = request.input.dispositions.map(d => d.intentId);
    for (const [index, d] of request.input.dispositions.entries()) {
      const line = view.lines.find(l => l.kind === "intent" && l.intentId === d.intentId);
      const ref = line?.history as DispositionHistoryRef | undefined;
      if (ref?.historyId !== request.historyId || ref.head?.hash !== request.head.hash || ref.head.position !== request.head.position ||
          line?.readOnly !== false || intentSameAppend(view, d.intentId)?.lineSha256 !== request.input.intentLineHashes[index] ||
          stable(intentSameAppend(view, d.intentId)?.disposition) !== stable(d))
        throw new EngineError("DISPOSITION_INPUT_INVALID", "An original anchor intent changed before dispatch.");
    }
    const used = view.lines.filter(l => l.kind === "anchor-disclosure-armed" && (l.attemptId === request.input.attemptId ||
      Array.isArray(l.intentIds) && l.intentIds.some(id => ids.includes(id))));
    if (view.torn || view.lines.some(l => l.kind === "anchor-abandoned" && l.attemptId === request.input.attemptId ||
        l.kind === "outcome" && ids.includes(String(l.intentId))) ||
        (prior ? used.length !== 1 || stable(used[0]) !== stable(prior) : used.length !== 0))
      throw new EngineError("DISPOSITION_INPUT_INVALID", "This anchor attempt requires its original open intents and one armed dispatch.");
    recheck();
    const armed = prior ?? appendLineLocked(journal, view, { kind: "anchor-disclosure-armed", intentIds: ids,
      attemptId: request.input.attemptId, disclosure: request, approvals, ...(archiveTicket ? { archiveTicket } : {}) }, signer.signHashSync ? { signer: { signer, role: "owner" } } : { keyUnavailable: "asynchronous owner signer" }, "normal");
    recheck();
    return { armed, reply: send() };
  }, undefined, undefined, undefined, (r) => { retained = r; });
  return retained === undefined ? out : { ...out, ...retained };
}

/** Bind the transport observation to the original dispatch and signing key. */
export function recordAnchorPostResult(journal: string, armed: DispositionLine, result: "entry-conflict" | "not-connected", signer: Signer): RetainedLocks | undefined {
  const armedHash = sha256Of(stable(armed));
  let retained: RetainedLocks | undefined;
  appendLine(journal, { kind: "anchor-post-result", attemptId: armed.attemptId, armedHash, result },
    { signer: { signer, role: "owner" } }, view => {
      if (!view.lineHashes.includes(armedHash))
        throw new EngineError("DISPOSITION_INPUT_INVALID", "Cannot record the POST result without its original dispatch.");
    }, (r) => { retained = r; });
  // The line is recorded; what its lock use kept, if anything, is returned (never thrown).
  return retained;
}

export function recordAnchorAbandonment(journal: string, historyId: string, journalId: string, attempt: string, reason: string, approval: ControlAuthorization, head: HistoryHead, options: AppendOptions): RetainedLocks | undefined {
  const comment = checkReason(reason);
  let retained: RetainedLocks | undefined;
  withLogLock(journal, () => {
    refuseIfRepairPending(journal);
    let view = readDispositionLog(journal);
    const armed = view.lines.filter(l => l.kind === "anchor-disclosure-armed" && l.attemptId === attempt);
    const request = armed[0]?.disclosure as import("./anchor-disclosure.ts").AnchorDisclosure | undefined;
    if (view.torn || armed.length !== 1 || request?.historyId !== historyId || request.input.journalId !== journalId)
      throw new EngineError("DISPOSITION_INPUT_INVALID", "Abandonment requires the original history and armed anchor journal.");
    const prior = view.lines.find(l => l.kind === "anchor-abandoned" && l.attemptId === attempt);
    if (!prior) {
      const intent = view.lines.find(l => l.kind === "intent" && l.intentId === attempt);
      const pid = (intent?.process as { pid?: number } | undefined)?.pid;
      if ((intent?.operator as { host?: string } | undefined)?.host === hostname() && typeof pid === "number" && pidAlive(pid))
        throw new EngineError("ANCHOR_WRITER_ACTIVE", "The original anchor command is still active. Wait for it to finish before abandoning its attempt.");
    }
    if (!prior) appendLineLocked(journal, view, { kind: "anchor-abandoned", attemptId: attempt, reason: comment, externalOutcome: "unknown", approval, head }, options, "normal");
    for (const { intentId } of request.input.dispositions) {
      view = readDispositionLog(journal);
      if (!view.lines.some(l => l.kind === "outcome" && l.intentId === intentId))
        appendLineLocked(journal, view, { kind: "outcome", intentId, result: "reconciled-unknown",
          details: { attempt, abandoned: { by: "operator", reason: prior?.reason ?? comment } } }, options, "normal");
    }
  }, undefined, undefined, undefined, (r) => { retained = r; });
  return retained;
}

/** Recheck the original intent lines while appending the signed anchor batch under the history writer. */
export function appendAgainstAnchorIntents(logPath: string, intents: readonly { intentId: string; lineSha256: string }[],
  writer: import("./coordinators.ts").EventStoreWriter, events: readonly CanonicalEvent[], previous: HistoryHead, clock?: { deadline: number; monotonicDeadline: number },
  onRetained?: (retained: RetainedLocks) => void): HistoryHead {
  return withLogLock(logPath, () => {
    refuseIfRepairPending(logPath);
    const view = readDispositionLog(logPath);
    if (view.torn || view.lines.some(l => l.kind === "anchor-abandoned" && l.attemptId === intents[0]?.intentId) ||
        intents.some(i => intentSameAppend(view, i.intentId)?.lineSha256 !== i.lineSha256 ||
        view.lines.some(l => l.kind === "outcome" && l.intentId === i.intentId)))
      throw new EngineError("DISPOSITION_INPUT_INVALID", "An original anchor intent changed or was settled.");
    if (!writer.appendAllAtExpectedHead) throw new EngineError("INVALID_INPUT", "The store cannot append an atomic anchor batch.");
    if (clock && (Date.now() >= clock.deadline || performance.now() >= clock.monotonicDeadline))
      throw new EngineError("CONTROL_AUTHORIZATION_INVALID", "Anchor approval expired before the atomic append.");
    return writer.appendAllAtExpectedHead(events, previous);
  }, undefined, undefined, undefined, onRetained);
}

/** Recover the public disposition from the exact journal line committed by the receipt seal. */
export function anchorIntentFromLine(line: DispositionLine, intentId: string, expectedHash: string) {
  if (sha256Of(stable(line)) !== expectedHash || line.kind !== "intent" || line.intentId !== intentId)
    throw new EngineError("DISPOSITION_INPUT_INVALID", "An anchor intent line differs from the retained receipt.");
  return intentSameAppend({ lines: [line], count: 1, lineHashes: [expectedHash], lastVerifiedHead: expectedHash }, intentId)!.disposition;
}

/** The intents that have no outcome yet, in log order. */
export function openIntents(view: LogView): DispositionLine[] {
  const closed = new Set(view.lines.filter((l) => l.kind === "outcome").map((l) => l.intentId as string));
  return view.lines.filter((l) => l.kind === "intent" && !closed.has(l.intentId as string));
}

// ---------------------------------------------------------------- reconciliation by attribution only

/**
 * Path-specific evidence about one intent. `attributed` must name what ties the effect to THIS intent (e.g. "event
 * <id> carries intentId <x>"); `notApplied` must name what establishes that nothing happened (e.g. "the refusal was
 * recorded before any write"). Anything else must be `undefined`: the intent then closes as reconciled-unknown.
 */
export type IntentEvidence = Readonly<{ attributed?: string; notApplied?: string; note?: string }>;

/** Whether an open intent is abandoned: its writer is provably gone (same host, pid no longer exists). */
export function intentAbandoned(intent: DispositionLine): boolean {
  const pid = (intent.process as { pid?: unknown } | undefined)?.pid;
  const host = (intent.operator as { host?: unknown } | undefined)?.host;
  return host === hostname() && typeof pid === "number" && Number.isSafeInteger(pid) && pid > 0 && pid !== process.pid && !pidAlive(pid);
}

export type ReconcileOptions = AppendOptions & Readonly<{
  /** Intents the operator declares abandoned (another host, a reused pid), with the operator's reason. */
  operatorAbandoned?: Readonly<{ intentIds: readonly string[]; reason: string }>;
}>;

export type ReconcileResult = Readonly<{
  closed: readonly DispositionLine[];
  /** Open intents left open, and why (writer alive or unverifiable; closed meanwhile by another writer). */
  skipped: readonly Readonly<{ intentId: string; why: string }>[];
}> & RetainedLocks;

/**
 * Closes the ABANDONED open intents (see the module comment). Each outcome is re-checked under the lock, so a writer that
 * completes normally meanwhile, or a second reconciler, wins: the intent is then reported as skipped, never closed twice.
 */
export function reconcile(logPath: string, evidenceFor: (intent: DispositionLine) => IntentEvidence, options: ReconcileOptions = {}): ReconcileResult {
  const named = new Set(options.operatorAbandoned?.intentIds ?? []);
  const operatorReason = options.operatorAbandoned === undefined ? undefined : checkReason(options.operatorAbandoned.reason);
  const closed: DispositionLine[] = [], skipped: { intentId: string; why: string }[] = [];
  for (const intent of openIntents(readDispositionLog(logPath))) {
    const id = intent.intentId as string;
    const byOperator = named.has(id);
    if (!byOperator && !intentAbandoned(intent)) {
      skipped.push({ intentId: id, why: "its writer may still be running (same host, pid alive), or cannot be checked from this host; name it with a reason to close it" });
      continue;
    }
    let result: OutcomeResult, details: Record<string, unknown>;
    if (intent.readOnly === true) {
      result = "unknown-read-only"; details = { note: "a read-only path changes nothing lasting; its run's result is not known" };
    } else {
      const ev = evidenceFor(intent);
      const attributed = typeof ev.attributed === "string" && ev.attributed.trim() !== "" ? ev.attributed : undefined;
      const notApplied = typeof ev.notApplied === "string" && ev.notApplied.trim() !== "" ? ev.notApplied : undefined;
      if (attributed !== undefined && notApplied === undefined) { result = "reconciled-done"; details = { evidence: attributed }; }
      else if (notApplied !== undefined && attributed === undefined) { result = "reconciled-not-applied"; details = { evidence: notApplied }; }
      else { result = "reconciled-unknown"; details = { note: ev.note ?? "no evidence attributes an effect to this intent or establishes that it was not applied" }; }
    }
    details = { ...details, abandoned: byOperator ? { by: "operator", reason: operatorReason } : { by: "writer-gone", pid: (intent.process as { pid?: unknown }).pid } };
    try {
      closed.push(appendOutcome(logPath, id, result, details, options));
    } catch (error) {
      if (error instanceof EngineError && error.code === "DISPOSITION_OUTCOME_EXISTS") { skipped.push({ intentId: id, why: "another writer recorded its outcome meanwhile" }); continue; }
      throw error;
    }
  }
  for (const id of named) if (!closed.some((l) => l.intentId === id) && !skipped.some((x) => x.intentId === id)) skipped.push({ intentId: id, why: "not an open intent in this log" });
  // What this process keeps of the log's lock files now, after every outcome (a later outcome's acquisition removes an earlier kept one).
  return Object.freeze({ closed: Object.freeze(closed), skipped: Object.freeze(skipped), ...(closed.length === 0 ? {} : retainedDispositionLocks(logPath)) });
}

// ---------------------------------------------------------------- repair

/**
 * Repairs the log under ONE hold of the log lock. Two cases, each idempotent (running it again after a crash at any
 * point finishes it, and never records twice):
 * - A TORN TAIL, in stages:
 *   1. a full copy of the log as it is now is published atomically as `<log>.repair-backup`; while it exists, every
 *      append is refused (DISPOSITION_LOG_REPAIR_PENDING);
 *   2. the torn bytes are published as `<log>.torn-<first 16 hex of their sha256>` (0600);
 *   3. the log is cut back to its last verified line (fsync'd);
 *   4. a `repair` line is appended naming the quarantined file, the torn bytes' sha256 and the operator's reason;
 *   5. the backup is removed.
 * - A WRITE THAT WAS NOT CONFIRMED (`<log>.write-pending` is there) and no torn tail: nothing is cut; one `repair` line
 *   records whether the attempted line is in the log, found by its exact offset and sha256, and the marker is removed.
 * When a write-pending marker is there, the repair line carries its `markerId`; a retry that finds a repair line with
 * that id only finishes the cleanup. Repairing is itself an override: the caller asks for the reason like any other.
 */
export function repairTornTail(logPath: string, reason: string, options: AppendOptions = {}): Readonly<{ quarantined: string; line: DispositionLine } & RetainedLocks> {
  const text = checkReason(reason);
  // Everything the record needs is checked BEFORE anything changes: a repair never cuts the log and then fails to say so.
  if (options.signer !== undefined && options.signer.signer.signHashSync === undefined) {
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `the key for this repair cannot sign synchronously; nothing was changed in ${logPath}`, { logPath });
  }
  const stage = (s: RepairStage): void => options.testStage?.(s);
  let retained: RetainedLocks | undefined;
  const out = withLogLock(logPath, () => {
    const backup = repairBackupPath(logPath), marker = writePendingPath(logPath);
    const pending = existsStrict(backup, logPath);
    let wp: Record<string, unknown> | undefined;
    if (existsStrict(marker, logPath)) {
      try { wp = JSON.parse(readWhole(marker).toString("utf8")) as Record<string, unknown>; } catch (e) {
        throw new EngineError("DISPOSITION_LOG_UNREADABLE", `the write-pending marker ${marker} cannot be read (${(e as Error).message}); check it and the log by hand`, { logPath });
      }
    }
    const markerFields = (verified: Buffer): Record<string, unknown> => wp === undefined ? {} : {
      checked: "unconfirmed-write", markerId: wp.markerId ?? null, attemptedLineSha256: wp.attemptedLineSha256 ?? null, attemptedLinePresent: attemptPresent(verified, wp),
    };
    const finish = (): void => {
      if (existsStrict(backup, logPath)) unlinkSync(backup);
      if (wp !== undefined) { unlinkSync(marker); try { unlinkSync(`${marker}.why`); } catch { /* none */ } }
      // The record is durable; if this cleanup is not, a crash brings the files back and a rerun finishes (idempotent).
      try { syncFolderStrict(dirname(logPath), logPath, "the repair's cleanup", options); } catch (error) {
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `the repair is recorded, but ${(error as Error).message}: the removed backup or marker may come back after a crash. If it does, run \`irontrellis dispositions repair\` again; it finishes without recording twice`, { logPath });
      }
    };
    const original = pending ? readWhole(backup) : readWhole(logPath);
    const before = parseLog(original);
    if (before.torn === undefined) {
      if (pending) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `the repair backup ${backup} has no torn tail, so this repair did not make it or it was changed. Stop writers, keep both files as they are and make a private copy of each: the backup may be the only whole copy. Ask for help before you change either (docs/OPERATOR.md, "Ask for help after a refusal")`, { logPath });
      if (wp === undefined) throw new EngineError("DISPOSITION_LOG_NOT_TORN", `disposition log ${logPath} has no torn tail; nothing to repair`, { logPath });
      const prior = typeof wp.markerId === "string" ? before.lines.find((l) => l.kind === "repair" && l.markerId === wp.markerId) : undefined;
      const line = prior ?? appendLineLocked(logPath, before, { kind: "repair", ...markerFields(original), reason: text, operator: reportedOperator() }, options, "repair");
      stage("record-written");
      finish();
      return Object.freeze({ quarantined: "", line });
    }
    const torn = original.subarray(before.torn.offset);
    const verified = original.subarray(0, before.torn.offset);
    const tornSha256 = sha256Of(torn);
    const quarantined = `${logPath}.torn-${tornSha256.slice(2, 18)}`;
    if (!pending) publishAtomic(backup, original, logPath, { testWrite: options.testBackupWrite, options });
    stage("backup-written");
    // Stage 2 (repeatable): the torn bytes, unless an identical copy is already there.
    if (existsStrict(quarantined, logPath)) {
      if (!readWhole(quarantined).equals(torn)) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `${quarantined} exists with other content; nothing was changed`, { logPath });
    } else publishAtomic(quarantined, torn, logPath, { options });
    stage("tail-quarantined");
    // Stage 3 (repeatable): the log is the original, or already cut back, or already carries the record.
    const now = readDispositionLog(logPath);
    let line: DispositionLine | undefined;
    // The log now must be the original, or exactly its verified prefix, or that prefix plus our repair line: compared
    // byte for byte against the backup's bytes, never inferred from a line count (R1 F8).
    const current = readWhole(logPath);
    if (now.torn !== undefined || now.count === before.count) {
      if (now.torn === undefined && !current.equals(verified)) {
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} is not the verified part of the log in ${backup} (same number of lines, other bytes); nothing was changed, and both files are kept for checking by hand`, { logPath });
      }
      if (now.torn !== undefined) {
        if (!readWhole(logPath).equals(original)) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} changed since the repair began; check it against ${backup}`, { logPath });
        const tfd = openSync(logPath, constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
        try {
          if (!fstatSync(tfd).isFile()) throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} is not a regular file`, { logPath });
          ftruncateSync(tfd, before.torn.offset); fsyncSync(tfd);
        } finally { closeSync(tfd); }
      }
      stage("log-cut");
      line = appendLineLocked(logPath, readDispositionLog(logPath), { kind: "repair", quarantined, tornSha256, tornBytes: torn.length, reason: text, operator: reportedOperator(), ...markerFields(verified) }, options, "repair");
    } else {
      const last = now.lines[now.count - 1];
      if (now.count !== before.count + 1 || last?.kind !== "repair" || last.tornSha256 !== tornSha256 || !current.subarray(0, verified.length).equals(verified)) {
        throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `disposition log ${logPath} does not match the interrupted repair in ${backup}; check both by hand`, { logPath });
      }
      line = last;
    }
    stage("record-written");
    finish();
    return Object.freeze({ quarantined, line });
  }, options.lockWaitMs, options.testLockOpen, options.testLockStep, (r) => { retained = r; });
  return retained === undefined ? out : Object.freeze({ ...out, ...retained });
}

/** Whether the line the marker names is in `verified` (complete lines only): the line that starts at its sizeBefore. */
function attemptPresent(verified: Buffer, marker: Record<string, unknown>): boolean {
  const at = marker.sizeBefore;
  if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0 || at >= verified.length) return false;
  const nl = verified.indexOf(0x0a, at);
  return nl !== -1 && sha256Of(verified.subarray(at, nl)) === marker.attemptedLineSha256;
}

export function readWhole(path: string, limit = MAX_LOG_BYTES): Buffer {
  // MR-467 (item 15): where the open cannot refuse a link itself (Windows has no O_NOFOLLOW; Node opens through a link there), the
  // name is looked at first, as readDispositionLog does and as POSIX's O_NOFOLLOW open refuses it: a link, or anything but a
  // regular file, is refused with this reader's own wording. The bigint identity check after the read stays.
  if (process.platform === "win32" || constants.O_NOFOLLOW === undefined) {
    let atName: ReturnType<typeof lstatSync> | undefined;
    try { atName = lstatSync(path, { bigint: true }); } catch { /* the open reports it */ }
    if (atName !== undefined && !atName.isFile()) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `${path} is not a regular file`);
  }
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `${path} is not a regular file`);
    if (st.size > limit) throw new EngineError("DISPOSITION_LOG_UNREADABLE", `${path} is larger than ${limit} bytes`);
    const out = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) { const n = readSync(fd, out, off, st.size - off, off); if (n === 0) break; off += n; }
    // MR-267: the name is compared with the open file exactly (bigint identity of both)
    const after = fstatSync(fd), held = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    if (off !== st.size || after.size !== st.size || after.ctimeMs !== st.ctimeMs || named.ino !== held.ino || named.dev !== held.dev || !windowsInoExact(held.dev, held.ino))
      throw new EngineError("DISPOSITION_LOG_UNREADABLE", `${path} changed while it was being read`);
    return out;
  } finally { closeSync(fd); }
}

function writeNewFile(path: string, bytes: Buffer): void {
  const fd = openNewFileAtName(path, 0o600, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0)); // MR-483: Windows has no O_NOFOLLOW
  try { writeAllSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
}

/** Where the disposition log of a history lives: `--disposition-log`, else beside the history, else the per-user folder. */
export function dispositionLogPathFor(historyPath: string, options: Readonly<{ explicit?: string; historyId?: string; userDir?: string; writable?: (dir: string) => boolean }> = {}): string {
  if (options.explicit !== undefined) return options.explicit;
  const beside = `${historyPath}.dispositions.jsonl`;
  const writable = options.writable ?? defaultWritable;
  if (writable(dirname(historyPath))) return beside;
  if (options.historyId === undefined || options.userDir === undefined) {
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `the history's folder ${dirname(historyPath)} is not writable and no per-user location is known; give --disposition-log PATH. Nothing was done`);
  }
  return `${options.userDir}/${options.historyId.replace(/^0x/, "")}.jsonl`;
}

/**
 * Whether the history's folder takes a new file (a probe made and removed). MR-481: only a folder this account may not
 * write in (EACCES, EPERM, EROFS) or one that is not there (ENOENT, ENOTDIR) sends the log to the per-user folder; any
 * other failure of the probe (ENOSPC, EIO, EMFILE, a raw UNKNOWN) refuses, named: a log beside the history is never left
 * unread, and a new one started elsewhere, because of a failed look.
 */
function defaultWritable(dir: string): boolean {
  const probe = `${dir}/.irontrellis-write-probe-${process.pid}-${randomBytes(4).toString("hex")}`;
  let fd: number;
  try { fd = openSync(probe, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "EACCES" || code === "EPERM" || code === "EROFS" || code === "ENOENT" || code === "ENOTDIR") return false;
    throw new EngineError("DISPOSITION_LOG_UNAVAILABLE", `cannot tell whether the history's folder ${dir} is writable (${String(code ?? "unknown")}); give --disposition-log PATH. Nothing was done`, { folder: dir, cause: code });
  }
  try { closeSync(fd); unlinkSync(probe); return true; } catch { return false; }
}

/** Plain-words labels for what a line's identity fields mean (for renderers). */
export function identityWords(line: DispositionLine): string {
  const op = line.operator as DispositionOperator | undefined;
  const who = op === undefined ? "operator unknown" : `${op.osUser ?? "unknown user"} (uid ${op.uid ?? "unknown"}) on ${op.host ?? "unknown host"}, reported by this machine; not a verified person`;
  const key = line.key as { id: string; role: string } | null | undefined;
  const signed = key ? `signed by the ${key.role} key ${key.id}` : `not signed: no key at hand${line.keyUnavailable ? ` (${String(line.keyUnavailable)})` : ""}`;
  return `${who}; ${signed}`;
}


// ---------------------------------------------------------------- import into the signed history (LOG_IMPORT)

export type LineSignature = "VERIFIED" | "UNSIGNED" | "UNKNOWN_KEY";

/**
 * A line's signature as an import states it: VERIFIED (it verifies under the key `credentialFor` gives for its key id
 * and role), UNSIGNED (`key` null or absent, and no `sig`), UNKNOWN_KEY (a well-formed key and signature, by a key this
 * history does not know). 4ge R7 (Astra-Sec MEDIUM): when `key` is present, the key tuple and the signature must be
 * well-formed, or the line is REFUSED; a `sig` without a key is refused too; so is a signature that does not verify
 * under a known key (DISPOSITION_LINE_SIGNATURE_INVALID). Stripping a signature never downgrades a line silently.
 */
export function lineSignatureStatus(line: DispositionLine, credentialFor: (keyId: string, role: string, scheme: string) => string | undefined): LineSignature {
  const key = line.key as { id?: unknown; role?: unknown; scheme?: unknown } | null | undefined;
  const { sig, ...unsigned } = line as Record<string, unknown>;
  const malformed = (why: string) => new EngineError("DISPOSITION_LINE_SIGNATURE_INVALID", `disposition log line ${line.seq}: ${why}: the line was changed after it was written; nothing was imported`, { seq: line.seq });
  if (key === null || key === undefined) {
    if (sig !== undefined) throw malformed("it carries a signature but no key");
    return "UNSIGNED";
  }
  if (typeof key !== "object" || typeof key.id !== "string" || key.id === "" || typeof key.role !== "string" || typeof key.scheme !== "string") throw malformed("its key is not a well-formed key id, role and scheme");
  // 4ge R8 (Astra's G3 R7 point 2): the key tuple and the signature's encoding for its scheme are checked BEFORE the key
  // is looked up, so a malformed line is refused and never classed UNKNOWN_KEY (e.g. an Ed25519 key with sig "0x0").
  if (!(DISPOSITION_KEY_ROLES as readonly string[]).includes(key.role)) throw malformed(`its key role ${JSON.stringify(key.role)} is not one of ${DISPOSITION_KEY_ROLES.join(", ")}`);
  if (Object.keys(key).some((k) => k !== "id" && k !== "role" && k !== "scheme")) throw malformed("its key carries fields other than id, role and scheme");
  if (!(SIGNATURE_SCHEME_NAMES as readonly string[]).includes(key.scheme)) throw malformed(`its key scheme ${JSON.stringify(key.scheme)} is not a signature scheme (${SIGNATURE_SCHEME_NAMES.join(", ")})`);
  if (typeof sig !== "string" || !suiteFor(key.scheme as SignatureScheme).isSignature(sig)) throw malformed(`it names the ${key.scheme} key ${key.id} but carries no well-formed ${key.scheme} signature`);
  const credential = credentialFor(key.id, key.role, key.scheme);
  if (credential === undefined) return "UNKNOWN_KEY";
  let ok = false;
  try { ok = suiteFor(key.scheme as SignatureScheme).verify(sha256Of(stable(unsigned)) as ContentHash, sig as HexSignature, credential); } catch { ok = false; }
  if (!ok) throw new EngineError("DISPOSITION_LINE_SIGNATURE_INVALID", `disposition log line ${line.seq} carries a signature by ${key.id} that does not verify: the line was changed after it was signed; nothing was imported`, { seq: line.seq, keyId: key.id });
  return "VERIFIED";
}

export type LogImport = Readonly<{ intentId: string; path: string; outcome: OutcomeResult; data: Readonly<Record<string, unknown>>; intentSignature: LineSignature; outcomeSignature: LineSignature | null; historyBinding: "MATCHES" | "OWNER_CONFIRMED_UNBOUND" }>;
export type LogImportOptions = Readonly<{
  /**
   * 4ge R7 (Astra-Sec HIGH): an intent line that names no history id (one written before its history existed: `init`,
   * `migrate`) is imported only when the owner confirms it for THIS history; the record then says
   * historyBinding "OWNER_CONFIRMED_UNBOUND" and carries the history path the line named.
   */
  acceptUnbound?: boolean;
}>;

/**
 * The OVERRIDE_DISPOSITION_RECORDED (LOG_IMPORT) data for every intent of `view` not yet in the history
 * (`recorded(intentId)` false): with its outcome line's result; without one, `unknown-read-only` for a read-only path and
 * `reconciled-unknown` for an abandoned intent of any other path. An intent still running (not abandoned) is skipped
 * and listed in `waiting`. Each record names the line hashes, positions and signature status, and the log head: the
 * owner's statement about these bytes, not proof of who acted.
 *
 * 4ge R7 (Astra-Sec HIGH 2, MEDIUM 3): the destination history id is bound into the signed data (originHistoryId); a
 * line that names another history is refused, and one that names none is refused unless `acceptUnbound`. Each intent
 * line must carry the full notice text, whose sha256 is the recorded noticeSha256.
 */
export function logImports(view: LogView, destinationHistoryId: string, recorded: (intentId: string) => boolean,
  credentialFor: (keyId: string, role: string, scheme: string) => string | undefined, options: LogImportOptions = {}): Readonly<{ imports: readonly LogImport[]; waiting: readonly string[] }> {
  if (view.torn !== undefined) throw new EngineError("DISPOSITION_LOG_TORN", `the disposition log ends in a damaged line (${view.torn.why}); run irontrellis dispositions repair first; nothing was imported`);
  if (!/^0x[0-9a-f]{64}$/.test(destinationHistoryId)) throw new EngineError("DISPOSITION_INPUT_INVALID", "an import needs the destination history's id");
  const imports: LogImport[] = [], waiting: string[] = [];
  const foreign: string[] = [], unbound: string[] = [], noNotice: string[] = [];
  for (const [index, line] of view.lines.entries()) {
    if (line.kind !== "intent") continue;
    const intentId = String(line.intentId);
    if (recorded(intentId)) continue;
    const outIndex = view.lines.findIndex((l) => l.kind === "outcome" && l.intentId === intentId);
    const out = outIndex < 0 ? undefined : view.lines[outIndex]!;
    let outcome: OutcomeResult;
    if (out !== undefined) outcome = out.result as OutcomeResult;
    else if (line.readOnly === true) outcome = "unknown-read-only";
    else if (intentAbandoned(line)) outcome = "reconciled-unknown";
    else { waiting.push(intentId); continue; }
    const history = (line.history ?? {}) as { historyId?: unknown; path?: unknown };
    const origin = typeof history.historyId === "string" ? history.historyId : undefined;
    if (origin !== undefined && origin !== destinationHistoryId) { foreign.push(`line ${line.seq} (${intentId}) names history ${origin}`); continue; }
    if (origin === undefined && options.acceptUnbound !== true) { unbound.push(`line ${line.seq} (${intentId}, ${String(line.path)}${typeof history.path === "string" ? `, history path ${history.path}` : ""})`); continue; }
    if (typeof line.noticeText !== "string" || sha256Of(line.noticeText) !== line.noticeSha256) { noNotice.push(`line ${line.seq} (${intentId})`); continue; }
    const intentSignature = lineSignatureStatus(line, credentialFor);
    const outcomeSignature = out === undefined ? null : lineSignatureStatus(out, credentialFor);
    const historyBinding = origin === undefined ? "OWNER_CONFIRMED_UNBOUND" as const : "MATCHES" as const;
    const op = (line.operator ?? {}) as { osUser?: string | null; uid?: number | null; host?: string | null };
    imports.push(Object.freeze({
      intentId, path: String(line.path), outcome, intentSignature, outcomeSignature, historyBinding,
      data: Object.freeze({
        intentId, path: line.path, noticeId: line.noticeId, noticeSha256: line.noticeSha256, reason: line.reason,
        operator: { osUser: op.osUser ?? null, uid: op.uid ?? null, host: op.host ?? null, verification: "UNVERIFIED" },
        recordedFrom: "LOG_IMPORT", coveredEventIds: [], outcome, intentAt: line.at,
        originHistoryId: destinationHistoryId, historyBinding,
        log: {
          seq: line.seq, lineSha256: view.lineHashes[index], intentSignature,
          outcomeSeq: out?.seq ?? null, outcomeLineSha256: out === undefined ? null : view.lineHashes[outIndex],
          outcomeSignature, headSha256: view.lastVerifiedHead,
        },
      }),
    }));
  }
  if (foreign.length > 0) throw new EngineError("DISPOSITION_LINE_OTHER_HISTORY", `the disposition log holds intents of another history: ${foreign.join("; ")}. An intent is imported only into the history it was written for; nothing was imported`, { lines: foreign });
  if (unbound.length > 0) throw new EngineError("DISPOSITION_LINE_UNBOUND", `the disposition log holds intents that name no history id (written before the history existed): ${unbound.join("; ")}. Import them into THIS history only if you confirm they belong to it (--include-unbound); nothing was imported`, { lines: unbound });
  if (noNotice.length > 0) throw new EngineError("DISPOSITION_LINE_NOTICE_MISSING", `intent lines without the full notice text matching their noticeSha256: ${noNotice.join("; ")}; nothing was imported`, { lines: noNotice });
  return Object.freeze({ imports: Object.freeze(imports), waiting: Object.freeze(waiting) });
}
