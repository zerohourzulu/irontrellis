/**
 * Override, accept and force paths (4ge/4gf, version set 2.3): the notice, the comment, the disposition log and the
 * same-append record, in one place for every command.
 *
 * The order for one command:
 *   1. every notice of the paths it uses is shown (stderr), each once;
 *   2. ONE comment is taken: `--reason`, or the prompt on a terminal (the prompt names every notice id); off a terminal
 *      without `--reason` the command is refused before anything is done;
 *   3. one intent per path id is written to the disposition log (fsync'd) BEFORE the override takes effect; if that
 *      fails, the command is refused;
 *   4. the command runs; a history-writing path records its OVERRIDE_DISPOSITION_RECORDED in the same append
 *      (`sameAppend(path)` gives the disposition to pass to the owner API);
 *   5. one outcome per intent: done, failed or not-applied. If the outcome cannot be written, the command's result
 *      stands and the intent stays open for later review.
 */
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import {
  requireBoundWitnessForLoss, appendIntent, appendOutcome, checkReason, dispositionLogPathFor, pendingRotationPathFor, readPendingRotation, noticeForPath, noticeSha256, OVERRIDE_HISTORY_PATHS, readDispositionLog, recordedArgs,
  type DispositionHistoryRef, type DispositionKeyRole, type OutcomeResult, type OverrideNotice, type RecordedArg, type SameAppendDisposition, type Signer,
} from "@ramex-labs/irontrellis";
import { closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { readRegularFileSync, syncDirectorySync, writeAllSync, type WriteCall } from "@ramex-labs/irontrellis/platform";
import { EngineError, acceptsOverrideDispositions, canonicalPath, isContinuityDirectoryHistory, loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor, verifyHeadAttestationAt, type ReplayState } from "@ramex-labs/irontrellis";
import { UsageError, flag, str, type OptionSpec, type Parsed } from "./args.ts";
import { causeToken, withFields } from "./refusal-text.ts";
import type { Command, Outcome } from "./commands.ts";
import { askOnTerminal } from "./upgrade-notice.ts";
export { askOnTerminal, upgradeLines } from "./upgrade-notice.ts";
import { CliError, historyPath, openNewFileAtName, strayNote, strayOf, plannedOverrideHead, refuseOwnerWriteHeap, withContinuityDirectoryCopy, offerRecoveryUpgrade, writeStderr, type Global } from "./history.ts";
import { shellWord } from "./output.ts";
import { OVERRIDE_PLAN, TEST_ENV } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { computedCliCode } from "./cli-codes.ts";

/** `IRONTRELLIS_HOME`, else `~/.irontrellis`: the per-user folder of disposition logs. */
export const irontrellisHome = (env: Readonly<Record<string, string | undefined>> = process.env): string =>
  env.IRONTRELLIS_HOME !== undefined && env.IRONTRELLIS_HOME !== "" ? env.IRONTRELLIS_HOME : join(homedir(), ".irontrellis");

/** One override path a command is about to use. `readOnly`: it changes nothing lasting (a verify relaxation). */
export type OverrideUse = Readonly<{ path: string; readOnly: boolean }>;

/** Whether the path writes history events (and so records SAME_APPEND); every other path is recorded in the log only. */
export const writesHistory = (path: string): boolean => Object.hasOwn(OVERRIDE_HISTORY_PATHS, path);

/** The notices of these paths, each once, in the order first used. A path without a notice is a programming error. */
export function noticesFor(uses: readonly OverrideUse[]): readonly OverrideNotice[] {
  const out: OverrideNotice[] = [];
  for (const use of uses) {
    const notice = noticeForPath(use.path);
    if (notice === undefined) throw new CliError("FAILED", `internal: the override path "${use.path}" has no notice in the catalog`);
    if (!out.some((n) => n.noticeId === notice.noticeId)) out.push(notice);
  }
  return out;
}

/** The notices as shown: a header line with the id, then the exact catalog text. */
export const noticeText = (notices: readonly OverrideNotice[]): string =>
  notices.map((n) => `NOTICE ${n.noticeId}\n\n${n.text}`).join("\n");

export type CommentSource = Readonly<{
  /** `--reason`, when given. */
  given: string | undefined;
  /** Whether stdin is a terminal (the prompt is only offered there). */
  isTTY: boolean;
  ask: (prompt: string) => Promise<string>;
}>;

/** f22 step 6 (MR-193): the sentence for each closed code of Core's comment check (dispositions.ts checkReason). */
const OVERRIDE_REASON_ROWS: Readonly<Record<string, string>> = Object.freeze({
  DISPOSITION_REASON_REQUIRED: "a disposition comment is required: say briefly why you are choosing this (at most 200 characters)",
  DISPOSITION_REASON_TOO_LONG: "the disposition comment is too long: at most 200 characters (about 25 words)",
  DISPOSITION_REASON_INVALID: "the disposition comment must be one line of well-formed text, without control or text-direction characters",
  DISPOSITION_REASON_SECRET: "the disposition comment looks like it holds a secret (a key, token or password); it is kept permanently, so rephrase it without the secret",
});
/** The one comment for these notices: `--reason`, or the prompt. Checked by the log's rule (1–200 characters, one line, no secret). */
export async function overrideComment(notices: readonly OverrideNotice[], source: CommentSource): Promise<string> {
  const ids = notices.map((n) => n.noticeId).join(", ");
  let raw = source.given;
  if (raw === undefined) {
    if (!source.isTTY) {
      throw new CliError("OVERRIDE_REASON_REQUIRED", `not on a terminal: this command uses an override (${ids}); read the notice, then pass --reason "<why>" (one line, up to 200 characters). Nothing was done`);
    }
    raw = await source.ask(`Your comment for ${ids} (one line, up to 200 characters): `);
  }
  try { return checkReason(raw); } catch (error) {
    // f22 step 6 (MR-193): the comment check's closed code picks this command's own sentence; Core's message stays inside.
    const reason = causeToken(error);
    // The comment check names a direction-changing character by its code point (detail.codePoint, "U+202E"): a closed value.
    const point = (error as { detail?: { codePoint?: unknown } } | null)?.detail?.codePoint;
    const sentence = typeof point === "string" && /^U\+[0-9A-F]{4,6}$/.test(point)
      ? `the disposition comment holds ${point}, a character that changes the direction text is displayed in; remove it (it can make a comment read differently from what is recorded)`
      : OVERRIDE_REASON_ROWS[reason] ?? "the disposition comment was refused";
    throw new CliError("OVERRIDE_REASON_INVALID", `${sentence}. Nothing was done`, { reason, ...(typeof point === "string" && /^U\+[0-9A-F]{4,6}$/.test(point) ? { codePoint: point } : {}) });
  }
}

export type OverrideRun = Readonly<{
  logPath: string;
  /** The comment (checked). On commands whose event has its own reason field, the same text is that reason (ruling 1). */
  reason: string;
  intents: readonly Readonly<{ path: string; intentId: string; intentAt: number }>[];
  /** The SAME_APPEND disposition of a history-writing path (for the owner API's `withDisposition`). */
  sameAppend(path: string): SameAppendDisposition;
  /** Every history-writing path's disposition, in the order used (one record each, in the same append). */
  sameAppendAll(): readonly SameAppendDisposition[];
  /** Writes one outcome per intent that has none from this run yet. Never throws: a failure is returned as a warning to print. */
  finish(result: OutcomeResult, details?: Readonly<Record<string, unknown>>): string | undefined;
  /** Whether any path was recorded only in the log (the "not yet in the signed history" reminder applies). */
  logOnly: boolean;
  /**
   * 4ge (Astra's G3 R2): the command calls this once something lasting happened (a target written, a remote anchor
   * submitted). A failure after it is never "not-applied": the intent stays open for review.
   */
  markEffect(what: string): void;
  effects(): readonly string[];
}>;

export type BeginOptions = Readonly<{
  uses: readonly OverrideUse[];
  notices: readonly OverrideNotice[];
  reason: string;
  args: readonly RecordedArg[];
  /** The history the command acts on; absent for paths with no history (the hook choice). */
  historyPath?: string;
  history?: DispositionHistoryRef;
  /** `--disposition-log PATH`. */
  explicitLog?: string;
  signer?: Readonly<{ signer: Signer; role: DispositionKeyRole }>;
  keyUnavailable?: string;
  env?: Readonly<Record<string, string | undefined>>;
}>;

/** Where this command's disposition log is (D6). */
// ---------------------------------------------------------------- 4ge R7 (Astra-Sec MEDIUM): the sticky log

const BINDING_VERSION = "irontrellis-disposition-binding/1";
type Binding = Readonly<{ version: string; historyId: string | null; log: string; chosenAt: string; previous: readonly string[]; pending?: true; historyPath?: string }>;

/**
 * 4ge R9 (S2): test mode only, never set in production. IRONTRELLIS_TEST_BINDING_FAULT=<step> makes that step of a binding
 * write fail; IRONTRELLIS_TEST_BINDING_KILL=<step> kills the process (SIGKILL) there. The steps: pending, binding-create,
 * binding-write, binding-fsync, binding-rename, binding-dirfsync, after-effect, finalize.
 */
// 4ge R11: during finalize the binding's steps are also named "finalize:<step>", so a test can fault one there only.
let bindingPhase = "";
const bindingStep = (step: string): void => {
  const named = (v: string | undefined) => v === step || (bindingPhase !== "" && v === `${bindingPhase}:${step}`);
  // TEST-SEAMS-01 commit 2: read through the live `#test-seams` only; a published CLI ignores these variables.
  const testEnv = (name: string): string | undefined => ownSeam(TEST_ENV, "envValue")?.(name);
  if (named(testEnv("IRONTRELLIS_TEST_BINDING_KILL"))) process.kill(process.pid, "SIGKILL");
  if (named(testEnv("IRONTRELLIS_TEST_BINDING_FAULT"))) throw Object.assign(new Error(`injected fault at ${step} (test mode)`), { code: "EIO" });
};
/**
 * 4ge R10 (Astra-Sec F4): test mode only. IRONTRELLIS_TEST_BINDING_WRITE=short makes every write of a binding record or
 * its copy aside write one byte (the loop must still complete it); =zero makes the first write return 0 (an error).
 */
const bindingWrite: WriteCall = (fd, buffer, offset, length) => {
  const mode = ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_TEST_BINDING_WRITE");
  if (mode === "zero") return 0;
  return writeSync(fd, buffer, offset, mode === "short" ? Math.min(1, length) : length);
};
/**
 * 4ge R10 (Astra point 1): what is at a history's path. "absent" (no file) and "empty" (a file with no bytes yet) are a
 * history being created; "readable" has an id (recordHash(0)); "unreadable" exists but cannot be read (or has no first
 * event), and is never treated as a history being created. Read in inspect mode: no witness, nothing written.
 */
type HistoryAt = Readonly<{ kind: "absent" } | { kind: "empty" } | { kind: "readable"; id: string } | { kind: "unreadable"; reason: string }>;
const historyAt = (historyPath: string): HistoryAt => {
  // MR-477: only ENOENT (ENOTDIR: a component of the path is not a folder, so no history can be there) means absent; a
  // history that cannot be examined (EPERM, EACCES, a raw UNKNOWN) is one that exists but cannot be read, never one being
  // created (whose PENDING record would then be written).
  try { statAtName(historyPath); } catch (error) { // MR-483: a dangling link at the name is not "absent"
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return { kind: "absent" };
    return { kind: "unreadable", reason: `it cannot be examined: ${String(code ?? "unknown")}` };
  }
  try {
    if (statSync(historyPath).size === 0) return { kind: "empty" };
    const store = openHistoryStore(historyPath, { inspect: true, witness: false });
    try {
      const id = store.state().eventHistoryHashes[0];
      return id === undefined ? { kind: "unreadable", reason: "it has no first event" } : { kind: "readable", id };
    } finally { store.close(); }
  } catch (error) { return { kind: "unreadable", reason: error instanceof Error ? error.message : String(error) }; }
};
/**
 * MR-483 item 4 (the premise re-check, addendum): statSync follows a link, so its ENOENT (or ENOTDIR) also means "a symbolic
 * link whose target is missing": something IS at the name. So when stat answers that, lstat decides: nothing at the name is
 * absent (stat's own error is thrown); anything at it (a dangling link) throws DANGLING_LINK; an lstat that fails otherwise
 * throws its own error. Every look in this package that reads stat's ENOENT/ENOTDIR as "absent" goes through here.
 */
export function statAtName(path: string): void {
  try { statSync(path); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") throw error;
    try { lstatSync(path); } catch (again) {
      const named = (again as { code?: unknown } | null)?.code;
      if (named === "ENOENT" || named === "ENOTDIR") throw error;
      throw again;
    }
    throw Object.assign(new Error(`${path} is a symbolic link whose target is missing`), { code: "DANGLING_LINK", path });
  }
}
/**
 * MR-481 item 6 (the sweep): what a look at a name found. Only ENOENT means absent (and ENOTDIR: a component of the path is
 * not a folder, so nothing can be at the name); any other error (EPERM, EACCES, ELOOP, a raw UNKNOWN) is "cannot be
 * examined", with its code: never "absent".
 */
export function examine(path: string): "present" | "absent" | Readonly<{ unexaminable: string }> {
  try { statAtName(path); return "present"; } catch (error) { // MR-483: a dangling link is "cannot be examined"
    const code = (error as { code?: unknown } | null)?.code;
    return code === "ENOENT" || code === "ENOTDIR" ? "absent" : Object.freeze({ unexaminable: String(code ?? "UNKNOWN") });
  }
}
/**
 * MR-481 item 6: whether something is at `path` (links followed, as existsSync) for a decision that writes or allows: a name
 * that cannot be examined refuses, named with the file and the code, before anything is written (core migrate.ts
 * presentOrRefuse: the same refusal, READ_UNAVAILABLE).
 */
export function presentOrRefuse(path: string): boolean {
  const found = examine(path);
  if (typeof found === "string") return found === "present";
  throw new EngineError("READ_UNAVAILABLE", `${path} cannot be examined (${found.unexaminable}); nothing was done`, { path, cause: found.unexaminable });
}
/** Where the record of a history's disposition log is kept: beside the history, else (folder not writable) per user. */
const bindingPaths = (historyPath: string, home: string, historyId: string): readonly string[] =>
  [`${historyPath}.dispositions-binding.json`, join(home, "dispositions", "bindings", `${historyId.replace(/^0x/, "")}.json`)];

/**
 * The history's recorded disposition log (written at first use), or undefined. An unreadable binding refuses.
 * 4ge R9 (S2): a PENDING record (written before a command that creates the history wrote its first intent, naming the
 * history by path because it had no id yet) is this history's record too, until a write finalizes it with the id.
 */
export function readLogBinding(historyPath: string, home: string, historyId: string | undefined): Binding | undefined {
  // MR-477: only ENOENT (and ENOTDIR: a component of the path is not a folder, so no record can be there) means no
  // record at a name; a record that cannot be examined (EPERM, EACCES, a raw UNKNOWN) refuses below like one that cannot
  // be read: it is never taken as absent, which would let a write put a new record over it.
  let path: string | undefined;
  try {
    for (const candidate of historyId === undefined ? [`${historyPath}.dispositions-binding.json`] : bindingPaths(historyPath, home, historyId)) {
      path = candidate;
      try { statAtName(candidate); break; } catch (error) { // MR-483: a dangling link refuses, named
        const code = (error as { code?: unknown } | null)?.code;
        if (code !== "ENOENT" && code !== "ENOTDIR") throw error;
        path = undefined;
      }
    }
    if (path === undefined) return undefined;
    const b = JSON.parse(readRegularFileSync(path, "utf8")) as Binding;    // never a FIFO or device (side-file rule)
    // MR-512 sweep: init and migrate write the PENDING record with the path as given (resolve), later runs name the history
    // canonically (history.ts:159): compare the canonical forms (Core's rule: realpath, or the parent's realpath + the name).
    const pendingHere = b.pending === true && b.historyId === null && typeof b.historyPath === "string" && canonicalPath(b.historyPath) === canonicalPath(historyPath);
    if (b.version !== BINDING_VERSION || !(pendingHere || (historyId !== undefined && b.historyId === historyId)) || typeof b.log !== "string" || !Array.isArray(b.previous)) throw new Error("not a binding record");
    return b;
  } catch (error) {
    throw withFields(new CliError("DISPOSITION_LOG_BINDING_UNREADABLE", `the record of this history's disposition log cannot be read (${String((error as { code?: unknown } | null)?.code ?? "invalid")}); check it or give --disposition-log PATH. Nothing was done`, { binding: path }), { binding: path });
  }
}
/**
 * Writes the binding record durably (4ge R8; R9 S2): a new temporary file, written and fsync'd, renamed over the record,
 * then the folder fsync'd. The record goes where one already is, else beside the history. Only one case moves it per
 * user: the history's folder refuses the new file (EACCES, EPERM, EROFS) and there is no record yet. Any other failure
 * (the write, the fsync, the rename, the folder's fsync) is an error, never a silent fallback; the record in place is
 * then either the old one or the new one. `pending` writes the record of a history that has no id yet, beside it only.
 */
function writeLogBinding(historyPath: string, home: string, historyId: string | null, log: string, previous: readonly string[], pending = false): void {
  const record: Binding = pending
    ? { version: BINDING_VERSION, historyId: null, log, chosenAt: new Date().toISOString(), previous, pending: true, historyPath: resolve(historyPath) }
    : { version: BINDING_VERSION, historyId, log, chosenAt: new Date().toISOString(), previous };
  const body = `${JSON.stringify(record)}\n`;
  const beside = `${historyPath}.dispositions-binding.json`;
  const perUser = historyId === null ? undefined : join(home, "dispositions", "bindings", `${historyId.replace(/^0x/, "")}.json`);
  let path = beside;
  // MR-483: an empty file Windows may have made at a link's target (openNewFileAtName) is named in the refusal, never removed.
  const failed = (error: unknown): CliError => withFields(new CliError("DISPOSITION_LOG_UNAVAILABLE", `the record of this history's disposition log could not be written durably (${String((error as { code?: unknown } | null)?.code ?? "error")}); it is left as it was before this write${strayNote(strayOf(error))}`, { binding: path, ...(strayOf(error) === undefined ? {} : { strayTarget: strayOf(error) }) }), { binding: path });
  // MR-477: only ENOENT (ENOTDIR: a component is not a folder, so no record can be there) means no record at a name; a
  // record that cannot be examined refuses, named, before the temporary file is made: it is never written over.
  let existing: string | undefined;
  for (const candidate of [beside, perUser]) {
    if (candidate === undefined) continue;
    try { statAtName(candidate); existing = candidate; break; } catch (error) { // MR-483: never written over a dangling link
      const code = (error as { code?: unknown } | null)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") continue;
      path = candidate;
      throw failed(error);
    }
  }
  path = existing ?? beside;
  let fd: number, tmp: string;
  try {
    bindingStep("binding-create");
    // A new file only: never opens a FIFO planted there; MR-483 item 4: nor writes through a link there (Windows CREATE_NEW).
    ({ fd, tmp } = openRecordTemporary(path));
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (existing !== undefined || perUser === undefined || !(code === "EACCES" || code === "EPERM" || code === "EROFS")) throw failed(error);
    path = perUser;
    try { mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); ({ fd, tmp } = openRecordTemporary(path)); } catch (again) { throw failed(again); }
  }
  try {
    try { bindingStep("binding-write"); writeAllSync(fd, body, bindingWrite); bindingStep("binding-fsync"); fsyncSync(fd); } finally { closeSync(fd); }
    bindingStep("binding-rename");
    renameSync(tmp, path);
  } catch (error) { try { unlinkSync(tmp); } catch { /* already renamed or gone */ } throw failed(error); }
  // 4ge R10 (Astra point 3): after the rename the new record IS the active one; a failure to fsync its folder leaves its
  // durable state uncertain (after a crash the earlier record may come back), never "left as it was".
  try {
    bindingStep("binding-dirfsync");
    // MR-263 D: Core's folder sync, which skips the step on win32 (Windows refuses fsync on a folder handle opened for
    // reading, EPERM; NTFS journals the rename itself); elsewhere an error propagates as before.
    syncDirectorySync(dirname(path));
  } catch (error) {
    throw withFields(new CliError("DISPOSITION_LOG_BINDING_UNCERTAIN", `the record of this history's disposition log was replaced by the new one, but its folder could not be synced (${String((error as { code?: unknown } | null)?.code ?? "error")}): after a crash the earlier record may come back. Inspect the record (binding) and keep a copy of it before relying on it`, { binding: path, log }), { binding: path, log });
  }
}

/**
 * A new temporary file for the record at `path`. A command killed before its rename leaves one, and a later command can have the
 * same process number (in a container it is always the same): a plain file left there is kept and another name is taken.
 */
function openRecordTemporary(path: string): Readonly<{ fd: number; tmp: string }> {
  const tmp = `${path}.${process.pid}.tmp`;
  try { return { fd: openNewFileAtName(tmp), tmp }; } catch (error) {
    if ((error as { code?: unknown } | null)?.code !== "EEXIST" || !lstatSync(tmp).isFile()) throw error;
    const other = `${path}.${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
    return { fd: openNewFileAtName(other), tmp: other };
  }
}

/** A durable byte copy of `from` (a regular file) at `to`, a new file: for keeping an unreadable record aside. */
function copyAsideDurably(from: string, to: string): void {
  const bytes = readRegularFileSync(from);
  // MR-483 item 4: a new file AT the name (Windows CREATE_NEW follows a link there); the name ends in the run's time, so it cannot
  // be planted ahead, but the check costs one lstat (openNewFileAtName's own arms cover it).
  const fd = openNewFileAtName(to);
  try { writeAllSync(fd, bytes, bindingWrite); fsyncSync(fd); } finally { closeSync(fd); }
  // MR-263 D: Core's folder sync (skipped on win32, where a read-only folder handle cannot be fsynced).
  syncDirectorySync(dirname(to));
}

/**
 * The binding record's state for status, verify and doctor (4ge R8, Astra's G3 R7 point 4): never swallowed. `error` is
 * set when a record exists but cannot be read; the bound log it names is then unknown, which is reported, not hidden.
 */
export function logBindingStatus(historyPath: string, historyId: string | undefined, home: string): Readonly<{ binding: string | null; log: string | null; pending: boolean; error: string | null }> {
  if (historyId === undefined) return Object.freeze({ binding: null, log: null, pending: false, error: null });
  const path = bindingPaths(historyPath, home, historyId).find((b) => existsSync(b)) ?? null;
  try {
    const b = readLogBinding(historyPath, home, historyId);
    return Object.freeze({ binding: path, log: b?.log ?? null, pending: b?.pending === true, error: null });
  } catch (error) {
    return Object.freeze({ binding: path, log: null, pending: false, error: error instanceof Error ? error.message : String(error) });
  }
}

/** Every log that may hold this history's dispositions: beside the history, the per-user one, the bound and earlier bound ones. */
export function candidateLogs(historyPath: string, historyId: string | undefined, home: string): readonly Readonly<{ log: string; kind: string }>[] {
  const out: { log: string; kind: string }[] = [];
  const add = (log: string, kind: string) => { const abs = resolve(log); if (!out.some((c) => c.log === abs)) out.push({ log: abs, kind }); };
  let binding: Binding | undefined;
  // An unreadable record yields no bound log here; logBindingStatus reports it beside these candidates (never hidden).
  if (historyId !== undefined) { try { binding = readLogBinding(historyPath, home, historyId); } catch { binding = undefined; } }
  if (binding !== undefined) add(binding.log, "bound");
  add(`${historyPath}.dispositions.jsonl`, "beside the history");
  if (historyId !== undefined) add(join(home, "dispositions", `${historyId.replace(/^0x/, "")}.jsonl`), "per-user");
  for (const prev of binding?.previous ?? []) add(prev, "bound earlier");
  return Object.freeze(out.map((c) => Object.freeze(c)));
}

/**
 * The disposition log for a history (4ge R7): `--disposition-log` when given (it becomes the history's bound log, the
 * earlier one kept in the record); else the log bound at first use, whatever the folders' permissions now are; else, at
 * first use, the one log that already holds lines, or the default place, which is then bound. Two candidate logs that
 * both hold lines, with none bound, are ambiguous: a write refuses until the owner chooses with --disposition-log.
 * A history with no id yet (init, migrate) uses the log beside it.
 */
export function overrideLogPath(o: Pick<BeginOptions, "historyPath" | "history" | "explicitLog" | "env">, use: "write" | "read" = "read"): string {
  return chooseOverrideLog(o, use).log;
}

/**
 * The log choice, with `record()` to make it the history's recorded log. A writer calls `record()` only after its first
 * intent line is written, so a command refused before then leaves no record behind.
 */
/** A history being created: the PENDING record to write before the first intent (its earlier logs, a copy aside first). */
type Creating = Readonly<{ previous: readonly string[]; aside?: string }>;
export function chooseOverrideLog(o: Pick<BeginOptions, "historyPath" | "history" | "explicitLog" | "env">, use: "write" | "read"): Readonly<{ log: string; record: () => void; notice?: string; creating?: Creating }> {
  const none = () => {};
  const pick = (log: string, record: () => void = none) => Object.freeze({ log, record });
  const home = irontrellisHome(o.env);
  if (o.historyPath === undefined) return pick(o.explicitLog ?? join(home, "dispositions.jsonl"));
  // 4ge R9: a re-run of a command that created the history (migrate resuming its plan) has no id in hand, but the history
  // exists by then and its record is final: it is looked up by the history's own id, as any later override's.
  const at = o.history?.historyId !== undefined ? undefined : historyAt(o.historyPath);
  const historyId = o.history?.historyId ?? (at?.kind === "readable" ? at.id : undefined);
  const fallback = () => dispositionLogPathFor(o.historyPath!, {
    ...(historyId === undefined ? {} : { historyId }), userDir: join(home, "dispositions"),
  });
  if (historyId === undefined) {
    const beside = `${o.historyPath}.dispositions-binding.json`;
    // 4ge R10 (Astra point 1): a history that exists but cannot be read is never treated as one being created: its record
    // is neither written nor replaced. The run uses --disposition-log, else the log the record names (if it reads),
    // else the default beside the history, and says so.
    if (at?.kind === "unreadable") {
      let named: string | undefined;
      try { named = existsSync(beside) ? (JSON.parse(readRegularFileSync(beside, "utf8")) as { log?: unknown }).log as string | undefined : undefined; } catch { named = undefined; }
      const log = o.explicitLog !== undefined ? resolve(o.explicitLog) : typeof named === "string" ? named : resolve(fallback());
      return Object.freeze({ log, record: none, notice: `The history ${o.historyPath} exists but cannot be read (${at.reason}); the record of its disposition log is left as it is, and this run uses ${log}.` });
    }
    // Absent or empty: a history being created. The log: --disposition-log, else the one a PENDING record (an earlier
    // attempt's) names, else beside. An earlier log is never lost: a PENDING record naming another log goes into
    // `previous`; any record that cannot be read as this history's PENDING record (unreadable, or a final record left from
    // a history that is no longer there) is copied aside durably before it is replaced.
    let pendingRecord: Binding | undefined, aside: string | undefined;
    try { pendingRecord = readLogBinding(o.historyPath, home, undefined); } catch { aside = beside; }
    const chosen = o.explicitLog !== undefined ? resolve(o.explicitLog) : (pendingRecord?.log ?? resolve(fallback()));
    const previous = pendingRecord === undefined ? [] : pendingRecord.log === chosen ? pendingRecord.previous : [...pendingRecord.previous, pendingRecord.log];
    const notice = aside !== undefined ? `The record ${aside} could not be read as this new history's record; it is kept as ${aside}.unreadable-<time>, and a new record names ${chosen}.`
      : pendingRecord !== undefined && pendingRecord.log !== chosen ? `The pending record named ${pendingRecord.log}; it now names ${chosen}, and keeps ${pendingRecord.log} among its earlier logs.` : undefined;
    return Object.freeze({ log: chosen, record: none, creating: Object.freeze({ previous, ...(aside === undefined ? {} : { aside }) }), ...(notice === undefined ? {} : { notice }) });
  }
  const historyPath = o.historyPath;
  // 4ge R8 (Astra's G3 R7 point 4): an unreadable record refuses, unless --disposition-log names the log explicitly; then
  // that log is used and (for a write) the record is rewritten to name it, after the unreadable one is kept aside.
  let bound: Binding | undefined, unreadable: string | undefined;
  try { bound = readLogBinding(historyPath, home, historyId); } catch (error) {
    if (o.explicitLog === undefined) throw error;
    unreadable = bindingPaths(historyPath, home, historyId).find((b) => existsSync(b));
  }
  if (o.explicitLog !== undefined) {
    const chosen = resolve(o.explicitLog);
    if (unreadable !== undefined) {
      const notice = `The record of this history's disposition log (${unreadable}) could not be read; --disposition-log ${chosen} is used${use === "write" ? ", and the record is rewritten to name it (the unreadable one is kept as " + unreadable + ".unreadable-<time>)" : ""}.`;
      return Object.freeze({ log: chosen, notice, record: use === "write" ? () => {
        // 4ge R9 (S2): the unreadable record is COPIED aside first (durably), then replaced in one rename by the new one,
        // so there is never a moment with no active record.
        const aside = `${unreadable}.unreadable-${new Date().toISOString().replace(/[:.]/g, "")}`;
        copyAsideDurably(unreadable!, aside);
        writeLogBinding(historyPath, home, historyId, chosen, []);
      } : none });
    }
    // 4ge R13 (Astra's R12 note): the same log named explicitly on a PENDING record finalizes it (as the next override
    // without the option would), keeping its earlier logs; another log rebinds and keeps the old one in `previous`.
    const finalize = bound?.pending === true && bound.log === chosen;
    return pick(chosen, use === "write" && (bound?.log !== chosen || finalize)
      ? () => writeLogBinding(historyPath, home, historyId, chosen, bound === undefined ? [] : finalize ? bound.previous : [...bound.previous, bound.log]) : none);
  }
  if (bound !== undefined && use === "write" && bound.pending !== true) refuseLogOfAnotherFolder(historyPath, historyId, bound.log);
  if (bound !== undefined) return pick(bound.log, use === "write" && bound.pending === true ? () => writeLogBinding(historyPath, home, historyId, bound.log, bound.previous) : none);
  // MR-477: for a write, a candidate log that cannot be read is examined strictly (logPresent): one that cannot be examined
  // refuses, named, before any record names a log; a read keeps the lenient look.
  const holding = candidateLogs(o.historyPath, historyId, home).filter((c) => { try { return readDispositionLog(c.log).count > 0; } catch { return use === "write" ? logPresent(c.log) : existsSync(c.log); } });
  if (holding.length > 1) {
    if (use === "read") return pick(holding[0]!.log);
    throw new CliError("DISPOSITION_LOG_AMBIGUOUS", `this history has more than one disposition log holding lines (${holding.map((c) => `${c.log} (${c.kind})`).join("; ")}) and none is chosen yet; choose one with --disposition-log PATH. Nothing was done`, { logs: holding.map((c) => c.log) });
  }
  const chosen = holding[0]?.log ?? resolve(fallback());
  return pick(chosen, use === "write" ? () => writeLogBinding(historyPath, home, historyId, chosen, []) : none);
}

/**
 * The record names its log by full path. After the history's folder was moved or copied, the record that came along still names
 * the log in the old folder: a moved history finds no log there, and a copy would write into the original's log. Both refuse,
 * with the way out. Only the default name of this history in another folder is judged: a log chosen on purpose is used as before,
 * unless the history itself (the same id, another file) still lies beside it.
 */
function refuseLogOfAnotherFolder(historyPath: string, historyId: string, log: string): void {
  const SUFFIX = ".dispositions.jsonl", here = canonicalPath(historyPath), there = canonicalPath(log);
  if (dirname(there) === dirname(here) || basename(there) !== `${basename(here)}${SUFFIX}`) return;
  const original = there.slice(0, -SUFFIX.length), found = historyAt(original);
  const copied = found.kind === "readable" && found.id === historyId && !sameFileAt(original, here);
  if (!copied && logPresent(log)) return;
  const beside = `${historyPath}${SUFFIX}`;
  throw withFields(new CliError("DISPOSITION_LOG_UNAVAILABLE",
    `the record of this history's disposition log names a log in another folder, ${log}, ${copied ? "where a history with the same id still lies: this file is a copy, and its overrides must not go into the original's log" : "and there is none: the history was moved here, or restored in another place"}. Name the log for this place once, with --disposition-log ${shellWord(beside)}. Nothing was done`, { log }), { log });
}
/** Whether two names are one file (a folder reached by two paths). */
function sameFileAt(a: string, b: string): boolean {
  const one = statSync(a, { bigint: true }), two = statSync(b, { bigint: true });
  return one.dev === two.dev && one.ino === two.ino;
}

/**
 * MR-477: whether a disposition log is at `log`, for a write's choice of log: only ENOENT (ENOTDIR: a component of the
 * path is not a folder, so no log can be there) means none; any other error refuses, named, before anything is written.
 */
function logPresent(log: string): boolean {
  try { statAtName(log); return true; } catch (error) { // MR-483: a dangling link refuses, named
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return false;
    throw withFields(new CliError("DISPOSITION_LOG_UNAVAILABLE", `the disposition log ${log} cannot be examined (${String(code ?? "unknown")}); nothing was done`, { log }), { log });
  }
}

/** Step 3: one intent per path, before anything takes effect. A failure refuses the command (nothing was done). */
export function beginOverrides(o: BeginOptions): OverrideRun {
  const choice = chooseOverrideLog(o, "write");
  const logPath = choice.log;
  if (choice.notice !== undefined) writeStderr(`${choice.notice}\n`);
  // 4ge R9 (S2): a command that creates its history (no id yet) records, durably and BEFORE its first intent, a PENDING
  // record naming the log; it is finalized with the history id afterwards. A crash at any point leaves a record that
  // status and doctor find. If it cannot be written, the override is refused: nothing was done. A re-run of that command
  // (the history exists by then, with its id) keeps the final record as it is.
  // 4ge R10: only for a history being created (absent or empty), with its earlier logs kept and any record it replaces
  // copied aside first; never for one that exists but cannot be read.
  if (o.historyPath !== undefined && choice.creating !== undefined) {
    try {
      bindingStep("pending");
      if (choice.creating.aside !== undefined) copyAsideDurably(choice.creating.aside, `${choice.creating.aside}.unreadable-${new Date().toISOString().replace(/[:.]/g, "")}`);
      writeLogBinding(o.historyPath, irontrellisHome(o.env), null, resolve(logPath), choice.creating.previous, true);
    } catch (error) {
      throw new CliError(computedCliCode(error instanceof CliError ? error.code : "DISPOSITION_LOG_UNAVAILABLE"), `the record of the new history's disposition log could not be written (${error instanceof CliError ? error.message : String((error as { code?: unknown } | null)?.code ?? "error")}); nothing was done`);
    }
  }
  // The per-user log lives under $IRONTRELLIS_HOME, which may not exist yet: created owner-only (a history's own log
  // sits beside it, and an explicit --disposition-log is used as given).
  const home = irontrellisHome(o.env);
  if (logPath.startsWith(`${home}${sep}`)) {
    try { mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 }); } catch { /* appendIntent reports the log as unavailable */ }
  }
  const options = { ...(o.signer === undefined ? {} : { signer: o.signer }), ...(o.keyUnavailable === undefined ? {} : { keyUnavailable: o.keyUnavailable }) };
  const intents: { path: string; intentId: string; intentAt: number; notice: OverrideNotice; operator: SameAppendDisposition["operator"] }[] = [];
  for (const use of o.uses) {
    const notice = noticeForPath(use.path)!;
    try {
      const { intentId, line } = appendIntent(logPath, {
        path: use.path, readOnly: use.readOnly, noticeId: notice.noticeId, noticeSha256: noticeSha256(notice.text), noticeText: notice.text, reason: o.reason, args: o.args,
        ...(o.history === undefined ? {} : { history: o.history }),
      }, options);
      const op = line.operator as { osUser: string | null; uid: number | null; host: string | null };
      intents.push({ path: use.path, intentId, intentAt: line.at, notice, operator: { osUser: op.osUser, uid: op.uid, host: op.host } });
      // 4ge R7: the first written intent makes this the history's recorded log (never before a line is written).
      if (intents.length === 1) choice.record();
    } catch (error) {
      // Intents already written for this command stay; they get "not-applied" so none is left open.
      for (const done of intents) { try { appendOutcome(logPath, done.intentId, "not-applied", { why: "a later intent of the same command could not be written" }, options); } catch { /* reconcile settles it */ } }
      const code = (error as { code?: unknown }).code;
      // MR-483: a record write refused by openNewFileAtName (the binding's temporary file, the copy aside) keeps the stray
      // target's NAME: in the text (a CliError's message already carries it) and as the field strayTarget.
      const stray = strayOf(error) ?? strayOf((error as { context?: unknown }).context);
      throw withFields(new CliError(computedCliCode(typeof code === "string" ? code : "DISPOSITION_LOG_UNAVAILABLE"),
        `the override's intent could not be written to the disposition log (${error instanceof CliError ? error.message : typeof code === "string" ? code : "error"}); nothing was done${error instanceof CliError ? "" : strayNote(stray)}`, { logPath, ...(stray === undefined ? {} : { strayTarget: stray }) }), { logPath, ...(stray === undefined ? {} : { strayTarget: stray }) });
    }
  }
  const effects: string[] = [], closed = new Set<string>();
  return Object.freeze({
    logPath,
    reason: o.reason,
    markEffect(what: string): void { effects.push(what); },
    effects(): readonly string[] { return Object.freeze([...effects]); },
    intents: Object.freeze(intents.map((i) => Object.freeze({ path: i.path, intentId: i.intentId, intentAt: i.intentAt }))),
    logOnly: o.uses.some((u) => !writesHistory(u.path)),
    sameAppendAll(): readonly SameAppendDisposition[] {
      return Object.freeze(intents.filter((i) => writesHistory(i.path)).map((i) => this.sameAppend(i.path)));
    },
    sameAppend(path: string): SameAppendDisposition {
      const i = intents.find((x) => x.path === path);
      if (i === undefined || !writesHistory(path)) throw new CliError("FAILED", `internal: no history-writing intent for "${path}"`);
      return Object.freeze({ intentId: i.intentId, path, noticeId: i.notice.noticeId, noticeSha256: noticeSha256(i.notice.text), reason: o.reason, intentAt: i.intentAt, operator: i.operator });
    },
    finish(result: OutcomeResult, details: Readonly<Record<string, unknown>> = {}): string | undefined {
      const failed: string[] = [];
      for (const i of intents) {
        if (closed.has(i.intentId)) continue; // closed by the command itself, before it recorded the line
        try { appendOutcome(logPath, i.intentId, result, details, options); closed.add(i.intentId); } catch (error) { failed.push(`${i.intentId} (${error instanceof Error ? error.message : String(error)})`); }
      }
      return failed.length === 0 ? undefined
        : `the outcome could not be written to the disposition log ${logPath} for ${failed.join("; ")}; the intent stays open. ${openIntentAdvice(logPath, o.historyPath)}`;
    },
  });
}

/**
 * The outcome to write when the command failed: "not-applied" when nothing took effect (a refusal before the write),
 * `undefined` when the write may have landed (WRITE_UNCONFIRMED), did land unattested (WRITTEN_UNATTESTED), landed
 * without its record (DISPOSITION_NOT_RECORDED), or landed with a finding after it (COMMITTED_WITH_FINDING): then no
 * outcome is written, the intent stays open for later review.
 */
export const outcomeOfError = (error: unknown): OutcomeResult | undefined => {
  const code = (error as { code?: unknown } | null)?.code;
  if ((error as { detail?: { witnessRegistration?: unknown } } | null)?.detail?.witnessRegistration) return undefined;
  if (code === "WITNESS_UNAVAILABLE" && (error as { detail?: { reason?: unknown } }).detail?.reason === "ROTATION_OUTCOME_UNKNOWN") return undefined;
  return code === "WRITE_UNCONFIRMED" || code === "WRITTEN_UNATTESTED" || code === "DISPOSITION_NOT_RECORDED" || code === "COMMITTED_WITH_FINDING" ? undefined : "not-applied";
};

function openIntentAdvice(log: string, historyFile?: string): string {
  if (historyFile === undefined) return `This intent belongs to no history. Inspect its local log with irontrellis dispositions show --log-only --disposition-log ${shellWord(log)}`;
  return `Review eligible intents with irontrellis dispositions record --dry-run --history ${shellWord(historyFile)} --disposition-log ${shellWord(log)}`;
}

/** The reminder after an override recorded only in the log (D5). */
export const LOG_ONLY_REMINDER = "This disposition is in the local log only, not yet in the signed history: irontrellis dispositions record";

export type OverrideContext = Readonly<{
  uses: readonly OverrideUse[];
  comment: CommentSource;
  args: readonly RecordedArg[];
  historyPath?: string;
  history?: DispositionHistoryRef;
  explicitLog?: string;
  signer?: Readonly<{ signer: Signer; role: DispositionKeyRole }>;
  keyUnavailable?: string;
  /** Where the notices are shown (default stderr). */
  show?: (text: string) => void;
}>;

/**
 * Steps 1–5 around one command body: show the notices, take the comment, write the intents, run `act`, write the
 * outcomes. `act` gets the run (for `sameAppend`). On an error the outcome follows `outcomeOfError` and the error is
 * rethrown. Returns the body's result and any warning to print (an outcome that could not be written, or the log-only
 * reminder).
 */
export async function withOverrides<T>(ctx: OverrideContext, act: (run: OverrideRun) => Promise<T>,
  details: (result: T) => Readonly<Record<string, unknown>> = () => ({})): Promise<Readonly<{ result: T; run: OverrideRun; warnings: readonly string[] }>> {
  const notices = noticesFor(ctx.uses);
  (ctx.show ?? ((text) => writeStderr(text)))(`${noticeText(notices)}\n`);
  const reason = await overrideComment(notices, ctx.comment);
  const run = beginOverrides({
    uses: ctx.uses, notices, reason, args: ctx.args,
    ...(ctx.historyPath === undefined ? {} : { historyPath: ctx.historyPath }), ...(ctx.history === undefined ? {} : { history: ctx.history }),
    ...(ctx.explicitLog === undefined ? {} : { explicitLog: ctx.explicitLog }), ...(ctx.signer === undefined ? {} : { signer: ctx.signer }),
    ...(ctx.keyUnavailable === undefined ? {} : { keyUnavailable: ctx.keyUnavailable }),
  });
  let result: T;
  // The head this override was planned against, for the writer's own open to compare (history.ts openOwnerReader).
  const planned = ctx.uses.some((u) => writesHistory(u.path)) && ctx.historyPath !== undefined && ctx.history?.head !== undefined
    ? Object.freeze({ path: ctx.historyPath, ...(ctx.history.historyId === undefined ? {} : { historyId: ctx.history.historyId }), head: ctx.history.head }) : undefined;
  try {
    await ownSeam(OVERRIDE_PLAN, "afterPlan")?.();
    result = await plannedOverrideHead.run(planned, () => act(run));
  } catch (error) {
    // 4ge R9 (S2): the history may exist even though the command failed; its record is finalized, and if that fails too
    // the problem is said, never dropped (the PENDING record stays, and status and doctor find it).
    const binding = finalizeNewHistoryBinding(ctx, run.logPath);
    if (binding !== undefined) writeStderr(`${binding.message}\n`);
    // Something lasting already happened: the outcome is not "not-applied"; the intent stays open.
    const partly = run.effects();
    // The error code alone cannot settle a witnessed rotation. An accepted rotation can still fail locally,
    // for example if a staged key disappeared. Match the sealed dispositions to this invocation's intent IDs.
    const rotating = run.intents.some(i => /^owner (rotate-key|commit-next-key|recover)( |$)/.test(i.path));
    let pending: ReturnType<typeof readPendingRotation>;
    if (rotating && ctx.historyPath !== undefined) {
      try { pending = readPendingRotation(pendingRotationPathFor(ctx.historyPath)); }
      catch { pending = null; } // Unreadable evidence leaves the original failure and the intent intact.
    }
    const unresolved = pending !== undefined && (pending === null ||
      pending.dispositions?.some(d => run.intents.some(i => i.intentId === d.data.intentId)) === true);
    const outcome = partly.length > 0 || unresolved ? undefined : outcomeOfError(error);
    if (unresolved) writeStderr(`The rotation may already be witnessed. Its intent stays open. Keep its sealed record and staged keys for reconciliation. ${openIntentAdvice(run.logPath, ctx.historyPath)}\n`);
    if (outcome !== undefined) run.finish(outcome, { error: String((error as { code?: unknown } | null)?.code ?? "FAILED") });
    else if (partly.length > 0) {
      const advice = (error as { context?: { recoveryAdvice?: string } } | null)?.context?.recoveryAdvice ?? openIntentAdvice(run.logPath, ctx.historyPath);
      writeStderr(`The override failed after it partly took effect (${partly.join("; ")}); its intent stays open in ${run.logPath}. ${advice}\n`);
    }
    throw error;
  }
  const warnings: string[] = [];
  bindingStep("after-effect");
  const unbound = finalizeNewHistoryBinding(ctx, run.logPath);
  // 4ge R7 (Astra-Sec MEDIUM): a command that RETURNS a nonzero exit code (a relaxed verify that still fails) did not
  // succeed: its outcome is `failed`, never `done`. `done` is only for success.
  const exitCode = (result as { exit?: unknown } | null)?.exit;
  const succeeded = !(typeof exitCode === "number" && exitCode !== 0);
  const failed = run.finish(succeeded ? "done" : "failed", { ...details(result), ...(succeeded ? {} : { exit: exitCode }) });
  if (failed !== undefined) warnings.push(failed);
  if (run.logOnly) warnings.push(LOG_ONLY_REMINDER);
  // 4ge R9 (S2): the override took effect and its outcome is recorded, but the history's record of its log is not final:
  // a nonzero result, never a warning plus success. The PENDING record names the log; the next override finalizes it.
  if (unbound !== undefined) {
    for (const warning of warnings) writeStderr(`${warning}\n`);
    throw new CliError(unbound.code, unbound.message, { log: run.logPath });
  }
  return Object.freeze({ result, run, warnings: Object.freeze(warnings) });
}

/**
 * 4ge R9 (S2): after a command that CREATES its history (init, migrate), the PENDING record it wrote before its first
 * intent is finalized with the history's id. Returns undefined when done (or when there is nothing to do), else a plain
 * message: the PENDING record then stays, naming the log, and status, doctor and the next override find it.
 */
/**
 * 4ge R11 (Astra R10 point 2): a planned migration's re-run takes no new comment and writes no intent, so the PENDING
 * record its first attempt left is finalized here, after the re-run succeeded: the same finalize as after a creating
 * command (only a PENDING record; its earlier logs kept). A problem is returned for the caller to raise.
 */
export function completePendingBinding(historyPath: string, logPath: string): FinalizeProblem | undefined {
  return finalizeNewHistoryBinding({ uses: [], comment: { isTTY: false, ask: async () => "" }, args: [], historyPath } as unknown as OverrideContext, logPath);
}
type FinalizeProblem = Readonly<{ code: "DISPOSITION_LOG_BINDING_INCOMPLETE" | "DISPOSITION_LOG_BINDING_UNCERTAIN"; message: string }>;
function finalizeNewHistoryBinding(ctx: OverrideContext, logPath: string): FinalizeProblem | undefined {
  const incomplete = (message: string): FinalizeProblem => Object.freeze({ code: "DISPOSITION_LOG_BINDING_INCOMPLETE", message });
  if (ctx.historyPath === undefined || ctx.history?.historyId !== undefined || !existsSync(ctx.historyPath)) return undefined;
  const pendingFile = `${ctx.historyPath}.dispositions-binding.json`;
  try {
    // 4ge R10 (Astra point 2): the history was written but its id cannot be read: the record cannot be finalized. That is
    // DISPOSITION_LOG_BINDING_INCOMPLETE (the caller's nonzero result), the PENDING record kept, never success.
    const at = historyAt(ctx.historyPath);
    if (at.kind !== "readable") {
      // Nothing to finalize unless this run's history has a PENDING record (an unreadable history gets none written).
      let pending: Binding | undefined;
      try { pending = readLogBinding(ctx.historyPath, irontrellisHome(), undefined); } catch { pending = undefined; }
      if (pending?.pending !== true) return undefined;
      return incomplete(`The history ${ctx.historyPath} was written, but its id cannot be read (${at.kind === "unreadable" ? at.reason : "it is still empty"}), so the record of its disposition log could not be completed. The pending record ${pendingFile} still names ${resolve(logPath)}; repair or restore the history, then any override on it completes the record (irontrellis status and doctor report it meanwhile)`);
    }
    const historyId = at.id;
    // Only a PENDING record is finalized: a final one (a re-run of the command) is left as it is, with its earlier logs.
    const current = readLogBinding(ctx.historyPath, irontrellisHome(), historyId);
    if (current !== undefined && current.pending !== true) return undefined;
    bindingStep("finalize");
    // The PENDING record's earlier logs are kept (4ge R10: a retry that chose another log never loses the first).
    bindingPhase = "finalize";
    try { writeLogBinding(ctx.historyPath, irontrellisHome(), historyId, resolve(logPath), current?.previous ?? []); } finally { bindingPhase = ""; }
    return undefined;
  } catch (error) {
    // 4ge R11 (Astra R10 point 1): the final record was renamed into place but its folder not synced: the active record's
    // durable state is uncertain, end to end (never "the pending record still names").
    if (error instanceof CliError && error.code === "DISPOSITION_LOG_BINDING_UNCERTAIN") {
      return Object.freeze({ code: "DISPOSITION_LOG_BINDING_UNCERTAIN", message: `The history ${ctx.historyPath} was written and the record of its disposition log was finalized, but the folder of ${pendingFile} could not be synced: after a crash the PENDING record may come back. Inspect ${pendingFile} and keep a copy of the active record. Nothing needs redoing unless it reverts: irontrellis status shows the record, and if it is PENDING again, the next override on the history finalizes it` });
    }
    return incomplete(`The history ${ctx.historyPath} was written, but the record of its disposition log could not be completed (${error instanceof Error ? error.message : String(error)}). The pending record ${pendingFile} still names ${resolve(logPath)}; irontrellis status and doctor report it, and the next override on this history completes it`);
  }
}

/**
 * The command's arguments as the log records them: flags by name; values only for options named in `safe` (paths,
 * ids), others as a hash prefix; the comment itself is never repeated in `args` (it is the line's `reason`).
 */
export function argsOf(options: ReadonlyMap<string, unknown>, positionals: readonly string[], safe: ReadonlySet<string>): readonly RecordedArg[] {
  const flat: Record<string, string | boolean | undefined> = {};
  for (const [name, value] of options) {
    if (name === "reason") continue;
    if (typeof value === "string" || typeof value === "boolean") flat[name] = value;
    else if (typeof value === "number" && safe.has(name)) flat[name] = String(value);
    else if (Array.isArray(value)) flat[name] = value.join(",");
  }
  return recordedArgs(flat, positionals, safe);
}

export function recoveryVersionRefusal(): CliError {
  return new CliError("OVERRIDE_NEEDS_VERSION_2_3",
    "Owner recovery needs version set 2.3 to record its signed disposition. Run irontrellis upgrade --to 2.4 while enough current owner keys can approve the upgrade. Without that quorum this CLI cannot recover this history. Keep the committed next keys safe. See OPERATOR.md section 4.3.",
    { reason: "VERSION_SET" });
}

/**
 * The state an override is planned against (the Coordinator's ruling 20261123T011932Z). The history is opened with the
 * existing CHECKPOINT_RESUME mode, unchanged: it resumes from the owner-signed root on the snapshot and replays the rest,
 * or replays in full when no root is usable. A resume is kept only when the pin's own attestation names the head it
 * reached and verifies against it; a resume from an older pin or from a checkpoint while the pin is missing, stale or
 * tampered, and any failure of that open, fall back to today's full open. The context reads from it the version set, the
 * history id and the head; also the bound witnesses (witness remove --accept-loss) and, below version set 2.3, the upgrade
 * offer's plan. The writer's own full open stays the authority (history.ts openOwnerReader: OVERRIDE_HISTORY_MOVED).
 */
export function overrideContextState(file: string): ReplayState {
  const fullOpen = () => {
    const store = openHistoryStore(file, { inspect: true, witness: false });
    try { return store.state(); } finally { store.close(); }
  };
  let state: ReplayState, keep: boolean;
  try {
    const store = openHistoryStore(file, { inspect: true, witness: false, trust: "CHECKPOINT_RESUME" });
    try {
      state = store.state();
      keep = store.loadedBy() === "FULL_REPLAY" || pinAttestsHead(file, state);
    } finally { store.close(); }
  } catch { return fullOpen(); }
  return keep ? state : fullOpen();
}
/** The pin beside the history carries an owner attestation of exactly the state's head that verifies against it. */
function pinAttestsHead(file: string, state: ReplayState): boolean {
  try {
    const pin = JSON.parse(readRegularFileSync(`${file}.head`, "utf8")) as { position?: unknown; hash?: unknown; attestation?: { head?: { position?: unknown; hash?: unknown } } };
    const attested = pin.attestation?.head;
    return pin.position === state.head.position && pin.hash === state.head.hash && attested?.position === state.head.position &&
      attested.hash === state.head.hash && verifyHeadAttestationAt(pin.attestation, state);
  } catch { return false; }
}

/**
 * The context of an override on the history `g` names: the history's id and head for the log line, the owner key (when
 * at hand) to sign the lines, the comment from --reason or the prompt, and --disposition-log. A history-writing path
 * on a history below version set 2.3 is refused here, before any notice or intent: its disposition could not be
 * recorded (upgrade first: irontrellis upgrade --to 2.4).
 */
export async function historyOverrideContext(p: Parsed, g: Global, uses: readonly OverrideUse[], safe: ReadonlySet<string> = new Set()): Promise<OverrideContext> {
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  // An override that writes (history events, or the pin: verify and repin --accept-rollback) opens the history here, before
  // the writer does: the early refusal goes first (history.ts), before any notice, comment or intent.
  if (uses.some((u) => !u.readOnly || writesHistory(u.path))) refuseOwnerWriteHeap(path, g.command);
  // Inspect mode: only the version set, the history id and the head are needed here. The command's own open does every
  // check (pin, witnesses) afterwards; this one must not, or a recovery open (witness remove --accept-loss) could not start.
  let state = uses.every((use) => use.readOnly) && isContinuityDirectoryHistory(path)
    ? await withContinuityDirectoryCopy(path, overrideContextState)
    : overrideContextState(path);
  if (uses.some(use => use.path === "witness remove --accept-loss")) requireBoundWitnessForLoss(state, p.positionals);
  if (uses.some((u) => writesHistory(u.path)) && !acceptsOverrideDispositions(state)) {
    // The spec: a history-writing override offers the owner-signed upgrade to 2.4, with irontrellis upgrade's notice and
    // confirmation; declined (or not on a terminal), the override is refused and nothing is written.
    const names = uses.filter((u) => writesHistory(u.path)).map((u) => u.path).join(", ");
    const refused = uses.some((use) => use.path === "owner recover") ? recoveryVersionRefusal() : new CliError("OVERRIDE_NEEDS_VERSION_2_3", `${names}: this override is recorded in the signed history, which needs version set 2.3; upgrade first (irontrellis upgrade --to 2.4), then run the command again. Nothing was done`);
    if (!await offerRecoveryUpgrade(g, state)) throw refused;
    state = overrideContextState(path);
  }
  const keyPath = ownerKeyPathFor(path);
  let signer: OverrideContext["signer"], keyUnavailable: string | undefined;
  // MR-481 item 6: a key file that cannot be examined is not "no owner key file beside the history": it refuses, named,
  // before any notice, comment or intent (the line would otherwise be written unsigned, saying no key file is there).
  if (presentOrRefuse(keyPath)) {
    try {
      const key = loadOwnerKeyFile(keyPath);
      // A key held by a signer (ssh-agent, command, Vault) cannot sign a log line synchronously: the line says so instead.
      if (typeof key.signHashSync === "function") signer = { signer: key, role: "owner" };
      else keyUnavailable = "the owner key is held by a signer that cannot sign a log line here (it signs the history itself)";
    } catch (error) { keyUnavailable = `the owner key file could not be loaded (${error instanceof Error ? error.message : String(error)})`; }
  } else keyUnavailable = "no owner key file beside the history";
  const historyId = state.eventHistoryHashes[0];
  return Object.freeze({
    uses, args: argsOf(p.options, p.positionals, safe), historyPath: path,
    history: { path, ...(historyId === undefined ? {} : { historyId }), head: { position: state.head.position, hash: state.head.hash } },
    ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! }),
    ...(signer === undefined ? {} : { signer }), ...(keyUnavailable === undefined ? {} : { keyUnavailable }),
    comment: { given: str(p, "reason"), isTTY: process.stdin.isTTY === true, ask: askOnTerminal },
  });
}

/** The override paths among `[path, flag]` pairs whose flag is set. */
export const usesOf = (p: Parsed, pairs: readonly (readonly [path: string, option: string])[], readOnly = false): readonly OverrideUse[] =>
  pairs.filter(([, option]) => flag(p, option)).map(([path]) => Object.freeze({ path, readOnly }));

/** A comment or a log given without the override it belongs to would be dropped without a word. */
export function refuseUnpaired(p: Parsed, uses: readonly OverrideUse[], goesWith: string): void {
  if (uses.length === 0) for (const name of ["reason", "disposition-log"]) if (str(p, name) !== undefined) throw new UsageError(`--${name} goes with ${goesWith}.`);
}

/**
 * The context of an override on a history this command CREATES (init): no history exists yet, so the log line names
 * the path only and no owner key signs it (the key is created, or adopted, by the command itself).
 */
export function newHistoryOverrideContext(p: Parsed, historyFile: string, uses: readonly OverrideUse[], safe: ReadonlySet<string> = new Set()): OverrideContext {
  return Object.freeze({
    uses, args: argsOf(p.options, p.positionals, safe), historyPath: historyFile, history: { path: historyFile },
    ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! }),
    keyUnavailable: "the history and its owner key are created by this command",
    comment: { given: str(p, "reason"), isTTY: process.stdin.isTTY === true, ask: askOnTerminal },
  });
}

/**
 * What status, verify and doctor say about the disposition logs (D5, E3; 4ge R7): EVERY candidate log of the history
 * (the bound one, the one beside it, the per-user one, earlier bound ones) that exists, each with its own count of
 * dispositions not yet in the signed history, so none can be hidden by which one a write would pick. Reading never
 * fails the command: a log that cannot be read is reported as such.
 */
type LogSummary = Readonly<{ log: string; kind: string; exists: boolean; head: string | null; lines: number; notImported: number; damaged: string | null; error: string | null }>;
export function dispositionsSummary(historyFile: string, state: Readonly<{ eventHistoryHashes: readonly string[]; overrideDispositions: ReadonlyMap<string, unknown> }>):
  Readonly<LogSummary & { logs: readonly LogSummary[]; notImportedTotal: number; binding: ReturnType<typeof logBindingStatus> }> {
  const historyId = state.eventHistoryHashes[0];
  const one = (log: string, kind: string): LogSummary => {
    try {
      const view = readDispositionLog(log);
      const notImported = view.lines.filter((l) => l.kind === "intent" && !state.overrideDispositions.has(String(l.intentId))).length;
      return Object.freeze({ log, kind, exists: existsSync(log), head: view.count === 0 ? null : view.lastVerifiedHead, lines: view.count, notImported, damaged: view.torn?.why ?? null, error: null });
    } catch (error) {
      return Object.freeze({ log, kind, exists: existsSync(log), head: null, lines: 0, notImported: 0, damaged: null, error: error instanceof Error ? error.message : String(error) });
    }
  };
  const all = candidateLogs(historyFile, historyId, irontrellisHome()).map((c) => one(c.log, c.kind));
  const logs = all.filter((l) => l.exists || l.error !== null);
  const primary = logs[0] ?? all[0] ?? one(`${historyFile}.dispositions.jsonl`, "beside the history");
  // 4ge R8: the binding record's state is part of the summary, so an unreadable one is reported, never dropped.
  const binding = logBindingStatus(historyFile, historyId, irontrellisHome());
  return Object.freeze({ ...primary, logs: Object.freeze(logs), notImportedTotal: logs.reduce((n, l) => n + l.notImported, 0), binding });
}

/** The status/verify/doctor lines for the summary: one per existing log, or undefined when there is none. */
export const dispositionsLine = (d: ReturnType<typeof dispositionsSummary>): string | undefined => {
  const lines = d.logs.map((l) => {
    if (l.error !== null) return `  dispositions  ${l.log} (${l.kind}): cannot be read (${l.error})`;
    const pending = l.notImported === 0 ? "every disposition is in the signed history" : `${l.notImported} disposition${l.notImported === 1 ? " is" : "s are"} not yet in the signed history: irontrellis dispositions record --disposition-log ${l.log}`;
    return `  dispositions  ${l.log} (${l.kind}) · head ${l.head ?? "—"} · ${pending}${l.damaged === null ? "" : ` · DAMAGED: ${l.damaged} (irontrellis dispositions repair)`}`;
  });
  if (d.logs.length > 1) lines.push(`  dispositions  ${d.logs.length} logs hold this history's dispositions; ${d.notImportedTotal} not yet in the signed history in all`);
  if (d.binding.pending) lines.push(`  dispositions  the record of this history's disposition log is PENDING (written before the history existed, not finalized with its id): it names ${d.binding.log}; the next override on this history completes it`);
  if (d.binding.error !== null) lines.push(`  dispositions  the record of this history's disposition log (${d.binding.binding}) cannot be read (${d.binding.error}): the log it names is unknown and not counted above; an override with --disposition-log <log> rewrites the record`);
  return lines.length === 0 ? undefined : lines.join("\n");
};

/** `[path, option]` pairs; an option written "!name" is used when the negated flag is given (--no-name). */
export const usesOfPairs = (p: Parsed, pairs: readonly (readonly [path: string, option: string, readOnly: boolean])[]): readonly OverrideUse[] =>
  pairs.filter(([, option]) => option.startsWith("!") ? p.options.get(option.slice(1)) === false : flag(p, option))
    .map(([path, , readOnly]) => Object.freeze({ path, readOnly }));

/**
 * Wraps a command whose override paths write NO history event (read relaxations, pin-only paths): with any of `pairs`
 * used, the notices are shown, one comment taken (--reason, or the prompt), one intent per path written to the disposition
 * log before the command runs and its outcome after; the log-only reminder follows. Adds --reason and
 * --disposition-log to the command's options when it has none.
 */
export function withLogOverrides(cmd: Command, pairs: readonly (readonly [path: string, option: string, readOnly: boolean])[]): Command {
  const names = new Set(cmd.options.map((o) => o.name));
  const extra: OptionSpec[] = [
    ...(names.has("reason") ? [] : [{ name: "reason", kind: "string", help: "with an override: your comment, one line, up to 200 characters (required when not on a terminal)", value: "<text>" } as OptionSpec]),
    ...(names.has("disposition-log") ? [] : [{ name: "disposition-log", kind: "string", help: "with an override: the disposition log to write (default <history>.dispositions.jsonl)", value: "<file>" } as OptionSpec]),
  ];
  return Object.freeze({
    ...cmd, options: Object.freeze([...cmd.options, ...extra]),
    run: async (p: Parsed, g: Global) => {
      const uses = usesOfPairs(p, pairs);
      if (uses.length === 0) {
        if (!names.has("reason") && str(p, "reason") !== undefined) throw new UsageError("--reason goes with an override");
        return cmd.run(p, g);
      }
      const over = await withOverrides(await historyOverrideContext(p, g, uses), () => cmd.run(p, g),
        (outcome) => {
          // Defect 1: what an accepted rollback replaced (the pin's previous head) goes into the outcome line.
          const j = (outcome as Outcome).json as Record<string, unknown> | null;
          const pick = (k: string): Record<string, unknown> => j !== null && typeof j === "object" && k in j ? { [k]: j[k] } : {};
          return { exit: (outcome as { exit?: unknown }).exit ?? 0, ...pick("rollbackAcceptedAt"), ...pick("previousPin"), ...pick("head"), ...pick("ok") };
        });
      for (const warning of over.warnings) writeStderr(`${warning}\n`);
      const outcome = over.result as Outcome;
      const recorded = { log: over.run.logPath, intents: over.run.intents.map((i) => ({ path: i.path, intentId: i.intentId })) };
      return Object.freeze({
        ...outcome,
        json: outcome.json !== null && typeof outcome.json === "object" && !Array.isArray(outcome.json) ? { ...(outcome.json as object), overrideDispositions: recorded } : outcome.json,
      });
    },
  });
}
