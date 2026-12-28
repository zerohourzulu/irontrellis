/**
 * How the command reaches a history: read commands open the store directly
 * (any profile, any format, no owner key), write commands open a `LocalOwner`
 * whose profile (domain, owner, controller) is read from the file itself. Also
 * the small value parsers shared by the commands (times, amounts).
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { heapRefusal } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { OVERRIDE_PLAN, TEST_ENV } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { ownToken, withFields } from "./refusal-text.ts";
import { closeSync as f25Close, constants as f25Constants, existsSync, fstatSync, lstatSync, mkdtempSync, openSync as f25Open, readlinkSync, realpathSync, rmSync, statSync, writeFileSync, writeSync as f25Write, type BigIntStats } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  CONTINUITY_EXPOSED_WARNING, continuityLegacyFileText, isContinuityDirectoryHistory, readContinuityDirectoryHistory,
  historyUpgradePlan, EngineError, IronTrellisError, capacityOf, observeState, openHistoryStore, openLocalOwner, publicQueryDisclosure, replay, responsibleState, whyState, loadOwnerKeyFile, ownerKeyPathFor,
  type Action, type ActionRequest, type CapacityReport, type ConsequentialBinding, type Signer, type HistoryStore, type LocalOwner, type Observation, type ReplayState, type ResponsibleQueryResult,
  type WhyQueryResult,
  checkWitnessesBeforeRegistration, minimumWitnessPolicy, setOperatorOutput, type RemoteWitnessConfig,
} from "@ramex-labs/irontrellis";
import { rotationCompletingCheck } from "@ramex-labs/irontrellis/internal-operator";
import { InputError, UsageError, flag, type OptionSpec, type Parsed } from "./args.ts";
import { askOnTerminal, recoveryWarning, upgradeLines } from "./upgrade-notice.ts";
import { WRITE_WAIT_SECONDS } from "./messages.ts";
import { checkCosignDir, cosignTimeoutMs, directoryAuthorizer } from "./cosign.ts";
import { computedCliCode } from "./cli-codes.ts";
import { CliError } from "./cli-error.ts";

export { CliError };

/**
 * The early refusal (A; the Coordinator's rulings 20261122T235436Z and 20261123T015117Z, and SPEC-HEAP-SELF-RAISE-05): an owner
 * write reads the whole history into one buffer and builds its state in memory, so a history the JavaScript heap cannot hold is
 * refused before anything is opened, read or written, with the next step, instead of an out-of-memory crash part way through.
 * The heap need, its measured points, the message and its details live in core (heap-start.ts, R29 and R40): this file and the
 * start-up step read the one function, so they never disagree. It stays a refusal rule, not a promise that a write above the
 * line completes. The need function keeps its H10 name here, so existing imports keep working.
 */
export { ownerWriteHeapNeedMiB } from "@ramex-labs/irontrellis/internal-memory/heap-start";
/**
 * The same refusal for a route that opens the history itself before the shared writer does (Astra 20261123T011439Z item 3;
 * the Coordinator 20261123T014805Z fix 2): called before the route's first whole-history open. With no history named it
 * does nothing; the route reports that itself.
 */
export function refuseOwnerWriteHeapFor(g: Global): void {
  const named = g.history ?? process.env.IRONTRELLIS_HISTORY;
  if (named === undefined || named === "") return;
  refuseOwnerWriteHeap(resolve(named), g.command);
}
/** The refusal names the write plainly when it is not an owner write (the Coordinator's ruling 20261123T033737Z); the code stays. */
const HEAP_REFUSAL_NOUNS: Readonly<Record<string, string>> = Object.freeze({
  "authorize": "recording the refusal (a session-signed write)", "duty activate": "a session-signed write", "duty dispose": "a session-signed write",
  "duty contest": "a session-signed write", "quarantine rotation-batch": "the quarantine", "repair rotation-batch": "the repair",
});
export function refuseOwnerWriteHeap(path: string, command: string | undefined): void {
  const noun = command !== undefined && Object.hasOwn(HEAP_REFUSAL_NOUNS, command) ? HEAP_REFUSAL_NOUNS[command]! : undefined;
  const refusal = heapRefusal(path, command, noun === undefined ? {} : { noun });
  if (refusal !== undefined) throw new CliError(refusal.code, refusal.message, refusal.detail);
}

/**
 * The head a history-writing override was planned against (overrides.ts withOverrides sets it around the command body;
 * the Coordinator's ruling 20261123T011932Z, condition 3). The writer's own open is the authority: when it finds another
 * head, the command is refused before anything is signed or sent.
 */
export const plannedOverrideHead = new AsyncLocalStorage<Readonly<{ path: string; historyId?: string; head: Readonly<{ position: number; hash: string }> }> | undefined>();
/** The canonical path of a target as it resolves now; undefined when it cannot be established. */
const canonicalNow = (path: string): string | undefined => { try { return realpathSync(path); } catch { return undefined; } };
/**
 * The guarantee (the Coordinator's rulings 20261123T044914Z, 20261123T065313Z, 20261123T072701Z and 20261123T083826Z,
 * word for word):
 * "A moved head refuses before any effect-bearing history signature is sent or stored, before any mutation,
 * registration or publication send, and before any history change. A signed local audit intent, an ordinary read-only
 * witness freshness request, and a signature made in memory but never sent or stored may come before the refusal. In a
 * co-signing ceremony, approvals that other owners sign while the command waits may already be stored when the move is
 * detected; the command then refuses and marks the ceremony's prepared request superseded, so none of its approvals can
 * be used. If it cannot write that mark, it says so and names the file to remove."
 * The intent is the override's line in the disposition log (withOverrides, before the command body), closed not-applied by
 * the refusal; the freshness request is openReader's store.checkWitnesses() when the witness policy requires it and no
 * fresh owner-sealed answer is cached: two GETs, the witness's signed checkpoint and its signed latest head for this history
 * (witness-client.ts checkpoint() and history(): GET /v1/checkpoint, GET /v1/histories/<id>?nonce=…); the in-memory
 * signature is the anchor's head attestation when the history moves between its first check and the signing call (the
 * re-check before target.submit refuses the send); the ceremony is the anchor disclosure's (cosign.ts
 * collectAnchorDisclosure; anchor-commands.ts anchorOnce marks it superseded, after quorum before the submission and, when the wait
 * ends without quorum, in collection's finally path; a mark it cannot write is ANCHOR_DISCLOSURE_SUPERSEDE_FAILED). Called only where a planned operation reaches its
 * authoritative target (the writer's reader and handle, the anchor's checks, the loss removal's inspection and recovery
 * handle), never for unrelated reads: with a plan in scope the target must be the planned one, or OVERRIDE_HISTORY_MOVED.
 * The planned path is a value: the canonical path the override context resolved when it planned (historyPath), compared
 * with the target's canonical path now; it is never resolved again (Q1), and a target whose canonical path cannot be
 * established now is refused.
 */
export function assertPlannedHead(path: string, head: Readonly<{ position: number; hash: string }> | undefined, historyId?: string): void {
  const planned = plannedOverrideHead.getStore();
  if (planned === undefined) return;
  const current = canonicalNow(path);
  const sameTarget = current !== undefined && current === planned.path;
  const sameHistory = planned.historyId === undefined || planned.historyId === historyId;
  if (sameTarget && sameHistory && head !== undefined && head.position === planned.head.position && head.hash === planned.head.hash) return;
  // MR-185/MR-190: the paths are named fields (plannedPath, foundPath), never part of the sentence.
  const now = !sameTarget ? (current === undefined ? "another file (unresolvable)" : "another file") : !sameHistory ? "another history" : head === undefined ? "empty" : `position ${head.position}`;
  const reason = !sameTarget ? { reason: "TARGET_CHANGED", plannedPath: planned.path, foundPath: current ?? null }
    : !sameHistory ? { reason: "HISTORY_REPLACED", plannedHistoryId: planned.historyId, foundHistoryId: historyId ?? null } : {};
  throw withFields(new CliError("OVERRIDE_HISTORY_MOVED", `The history moved after this override was planned (planned at position ${planned.head.position}, now ${now}). The requested operation was not applied. Run the command again.`,
    { planned: planned.head, found: head === undefined ? null : { position: head.position, hash: head.hash }, ...reason }), { plannedPath: planned.path, ...(sameTarget ? {} : { foundPath: current ?? path }) });
}
/** True while a history-writing override's planned head is in scope (withOverrides around the command body). */
export const overridePlanned = (): boolean => plannedOverrideHead.getStore() !== undefined;

/** The code, engine message and engine `detail` (as `context`) of any failure the command can meet. */
export function codeOf(error: unknown): { code: string; detail: string; context?: unknown } {
  if (error instanceof IronTrellisError || error instanceof EngineError) {
    // Core can stop a directory operation before the authorizer sees a
    // prepared request. Only its explicit deadline reason is a timeout.
    if (error instanceof IronTrellisError && error.code === "INVALID_INPUT" && ownToken(error.detail, "reason") === "COSIGN_TIMEOUT") {
      // The renderer treats COSIGN_* text as CLI-authored. Never pass through the Core message.
      return { code: "COSIGN_TIMEOUT", detail: "The co-signing deadline passed before the operation could finish.",
        context: { ...(error.detail as object), refusal: error.code, timeoutReason: "DEADLINE_PASSED" } };
    }
    // ROADMAP 1.1(b): a co-signing failure inside a multi-step write (SIGNER_FAILED with the authorizer's own code) keeps that code.
    const own = (error.detail as { authorizerCode?: unknown } | undefined)?.authorizerCode;
    const code = typeof own === "string" && /^COSIGN_[A-Z_]+$/.test(own) ? own : error.code;
    return { code, detail: error.message, ...(error.detail === undefined ? {} : { context: error.detail }) };
  }
  if (error instanceof CliError) return { code: error.code, detail: error.message, ...(error.context === undefined ? {} : { context: error.context }) };
  if (error instanceof UsageError) return { code: error.code, detail: error.message, ...(error.context === undefined ? {} : { context: error.context }) };
  if (error instanceof InputError) return { code: error.code, detail: error.message };
  // An input named on the command line that was a pipe past its cap (platform readInputFileSync): its own code.
  if (error instanceof Error && (error as { code?: unknown }).code === "INPUT_TOO_LARGE") return { code: "INPUT_TOO_LARGE", detail: error.message, context: { limit: (error as { limit?: unknown }).limit } };
  if (error instanceof Error) return { code: "FAILED", detail: error.message };
  return { code: "FAILED", detail: String(error) };
}

/**
 * Where the CLI's messages to stderr go (notices, warnings, progress): main() points it at its io, so a caller that runs
 * main() with its own io (a test, the fuzz harness) receives them, and nothing is written behind it.
 */
// The stderr of the invocation that is running (Astra's G3 R5 item 3): main() runs each invocation inside its own async
// context, so a notice reaches the io of the invocation that caused it, even with several invocations in one process
// (the library, the MCP gateway). Outside any invocation it goes to process.stderr.
const stderrSinks = new AsyncLocalStorage<(text: string) => void>();
export const withStderrSink = <T>(sink: (text: string) => void, run: () => T): T => stderrSinks.run(sink, run);
export const writeStderr = (text: string): boolean => { (stderrSinks.getStore() ?? ((t: string) => { process.stderr.write(t); }))(text); return true; };

export type Global = Readonly<{ history: string | undefined; owner?: string; controller?: string; at?: number; json: boolean; upgradeOffer?: boolean; cosignDir?: string; cosignTimeout?: string; command?: string }>;

/** f25 S6 item 1: the history this invocation named and opened (the automatic step never opens one itself; a refusal's line
 * names it only if a file exists there, P10). Reset by cli.ts for each invocation. Holds references, copies nothing. */
export const openedHistory: { requestedPath?: string; path?: string; state?: ReplayState } = {};
export const forgetOpenedHistory = (): void => { delete openedHistory.requestedPath; delete openedHistory.path; delete openedHistory.state; };
export const historyPath = (g: Global): string => {
  const path = g.history ?? process.env.IRONTRELLIS_HISTORY;
  if (path === undefined || path === "") throw new CliError("HISTORY_REQUIRED");
  const absolute = resolve(path);
  openedHistory.requestedPath = absolute;
  return existsSync(absolute) ? realpathSync(absolute) : absolute;
};

/**
 * MR-483 item 4 (the premise re-check): a NEW file is the file AT the name, never one a link there points to. POSIX O_EXCL
 * ("wx") never follows a link; Windows CREATE_NEW follows a final-component symbolic link to a missing target and creates the
 * target (Node has no O_NOFOLLOW there). So the open is decided on the opened object before a byte is written: the name,
 * examined without following (lstat), must be a regular file with the opened file's identity (dev, ino). Otherwise the
 * descriptor is closed, nothing is written, and the open fails with ELOOP (the caller's own refusal names the code).
 * MR-483 (the Coordinator, the stray file): by then Windows CREATE_NEW has already CREATED an empty file at the link's target.
 * The refusal names that path (readlink of the name, resolved against its folder: strayTarget) so the operator can check it (MR-485: never an unconditional "remove it");
 * it is never deleted through the link. Nothing of ours is written into it.
 */
export function openNewFileAtName(path: string, mode = 0o600): number {
  const fd = f25Open(path, "wx", mode);
  let named: BigIntStats;
  try {
    const opened = fstatSync(fd, { bigint: true });
    named = lstatSync(path, { bigint: true });
    if (named.isFile() && named.dev === opened.dev && named.ino === opened.ino) return fd;
  } catch (error) { f25Close(fd); throw error; }
  f25Close(fd);
  let strayTarget: string | undefined;
  // The name changed again since the lstat: the refusal stands, without a target it could name.
  try { if (named.isSymbolicLink()) strayTarget = resolve(dirname(path), readlinkSync(path)); } catch { strayTarget = undefined; }
  throw Object.assign(new Error(`${path}: the name is not the new file (a link at the name); nothing was written${strayNote(strayTarget)}`), { code: "ELOOP", path, ...(strayTarget === undefined ? {} : { strayTarget }) });
}
/** The sentence a refusal adds for the empty file Windows CREATE_NEW may have made at a link's target (openNewFileAtName). */
export const strayNote = (target: string | undefined): string => target === undefined ? "" : `; Windows may have created an empty file at ${target} (named from the link; check it before removing anything)`;
/** The stray target an openNewFileAtName refusal carries, if any. */
export const strayOf = (error: unknown): string | undefined => { const t = (error as { strayTarget?: unknown } | null)?.strayTarget; return typeof t === "string" ? t : undefined; };

export type Reader = Readonly<{ path: string; store: HistoryStore; state: ReplayState }>;

/**
 * What a read skipped or how it read the file, said plainly in the command's output (JSON `readNotes`, a line above
 * the text): set by openReader for this invocation, printed by the dispatcher.
 */
export const readNotes: string[] = [];

/** The question commands' read-only options (founder ruling 2a): each skips one check, and says so in the output. */
export const READ_RELAXATION_OPTIONS: readonly OptionSpec[] = Object.freeze([
  { name: "allow-unpinned", kind: "boolean", help: "read a history whose pin is missing or has no valid owner attestation (a copy made without its pin); the pin check is skipped and the output says so; nothing is written" },
  { name: "no-witness", kind: "boolean", help: "do not ask the remote witnesses (one that is gone, say); the witness check is skipped and the output says so; nothing is written" },
] as OptionSpec[]);
export type ReadRelaxation = Readonly<{ allowUnpinned?: boolean; noWitness?: boolean }>;
export const readRelaxationOf = (p: Parsed): ReadRelaxation => ({ allowUnpinned: flag(p, "allow-unpinned"), noWitness: flag(p, "no-witness") });

/**
 * A Continuity 0.3 directory store (or its migration marker), read and checked by Core, as a read-only legacy copy in a
 * private temporary directory (removed when the process exits). The store itself is never written.
 */
function copyContinuityDirectory(path: string): { dir: string; copy: string; notes: string[] } {
  let history: ReturnType<typeof readContinuityDirectoryHistory>;
  try { history = readContinuityDirectoryHistory(path); }
  catch (error) {
    throw withFields(new CliError("INVALID_HISTORY", `Could not read the Continuity 0.3 directory store (${String((error as { code?: unknown } | null)?.code ?? "invalid")}). Keep the marker, manifest and segments together. Check a known-good backup before replacing any files.`, { reason: "CONTINUITY_DIRECTORY_INVALID" }), { history: path });
  }
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-continuity-0.3-"));
  const copy = join(dir, "history.jsonl");
  try { writeFileSync(copy, continuityLegacyFileText(history), { mode: 0o600, flag: "wx" }); }
  catch (error) { rmSync(dir, { recursive: true, force: true }); throw error; }
  const notes = [`${path} is a Continuity 0.3 directory store (${history.store}${history.phase === "INACTIVE" ? ", INACTIVE" : ""}): read only, at its manifest head (position ${history.head.position}). Checked the manifest, segment digests, encoding, counts, genesis, migration prefix and replay to the manifest head. The migration binding files on the writer’s machine and capacity for further writes were not checked.`];
  if (history.exposed.length > 0) notes.push(`warning: the store ${CONTINUITY_EXPOSED_WARNING}: ${history.exposed.join(", ")}`);
  return { dir, copy, notes };
}

function openContinuityDirectory(path: string, options: Readonly<{ witness?: false }>): HistoryStore {
  const { dir, copy, notes } = copyContinuityDirectory(path);
  readNotes.push(...notes);
  process.once("exit", () => rmSync(dir, { recursive: true, force: true }));
  return openHistoryStore(copy, { allowUnpinned: true, ...options });
}

export async function withContinuityDirectoryCopy<T>(path: string, check: (file: string, notes: readonly string[]) => T | Promise<T>): Promise<T> {
  const { dir, copy, notes } = copyContinuityDirectory(path);
  try {
    return await check(copy, notes);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** How long a command that opens the store itself (anchor, repin) waits for another writer's lock. */
export const LOCK_WAIT_MS = 1500;

/** Refuse a path without a history. A folder this user may not enter is not a missing history (existsSync says false for both). */
export function refuseMissing(path: string): void {
  if (existsSync(path)) return;
  const denied = accessDenied(path);
  if (denied !== undefined) throw new EngineError("READ_UNAVAILABLE", `the history cannot be examined (${denied}); nothing was done`, { path, cause: denied });
  throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
}
/** EACCES or EPERM when this user may not look at the path, else undefined. */
export function accessDenied(path: string): string | undefined {
  try { statSync(path); return undefined; } catch (error) { const code = ownToken(error, "code"); return code === "EACCES" || code === "EPERM" ? code : undefined; }
}

/** What the operator's minimum witness policy (IRONTRELLIS_WITNESS_POLICY) asks for and this history's witnesses cannot give. */
export function unmetWitnessMinimum(store: Pick<HistoryStore, "witnessStatus">): string | undefined {
  const asked = minimumWitnessPolicy(), count = store.witnessStatus()?.policy.witnesses.length ?? 0;
  if (asked === undefined || (count > 0 && (asked.quorum ?? 1) <= count)) return undefined;
  if (count > 0) return `IRONTRELLIS_WITNESS_POLICY asks for quorum ${asked.quorum}, and this history has only ${count} remote witness${count === 1 ? "" : "es"}: ${count} ${count === 1 ? "witness" : "witnesses"} must hold the head for it to count as witnessed. A read checks a different threshold for each required group`;
  const demands = [...(asked.requireOnOpen === true ? ["requireOnOpen"] : []), ...(asked.quorum === undefined ? [] : [`quorum ${asked.quorum}`]), ...(asked.maxUnwitnessedEvents === undefined ? [] : [`maxUnwitnessedEvents ${asked.maxUnwitnessedEvents}`])];
  return demands.length === 0 ? undefined : `IRONTRELLIS_WITNESS_POLICY asks for ${demands.join(", ")}, and no remote witness is configured for this history: nothing of this is checked. Name the witnesses in that file, or bind one with irontrellis witness add`;
}
let minimumSaid = false;
/** Said once in a command, on standard error: a demand that nobody can meet must not look met. */
export function noteUnmetWitnessMinimum(store: Pick<HistoryStore, "witnessStatus">): void {
  const unmet = minimumSaid ? undefined : unmetWitnessMinimum(store);
  if (unmet !== undefined) { minimumSaid = true; writeStderr(`WARNING: ${unmet}.\n`); }
}

/**
 * Open for reading: works for every profile and both formats; needs no owner
 * key. A pin problem (rollback, missing or malformed pin, a pin without a valid
 * owner attestation of a prefix of the file) or an anchor-log head the file lacks
 * fails the open with ROLLBACK_DETECTED (`detail.reason` names it); an
 * unreadable anchor log with ANCHOR_LOG_UNREADABLE. A file that is not a valid history (a torn last record,
 * bad UTF-8, a broken chain) is INVALID_HISTORY with the store's reason;
 * HISTORY_EMPTY is only for a file that holds no bytes at all.
 */
export async function openReader(g: Global, options: Readonly<{ signer?: Signer; lockTimeoutMs?: number; pendingWitness?: Readonly<{ url: string; verifierKey: string }>; ownerCommand?: Readonly<{ adds?: RemoteWitnessConfig }> } & ReadRelaxation> = {}): Promise<Reader> {
  const path = historyPath(g);
  refuseMissing(path);
  if (options.allowUnpinned === true) readNotes.push("the pin check was skipped (--allow-unpinned): the file was not compared with a pinned head, so a copy cut back to an earlier head reads as it is; nothing can be written with this option");
  if (options.noWitness === true) readNotes.push("the witness check was skipped (--no-witness): no remote witness was asked whether this head is the latest");
  // A Continuity 0.3 directory store, or the marker its migration left in place of the old file, opens read only at its manifest head.
  const continuityDirectory = isContinuityDirectoryHistory(path);
  const store = continuityDirectory ? openContinuityDirectory(path, options.noWitness === true ? { witness: false } : {})
    // Legacy, format-1 and fenced (migrated) files open read only (SPEC §16.1): every question works, every write is FORMAT_READ_ONLY.
    : openHistoryStore(path, {
      ...(options.signer === undefined ? {} : { signer: options.signer }), ...(options.lockTimeoutMs === undefined ? {} : { lockTimeoutMs: options.lockTimeoutMs }),
      ...(options.allowUnpinned === true ? { allowUnpinned: true } : {}), ...(options.noWitness === true ? { witness: false as const } : {}),
    });
  // A history whose witness policy says requireOnOpen is read only after the remote witnesses confirmed it (ROLLBACK_DETECTED otherwise).
  const witnessStatus = store.witnessStatus();
  if (options.noWitness !== true) noteUnmetWitnessMinimum(store);
  const target = options.pendingWitness;
  const configured = target && witnessStatus?.policy.witnesses.some(w => w.url === target.url);
  if (witnessStatus?.checkRequired && (!configured || witnessStatus.policy.requireOnOpen)) {
    if (!target) await store.checkWitnesses(options.ownerCommand === undefined ? {}
      : rotationCompletingCheck({ signer: () => ownKeyOf(store.path), ...(options.ownerCommand.adds === undefined ? {} : { given: options.ownerCommand.adds }) }));
    else {
      try { await checkWitnessesBeforeRegistration(store, target.url, target.verifierKey); }
      catch (error) {
        store.close();
        // Only a witness that did not answer. A refusal that lists no error (every witness answered, and one is left out for a remembered
        // head refusal) and ROTATION_PENDING keep their own sentence: restoring the connection would not help.
        const why = error instanceof EngineError ? error.detail as { reason?: string; errors?: readonly unknown[] } | undefined : undefined;
        if (configured && error instanceof EngineError && error.code === "WITNESS_UNAVAILABLE" && why?.reason === "UNREACHABLE" && why.errors?.length !== 0)
          throw new CliError("WITNESS_UNAVAILABLE", "The configured witness could not confirm the current history. Restore its connection and retry the change. No registration was sent.", { reason: "UNREACHABLE" });
        throw error;
      }
    }
  }
  // head() surfaces the store's parse error (INVALID_HISTORY) before an absent format could be mistaken for an empty file.
  if (store.head() === undefined) throw withFields(new CliError("HISTORY_EMPTY", "the history has no events"), { history: path });
  const reader = Object.freeze({ path: continuityDirectory ? path : store.path, store, state: store.state() });
  trace("history-open", reader.path);
  openedHistory.path = reader.path; openedHistory.state = reader.state;
  return reader;
}

/** What checkpoint verify and anchor verify did not compare. */
export const NOT_COMPARED: readonly string[] = Object.freeze(["the published history id", "the published first owner keys", "a newer copy"]);
export const notComparedLine = (r: Reader): string => `Not compared with: ${NOT_COMPARED.join(", ")}.${r.store.witnessStatus()?.policy.requireOnOpen === true ?
  " A required witness check can use a cached answer. This result does not rule out a newer copy." : ""}`;

/** A retry or a second open in one command must not ask the operator twice. */
const offersShown = new WeakSet<Global>();
export async function offerRecoveryUpgrade(g: Global, state: ReplayState): Promise<boolean> {
  const warning = recoveryWarning(state);
  if (warning === undefined || g.command === "upgrade" || offersShown.has(g)) return false;
  offersShown.add(g);
  writeStderr(warning + "\n");
  if (g.upgradeOffer === false || process.stdin.isTTY !== true) return false;
  const plan = historyUpgradePlan(state, "2.4");
  writeStderr(upgradeLines(plan).join("\n") + "\n");
  if (plan.blockedBy !== null) return false;
  const answer = await askOnTerminal("Upgrade this history to 2.4 first? [y/N] ");
  if (!/^y(es)?$/i.test(answer.trim())) return false;
  if (g.cosignDir === undefined && plan.requiredSignatures > 1) {
    const requestedCommand = g.command ?? "owner write";
    throw new CliError("CONTROL_AUTHORIZATION_INVALID",
      `The upgrade needs ${plan.requiredSignatures} owner signatures. Supply --cosign-dir <directory> when running ${requestedCommand} again. Nothing was written.`,
      { reason: "UPGRADE_COSIGNERS_REQUIRED", requestedCommand, required: plan.requiredSignatures });
  }
  await write({ ...g, command: "upgrade" }, async w => {
    const current = w.reader.state;
    if (current.eventHistoryHashes[0] !== state.eventHistoryHashes[0] || current.head.hash !== state.head.hash) {
      throw new CliError("HISTORY_CHANGED", "The history changed after the upgrade offer. Check its current head and run the command again.");
    }
    return w.owner.upgradeHistoryVersion({ to: "2.4", reason: "enable signed recovery dispositions" });
  });
  writeStderr("Recorded the owner-signed upgrade to 2.4.\n");
  return true;
}

/** Reopen after a signed upgrade so the requested operation uses its new head. */
export async function openOwnerReader(g: Global, options: Parameters<typeof openReader>[1] = {}): Promise<Reader> {
  const reader = await openReader(g, options);
  try { assertPlannedHead(reader.path, reader.state.head, reader.state.eventHistoryHashes[0]); } catch (error) { reader.store.close(); throw error; }
  if (reader.store.readOnlyReason() === undefined && await offerRecoveryUpgrade(g, reader.state)) {
    reader.store.close();
    const upgraded = await openReader(g, options);
    if (upgraded.state.eventHistoryHashes[0] !== reader.state.eventHistoryHashes[0] || recoveryWarning(upgraded.state) !== undefined) {
      upgraded.store.close();
      throw new CliError("HISTORY_CHANGED", "The history changed after the signed upgrade. Check its identity and current version.");
    }
    return upgraded;
  }
  return reader;
}

/**
 * Commands that write (or sign the pin) check first that the file is format 2 and not fenced: a legacy or format-1
 * history, or one already migrated, is FORMAT_READ_ONLY with the store's reason (LEGACY, FORMAT_1, MIGRATED).
 */
export function writableFormat(store: HistoryStore, what: string): void {
  const reason = store.readOnlyReason();
  if (reason === undefined) return;
  const why = reason === "MIGRATED" ? "was migrated to format 2 and is kept as a read-only archive" : `is ${reason === "LEGACY" ? "a legacy (Continuity 0.2)" : "a format-1"} history, which this release reads but does not write`;
  throw withFields(new CliError("FORMAT_READ_ONLY", `${what}: the history ${why}; migrate it (irontrellis migrate) and use the target`, { reason }), { history: store.path });
}

/** The evaluation time: `--at` when given, else the host clock (docs/API.md §1). */
export const evaluationTime = (g: Global): number => g.at ?? Date.now();

export const observe = (r: Reader, g: Global): Observation => observeState(r.state, { at: evaluationTime(g) });
export const capacity = (r: Reader): CapacityReport => capacityOf(r.state);

const actionRequest = (a: Action, at: number): ActionRequest => Object.freeze({
  actorId: a.actor, action: a.action, resource: a.resource, claimedAt: at,
  ...(a.amount === undefined ? {} : { amount: a.amount }), ...(a.counterparty === undefined ? {} : { counterpartyId: a.counterparty }),
  ...(a.termsCommitment === undefined ? {} : { termsCommitment: a.termsCommitment }),
});

export type Query = Readonly<{ at: number; request?: Action; why(a: Action): WhyQueryResult; responsible(a: Action): ResponsibleQueryResult }>;

const actionOf = (request: ActionRequest): Action => Object.freeze({
  actor: request.actorId, action: request.action, resource: request.resource,
  ...(request.amount === undefined ? {} : { amount: request.amount }), ...(request.counterpartyId === undefined ? {} : { counterparty: request.counterpartyId }),
  ...(request.termsCommitment === undefined ? {} : { termsCommitment: request.termsCommitment }),
});

/**
 * WHY / RESPONSIBLE at the current head; with `position`, evaluated on the
 * history's prefix up to that position while the whole history is observed;
 * with `intent`, evaluated exactly as the recorded admission of that intent
 * was (its prefix, time, request and runtime binding), which is how "who is
 * responsible now for what was admitted then" is answered — the observed
 * history contributes the duties and assignments that followed.
 * Without `--at`, a prefix evaluation uses the prefix head time.
 */
export function queryAt(r: Reader, g: Global, position: number | undefined, intent?: string): Query {
  if (position === undefined && intent === undefined) {
    const at = evaluationTime(g), view = observe(r, g);
    return Object.freeze({ at, why: (a: Action) => view.why(a), responsible: (a: Action) => view.responsible(a) });
  }
  if (position !== undefined && intent !== undefined) throw new UsageError("--position and --intent exclude each other");
  let binding: Record<string, unknown> | undefined, request: Action | undefined, recorded: ActionRequest | undefined, at: number, prefixLength: number;
  if (intent !== undefined) {
    const admission = r.state.intentAdmissions.get(intent);
    if (admission === undefined) throw new CliError("INVALID_INPUT", `the history records no admission of intent "${intent}"`);
    const migrated = r.state.genesis.migratedFrom;
    if (migrated !== undefined && admission.admissionEventPosition <= migrated.position) {
      throw new CliError("MIGRATED_INTENT", `intent "${intent}" was admitted at position ${admission.admissionEventPosition}, before this history was migrated (position ${migrated.position}); its runtime signature binds the legacy domain, so ask the legacy source archive: irontrellis --history <source.jsonl> ... --intent ${intent}`);
    }
    const data = r.state.events[admission.admissionEventPosition]!.data as { authorizationProof: { request: ActionRequest } & Record<string, unknown>; runtimeSignature?: unknown; evaluationTime: number };
    const proof = data.authorizationProof;
    recorded = proof.request;
    request = actionOf(recorded);
    at = g.at ?? data.evaluationTime;
    prefixLength = admission.admissionEventPosition;
    binding = {
      runtimeSessionId: admission.runtimeSessionId, credentialKeyId: admission.credentialKeyId, controlEpoch: admission.controlEpoch, roleId: admission.roleId,
      roleTenureId: admission.roleTenureId, intentId: intent, nonce: admission.nonce, ...(data.runtimeSignature === undefined ? {} : { runtimeSignature: data.runtimeSignature }),
    };
  } else {
    if (position! > r.state.head.position) throw new UsageError(`--position ${position} is past the head (position ${r.state.head.position})`);
    prefixLength = position! + 1;
    at = 0;
  }
  const prefix = replay(r.state.events.slice(0, prefixLength));
  if (prefix.status !== "ACCEPTED") throw new CliError("INVALID_HISTORY", `the prefix of ${prefixLength} events does not replay: ${prefix.code}`);
  if (intent === undefined) at = g.at ?? prefix.state.head.canonicalTime;
  const input = (a: Action) => ({
    // The recorded request is used verbatim (its claimedAt is part of the signed challenge).
    authorizationDomain: r.state.genesis.domain, evaluationTime: at, request: recorded ?? actionRequest(a, at),
    ...(binding === undefined ? {} : { consequentialBinding: binding as ConsequentialBinding }),
  });
  return Object.freeze({
    at, ...(request === undefined ? {} : { request }),
    why: (a: Action) => whyState(prefix.state, r.state, { ...input(a), disclosure: publicQueryDisclosure("WHY", r.state.format) }),
    responsible: (a: Action) => responsibleState(prefix.state, r.state, { ...input(a), disclosure: publicQueryDisclosure("RESPONSIBLE", r.state.format) }),
  });
}

/** The owner id recorded at position 1 and the controller the history's agents were created under. */
export function profileOf(state: ReplayState): { owner: string; controller: string | undefined } {
  const principal = state.events[1];
  const owner = principal?.type === "PRINCIPAL_CREATED" ? String(principal.data.principalId) : undefined;
  if (principal === undefined) throw new CliError("INVALID_HISTORY", undefined, { creationOnly: true });
  if (owner === undefined) throw new CliError("INVALID_HISTORY", "the history has no principal at position 1");
  const created = state.events.find((event) => event.type === "AGENT_CREATED");
  return { owner, controller: created === undefined ? undefined : String(created.data.controllerId) };
}

/**
 * Open for writing: the profile comes from the file (`--owner`/`--controller`
 * override it; the controller of a history without agents defaults to the
 * owner). The owner key file next to the history signs control events.
 */
export type Writer = { owner: LocalOwner; reader: Reader; ownerId: string; controllerId: string };
export async function openWriter(g: Global, cosign: ReturnType<typeof cosignOf> = cosignOf(g), pendingWitness?: Readonly<{ url: string; verifierKey: string }>, adds?: RemoteWitnessConfig): Promise<Writer> {
  refuseOwnerWriteHeap(historyPath(g), g.command);
  setOperatorOutput((line) => { writeStderr(line); }, { onlyIfNone: true }); // Core's lines for the operator: this command's own standard error
  // An owner command completes an interrupted key change the witnesses already hold (witness-operations.md §7.1), and registers the history
  // with a witness bound while it was away (§6.1; `adds`: the one witness add names, with its token); a question does neither.
  const reader = await openOwnerReader(g, pendingWitness === undefined ? { ownerCommand: adds === undefined ? {} : { adds } } : { pendingWitness });
  // A Continuity 0.3 directory store is read through a temporary copy; nothing is ever written to it.
  if (isContinuityDirectoryHistory(reader.path)) {
    throw withFields(new CliError("FORMAT_READ_ONLY", "the history is a Continuity 0.3 directory store, which this release reads but does not write", { reason: "CONTINUITY_0_3" }), { history: reader.path });
  }
  // Older/fenced stores cannot be written. Refuse before binding the writer to a format-2 history identity.
  writableFormat(reader.store, g.command ?? "write");
  const { ownerId, controllerId } = writerProfile(g, reader.state);
  // No format is named: the writer opens the existing format-2 history (SPEC §16.1).
  // ROADMAP 1.1(b): --cosign-dir gives the handle an authorizer that collects the other owners' signatures through the directory.
  const authorize = writerAuthorizer(g, reader.path, reader.state.eventHistoryHashes[0]!, cosign);
  await ownSeam(OVERRIDE_PLAN, "beforeAuthoritativeOpen")?.();
  const owner = openLocalOwner({ historyFile: reader.path, historyId: reader.state.eventHistoryHashes[0]!, domain: reader.state.genesis.domain, owner: ownerId, controller: controllerId, now: () => Date.now(), ...(authorize === undefined ? {} : { authorize }) });
  // O2 (the Coordinator's ruling 20261123T044914Z): the authoritative handle is bound to the planned identity (historyId
  // above, the reader's, which the reader's check compared with the plan) and head, before the command body can sign or
  // write: a history that moved after the reader's check is refused here.
  try { assertPlannedHead(reader.path, owner.observe().head, reader.state.eventHistoryHashes[0]); }
  catch (error) { owner.close(); reader.store.close(); throw error; }
  return { owner, reader, ownerId, controllerId };
}
export function writerAuthorizer(g: Global, path: string, historyId: string, cosign: ReturnType<typeof cosignOf>) {
  if (!cosign) return undefined;
  const ownKeyId = ownKeyIdOf(path);
  return directoryAuthorizer({ ...cosign, historyId, commandId: `irontrellis ${g.command ?? "write"}`,
    ...(ownKeyId === undefined ? {} : { ownKeyId }), log: line => { writeStderr(`${line}\n`); } });
}
/** The owner and controller a writer opens with (`openWriter`, and `owner recover --dry-run`'s read-only handle). */
export function writerProfile(g: Global, state: ReplayState): Readonly<{ ownerId: string; controllerId: string }> {
  const profile = profileOf(state);
  const ownerId = g.owner ?? profile.owner;
  return Object.freeze({ ownerId, controllerId: g.controller ?? process.env.IRONTRELLIS_CONTROLLER ?? profile.controller ?? ownerId });
}
/** The key id of the owner key file beside the history (its own signature counts for itself), when it can be read. */
const ownKeyIdOf = (historyFile: string): string | undefined => ownKeyOf(historyFile)?.keyId;
/** The owner key file beside the history, or its reference to a key held elsewhere (which is not asked for anything here). */
function ownKeyOf(historyFile: string): Signer | undefined { try { return loadOwnerKeyFile(ownerKeyPathFor(historyFile)); } catch { return undefined; } }
/** --cosign-dir and --cosign-timeout, checked once per command: the directory is safe, and one deadline covers the whole command. */
export function cosignOf(g: Global): Readonly<{ dir: string; deadline: number; monotonicDeadline: number }> | undefined {
  if (g.cosignDir === undefined) {
    if (g.cosignTimeout !== undefined) throw new CliError("USAGE", "--cosign-timeout goes with --cosign-dir");
    return undefined;
  }
  const dir = checkCosignDir(g.cosignDir);
  const duration = cosignTimeoutMs(g.cosignTimeout);
  return Object.freeze({ dir, deadline: Date.now() + duration, monotonicDeadline: performance.now() + duration });
}

/** Another writer held the lock or moved the head: nothing was written, so the whole write may run again on a fresh read. */
const retryable = (error: unknown): boolean =>
  (error instanceof IronTrellisError && error.code === "HISTORY_CONFLICT") || (error instanceof EngineError && (error.code === "STORE_BUSY" || error.code === "STORE_CONFLICT"));
const pause = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
/** Pause before retry `n` (0-based): 50, 100, then 200 ms, each plus up to 50 ms of jitter. */
const BACKOFF_MS = 50, BACKOFF_CAP_MS = 200;

/**
 * Runs a write, and runs it again while it fails with HISTORY_CONFLICT or
 * STORE_BUSY, until `WRITE_WAIT_SECONDS` after the first refusal: parallel
 * writers take turns instead of failing (a stop must not lose to an agent that
 * writes without pause). Every attempt re-reads the history. When the time is
 * over, the last failure is reported with its lock path, when a lock was held.
 */
export async function withRetry<T>(write: () => Promise<T>): Promise<T> {
  let deadline: number | undefined;
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await write();
    } catch (error) {
      if (!retryable(error)) throw error;
      deadline ??= performance.now() + WRITE_WAIT_SECONDS * 1000;
      if (performance.now() >= deadline) {
        const { code, context } = codeOf(error);
        // MR-190: the retry's own text only (Core's message, with its lock path, never leaves; the context keeps the facts).
        throw new CliError(computedCliCode(code === "STORE_CONFLICT" ? "HISTORY_CONFLICT" : code), `the command gave up after ${WRITE_WAIT_SECONDS} seconds`, { ...(context as object | undefined), gaveUpAfterSeconds: WRITE_WAIT_SECONDS });
      }
      await pause(Math.min(BACKOFF_MS * 2 ** attempt, BACKOFF_CAP_MS) + Math.floor(Math.random() * BACKOFF_MS));
    }
  }
}

/**
 * Open the writer and run one owner-API write, retried as `withRetry`
 * describes. With remote witnesses, the command then submits the head
 * statement before it exits (the async worker of a short-lived process would
 * not get the chance): rollback or split-view evidence fails the command; an
 * unreachable witness leaves the statement queued in `<history>.witness.json`
 * (`irontrellis witness sync` submits it later).
 */
export const write = <T>(g: Global, run: (w: Writer) => Promise<T>, cosign = cosignOf(g), pendingWitness?: Readonly<{ url: string; verifierKey: string }>, adds?: RemoteWitnessConfig): Promise<T> => {
  // With --cosign-dir there is no automatic retry: a retry would prepare a new event and ask the co-signers again.
  const once = async (): Promise<T> => {
    const w = await openWriter(g, cosign, pendingWitness, adds);
    const result = await run(w);
    try {
      await submitQueued(w.owner);
    } catch (error) {
      throw writtenUnattested(error, result) ?? error;
    }
    return result;
  };
  return cosign === undefined ? withRetry(once) : once();
};

/**
 * The write landed; only the signature after it failed (SIGNER_FAILED, KEY_UNAVAILABLE): a code, context and exit status
 * of its own (WRITTEN_UNATTESTED, exit 4), so that no script mistakes a recorded event for one that was not written.
 * Witness evidence found only after the write is COMMITTED_WITH_FINDING with the event's id, when the result names one.
 * `undefined` for any other error. Used by `write()` and by the commands that append without it (init, anchor,
 * witness remove --accept-loss).
 */
export function writtenUnattested(error: unknown, result: unknown, options: Readonly<{ committedOnly?: boolean }> = {}): CliError | IronTrellisError | undefined {
  // Conditional owner commands may only have flushed an earlier queued statement. Do not say this command wrote.
  if (result !== null && typeof result === "object" && (result as { written?: unknown }).written === false) return undefined;
  // The owner API raises IronTrellisError; the store (anchor's locked append) raises EngineError, a separate class.
  // A committed creation whose only finding is the pinned head's attestation (Core reports it against the creation's receipt):
  // the same WRITTEN_UNATTESTED outcome, with that receipt. With any other finding the committed finding stands as it is.
  if (error instanceof IronTrellisError && error.code === "COMMITTED_WITH_FINDING") {
    const d = error.detail as { eventId?: unknown; position?: unknown; findings?: readonly { code?: unknown; step?: unknown; phase?: unknown }[]; moreFindings?: unknown } | undefined;
    const findings = d?.findings ?? [];
    // Astra 20261213T053524Z: by Core's structured phase and the signer cause only, every listed finding (none unlisted).
    const attestationOnly = findings.length > 0 && (d?.moreFindings === undefined || d.moreFindings === 0)
      && findings.every((f) => f.phase === "pin-attestation" && (f.code === "SIGNER_FAILED" || f.code === "KEY_UNAVAILABLE"));
    if (!attestationOnly) return undefined;
    return new CliError("WRITTEN_UNATTESTED", undefined, {
      written: true, ...(typeof d?.eventId === "string" ? { eventId: d.eventId } : {}), ...(typeof d?.position === "number" ? { position: d.position } : {}),
      cause: { code: findings[0]!.code, detail: { step: findings[0]!.step } },
    });
  }
  // A caller that cannot tell an append happened (init: Core reports a post-append pin failure as a committed finding) maps only that.
  if (options.committedOnly === true) return undefined;
  // Witness evidence found only after the append (an async witness answered now, not before the write): the event is recorded all the same.
  if ((error instanceof IronTrellisError || error instanceof EngineError) && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) {
    const eventId = recordedEventId(result);
    if (eventId === undefined) return undefined;
    const reason = (error.detail as { reason?: unknown } | null | undefined)?.reason;
    return new IronTrellisError("COMMITTED_WITH_FINDING", true, undefined, {
      committed: true, eventId, step: "the witness submission", finding: { code: error.code, ...(typeof reason === "string" ? { reason } : {}) },
    });
  }
  if (!((error instanceof IronTrellisError || error instanceof EngineError) && (error.code === "SIGNER_FAILED" || error.code === "KEY_UNAVAILABLE"))) return undefined;
  const written = result as { eventId?: unknown; head?: unknown } | undefined;
  // MR-190: no Core message as text; the row sentence says it, the detail carries the facts.
  return new CliError("WRITTEN_UNATTESTED", undefined, {
    written: true, ...(typeof written?.eventId === "string" ? { eventId: written.eventId } : {}), ...(written?.head === undefined ? {} : { head: written.head }),
    cause: { code: error.code, ...(error.detail !== null && typeof error.detail === "object" ? { detail: error.detail } : {}) },
  });
}

/** An event the write's result says it recorded: its own, the last of a group, or the one inside an override's or a command's own result. */
function recordedEventId(value: unknown): string | undefined {
  if (value === null || typeof value !== "object") return undefined;
  const { eventId, eventIds, result, results } = value as Readonly<Record<string, unknown>>;
  const own = eventId ?? (Array.isArray(eventIds) ? eventIds.at(-1) : undefined);
  return typeof own === "string" ? own : recordedEventId(result) ?? (Array.isArray(results) ? recordedEventId(results.at(-1)) : undefined);
}

/**
 * Before the command exits: the pinned-head attestation an asynchronous signer (ssh-agent, command, KMS) still owes, and a
 * best-effort submission of queued head statements. Witness evidence (rollback, equivocation, split view) is an error, and so
 * is a signer that failed to attest (SIGNER_FAILED / KEY_UNAVAILABLE: the event is recorded, the pin keeps its earlier
 * attestation until `irontrellis repin`); an unreachable witness is not.
 */
export async function submitQueued(owner: LocalOwner): Promise<void> {
  try {
    await owner.flush();
  } catch (error) {
    if (error instanceof IronTrellisError && ["ROLLBACK_DETECTED", "WITNESS_SPLIT_VIEW", "SIGNER_FAILED", "KEY_UNAVAILABLE"].includes(error.code)) throw error;
  }
}

// ---------------------------------------------------------------- value parsers

const DURATION = /^\+(\d+)(ms|s|m|h|d)$/;
const UNIT_MS: Readonly<Record<string, number>> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };

// Date.parse also guesses field order and rolls dates in locale-specific forms.
// Admit year-first ISO dates, including reduced precision and expanded years.
// Keep the space separator for timestamps already accepted by the CLI.
const ISO_TIME = /^(?:\d{4}|(?!-000000)[+-]\d{6})(?:-\d{2}(?:-\d{2})?)?(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:?\d{2})?)?$/;

/** Milliseconds, an ISO-8601 date, or a duration from now (`+30m`, `+7d`). */
export function parseTime(text: string, name: string): number {
  if (/^\d+$/.test(text)) {
    const value = Number(text);
    if (!Number.isSafeInteger(value)) throw new UsageError(`--${name}: ${text} is not a safe integer`);
    return value;
  }
  const duration = DURATION.exec(text);
  if (duration !== null) return Date.now() + Number(duration[1]) * UNIT_MS[duration[2]!]!;
  const parsed = Date.parse(text);
  if (Number.isNaN(parsed)) throw new UsageError(`--${name}: "${text}" is not milliseconds, an ISO-8601 date or a duration like +30m`);
  const option = name === "notBefore" ? "not-before" : name === "expiresAt" ? "expires" : name;
  if (!ISO_TIME.test(text)) throw new UsageError(`--${option} needs milliseconds, an ISO-8601 date such as YYYY-MM-DD or a duration like +30m`);
  // Date.parse can move a nonexistent day into the next month. Check the date
  // alone so that a valid offset or 24:00 can still cross a UTC day boundary.
  const date = /^((?:\d{4}|[+-]\d{6})-\d\d-(\d\d))(?!\d)/.exec(text.trimStart());
  if (date && new Date(date[1]! + "T00:00:00Z").getUTCDate() !== Number(date[2])) {
    throw new UsageError(`--${option} needs a valid calendar date`);
  }
  return parsed;
}

/** A non-negative decimal integer of any size, in the application's smallest unit. */
export function parseAmount(text: string, name: string): bigint {
  if (!/^\d+$/.test(text)) throw new UsageError(`--${name}: "${text}" is not a non-negative decimal integer`);
  const value = BigInt(text);
  if (value >= 1n << 256n) throw new InputError(`--${name} is ${text.length} digits long; amounts are limited to 2^256 - 1`);
  return value;
}

export const optionalTime = (text: string | undefined, name: string): { [k: string]: number } => (text === undefined ? {} : { [name]: parseTime(text, name) });

// ---------------------------------------------------------------- f25: the test seam IRONTRELLIS_TEST_F25 (MR-243: kept here,
// not in a module of its own, so the ordinary command resolves no extra module). Read through #test-seams only; inert in a
// published build.
export type Seams = { platform?: string; root?: string; now?: number; tty?: boolean; trace?: string; [k: string]: unknown };
export const seams = (): Seams => { try { const t = ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_TEST_F25"); return t === undefined || t === "" ? {} : JSON.parse(t) as Seams; } catch { return {}; } };
/** The test seam's file-call counter (tests 2, 11, 44): one JSON line per call. Nothing in a published build. */
export function trace(op: string, detail?: string): void {
  const file = seams().trace;
  if (typeof file !== "string") return;
  try { const fd = f25Open(file, f25Constants.O_WRONLY | f25Constants.O_APPEND | f25Constants.O_CREAT | (f25Constants.O_NONBLOCK ?? 0), 0o600); try { f25Write(fd, JSON.stringify({ op, ...(detail === undefined ? {} : { detail }), pid: process.pid }) + "\n"); } finally { f25Close(fd); } } catch { /* a test's counter only */ }
}

// MR-243: the full briefing module, loaded on demand (a sign-in, a refusal, brief, doctor); kept here, in a module every
// command loads and that imports none of the command modules, so no import cycle can reach it.
type Heavy = typeof import("./briefing-commands.ts");
let heavy: Heavy | undefined;
/** The full briefing module (loaded on a sign-in, a refusal, brief, doctor). */
export const loadBriefingCommands = async (): Promise<Heavy> => heavy ??= await import("./briefing-commands.ts");
/** P2: the CLI's refusal writer, once loaded (cli.ts loads it before writing a refusal). */
export const loadedBriefingCommands = (): Heavy | undefined => heavy;

/**
 * After a lost answer people run a command again, and the rules refuse the second one without a cause. Where the history shows that
 * the name is there already, the refusal says so (`kind`: what it is). Any other cause keeps the refusal as it is. As commands.ts
 * authorityCause does for permissions: the read comes after the refusal, and names are never freed.
 */
export const alreadyRecorded = (g: Global, kind: string, found: (state: ReplayState) => boolean) => async (error: unknown): Promise<never> => {
  const detail = error instanceof IronTrellisError && error.code === "TRANSITION_REJECTED" && error.mayHaveCommitted !== true ? error.detail as { code?: unknown; reason?: unknown } | undefined : undefined;
  if (detail?.code !== "TRANSITION_INVALID" || detail.reason !== undefined) throw error;
  let there: boolean;
  try { there = found((await openReader(g)).state); } catch { throw error; }
  throw there ? new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "ALREADY_RECORDED", kind }) : error;
};
