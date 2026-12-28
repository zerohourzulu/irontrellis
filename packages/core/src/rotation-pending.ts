/**
 * `<history>.rotation.pending.json`: the prepared-rotation record of a two-phase owner key rotation
 * (docs/reference/witness-operations.md §7.1). `rotateOwnerKey` writes it (mode 0600, atomically) after building and signing the
 * rotation in memory and before it hands the rotation to the bound witnesses, and removes it once the rotation is
 * recorded locally (or abandoned). It exists so that a crash between "a witness accepted head r" and "head r is in the
 * file" is completed on the next open or owner write instead of ending as a rollback alarm.
 *
 *   { version, historyId,              // /1 before signed dispositions, /2 ordered batch, /3 with physical source
 *     dispositions, finalHead,        // /2 and /3: all signed dispositions in order and the resulting head
 *     event,                          // the owner-signed OWNER_KEYS_ROTATED event, exactly as it will be appended
 *     previousHead: {hash, position, canonicalTime},   // the file head it extends (r - 1)
 *     head: {hash, position, canonicalTime},           // the head it produces (r), computed with the history hasher
 *     statement,                      // the old-key head statement for r with previous = r - 1 (what the witnesses received)
 *     incoming: {keyId, scheme, credential},           // the new owner key (whose staged key file, if any, must survive a settle)
 *     nextKeyDigests?,                // the new epoch's commitment (whose staged next-key file must survive a settle)
 *     staged: {ownerKey, nextKey},    // which of the two keys were staged as files (a generated or promoted key; not a caller's signer)
 *     createdAt,
 *     seal: {keyId, scheme, signature} }  // the old owner key over everything above (irontrellis-pending-rotation-seal/1)
 *
 * THE FILE IS ATTACKER-WRITABLE. It never makes the owner sign anything, and it never makes the store accept an event
 * the replay rules reject:
 *  - it is only ever judged against the file (`judgePendingRotation`): OUTSTANDING only when the file's head is exactly
 *    `previousHead`, the event passes every replay rule there (owner signature included) and produces exactly `head`,
 *    `statement` is a valid owner-key statement for `head` with `previous = previousHead`, and the seal verifies with an
 *    owner key in force at `head` (so no field, `staged` included, can be edited without an owner key);
 *  - it is completed only when the key files it staged still hold its keys (`pendingRotationKeysMissing`): a genuine
 *    record replayed after its rotation was aborted (its staged keys deleted) never rotates the history to a lost key;
 *  - an OUTSTANDING record is completed (the event appended through the normal validated append, WITHOUT a new owner
 *    attestation of the pinned head) only when a bound witness's fresh, verified answer holds exactly `head`: what a
 *    witness holds was accepted from an owner-key statement, and the event is one anyone could have appended to the file;
 *  - it is discarded only when every bound witness refused it by its own answer (an older head shown by a witness is no
 *    refusal: an earlier delivery may still arrive there), or when a key file it staged is certainly not there any more;
 *  - while it is OUTSTANDING and unresolved, writes refuse (WITNESS_UNAVAILABLE, reason ROTATION_PENDING): an append on
 *    top of `previousHead` would fork a witness that already holds `head`;
 *  - paths are never taken from it: the staged key files are the fixed `<history>.owner-key.pending.json` and
 *    `<history>.owner-next-key.pending.json`, kept only while their keys match `incoming` / `nextKeyDigests`.
 */
import { createHash, randomInt } from "node:crypto";
import { closeSync, existsSync, fsyncSync, lstatSync, openSync, readdirSync, statSync, unlinkSync, type BigIntStats } from "node:fs";
import { basename, dirname, join } from "node:path";
import { strictJsonProblem } from "./strict-json.ts";
import { canonicalEncode, isU53, jsonParseWithBigints } from "./canonical.ts";
import { isContentHash } from "./crypto/suites.ts";
import { OVERRIDE_HISTORY_PATHS, TRELLIS2_FORMAT } from "./events.ts";
import { EngineError } from "./errors.ts";
import { suiteFor } from "./crypto/suites.ts";
import { hashCanonical } from "./hash.ts";
import { ownerKeyDigest, ownerKeyEpochAt, ownerKeysAt, recoverySignerKey } from "./owner-keys.ts";
import { loadNextOwnerKeyFile, loadOwnerKeyFile, pendingNextOwnerKeyPathFor, pendingOwnerKeyPathFor, type Signer } from "./signer.ts";
import { acceptsOverrideDispositions } from "./state.ts";
import { replay, withProspectiveEvent } from "./replay.ts";
import { validateSignedHeadStatement, verifySignedHeadStatement, type SignedHeadStatement } from "./transparency/statement.ts";
import { openNewFileAtName, isNotRegularFileError, readRegularFileSync, replaceFileSync, syncDirectorySync, windowsInoExact, writeAllSync } from "./platform.ts";
import type { CanonicalEvent, ContentHash, HistoryHead, OwnerKey, ReplayState } from "./types.ts";
import { STORE_COUNTERS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

export const LEGACY_ROTATION_VERSION = "irontrellis-pending-rotation/1";
export const PENDING_ROTATION_VERSION = "irontrellis-pending-rotation/2";

export const PHYSICAL_ROTATION_VERSION = "irontrellis-pending-rotation/3";
export type RotationFileIdentity = Readonly<{ device: string; inode: string; birthtimeNs: string }>;
export type RotationSource = RotationFileIdentity & Readonly<{ bytes: number; sha256: ContentHash }>;
export type PendingRotationRecord = Readonly<{
  version: typeof PENDING_ROTATION_VERSION | typeof LEGACY_ROTATION_VERSION | typeof PHYSICAL_ROTATION_VERSION;
  directory?: Readonly<{ operationId: string; deadline: number; witnesses: readonly Readonly<{ url: string; verifierKey: string }>[] }>;
  source?: RotationSource;
  publication?: RotationFileIdentity;
  dispositionHeads?: readonly HistoryHead[];
  /** Signed in order after the rotation. Required, even when empty, in version 2. */
  dispositions?: readonly CanonicalEvent[];
  finalHead?: HistoryHead;
  historyId: ContentHash;
  event: CanonicalEvent;
  previousHead: HistoryHead;
  head: HistoryHead;
  statement: SignedHeadStatement;
  incoming: OwnerKey;
  nextKeyDigests?: readonly ContentHash[];
  staged: Readonly<{ ownerKey: boolean; nextKey: boolean }>;
  createdAt: number;
  seal: Readonly<{ keyId: string; scheme: string; signature: string }>;
}>;
/** Public destinations bound at the operation's independently checked predecessor. */
export const directoryWitnessSet = (state: ReplayState) => state.boundWitnesses.map(({ url, verifierKey }) => ({ url, verifierKey }));
export const PENDING_ROTATION_SEAL_VERSION = "irontrellis-pending-rotation-seal/1";

/** The hash the old owner key signs to seal a record: every field but the seal, under the seal version. */
export function pendingRotationSealHash(record: Omit<PendingRotationRecord, "seal">): ContentHash {
  const { seal: _seal, ...rest } = record as PendingRotationRecord;
  return hashCanonical({ version: PENDING_ROTATION_SEAL_VERSION, record: rest }, "sha256");
}

/** `path` is certainly not there: its folder can be read and does not list it. Anything else that keeps a file from being used is not that. */
const certainlyAbsent = (path: string): boolean => {
  try { return !readdirSync(dirname(path)).includes(basename(path)); } catch { return false; }
};

/**
 * Why the key files a record staged do not give its keys now (`undefined`: they do): the staged owner key file
 * (`<history>.owner-key.pending.json`) must hold `incoming`, the staged next-key file (`<history>.owner-next-key.pending.json`)
 * a key whose digest the event commits to. `gone`: one of them is certainly not there, so the rotation can never be completed
 * here. Otherwise a file is there and cannot be used (its mode, its owner, its content, another key): that may be put right.
 */
export function pendingRotationKeysProblem(historyFile: string, record: PendingRotationRecord): Readonly<{ gone: boolean; path: string; reason: string }> | undefined {
  const look = (staged: boolean, what: string, path: string, load: (path: string) => Signer, own: (key: Signer) => boolean) => {
    if (!staged) return undefined;
    let key: Signer;
    try { key = load(path); } catch (error) {
      return certainlyAbsent(path) ? { gone: true, path, reason: `its staged ${what} file ${path} is gone` }
        : { gone: false, path, reason: `its staged ${what} file ${path} cannot be used (${error instanceof EngineError ? error.message : "it cannot be read"})` };
    }
    return own(key) ? undefined : { gone: false, path, reason: `its staged ${what} file ${path} holds another key` };
  };
  const owner = look(record.staged.ownerKey, "owner key", pendingOwnerKeyPathFor(historyFile), loadOwnerKeyFile, (key) =>
    key.keyId === record.incoming.keyId && key.scheme === record.incoming.scheme && key.credential.toLowerCase() === record.incoming.credential.toLowerCase());
  if (owner?.gone === true) return owner;
  const next = look(record.staged.nextKey, "next-key", pendingNextOwnerKeyPathFor(historyFile), loadNextOwnerKeyFile, (key) =>
    (record.event.data.nextKeyDigests as readonly string[] | undefined)?.includes(ownerKeyDigest(key)) === true);
  return next?.gone === true ? next : owner ?? next;
}
export const pendingRotationKeysMissing = (historyFile: string, record: PendingRotationRecord): string | undefined => pendingRotationKeysProblem(historyFile, record)?.reason;

/** Version 1 predates a sealed statement of whether any dispositions accompany the rotation. */
export function unknownRotationBatch(state: ReplayState, record: PendingRotationRecord): boolean {
  return record.version === LEGACY_ROTATION_VERSION && state.format === TRELLIS2_FORMAT && acceptsOverrideDispositions(state);
}

/** Only call after the sealed record was judged OUTSTANDING under the writer lock. */
export function pendingRotationBatch(state: ReplayState, record: PendingRotationRecord): readonly CanonicalEvent[] {
  if (unknownRotationBatch(state, record)) {
    throw new EngineError("READ_UNAVAILABLE", "This older pending rotation does not say whether it included signed dispositions. Keep the record and staged keys and reconcile against the original signed operation before resuming.", { reason: "ROTATION_BATCH_UNKNOWN" });
  }
  return [record.event, ...(record.dispositions ?? [])];
}

/** Where the record lives. */
export function pendingRotationPathFor(historyFile: string): string {
  return `${historyFile}.rotation.pending.json`;
}

export const rotationFencePath = (history: string): string => history + ".rotation.incomplete";
export const rotationFencePresent = (history: string): boolean =>
  lstatSync(rotationFencePath(history), { throwIfNoEntry: false }) !== undefined;
export const rotationFenceReason = "This history was marked incomplete. Preserve the history, its sealed record and the quarantine marker for explicit rotation repair.";

/**
 * MR-477: whether the pending rotation record is at `path` (links followed, as existsSync). Only ENOENT means none (and
 * ENOTDIR: a component of the path is not a folder, so no record can be there); a record that cannot be examined (EPERM,
 * EACCES, a raw UNKNOWN) refuses, named, as one that cannot be read: it may stand for a prepared rotation a witness
 * already holds, so it is never read as "none" before an owner write or an append.
 */
export function pendingRotationRecordPresent(path: string): boolean {
  try { statSync(path); return true; } catch (error) {
    const code = errnoOf(error);
    // MR-483: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides. A dangling link is
    // something at the name (refused, named, as a record that cannot be read); only nothing at all is "none".
    if (code === "ENOENT" || code === "ENOTDIR") {
      let named: ReturnType<typeof lstatSync>;
      try { named = lstatSync(path); } catch (inner) {
        const again = errnoOf(inner);
        if (again === "ENOENT" || again === "ENOTDIR") return false;
        throw new EngineError("READ_UNAVAILABLE", `cannot examine the pending rotation file ${path} (${String(again ?? "unknown")}); nothing was written`, { cause: again, path });
      }
      if (!named.isSymbolicLink()) return true;
      throw new EngineError("READ_UNAVAILABLE", `the pending rotation file ${path} is a symbolic link whose target is missing; nothing was written`, { cause: "DANGLING_LINK", path });
    }
    throw new EngineError("READ_UNAVAILABLE", `cannot examine the pending rotation file ${path} (${String(code ?? "unknown")}); nothing was written`, { cause: code, path });
  }
}

/**
 * The refusal for a file at the record's name that is not a record this release knows: damaged, or written by a later release (the
 * command line, the hooks and the gateway are updated one by one). It may stand for a rotation a witness already holds, whose new
 * keys are only in the staged files, so it is kept with them, as one that cannot be read at all.
 */
export const unknownRotationRecord = (path: string): EngineError => new EngineError("READ_UNAVAILABLE",
  `the pending rotation file ${path} holds no record this release can read (it is damaged, or a later release wrote it); nothing was written and nothing was removed. Keep it and the staged key files, and use the release that wrote it`,
  { reason: "ROTATION_RECORD_UNKNOWN", path });
/** Before any append, and before another record takes the name. */
export function refuseUnknownRotationRecord(path: string): void {
  if (pendingRotationRecordPresent(path) && readPendingRotation(path) === null) throw unknownRotationRecord(path);
}

/** A seal binds a physical file only for the lifetime of its pending publication. */
export function rotationAuthorityFinding(history: string, state?: ReplayState): string | undefined {
  if (rotationFencePresent(history)) { forgetRotationBaseJudgements(); return rotationFenceReason; }
  if (state === undefined || !pendingRotationRecordPresent(pendingRotationPathFor(history))) return;
  const record = readPendingRotation(pendingRotationPathFor(history));
  if (!record || state.head.position < record.head.position) return;
  const judged = assessPendingRotation(state, record);
  if (judged.status === "INCOMPLETE") return judged.reason;
  if (judged.status === "RECORDED" && record.publication) {
    const named = lstatSync(history, { bigint: true, throwIfNoEntry: false });
    if (!named || !matchesRotationFile(record.publication, named))
      return "The completed events are present, but the named history does not match the file in the sealed publication. Preserve the pending record and both files for inspection.";
  }
}

export function assertRotationAuthorityAvailable(history: string, state?: ReplayState): void {
  const finding = rotationAuthorityFinding(history, state);
  if (finding) throw new EngineError("READ_UNAVAILABLE", finding, { reason: "ROTATION_BATCH_INCOMPLETE" });
}

const rotationPaths = new Set(Object.keys(OVERRIDE_HISTORY_PATHS).filter(path => OVERRIDE_HISTORY_PATHS[path]?.at(-1) === "OWNER_KEYS_ROTATED"));
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const isHead = (value: unknown): value is HistoryHead =>
  isRecord(value) && Object.keys(value).length === 3 && isContentHash(value.hash) && isU53(value.position) && isU53(value.canonicalTime);
const integerString = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v);
const hasFileIdentity = (v: Record<string, unknown>): boolean => integerString(v.device) && integerString(v.inode) &&
  typeof v.birthtimeNs === "string" && /^-?(0|[1-9][0-9]{0,20})$/.test(v.birthtimeNs);
const isPublication = (v: unknown): v is RotationFileIdentity => isRecord(v) && Object.keys(v).length === 3 && hasFileIdentity(v);
const isRotationSource = (v: unknown): v is RotationSource =>
  isRecord(v) && Object.keys(v).length === 5 && hasFileIdentity(v) &&
  isU53(v.bytes) && v.bytes > 0 && typeof v.sha256 === "string" && /^0x[0-9a-f]{64}$/.test(v.sha256);
const errnoOf = (error: unknown): string | undefined => (error as { code?: unknown } | null)?.code as string | undefined;

/**
 * The record at `path`: `undefined` when there is none, `null` when the file is there and holds no record this release knows.
 * `null` is never "none": no write goes past it, and neither it nor a staged key file is removed (`unknownRotationRecord`).
 */
export function readPendingRotation(path: string): PendingRotationRecord | null | undefined {
  let bytes: Buffer;
  try {
    bytes = readRegularFileSync(path);
  } catch (error) {
    if (errnoOf(error) === "ENOENT" || errnoOf(error) === "ENOTDIR") return undefined; // ENOTDIR: a component is not a folder, so no record can be there
    // Not a regular file (a FIFO, a device): refused, not read as "no record", since a pending rotation it may stand in
    // for must not be skipped.
    if (isNotRegularFileError(error)) throw new EngineError("READ_UNAVAILABLE", `cannot read the pending rotation file ${path}: it is not a regular file`, { cause: "ENOTREGULAR", path });
    // MR-480: a record that is there but cannot be read (EPERM, EACCES, EIO after a successful look) may be a genuine
    // prepared rotation a witness already holds: refused, never read as "no record". Content that is not a record is null:
    // it carries no seal this release can check, so nothing in it is trusted, and nothing is written or removed over it.
    throw new EngineError("READ_UNAVAILABLE", `cannot read the pending rotation file ${path} (${String(errnoOf(error) ?? "unknown")}); nothing was written`, { cause: errnoOf(error), path });
  }
  const text = bytes.toString("utf8");
  let raw: unknown;
  if (strictJsonProblem(text, undefined, true)) return null;
  try { raw = jsonParseWithBigints(text); } catch { return null; }
  if (!isRecord(raw) || (raw.version !== PHYSICAL_ROTATION_VERSION && raw.version !== PENDING_ROTATION_VERSION && raw.version !== LEGACY_ROTATION_VERSION) || !isContentHash(raw.historyId) || !isRecord(raw.event) || !isHead(raw.previousHead) || !isHead(raw.head)) return null;
  const physical = raw.version === PHYSICAL_ROTATION_VERSION;
  const batch = physical || raw.version === PENDING_ROTATION_VERSION;
  if (batch && (!isHead(raw.finalHead) || !Array.isArray(raw.dispositions) || raw.dispositions.length > rotationPaths.size ||
      !raw.dispositions.every(e => isRecord(e) && e.type === "OVERRIDE_DISPOSITION_RECORDED" && isRecord(e.data)))) return null;
  let directory: PendingRotationRecord["directory"];
  if (raw.directory !== undefined) {
    const d = raw.directory;
    if (!physical || !isRecord(d) || typeof d.operationId !== "string" || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(d.operationId) ||
        !isU53(d.deadline) || !Array.isArray(d.witnesses)) return null;
    const witnesses: { url: string; verifierKey: string }[] = [];
    for (const w of d.witnesses) {
      if (!isRecord(w) || typeof w.url !== "string" || typeof w.verifierKey !== "string") return null;
      witnesses.push(Object.freeze({ url: w.url, verifierKey: w.verifierKey }));
    }
    directory = Object.freeze({ operationId: d.operationId, deadline: d.deadline, witnesses: Object.freeze(witnesses) });
  }
  let physicalFields: Pick<PendingRotationRecord, "source" | "dispositionHeads" | "publication"> = {};
  if (physical) {
    if (!isRotationSource(raw.source) || (raw.publication !== undefined && !isPublication(raw.publication)) || !Array.isArray(raw.dispositionHeads) ||
        !Array.isArray(raw.dispositions) || raw.dispositionHeads.length !== raw.dispositions.length ||
        !raw.dispositionHeads.every(isHead)) return null;
    physicalFields = { ...(raw.publication === undefined ? {} : { publication: Object.freeze({ ...raw.publication }) }), source: Object.freeze({ ...raw.source }), dispositionHeads: Object.freeze(raw.dispositionHeads.map(head => Object.freeze({ ...head }))) };
  } else if (raw.publication !== undefined || raw.source !== undefined || raw.dispositionHeads !== undefined) return null;
  if (!batch && (raw.finalHead !== undefined || raw.dispositions !== undefined)) return null;
  if (validateSignedHeadStatement(raw.statement) !== null || !isU53(raw.createdAt)) return null;
  const incoming = raw.incoming;
  if (!isRecord(incoming) || typeof incoming.keyId !== "string" || typeof incoming.scheme !== "string" || typeof incoming.credential !== "string") return null;
  const digests = raw.nextKeyDigests;
  if (digests !== undefined && !(Array.isArray(digests) && digests.every((digest) => isContentHash(digest)))) return null;
  const staged = raw.staged, seal = raw.seal;
  if (!isRecord(staged) || typeof staged.ownerKey !== "boolean" || typeof staged.nextKey !== "boolean") return null;
  if (!isRecord(seal) || typeof seal.keyId !== "string" || typeof seal.scheme !== "string" || typeof seal.signature !== "string") return null;
  const parsed: PendingRotationRecord = Object.freeze({
    version: raw.version, ...physicalFields, ...(directory ? { directory } : {}),
    ...(batch ? { dispositions: Object.freeze([...(raw.dispositions as CanonicalEvent[])]), finalHead: Object.freeze({ ...(raw.finalHead as HistoryHead) }) } : {}),
    historyId: raw.historyId, event: raw.event as unknown as CanonicalEvent, previousHead: Object.freeze({ ...raw.previousHead }),
    head: Object.freeze({ ...raw.head }), statement: raw.statement as SignedHeadStatement,
    incoming: Object.freeze({ keyId: incoming.keyId, scheme: incoming.scheme, credential: incoming.credential }) as OwnerKey,
    ...(digests === undefined ? {} : { nextKeyDigests: Object.freeze([...(digests as ContentHash[])]) }),
    staged: Object.freeze({ ownerKey: staged.ownerKey, nextKey: staged.nextKey }), createdAt: raw.createdAt,
    seal: Object.freeze({ keyId: seal.keyId, scheme: seal.scheme, signature: seal.signature }),
  });
  // A field this release does not know, wherever it stands, makes the file another release's record: without it the seal could not
  // hold, and a record whose seal fails would be removed with the staged keys. Every release so far wrote exactly the fields above.
  try { if (canonicalEncode(parsed) !== canonicalEncode(raw)) return null; }
  catch { return null; }
  // Astra 20261123T011439Z item 2: the whole validated record, every nested object included (the signed statement, the
  // event, the dispositions, the sealed heads), is frozen before its digest is associated with it, so the digest describes
  // the value any later caller passes to judgePendingRotation. The nested objects come from this read's own JSON.parse.
  recordBytes.set(deepFreeze(parsed), createHash("sha256").update(bytes).digest("hex"));
  return parsed;
}

let temporaryCounter = randomInt(2 ** 40); // random, as in store.ts: never the name a killed process with this pid left
/** Writes the record (mode 0600, temp + fsync + rename + directory fsync). */
export function writePendingRotation(path: string, record: PendingRotationRecord): void {
  refuseUnknownRotationRecord(path);
  const temporary = `${path}.tmp-${process.pid}-${(temporaryCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
  try {
    const bytes = Buffer.from(`${canonicalEncode(record)}\n`);
    writeAllSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    replaceFileSync(temporary, path);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw new EngineError("WRITE_UNCONFIRMED", `the prepared-rotation record ${path} could not be written: ${error instanceof Error ? error.message : String(error)}`);
  }
  fsyncDirectory(path);
}

/** Derived from the event identifier. A pending record cannot supply a filesystem path. */
export const rotationPublicationPath = (pendingPath: string, eventId: string): string =>
  join(dirname(pendingPath), ".rotation.pending.json.publish-" + createHash("sha256").update(pendingPath).update("\0").update(eventId).digest("hex"));

export function matchesRotationFile(id: RotationFileIdentity, stat: BigIntStats): boolean {
  return stat.isFile() && stat.nlink === 1n && stat.ino !== 0n && stat.ino.toString() === id.inode &&
    stat.dev.toString() === id.device && stat.birthtimeNs.toString() === id.birthtimeNs && windowsInoExact(stat.dev, stat.ino);
}

export function discardRotationPublication(path: string, eventId: string, id: RotationFileIdentity): void {
  const staged = rotationPublicationPath(path, eventId);
  const stat = lstatSync(staged, { bigint: true, throwIfNoEntry: false });
  if (stat && matchesRotationFile(id, stat)) { unlinkSync(staged); syncDirectorySync(dirname(staged)); }
}

/** Removes the record (absent is fine). */
export function removePendingRotation(path: string): void {
  try { unlinkSync(path); } catch (error) { if (errnoOf(error) !== "ENOENT") throw error; return; }
  fsyncDirectory(path);
}

const fsyncDirectory = (path: string): void => { syncDirectorySync(dirname(path), { bestEffort: true }); };

/**
 * Where a record stands against the history `state`:
 *  - `RECORDED`: the file holds the event at `head.position` and that head is `head` (the rotation was appended; the
 *    record is left over: remove it and settle the key files);
 *  - `OUTSTANDING`: the file's head is `previousHead`, the event passes every replay rule there and produces exactly
 *    `head`, and `statement` is a valid statement for `head` with `previous = previousHead` by an owner key in force at it;
 *  - `OBSOLETE`: anything else (another history, the file moved on without it, a record that does not verify).
 */
export type PendingRotationJudgement =
  | Readonly<{ status: "RECORDED" }>
  | Readonly<{ status: "OUTSTANDING" }>
  | Readonly<{ status: "OBSOLETE"; reason: string }>;

const sameHead = (a: HistoryHead, b: Readonly<{ hash: string; position: number; canonicalTime?: number }>): boolean =>
  a.hash === b.hash && a.position === b.position && (b.canonicalTime === undefined || a.canonicalTime === b.canonicalTime);

type PartialRotation = Readonly<{ status: "INCOMPLETE"; reason: string; recordedDispositions?: number }>;
// Q (DESIGN-06 finding 5 follow-up; the Coordinator's ruling 20261122T235436Z): the base part of a recorded rotation's
// judgement is a full verified replay from genesis, and every guard call after the append made one (10 per witnessed
// rotation). It is remembered per process under the sha256 of the exact record file bytes it was judged for (only records
// read by readPendingRotation have them, deeply frozen; one built in memory, or a copy, never hits and is never stored) and
// the chain hash at r.
// Stored only after a base pass that really verified: judgeAtBase reaching its end, or the writer's seed (store.ts, after
// the batch it appended, for the record it judged on its own base). Forgotten on every append, change detection, reload
// and fence (forgetRotationBaseJudgements); the observed part is never remembered.
const recordBytes = new WeakMap<PendingRotationRecord, string>();
/** Freezes a parsed JSON value and every object and array inside it (a tree: JSON.parse makes no cycles). */
function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}
const verifiedBases = new Set<string>();
const MAX_VERIFIED_BASES = 64;
const baseKey = (record: PendingRotationRecord, chainHash: string | undefined): string | undefined => {
  const digest = recordBytes.get(record);
  return digest === undefined || chainHash === undefined ? undefined : digest + ":" + chainHash;
};
const rememberBase = (key: string): void => {
  if (verifiedBases.size >= MAX_VERIFIED_BASES) verifiedBases.clear();
  verifiedBases.add(key);
};
/** Forget every remembered base judgement: any append, change detection, reload or replacement, and a fence set or seen. */
export function forgetRotationBaseJudgements(): void { verifiedBases.clear(); }
/**
 * The writer's seed: `record`, as read from its file, passed every base check on the writer's own base in the same locked
 * section, and the batch it appended put its rotation at r with chain hash `chainHash`. False when the record has no bytes.
 */
export function seedRotationBaseJudgement(record: PendingRotationRecord, chainHash: ContentHash): boolean {
  const key = baseKey(record, chainHash);
  if (key === undefined) return false;
  rememberBase(key);
  return true;
}

/** The strict writer judgement also protects key settlement and ordinary appends while a sealed suffix is missing. */
export function judgePendingRotation(state: ReplayState, record: PendingRotationRecord): PendingRotationJudgement {
  const result = assessPendingRotation(state, record);
  if (result.status === "INCOMPLETE") throw new EngineError("READ_UNAVAILABLE", result.reason, { reason: "ROTATION_BATCH_INCOMPLETE" });
  return result;
}

/** Authenticate the seal and every event before identifying a suffix that an owner may finish under exclusion. */
export function assessPendingRotation(state: ReplayState, record: PendingRotationRecord): PendingRotationJudgement | PartialRotation {
  const observed = state;
  if (state.eventHistoryHashes[0] !== record.historyId) return Object.freeze({ status: "OBSOLETE", reason: "the record is for another history" });
  const r = record.head.position;
  if (r !== record.previousHead.position + 1) return Object.freeze({ status: "OBSOLETE", reason: "the record's heads are not consecutive" });
  const rotationRecorded = state.head.position >= r && state.eventHistoryHashes[r] === record.head.hash && state.events[r]?.id === record.event.id;
  // Q: a recorded rotation's base part is judged once per record bytes and chain hash at r, then remembered (see
  // verifiedBases); the observed part below is always judged again on the live state.
  const key = rotationRecorded ? baseKey(record, state.eventHistoryHashes[r]) : undefined;
  if (key === undefined || !verifiedBases.has(key)) {
    const failed = judgeAtBase(state, record, r, rotationRecorded);
    if (failed !== undefined) return failed;
    if (key !== undefined) rememberBase(key);
  }
  if (rotationRecorded) {
    const count = observed.head.position - r;
    const dispositions = record.dispositions ?? [];
    const matches = canonicalEncode(record.event) === canonicalEncode(observed.events[r]) &&
      dispositions.slice(0, count).every((event, i) =>
        canonicalEncode(event) === canonicalEncode(observed.events[r + i + 1]));
    const final = record.finalHead ?? record.head;
    if (matches && count >= dispositions.length && observed.eventHistoryHashes[final.position] === final.hash) {
      return Object.freeze({ status: "RECORDED" });
    }
    if (matches && count < dispositions.length) {
      return Object.freeze({ status: "INCOMPLETE", recordedDispositions: count,
        reason: "The history ends inside a signed rotation batch. Preserve the file and its sealed record for explicit corruption repair under exclusive custody. Use status or verify to inspect the finding." });
    }
    return Object.freeze({ status: "INCOMPLETE",
      reason: "The history diverges from its signed rotation batch. Preserve both branches. Retain the original sealed record for forensic inspection. Ordinary writes and witness sync cannot repair this divergence." });
  }
  return Object.freeze({ status: "OUTSTANDING" });
}

/**
 * The base part of assessPendingRotation: the record judged at the head it extends (for a recorded rotation, at a full
 * replay of the events before r) through its seal. An OBSOLETE judgement, or undefined when every base check passed.
 */
function judgeAtBase(state: ReplayState, record: PendingRotationRecord, r: number, rotationRecorded: boolean): PendingRotationJudgement | undefined {
  if (rotationRecorded) {
    // A matching history head authenticates the events on disk. The separate record also covers
    // the staged keys and the witness statement. Verify it at the original base before settlement.
    ownSeam(STORE_COUNTERS, "count")?.("rotationBaseReplays");
    const base = replay(state.events.slice(0, r));
    if (base.status !== "ACCEPTED") return Object.freeze({ status: "OBSOLETE", reason: "the rotation base cannot be replayed" });
    state = base.state;
  }
  if (!sameHead(state.head, record.previousHead)) return Object.freeze({ status: "OBSOLETE", reason: `the history's head (position ${state.head.position}) is not the head the prepared rotation extends (position ${record.previousHead.position})` });
  if (record.directory && (record.createdAt >= record.directory.deadline ||
      canonicalEncode(directoryWitnessSet(state)) !== canonicalEncode(record.directory.witnesses)))
    return Object.freeze({ status: "OBSOLETE", reason: "the sealed operation deadline or witness set does not match its preparation" });
  if (record.event.type !== "OWNER_KEYS_ROTATED") return Object.freeze({ status: "OBSOLETE", reason: "the record's event is not an owner key rotation" });
  let prospective: ReturnType<typeof withProspectiveEvent>;
  try { prospective = withProspectiveEvent(state, record.event); } catch (error) {
    return Object.freeze({ status: "OBSOLETE", reason: `the record's event does not replay: ${error instanceof Error ? error.message : String(error)}` });
  }
  if (!prospective.ok) return Object.freeze({ status: "OBSOLETE", reason: `the record's event is rejected by the replay rules: ${prospective.code}: ${prospective.reason}` });
  if (!sameHead(prospective.head, record.head)) return Object.freeze({ status: "OBSOLETE", reason: "the record's event does not produce the record's head" });
  if (record.version !== LEGACY_ROTATION_VERSION) {
    if (record.dispositions === undefined || record.finalHead === undefined) return Object.freeze({ status: "OBSOLETE", reason: "the sealed batch is incomplete" });
    if (record.version === PHYSICAL_ROTATION_VERSION && (!isRotationSource(record.source) ||
        !Array.isArray(record.dispositionHeads) || record.dispositionHeads.length !== record.dispositions.length || !record.dispositionHeads.every(isHead))) {
      return Object.freeze({ status: "OBSOLETE", reason: "the physical source or disposition heads are missing" });
    }
    let last = prospective;
    const paths = new Set<string>();
    for (const [index, event] of record.dispositions.entries()) {
      const { coveredEventIds: ids, path } = event.data;
      if (event.type !== "OVERRIDE_DISPOSITION_RECORDED" || event.data.recordedFrom !== "SAME_APPEND" ||
          typeof path !== "string" || !rotationPaths.has(path) || paths.has(path) || !Array.isArray(ids) || ids.length !== 1 || ids[0] !== record.event.id) {
        return Object.freeze({ status: "OBSOLETE", reason: "a disposition does not cover this rotation" });
      }
      paths.add(path);
      let next: ReturnType<typeof withProspectiveEvent>;
      try { next = withProspectiveEvent(last.state, event); }
      catch { return Object.freeze({ status: "OBSOLETE", reason: "a signed disposition cannot be replayed" }); }
      if (!next.ok) return Object.freeze({ status: "OBSOLETE", reason: "a signed disposition failed replay" });
      if (record.version === PHYSICAL_ROTATION_VERSION && !sameHead(next.head, record.dispositionHeads![index]!)) {
        return Object.freeze({ status: "OBSOLETE", reason: "a disposition does not produce its sealed intermediate head" });
      }
      last = next;
    }
    if (!sameHead(last.head, record.finalHead)) return Object.freeze({ status: "OBSOLETE", reason: "the batch does not produce the sealed final head" });
  }
  const statement = record.statement.statement;
  // The keys that may sign the statement and the seal at r: the owner keys in force there and, for a recovery (the witness
  // recovery signer), a key the record's own event reveals with its proof of possession. The event passed replay above,
  // so those proofs verify; the key gets no standing at r beyond this record.
  const epoch = ownerKeyEpochAt(state, r);
  const signersAt = (keyId: string): readonly OwnerKey[] => {
    const revealed = recoverySignerKey(epoch, record.event, keyId);
    return revealed === undefined ? ownerKeysAt(state, r) : [...ownerKeysAt(state, r), revealed];
  };
  if (statement.historyId !== record.historyId || !sameHead(record.head, statement.head) || statement.previous === null || !sameHead(record.previousHead, statement.previous) ||
    canonicalEncode(statement.domain) !== canonicalEncode(state.genesis.domain) ||
    !verifySignedHeadStatement(record.statement, (position) => (position === r ? signersAt(record.statement.keyId) : ownerKeysAt(state, position))).ok) {
    return Object.freeze({ status: "OBSOLETE", reason: "the record's head statement is not a valid owner-key statement for its head" });
  }
  const sealKey = signersAt(record.seal.keyId).find((key) => key.keyId === record.seal.keyId && key.scheme === record.seal.scheme);
  let sealed = false;
  if (sealKey !== undefined) {
    try {
      const suite = suiteFor(sealKey.scheme);
      sealed = suite.isSignature(record.seal.signature) && suite.verify(pendingRotationSealHash(record), record.seal.signature, suite.normalizeCredential(sealKey.credential));
    } catch { sealed = false; }
  }
  if (!sealed) return Object.freeze({ status: "OBSOLETE", reason: "the record's seal does not verify with an owner key in force at its head" });
  return undefined;
}
