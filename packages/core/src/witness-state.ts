/**
 * `<history>.witness.json`: the witness side file (mode 0600, written
 * atomically under a short lock `<history>.witness.json.lock`).
 *
 *   { version: "irontrellis-witness-state/1",
 *     historyId,                                   // the history the state belongs to
 *     policy: { witnesses: [{url, verifierKey, name?, timeoutMs?, token?, allowInsecureHttp?}], quorum, mode, maxUnwitnessedEvents, requireOnOpen, cacheMs },
 *     witnesses: { [origin]: { url, verifierKey, registered, checkpoint?: {size, rootB64, note},
 *                              latest?: {head | null, fetchedAt, seal?: {keyId, scheme, signature}}, held?: <HEAD receipt>, splitView?: {detectedAt, message},
 *                              rejected?: {code, message, detectedAt, config}, headRefused?: {code, message, detectedAt, position, config} } },
 *     pending: [ {kind:"statement", head, statements?: {[origin]: signedStatement}}
 *              | {kind:"rotation", rotation, previousHead, rotationHead} ] }
 *
 * THE FILE IS ATTACKER-WRITABLE (anyone who can write the history can write
 * it) AND MAY ONLY EVER MAKE THINGS STRICTER. The remote witness is the
 * authority. Concretely:
 *  - a deleted, emptied or rolled-back file never lets a rollback pass: every
 *    writer asks the witnesses over the network before its first statement,
 *    and verification always asks them; a `latest` or `checkpoint` in the file
 *    can only add findings (a cached latest that is not a prefix of the history
 *    is a rollback; a checkpoint the witness cannot prove consistent is a split view);
 *  - the policy in the file can add witnesses, never remove one the history
 *    itself binds (owner-signed `WITNESSES_BOUND` / `WITNESSES_UNBOUND` events, see
 *    witness-session.ts); passing `witness` explicitly overrides the file;
 *  - a cached `latest` may let a reader skip a network call (`cacheMs`) only
 *    when it carries an owner-key seal over `{historyId, origin, verifierKey,
 *    url, head, fetchedAt}` (the attacker holds no owner key, a seal names the
 *    one witness it was made for, and replaying an older seal replays an older
 *    `fetchedAt`); unsealed entries only ever add findings. Seals are written
 *    and accepted only for bound witnesses (origin from the binding's signed
 *    registration receipt) and those of the out-of-band minimum.
 *    Writers never skip the network on the file's word;
 *  - pending items are hints: everything the queue holds can be re-derived
 *    from the history and the witnesses, except the old-key statement of a
 *    rotation head, which is also recoverable from the archived key file;
 *  - a file that cannot be parsed fails the open (WITNESS_UNREADABLE) instead
 *    of being ignored;
 *  - `rejected` (a witness refused to register the history) is display only
 *    (`witness status` in processes that do not register): owner processes
 *    find out again by registering. It holds for the witness config it names
 *    (`config`: a hash of url, verifier key and token), so a changed policy clears it.
 *
 * An operator who wants a witness policy the agent host cannot edit at all
 * points `IRONTRELLIS_WITNESS_POLICY` at a JSON policy file outside the
 * agent's writable area (`minimumWitnessPolicy`): it is merged into every
 * policy as a minimum (it adds witnesses and raises requirements, never
 * removes or lowers them).
 */
import { closeSync, constants, fstatSync, fsyncSync, openSync, readFileSync, readSync, statSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { openNewFileAtName, openNewLockFileAtName, isFullyQualifiedPath, isWindowsTransientError, openRegularFileSync, ownerOnlyModeEnforced, readRegularFileSync, replaceFileSync, syncDirectorySync, writeAllSync } from "./platform.ts";
import { profileHandleRefusal, profilePathRefusal, profileRuleApplies } from "./custody/profile.ts";
import { openWitnessPolicy, witnessPolicyRefusalAt, type WitnessPolicyRefusal } from "./trusted-input.ts";
import { isContentHash, isU53, jsonParseWithBigints, jsonParseWithBigintsCursor, jsonStringifyWithBigints } from "./canonical.ts";
import { suiteFor } from "./crypto/suites.ts";
import { EngineError } from "./errors.ts";
import { formatLabelMessage } from "./format-releases.ts";
import { hashCanonical } from "./hash.ts";
import { ownerKeysAt } from "./owner-keys.ts";
import type { Signer } from "./signer.ts";
import type { SignedHeadStatement, StatementHead } from "./transparency/statement.ts";
import type { WitnessReceipt } from "./transparency/receipt.ts";
import type { ContentHash, HexSignature, ReplayState, SignatureScheme, U53 } from "./types.ts";
import { normalizeWitnessPolicy, type RemoteWitnessConfig, type ResolvedWitnessPolicy, type StoredCheckpoint, type WitnessMode } from "./witness-client.ts";

export const WITNESS_STATE_VERSION = "irontrellis-witness-state/1";
export const WITNESS_CACHE_SEAL_VERSION = "irontrellis-witness-cache/1";

export function witnessStatePathFor(historyFile: string): string {
  return `${historyFile}.witness.json`;
}

export type StoredWitnessConfig = Readonly<{ url: string; verifierKey: string; name?: string; timeoutMs?: number; token?: string; allowInsecureHttp?: boolean }>;
export type StoredPolicy = Readonly<{
  witnesses: readonly StoredWitnessConfig[]; quorum: number; mode: WitnessMode; maxUnwitnessedEvents: number; requireOnOpen: boolean; cacheMs: number;
}>;
export type CacheSeal = Readonly<{ keyId: string; scheme: SignatureScheme; signature: HexSignature }>;
export type CachedLatest = Readonly<{ head: StatementHead | null; fetchedAt: U53; seal?: CacheSeal }>;
export type RecordedRejection = Readonly<{ code: string; message: string; detectedAt: U53; config: ContentHash }>;
/**
 * CHECKPOINT-OUTCOME-01 (Astra-Sec 071512Z): the witness refused, or answered invalidly, the head statement for `position`.
 * Enforced: owner writes other than power-reducing events and checkpoints are refused while it is recorded for the
 * witness with this `config` (only ever stricter: deleting it drops a block, adding one only blocks); cleared when the
 * witness takes a later head.
 */
export type RecordedHeadRefusal = Readonly<{ code: string; message: string; detectedAt: U53; position: U53; config: ContentHash }>;
export type SideWitness = Readonly<{
  url: string; verifierKey: string; registered: boolean; checkpoint?: StoredCheckpoint; latest?: CachedLatest; splitView?: Readonly<{ detectedAt: U53; message: string }>;
  rejected?: RecordedRejection;
  headRefused?: RecordedHeadRefusal;
  /**
   * The witness-signed HEAD receipt of the newest head this history knew the witness held on its chain (the last
   * good head a supersede resumes from, docs/reference/witness-operations.md §7.4). Verified with the witness key before use; only ever a hint.
   */
  held?: WitnessReceipt;
}>;
/** The config fingerprint a recorded rejection holds for: url, verifier key and token. */
export const witnessConfigFingerprint = (config: Pick<RemoteWitnessConfig, "url" | "verifierKey" | "token">): ContentHash =>
  hashCanonical({ url: config.url, verifierKey: config.verifierKey, token: config.token ?? null }, "sha256");
export type PendingStatement = Readonly<{ kind: "statement"; head: StatementHead; statements?: Readonly<Record<string, SignedHeadStatement>> }>;
export type PendingRotation = Readonly<{
  kind: "rotation"; rotation: Readonly<Record<string, unknown>>; previousHead: Readonly<{ hash: ContentHash; position: U53 }>; rotationHead: Readonly<{ hash: ContentHash; position: U53 }>;
}>;
export type PendingItem = PendingStatement | PendingRotation;
export type WitnessStateDoc = Readonly<{
  version: typeof WITNESS_STATE_VERSION;
  historyId?: ContentHash;
  policy?: StoredPolicy;
  witnesses: Readonly<Record<string, SideWitness>>;
  pending: readonly PendingItem[];
}>;

export const EMPTY_WITNESS_STATE: WitnessStateDoc = Object.freeze({ version: WITNESS_STATE_VERSION, witnesses: Object.freeze({}), pending: Object.freeze([]) });

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const errnoOf = (error: unknown): string | undefined => (error as { code?: unknown } | null)?.code as string | undefined;
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const isHead = (value: unknown): value is StatementHead => isRecord(value) && isContentHash(value.hash) && isU53(value.position) && isU53(value.canonicalTime);
const isPosition = (value: unknown): value is { hash: ContentHash; position: U53 } => isRecord(value) && isContentHash(value.hash) && isU53(value.position);

/** A policy as the side file keeps it (no transports). */
export function storedPolicyOf(policy: ResolvedWitnessPolicy): StoredPolicy {
  return Object.freeze({
    witnesses: Object.freeze(policy.witnesses.map((w) => Object.freeze({
      url: w.url, verifierKey: w.verifierKey, ...(w.name === undefined ? {} : { name: w.name }), ...(w.timeoutMs === undefined ? {} : { timeoutMs: w.timeoutMs }),
      ...(w.token === undefined ? {} : { token: w.token }), ...(w.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
    }))),
    quorum: policy.quorum, mode: policy.mode, maxUnwitnessedEvents: policy.maxUnwitnessedEvents, requireOnOpen: policy.requireOnOpen, cacheMs: policy.cacheMs,
  });
}

const bad = (path: string, why: string): EngineError =>
  new EngineError("WITNESS_UNREADABLE", `witness state file ${path} is malformed (${why}); a rollback cannot be ruled out with it. Restore it, or remove it deliberately (the witnesses are asked again)`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: path });

/**
 * MR-460 (MR-458 (a), Windows): how a side file was read, kept beside the document it gave (never written to the file): the
 * profile rule's verdict on the very handle its bytes came from (custody/profile.ts profileHandleRefusal, after the read), or
 * undefined where it passed. Recorded only where the rule applies; the read itself never refuses for it (readers open as before).
 * The registration, the one request that sends a side-file token, refuses unless this verdict passed.
 */
const READINGS = new WeakMap<WitnessStateDoc, Readonly<{ why: string | undefined }>>();
export const witnessStateReading = (doc: WitnessStateDoc): Readonly<{ why: string | undefined }> | undefined => READINGS.get(doc);

/** Parses the side file; `EMPTY_WITNESS_STATE` when absent. Throws WITNESS_UNREADABLE when unreadable or malformed. */
export function readWitnessState(path: string): WitnessStateDoc {
  let text: string;
  let why: string | undefined;
  const ruled = profileRuleApplies();
  try {
    if (!ruled) text = readRegularFileSync(path, "utf8");
    else {
      // MR-460: read once through a handle, and the profile verdict decided on that same handle after the read.
      const fd = openRegularFileSync(path);
      try { text = readFileSync(fd, "utf8"); why = profilePathRefusal(path) ?? profileHandleRefusal(path, fd); } finally { closeSync(fd); }
    }
  } catch (error) {
    if (errnoOf(error) === "ENOENT") return EMPTY_WITNESS_STATE;
    throw new EngineError("WITNESS_UNREADABLE", `witness state file ${path} cannot be read: ${messageOf(error)}`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: path, cause: errnoOf(error) });
  }
  const doc = parseWitnessStateText(text, path);
  if (ruled) READINGS.set(doc, Object.freeze({ why }));
  return doc;
}
/** The side file's text as a document (WITNESS_UNREADABLE when malformed). */
export function parseWitnessStateText(text: string, path: string): WitnessStateDoc {
  let raw: unknown;
  try {
    raw = jsonParseWithBigints(text);
  } catch (error) {
    throw bad(path, `not JSON: ${messageOf(error)}`);
  }
  if (!isRecord(raw) || raw.version !== WITNESS_STATE_VERSION) {
    const sentence = isRecord(raw) ? formatLabelMessage(raw.version, WITNESS_STATE_VERSION, "file") : undefined;
    throw bad(path, sentence === undefined ? "unknown version" : `unknown version: ${sentence}`);
  }
  if (raw.historyId !== undefined && !isContentHash(raw.historyId)) throw bad(path, "historyId");
  let policy: StoredPolicy | undefined;
  if (raw.policy !== undefined) {
    try {
      policy = storedPolicyOf(normalizeWitnessPolicy(raw.policy));
    } catch (error) {
      throw bad(path, `policy: ${messageOf(error)}`);
    }
  }
  const witnesses: Record<string, SideWitness> = {};
  if (!isRecord(raw.witnesses)) throw bad(path, "witnesses");
  for (const [origin, value] of Object.entries(raw.witnesses)) {
    if (origin === "__proto__") throw bad(path, "witness origin __proto__"); // never a valid witness (witness-client refuses it)
    if (!isRecord(value) || typeof value.url !== "string" || typeof value.verifierKey !== "string" || typeof value.registered !== "boolean") throw bad(path, `witness ${origin}`);
    const checkpoint = value.checkpoint;
    if (checkpoint !== undefined && !(isRecord(checkpoint) && isU53(checkpoint.size) && typeof checkpoint.rootB64 === "string" && typeof checkpoint.note === "string")) throw bad(path, `checkpoint of ${origin}`);
    const latest = value.latest;
    if (latest !== undefined) {
      if (!isRecord(latest) || !(latest.head === null || isHead(latest.head)) || !isU53(latest.fetchedAt)) throw bad(path, `latest of ${origin}`);
      const seal = latest.seal;
      if (seal !== undefined && !(isRecord(seal) && typeof seal.keyId === "string" && typeof seal.scheme === "string" && typeof seal.signature === "string")) throw bad(path, `seal of ${origin}`);
    }
    const split = value.splitView;
    if (split !== undefined && !(isRecord(split) && isU53(split.detectedAt) && typeof split.message === "string")) throw bad(path, `splitView of ${origin}`);
    const rejected = value.rejected;
    if (rejected !== undefined && !(isRecord(rejected) && typeof rejected.code === "string" && typeof rejected.message === "string" && isU53(rejected.detectedAt) && isContentHash(rejected.config))) throw bad(path, `rejected of ${origin}`);
    const headRefused = value.headRefused;
    if (headRefused !== undefined && !(isRecord(headRefused) && typeof headRefused.code === "string" && typeof headRefused.message === "string" && isU53(headRefused.detectedAt) && isU53(headRefused.position) && isContentHash(headRefused.config))) throw bad(path, `headRefused of ${origin}`);
    const held = value.held;
    if (held !== undefined && !isRecord(held)) throw bad(path, `held of ${origin}`);
    witnesses[origin] = Object.freeze({
      url: value.url, verifierKey: value.verifierKey, registered: value.registered,
      ...(checkpoint === undefined ? {} : { checkpoint: Object.freeze({ size: checkpoint.size as number, rootB64: checkpoint.rootB64 as string, note: checkpoint.note as string }) }),
      ...(latest === undefined ? {} : { latest: Object.freeze({ head: latest.head === null ? null : Object.freeze({ ...(latest.head as StatementHead) }), fetchedAt: latest.fetchedAt as number, ...(latest.seal === undefined ? {} : { seal: Object.freeze({ ...(latest.seal as CacheSeal) }) }) }) }),
      ...(split === undefined ? {} : { splitView: Object.freeze({ detectedAt: split.detectedAt as number, message: split.message as string }) }),
      ...(rejected === undefined ? {} : { rejected: Object.freeze({ code: rejected.code as string, message: rejected.message as string, detectedAt: rejected.detectedAt as number, config: rejected.config as ContentHash }) }),
      ...(headRefused === undefined ? {} : { headRefused: Object.freeze({ code: headRefused.code as string, message: headRefused.message as string, detectedAt: headRefused.detectedAt as number, position: headRefused.position as number, config: headRefused.config as ContentHash }) }),
      ...(held === undefined ? {} : { held: held as unknown as WitnessReceipt }),
    });
  }
  if (!Array.isArray(raw.pending)) throw bad(path, "pending");
  const pending: PendingItem[] = [];
  for (const item of raw.pending) {
    if (isRecord(item) && item.kind === "statement" && isHead(item.head) && (item.statements === undefined || isRecord(item.statements))) {
      pending.push(Object.freeze({ kind: "statement", head: Object.freeze({ ...item.head }), ...(item.statements === undefined ? {} : { statements: Object.freeze({ ...(item.statements as Record<string, SignedHeadStatement>) }) }) }));
    } else if (isRecord(item) && item.kind === "rotation" && isRecord(item.rotation) && isPosition(item.previousHead) && isPosition(item.rotationHead)) {
      pending.push(Object.freeze({ kind: "rotation", rotation: item.rotation, previousHead: Object.freeze({ hash: item.previousHead.hash, position: item.previousHead.position }), rotationHead: Object.freeze({ hash: item.rotationHead.hash, position: item.rotationHead.position }) }));
    } else throw bad(path, "pending item");
  }
  return Object.freeze({
    version: WITNESS_STATE_VERSION, ...(raw.historyId === undefined ? {} : { historyId: raw.historyId as ContentHash }), ...(policy === undefined ? {} : { policy }),
    witnesses: Object.freeze(witnesses), pending: Object.freeze(pending),
  });
}

// ---------------------------------------------------------------- writing

const sleep = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
const LOCK_STALE_MS = 10_000;
let temporaryCounter = 0;

const fsyncDirectory = (path: string): void => { syncDirectorySync(dirname(path), { bestEffort: true }); };

const writeAtomically = (path: string, text: string): void => {
  const temporary = `${path}.tmp-${process.pid}-${(temporaryCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
  try {
    const bytes = Buffer.from(text);
    writeAllSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    replaceFileSync(temporary, path);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw error;
  }
  fsyncDirectory(path);
};

/** Runs `critical` holding `<path>.lock` (O_EXCL, waits up to ~2 s, reclaims a lock older than 10 s). Never awaits inside. */
function withStateLock<T>(path: string, critical: () => T): T {
  const lock = `${path}.lock`;
  const deadline = Date.now() + 2000;
  let fd: number | undefined;
  for (let delay = 1; fd === undefined; delay = Math.min(delay * 2, 50)) {
    try {
      fd = openNewLockFileAtName(lock, 0o600); // MR-483: never through a link at the name; a stale removal racing the create is contention (EEXIST)
    } catch (error) {
      // Windows: a just-released lock can be delete-pending (EPERM) or held by a scanner; wait like for a held lock.
      if (isWindowsTransientError(error) && Date.now() <= deadline) { sleep(delay); continue; }
      if (errnoOf(error) !== "EEXIST") throw new EngineError("WITNESS_UNREADABLE", `cannot lock witness state ${path}: ${messageOf(error)}`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: path });
      // MR-477: only ENOENT (the lock was released meanwhile) means try again; a lock that cannot be examined refuses, named
      // (it was read as "gone" and retried without end). A stale lock's removal keeps its old leniency.
      let age: number;
      try { age = Date.now() - statSync(lock).mtimeMs; } catch (statError) {
        if (errnoOf(statError) === "ENOENT") continue;
        if (isWindowsTransientError(statError) && Date.now() <= deadline) { sleep(delay); continue; }
        throw new EngineError("WITNESS_UNREADABLE", `cannot lock witness state ${path}: the lock ${lock} cannot be examined (${messageOf(statError)})`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: path });
      }
      if (age > LOCK_STALE_MS) { try { unlinkSync(lock); } catch { /* taken or removed by another process */ } continue; }
      if (Date.now() > deadline) throw new EngineError("STORE_BUSY", `witness state ${path} is locked by another process (${lock})`, { lockPath: lock });
      sleep(delay);
    }
  }
  try {
    return critical();
  } finally {
    closeSync(fd);
    try { unlinkSync(lock); } catch { /* already gone */ }
  }
}

const serialize = (doc: WitnessStateDoc): string => `${jsonStringifyWithBigints(doc)}\n`;

/**
 * Read-modify-write under the lock. `change` receives the current document
 * (the empty one when absent, or when it belongs to another history: its
 * witness state is dropped, its policy kept) and returns the new one, or
 * `undefined` to leave the file as it is.
 */
export function updateWitnessState(path: string, historyId: ContentHash | undefined, change: (doc: WitnessStateDoc) => WitnessStateDoc | undefined): WitnessStateDoc {
  return withStateLock(path, () => {
    let current = readWitnessState(path);
    if (historyId !== undefined && current.historyId !== undefined && current.historyId !== historyId) {
      current = Object.freeze({ ...EMPTY_WITNESS_STATE, ...(current.policy === undefined ? {} : { policy: current.policy }) });
    }
    const next = change(current);
    if (next === undefined) return current;
    const doc: WitnessStateDoc = Object.freeze({ ...next, version: WITNESS_STATE_VERSION, ...(historyId === undefined ? {} : { historyId }) });
    writeAtomically(path, serialize(doc));
    return doc;
  });
}

// ---------------------------------------------------------------- owner seals over cached witness answers

/**
 * Which witness a sealed answer came from: the history, the witness's checkpoint origin, its verifier key and the URL it
 * was asked at (the pinned one). All of them are signed, so a seal can never be credited to another witness (docs/WITNESS.md §3).
 */
export type SealedWitness = Readonly<{ historyId: ContentHash; origin: string; verifierKey: string; url: string }>;

const sealHash = (witness: SealedWitness, head: StatementHead | null, fetchedAt: U53): ContentHash =>
  hashCanonical({
    version: WITNESS_CACHE_SEAL_VERSION, historyId: witness.historyId, origin: witness.origin, verifierKey: witness.verifierKey, url: witness.url, fetchedAt,
    head: head === null ? null : { hash: head.hash, position: head.position, canonicalTime: head.canonicalTime },
  }, "sha256");

/** Seals a cached witness answer with an owner key (`undefined` when the signer cannot sign synchronously). */
export function sealCachedLatest(signer: Signer, witness: SealedWitness, head: StatementHead | null, fetchedAt: U53): CacheSeal | undefined {
  if (signer.signHashSync === undefined) return undefined;
  try {
    return Object.freeze({ keyId: signer.keyId, scheme: signer.scheme, signature: signer.signHashSync(sealHash(witness, head, fetchedAt)) });
  } catch {
    return undefined;
  }
}

/**
 * `sealCachedLatest` for a signer without `signHashSync` (ssh-agent, command, KMS): the seal once the signer answers,
 * `undefined` when it fails (a seal is an optimization: a missing one only makes a `requireOnOpen` reader ask the network).
 */
export async function sealCachedLatestAsync(signer: Signer, witness: SealedWitness, head: StatementHead | null, fetchedAt: U53): Promise<CacheSeal | undefined> {
  try {
    const signature = await signer.signHash(sealHash(witness, head, fetchedAt), { purpose: "cache-seal", historyId: witness.historyId });
    return Object.freeze({ keyId: signer.keyId, scheme: signer.scheme, signature });
  } catch {
    return undefined;
  }
}

/** True iff the cached answer carries a seal, for exactly this witness, by an owner key in force after the history's head. Never throws. */
export function cachedLatestIsSealed(state: ReplayState, witness: SealedWitness, cached: CachedLatest): boolean {
  const seal = cached.seal;
  if (seal === undefined) return false;
  const key = ownerKeysAt(state, state.head.position + 1).find((candidate) => candidate.keyId === seal.keyId && candidate.scheme === seal.scheme);
  if (key === undefined) return false;
  try {
    const suite = suiteFor(key.scheme);
    return suite.isSignature(seal.signature) && suite.verify(sealHash(witness, cached.head, cached.fetchedAt), seal.signature, suite.normalizeCredential(key.credential));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- the out-of-band minimum policy

/** The environment variable naming the out-of-band witness policy file. */
export const WITNESS_POLICY_ENV = "IRONTRELLIS_WITNESS_POLICY";
/** The out-of-band policy: its witnesses, and only the requirements the file states (absent fields constrain nothing). */
export type MinimumWitnessPolicy = Readonly<{
  path: string; witnesses: readonly RemoteWitnessConfig[]; quorum?: number; mode?: WitnessMode; maxUnwitnessedEvents?: number; requireOnOpen?: boolean; cacheMs?: number;
}>;
const MAX_POLICY_FILE_BYTES = 256 * 1024;
/** MR-469: why a policy file fails its rule (trusted-input.ts witnessPolicyRefusal), and the refusal's cause, by the rule's reason. */
const POLICY_TRUST_WHY: Readonly<Record<"LINK" | "WRITABLE_BY_OTHERS" | "OWNED_BY_OTHER" | "READER_OWNED" | "UNKNOWN", readonly [string, string]>> = Object.freeze({
  LINK: ["is reached through a link (the file itself or a folder above it); name the file itself, with no link on the way", "LINK"],
  WRITABLE_BY_OTHERS: ["is in a folder writable by group or others, so another account can replace it; keep it in a folder only its owner can write", "WRITABLE_BY_OTHERS"],
  OWNED_BY_OTHER: ["is below a folder owned by another account, which could replace it; keep it where every folder above it belongs to root or to the policy's owner", "OWNED_BY_OTHER"],
  READER_OWNED: ["is owned by the account running this command, which can always rewrite its own file; give it to root or another account", "READER_OWNED"],
  UNKNOWN: ["could not be confirmed as safe to use (a folder on its path could not be examined)", "UNKNOWN"],
});
/** MR-472: a folder on the policy's path failed the rule: the sentence names it. */
const POLICY_FOLDER_WHY: Readonly<Record<"LINK" | "WRITABLE_BY_OTHERS" | "OWNED_BY_OTHER" | "READER_OWNED" | "UNKNOWN", string>> = Object.freeze({
  LINK: "is reached through a link on its path, at",
  WRITABLE_BY_OTHERS: "is below a folder writable by group or others, so another account can replace it; keep it where every folder above it is writable only by its owner (a sticky folder such as /tmp aside). The folder:",
  OWNED_BY_OTHER: "is below a folder owned by another account, which could replace it; keep it where every folder above it belongs to root or to the policy's owner. The folder:",
  READER_OWNED: "is below a folder owned by the account running this command, which could replace it; keep it where every folder above it belongs to root or to the policy's owner. The folder:",
  UNKNOWN: "could not be confirmed as safe to use: a folder on its path could not be examined:",
});
/** MR-469/MR-472: the refusal's sentence and cause. */
const policyTrustWhy = (r: WitnessPolicyRefusal): readonly [string, string] =>
  r.at === undefined ? POLICY_TRUST_WHY[r.reason] : [`${POLICY_FOLDER_WHY[r.reason]} ${r.at}`, r.reason];

/**
 * The policy file named by `IRONTRELLIS_WITNESS_POLICY` (an absolute path to a
 * JSON `WitnessPolicy`: `{ witnesses: [{url, verifierKey, name?, timeoutMs?, token?, allowInsecureHttp?}], quorum?, mode?, maxUnwitnessedEvents?, requireOnOpen?, cacheMs? }`),
 * `undefined` when the variable is unset or empty. Every store the process
 * opens merges it into its witness policy as a minimum. Set but unusable (a
 * relative path, unreadable, not JSON, an invalid policy, writable by group or
 * others) → WITNESS_UNREADABLE (reason WITNESS_POLICY_UNREADABLE): an
 * operator's minimum is never dropped silently.
 */
export function minimumWitnessPolicy(env: Readonly<Record<string, string | undefined>> = process.env): MinimumWitnessPolicy | undefined {
  const path = env[WITNESS_POLICY_ENV];
  if (path === undefined || path === "") return undefined;
  const refuse = (why: string, cause?: string): never => {
    throw new EngineError("WITNESS_UNREADABLE", `the witness policy file named by ${WITNESS_POLICY_ENV} (${path}) ${why}; stores refuse to open without the operator's minimum witness policy`,
      { reason: "WITNESS_POLICY_UNREADABLE", policyPath: path, ...(cause === undefined ? {} : { cause }) });
  };
  if (!isFullyQualifiedPath(path)) refuse(process.platform === "win32" ? "is not an absolute path with a drive letter or a UNC prefix" : "is not an absolute path");
  // MR-469: the policy constrains the agent, so the rule is "the agent cannot change it" (trusted-input.ts witnessPolicyRefusal):
  // POSIX, no link on its path, the file and its folder not writable by group or other, any owner but the reader itself in the
  // agent's context; Windows, a clear path and no link at the name (its ACL is not checked: a stated limitation). One open,
  // decided on the opened file, read from that handle, its identity checked again by name after the read.
  const opened = openWitnessPolicy(path);
  if ("refused" in opened) {
    if (opened.refused === "UNREADABLE") {
      // The open's own error, as before (its message and errno).
      try { closeSync(openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))); } catch (error) { return refuse(`cannot be read: ${messageOf(error)}`, errnoOf(error)); }
      return refuse("cannot be read", opened.errno);
    }
    if (opened.refused === "NOT_REGULAR_FILE") return refuse("is not a regular file");
    return refuse(...POLICY_TRUST_WHY[opened.refused]);
  }
  let text: string;
  try {
    const info = fstatSync(opened.fd, { bigint: true });
    if (!info.isFile()) refuse("is not a regular file");
    // The file's own mode keeps its refusal as before (Windows reports synthetic mode bits: not checked there).
    if (ownerOnlyModeEnforced() && (Number(info.mode) & 0o022) !== 0) refuse(`is writable by group or others (mode 0${(Number(info.mode) & 0o777).toString(8)}); it must be writable by its owner only: chmod 644 "${path}" (or tighter, such as 600)`);
    const why = witnessPolicyRefusalAt(path, info);
    if (why !== undefined) refuse(...policyTrustWhy(why));
    if (info.size > BigInt(MAX_POLICY_FILE_BYTES)) refuse(`is larger than ${MAX_POLICY_FILE_BYTES} bytes`);
    // Read from the handle, at most the size checked above, as readTrustedInputSync and readWhole do: a read that never waits on
    // the name and never takes more than was checked (a file growing meanwhile is caught by the identity recheck below).
    const bytes = Buffer.alloc(Number(info.size));
    let off = 0;
    while (off < bytes.length) { const n = readSync(opened.fd, bytes, off, bytes.length - off, off); if (n === 0) break; off += n; }
    text = bytes.toString("utf8", 0, off);
    const after = fstatSync(opened.fd, { bigint: true });
    let named: ReturnType<typeof statSync> | undefined;
    try { named = statSync(path, { bigint: true }); } catch { /* changed */ }
    if (named === undefined || off !== bytes.length || named.dev !== after.dev || named.ino !== after.ino || after.size !== info.size || after.mtimeNs !== info.mtimeNs) refuse("changed while it was read; read it again once nothing is changing it", "UNKNOWN");
  } catch (error) {
    if (error instanceof EngineError) throw error;
    return refuse(`cannot be read: ${messageOf(error)}`, errnoOf(error));
  } finally { closeSync(opened.fd); }
  let raw: unknown;
  try { raw = JSON.parse(text); } catch (error) { return refuse(`is not JSON: ${messageOf(error)}`); }
  let policy: ResolvedWitnessPolicy;
  try { policy = normalizeWitnessPolicy(raw); } catch (error) { return refuse(`is not a valid witness policy: ${messageOf(error)}`); }
  if (policy.fetch !== undefined) refuse("carries a transport");
  const given = raw as Record<string, unknown>;
  return Object.freeze({
    path, witnesses: policy.witnesses,
    ...(given.quorum === undefined ? {} : { quorum: policy.quorum }), ...(given.mode === undefined ? {} : { mode: policy.mode }),
    ...(given.maxUnwitnessedEvents === undefined ? {} : { maxUnwitnessedEvents: policy.maxUnwitnessedEvents }),
    ...(given.requireOnOpen === undefined ? {} : { requireOnOpen: policy.requireOnOpen }), ...(given.cacheMs === undefined ? {} : { cacheMs: policy.cacheMs }),
  });
}

/** A witness config as the side file keeps it, matched to the configs of a policy by verifier key. */
export const sameWitness = (a: Pick<RemoteWitnessConfig, "verifierKey">, b: Pick<RemoteWitnessConfig, "verifierKey">): boolean => a.verifierKey === b.verifierKey;

/** Private held-descriptor parser port; absent source is the genuine empty document. */
/** Original full pure-parser output. All document validation lives in the shared body below. */
export function parseInspectWitnessState(text: string | undefined, path: string): WitnessStateDoc {
  return parseInspectWitnessDocument(text, path, "full");
}
/** Private opened/guardRead/close-only evidence. Every input field is validated before unused output construction is omitted.
 * Not a general WitnessSession/status/writer document or an authority input. The original raw JSON parse remains full.
 */
export function parseInspectWitnessReadEvidence(text: string | undefined, path: string): WitnessStateDoc {
  return parseInspectWitnessDocument(text, path, "read-evidence");
}

export type InspectWitnessReadSource = Readonly<{ kind: 'private-validated-witness-source/1' }>;
type InspectReadSourceRow = Readonly<{ header: WitnessStateDoc; witnesses: Record<string, unknown> | (() => IterableIterator<readonly [string, unknown]>) }>;
const INSPECT_READ_SOURCES = new WeakMap<object, InspectReadSourceRow>();
const sourceUnavailable = (): never => { throw new EngineError('READ_UNAVAILABLE', 'private witness source is unknown or already consumed', { reason: 'PROJECTION_UNSUPPORTED', field: 'witnessReadSource' }); };
function readInspectSource(source: InspectWitnessReadSource): InspectReadSourceRow {
  const row = INSPECT_READ_SOURCES.get(source);
  return row === undefined ? sourceUnavailable() : row;
}
function makeInspectSource(header: WitnessStateDoc, witnesses: Record<string, unknown>): InspectWitnessReadSource {
  const source = Object.freeze({ kind: 'private-validated-witness-source/1' as const });
  INSPECT_READ_SOURCES.set(source, { header, witnesses });
  return source;
}
/** Private immutable-snapshot parts port. The Gateway proves complete JSON syntax and
 * native last-value/key-order semantics before calling. Every effective value is validated.
 * Undefined requests the original full parser; work-reader errors propagate unchanged.
 * This is neither file custody nor a general caller-authorized projection source.
 */
export function parseInspectWitnessReadParts(parts: Readonly<{
  headerText: string;
  withText?<T>(text: string, read: () => T): T;
  witnesses(): IterableIterator<readonly [string, string]>;
  pending(): IterableIterator<string>;
  extras?(): IterableIterator<string>;
}>, path: string): InspectWitnessReadSource | undefined {
  const scoped = <T>(text: string, read: () => T): T => parts.withText ? parts.withText(text, read) : read();
  const parsePart = (text: string): InspectWitnessReadSource | undefined => scoped(text, () => {
    try { return parseInspectWitnessDocument(text, path, 'read-source'); } catch { return undefined; }
  });
  // Ignored root fields still require complete original BigInt validation. Iterator/read
  // effects stay outside this pure-parser catch; any parser failure uses the original
  // complete document so its syntax/marker/semantic first error is retained exactly.
  for (const text of parts.extras?.() ?? []) {
    const valid = scoped(text, () => { try { jsonParseWithBigintsCursor(text); return true; } catch { return false; } });
    if (!valid) return undefined;
  }
  const headerSource = parsePart(parts.headerText);
  if (headerSource === undefined) return undefined;
  const header = readInspectSource(headerSource).header;
  releaseInspectWitnessReadSource(headerSource);
  const prefix = '{"version":' + JSON.stringify(WITNESS_STATE_VERSION);
  const witnessText = (origin: string, text: string) => prefix + ',"witnesses":{' + JSON.stringify(origin) + ':' + text + '},"pending":[]}';
  for (const [origin, text] of parts.witnesses()) {
    const source = scoped(text, () => parsePart(witnessText(origin, text)));
    if (source === undefined) return undefined;
    releaseInspectWitnessReadSource(source);
  }
  for (const text of parts.pending()) {
    const source = scoped(text, () => parsePart(prefix + ',"witnesses":{},"pending":[' + text + ']}'));
    if (source === undefined) return undefined;
    releaseInspectWitnessReadSource(source);
  }
  const source = Object.freeze({ kind: 'private-validated-witness-source/1' as const });
  INSPECT_READ_SOURCES.set(source, { header, witnesses: function* () {
    for (const [origin, text] of parts.witnesses()) {
      // Only immutable authenticated scratch may be reread. No fallback after consumption.
      const parsed = scoped(text, () => {
        const wrapped = witnessText(origin, text);
        return scoped(wrapped, () => parseInspectWitnessDocument(wrapped, path, 'read-source'));
      });
      const row = readInspectSource(parsed);
      releaseInspectWitnessReadSource(parsed);
      yield [origin, (row.witnesses as Record<string, unknown>)[origin]] as const;
    }
  } });
  return source;
}
/** Full original validation, but no initial SideWitness projection population. */
export function parseInspectWitnessReadSource(text: string | undefined, path: string): InspectWitnessReadSource {
  return parseInspectWitnessDocument(text, path, 'read-source');
}
/** Header is not a complete/general witness document and conveys no file/admission authority. */
export function inspectWitnessReadSourceHeader(source: InspectWitnessReadSource): WitnessStateDoc {
  return readInspectSource(source).header;
}
export function releaseInspectWitnessReadSource(source: InspectWitnessReadSource): void { INSPECT_READ_SOURCES.delete(source); }

/** Same read-evidence fields as the shared builder below, after its complete validation. */
function projectInspectReadWitness(value: Record<string, unknown>): SideWitness {
  const latest = value.latest as CachedLatest | undefined;
  const split = value.splitView as SideWitness['splitView'];
  const headRefused = value.headRefused as SideWitness['headRefused'];
  return Object.freeze({
    url: value.url as string, verifierKey: value.verifierKey as string, registered: value.registered as boolean,
    ...(latest === undefined ? {} : { latest: Object.freeze({ head: latest.head === null ? null : Object.freeze({ ...(latest.head as StatementHead) }), fetchedAt: latest.fetchedAt as number, ...(latest.seal === undefined ? {} : { seal: Object.freeze({ ...(latest.seal as CacheSeal) }) }) }) }),
    ...(split === undefined ? {} : { splitView: Object.freeze({ detectedAt: split.detectedAt as number, message: split.message as string }) }),
    ...(headRefused === undefined ? {} : { headRefused: Object.freeze({ code: headRefused.code as string, message: headRefused.message as string, detectedAt: headRefused.detectedAt as number, position: headRefused.position as number, config: headRefused.config as ContentHash }) }),
  });
}
function* inspectRawWitnessEntries(witnesses: Record<string, unknown>): IterableIterator<readonly [string, unknown]> {
  for (const origin in witnesses) if (Object.hasOwn(witnesses, origin)) yield [origin, witnesses[origin]] as const;
}
/** Delete the opaque source before projection: replay and projection-error retention fail closed. */
export function consumeInspectWitnessReadSource(source: InspectWitnessReadSource, keys: ReadonlySet<string>, origins: ReadonlySet<string>): WitnessStateDoc {
  const row = readInspectSource(source);
  INSPECT_READ_SOURCES.delete(source);
  const witnesses: Record<string, SideWitness> = {};
  const entries = typeof row.witnesses === 'function' ? row.witnesses() : inspectRawWitnessEntries(row.witnesses);
  for (const [origin, raw] of entries) {
    const value = raw as Record<string, unknown>;
    if (keys.has(value.verifierKey as string) || origins.has(origin)) Object.defineProperty(witnesses, origin, {
      value: projectInspectReadWitness(value), writable: true, enumerable: true, configurable: true,
    });
  }
  return Object.freeze({ ...row.header, witnesses: Object.freeze(witnesses) });
}

// Pure-parser provenance only: arbitrary/frozen lookalikes and accessors cannot register.
const INSPECT_READ_DOCUMENTS = new WeakSet<WitnessStateDoc>();
/** Private lazy scan over the fully validated parser's frozen own-data witness map.
 * Unknown documents return undefined before any property read, preserving the caller's old path.
 * Does not establish file custody, permission, currentness or any accounting/admission fact.
 */
export function inspectWitnessReadEntries(doc: WitnessStateDoc | undefined): IterableIterator<readonly [string, SideWitness]> | undefined {
  if (doc === undefined || !INSPECT_READ_DOCUMENTS.has(doc)) return undefined;
  const witnesses = doc.witnesses;
  return (function* () {
    for (const origin in witnesses) if (Object.hasOwn(witnesses, origin)) yield [origin, witnesses[origin]!] as const;
  })();
}

function parseInspectWitnessDocument(text: string | undefined, path: string, output: "full" | "read-evidence"): WitnessStateDoc;
function parseInspectWitnessDocument(text: string | undefined, path: string, output: "read-source"): InspectWitnessReadSource;
function parseInspectWitnessDocument(text: string | undefined, path: string, output: "full" | "read-evidence" | "read-source"): WitnessStateDoc | InspectWitnessReadSource {
  if (text === undefined) return output === 'read-source' ? makeInspectSource(EMPTY_WITNESS_STATE, {}) : EMPTY_WITNESS_STATE;
  let raw: unknown;
  try {
    raw = output === "full" ? jsonParseWithBigints(text) : jsonParseWithBigintsCursor(text);
  } catch (error) {
    throw bad(path, `not JSON: ${messageOf(error)}`);
  }
  if (!isRecord(raw) || raw.version !== WITNESS_STATE_VERSION) {
    const sentence = isRecord(raw) ? formatLabelMessage(raw.version, WITNESS_STATE_VERSION, "file") : undefined;
    throw bad(path, sentence === undefined ? "unknown version" : `unknown version: ${sentence}`);
  }
  if (raw.historyId !== undefined && !isContentHash(raw.historyId)) throw bad(path, "historyId");
  let policy: StoredPolicy | undefined;
  if (raw.policy !== undefined) {
    try {
      policy = storedPolicyOf(normalizeWitnessPolicy(raw.policy));
    } catch (error) {
      throw bad(path, `policy: ${messageOf(error)}`);
    }
  }
  const witnesses: Record<string, SideWitness> = {};
  if (!isRecord(raw.witnesses)) throw bad(path, "witnesses");
  const witnessEntries = output === 'read-source' ? inspectRawWitnessEntries(raw.witnesses) : Object.entries(raw.witnesses);
  for (const [origin, value] of witnessEntries) {
    if (origin === "__proto__") throw bad(path, "witness origin __proto__"); // never a valid witness (witness-client refuses it)
    if (!isRecord(value) || typeof value.url !== "string" || typeof value.verifierKey !== "string" || typeof value.registered !== "boolean") throw bad(path, `witness ${origin}`);
    const checkpoint = value.checkpoint;
    if (checkpoint !== undefined && !(isRecord(checkpoint) && isU53(checkpoint.size) && typeof checkpoint.rootB64 === "string" && typeof checkpoint.note === "string")) throw bad(path, `checkpoint of ${origin}`);
    const latest = value.latest;
    if (latest !== undefined) {
      if (!isRecord(latest) || !(latest.head === null || isHead(latest.head)) || !isU53(latest.fetchedAt)) throw bad(path, `latest of ${origin}`);
      const seal = latest.seal;
      if (seal !== undefined && !(isRecord(seal) && typeof seal.keyId === "string" && typeof seal.scheme === "string" && typeof seal.signature === "string")) throw bad(path, `seal of ${origin}`);
    }
    const split = value.splitView;
    if (split !== undefined && !(isRecord(split) && isU53(split.detectedAt) && typeof split.message === "string")) throw bad(path, `splitView of ${origin}`);
    const rejected = value.rejected;
    if (rejected !== undefined && !(isRecord(rejected) && typeof rejected.code === "string" && typeof rejected.message === "string" && isU53(rejected.detectedAt) && isContentHash(rejected.config))) throw bad(path, `rejected of ${origin}`);
    const headRefused = value.headRefused;
    if (headRefused !== undefined && !(isRecord(headRefused) && typeof headRefused.code === "string" && typeof headRefused.message === "string" && isU53(headRefused.detectedAt) && isU53(headRefused.position) && isContentHash(headRefused.config))) throw bad(path, `headRefused of ${origin}`);
    const held = value.held;
    if (held !== undefined && !isRecord(held)) throw bad(path, `held of ${origin}`);
    if (output === 'read-source') continue;
    witnesses[origin] = Object.freeze({
      url: value.url, verifierKey: value.verifierKey, registered: value.registered,
      ...(checkpoint === undefined || output === "read-evidence" ? {} : { checkpoint: Object.freeze({ size: checkpoint.size as number, rootB64: checkpoint.rootB64 as string, note: checkpoint.note as string }) }),
      ...(latest === undefined ? {} : { latest: Object.freeze({ head: latest.head === null ? null : Object.freeze({ ...(latest.head as StatementHead) }), fetchedAt: latest.fetchedAt as number, ...(latest.seal === undefined ? {} : { seal: Object.freeze({ ...(latest.seal as CacheSeal) }) }) }) }),
      ...(split === undefined ? {} : { splitView: Object.freeze({ detectedAt: split.detectedAt as number, message: split.message as string }) }),
      ...(rejected === undefined || output === "read-evidence" ? {} : { rejected: Object.freeze({ code: rejected.code as string, message: rejected.message as string, detectedAt: rejected.detectedAt as number, config: rejected.config as ContentHash }) }),
      ...(headRefused === undefined ? {} : { headRefused: Object.freeze({ code: headRefused.code as string, message: headRefused.message as string, detectedAt: headRefused.detectedAt as number, position: headRefused.position as number, config: headRefused.config as ContentHash }) }),
      ...(held === undefined || output === "read-evidence" ? {} : { held: held as unknown as WitnessReceipt }),
    });
  }
  if (!Array.isArray(raw.pending)) throw bad(path, "pending");
  const pending: PendingItem[] = [];
  for (const item of raw.pending) {
    if (isRecord(item) && item.kind === "statement" && isHead(item.head) && (item.statements === undefined || isRecord(item.statements))) {
      if (output === "full") pending.push(Object.freeze({ kind: "statement", head: Object.freeze({ ...item.head }), ...(item.statements === undefined ? {} : { statements: Object.freeze({ ...(item.statements as Record<string, SignedHeadStatement>) }) }) }));
    } else if (isRecord(item) && item.kind === "rotation" && isRecord(item.rotation) && isPosition(item.previousHead) && isPosition(item.rotationHead)) {
      if (output === "full") pending.push(Object.freeze({ kind: "rotation", rotation: item.rotation, previousHead: Object.freeze({ hash: item.previousHead.hash, position: item.previousHead.position }), rotationHead: Object.freeze({ hash: item.rotationHead.hash, position: item.rotationHead.position }) }));
    } else throw bad(path, "pending item");
  }
  const result = Object.freeze({
    version: WITNESS_STATE_VERSION, ...(raw.historyId === undefined ? {} : { historyId: raw.historyId as ContentHash }), ...(policy === undefined ? {} : { policy }),
    witnesses: Object.freeze(witnesses), pending: Object.freeze(pending),
  });
  if (output === 'read-source') return makeInspectSource(result, raw.witnesses);
  if (output === "read-evidence") INSPECT_READ_DOCUMENTS.add(result);
  return result;
}

export function inspectMinimumPolicyPath(env: Readonly<Record<string, string | undefined>> = process.env): string | undefined {
  const path = env[WITNESS_POLICY_ENV];
  if (path === undefined || path === "") return undefined;
  const refuse = (why: string, cause?: string): never => {
    throw new EngineError("WITNESS_UNREADABLE", `the witness policy file named by ${WITNESS_POLICY_ENV} (${path}) ${why}; stores refuse to open without the operator's minimum witness policy`,
      { reason: "WITNESS_POLICY_UNREADABLE", policyPath: path, ...(cause === undefined ? {} : { cause }) });
  };
  if (!isFullyQualifiedPath(path)) refuse(process.platform === "win32" ? "is not an absolute path with a drive letter or a UNC prefix" : "is not an absolute path");
  return path;
}

export function inspectMinimumPolicyMetadata(path: string, info: Readonly<{ isFile(): boolean; mode: number | bigint; size: number | bigint; uid?: number | bigint }>): void {
  const refuse = (why: string, cause?: string): never => {
    throw new EngineError("WITNESS_UNREADABLE", `the witness policy file named by ${WITNESS_POLICY_ENV} (${path}) ${why}; stores refuse to open without the operator's minimum witness policy`,
      { reason: "WITNESS_POLICY_UNREADABLE", policyPath: path, ...(cause === undefined ? {} : { cause }) });
  };
  if (!info.isFile()) refuse("is not a regular file");
  if (ownerOnlyModeEnforced() && (Number(info.mode) & 0o022) !== 0) refuse(`is writable by group or others (mode 0${(Number(info.mode) & 0o777).toString(8)}); it must be writable by its owner only: chmod 644 "${path}" (or tighter, such as 600)`);
  // MR-469: the inspect readers hold their own descriptor and bind the name to it; the policy's rule is decided here on the name
  // and on the opened file's mode and owner (trusted-input.ts witnessPolicyRefusal).
  const why = witnessPolicyRefusalAt(path, info);
  if (why !== undefined) refuse(...policyTrustWhy(why));
  if (Number(info.size) > MAX_POLICY_FILE_BYTES) refuse(`is larger than ${MAX_POLICY_FILE_BYTES} bytes`);
}

export function parseInspectMinimumPolicy(text: string, path: string): MinimumWitnessPolicy {
  const refuse = (why: string, cause?: string): never => {
    throw new EngineError("WITNESS_UNREADABLE", `the witness policy file named by ${WITNESS_POLICY_ENV} (${path}) ${why}; stores refuse to open without the operator's minimum witness policy`,
      { reason: "WITNESS_POLICY_UNREADABLE", policyPath: path, ...(cause === undefined ? {} : { cause }) });
  };
  let raw: unknown;
  try { raw = JSON.parse(text); } catch (error) { return refuse(`is not JSON: ${messageOf(error)}`); }
  let policy: ResolvedWitnessPolicy;
  try { policy = normalizeWitnessPolicy(raw); } catch (error) { return refuse(`is not a valid witness policy: ${messageOf(error)}`); }
  if (policy.fetch !== undefined) refuse("carries a transport");
  const given = raw as Record<string, unknown>;
  return Object.freeze({
    path, witnesses: policy.witnesses,
    ...(given.quorum === undefined ? {} : { quorum: policy.quorum }), ...(given.mode === undefined ? {} : { mode: policy.mode }),
    ...(given.maxUnwitnessedEvents === undefined ? {} : { maxUnwitnessedEvents: policy.maxUnwitnessedEvents }),
    ...(given.requireOnOpen === undefined ? {} : { requireOnOpen: policy.requireOnOpen }), ...(given.cacheMs === undefined ? {} : { cacheMs: policy.cacheMs }),
  });
}

export function inspectMinimumPolicyReadFailure(path: string, error: unknown): never {
  const refuse = (why: string, cause?: string): never => {
    throw new EngineError("WITNESS_UNREADABLE", `the witness policy file named by ${WITNESS_POLICY_ENV} (${path}) ${why}; stores refuse to open without the operator's minimum witness policy`,
      { reason: "WITNESS_POLICY_UNREADABLE", policyPath: path, ...(cause === undefined ? {} : { cause }) });
  };
  return refuse(`cannot be read: ${messageOf(error)}`, errnoOf(error));
}
