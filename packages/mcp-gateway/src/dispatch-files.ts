/** Private application records for A-163/A-168. Never Core history events or replay inputs. */
import { linkSync, lstatSync, mkdirSync, readdirSync, unlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { anchoringProfileClass, type ContentHash, type ExecutionDispatchContext, type HistoryHead } from "@ramex-labs/irontrellis";
import { GatewayError, OWNED_FIELDS, check, codeOf, data, durableCreate, exact, exactIdentityOf, hash, privateDirectory, readPrivate, same, sameFile as sameIdentity, syncDirectory, type ExactIdentity, type HashAlgorithm, type Json } from "./data.ts";
import { BARRIER_LISTING } from "#test-seams";
import { closeBudgetCheckpoint, mandatory, rethrowCloseBudget } from "./close-budget.ts";

export type DispatchPaths = Readonly<{ attempt: string; report: string; barrier: string }>;
const stem = (operationId: string): string => {
  check(/^mcp(?:-call)?:[0-9a-f]{64}$/.test(operationId), "ADMISSION_MISMATCH");
  return operationId.slice(operationId.indexOf(":") + 1);
};
export function dispatchPaths(storage: string, operationId: string): DispatchPaths {
  const name = stem(operationId);
  // `barrier`: where a chain keeps its first record (barriers/<stem>/barrier-0.json, B2-PACKING-05 §7.1). Legacy root
  // chains are moved there by openBarrierIndex at open.
  return { attempt: join(storage, name + ".attempt.json"), report: join(storage, name + ".report.json"), barrier: join(storage, "barriers", name, "barrier-0.json") };
}
/** Only ENOENT under an intact private storage directory proves absence; links and malformed files count as present. */
export function dispatchStarted(path: string): boolean {
  privateDirectory(dirname(path));
  try { lstatSync(path); return true; } catch (error) { if (codeOf(error) === "ENOENT") return false; throw error; }
}
/** A kept reply. It is written only after the call has returned, so without the attempt file it still shows that the call was sent. */
export const replyPresent = (storage: string, operationId: string): boolean => dispatchStarted(dispatchPaths(storage, operationId).report);
/** Presence is a stop, including malformed or linked content. The host alone controls the parent directory. */
export function assertNotStopped(path: string): void { check(!dispatchStarted(path), "STOPPED"); }
/**
 * B3 §9.4: "an attempt is present" means the attempt file exists OR the call has a packed entry (record-lookup.ts). Writers
 * that must never act for a started call take this check from their caller, which holds the record lookup.
 */
export type AttemptPresent = (operationId: string) => boolean;
/** The pre-B3 check, the live attempt file only: for tests of the writers on their own and for callers with no packed/ at all. */
export const liveAttempt = (storage: string): AttemptPresent => (operationId) => dispatchStarted(dispatchPaths(storage, operationId).attempt);

export type CapturedDispatchRequest = Readonly<{
  version: "irontrellis-mcp-dispatch-request/1"; operationId: string; termsCommitment: ContentHash;
  role: string; tenure: string; upstream: string; terms: Json;
}>;
/** Capture by committed terms before admission. Unadmitted orphan candidates cannot authorize a call. */
export function retainDispatchRequest(storage: string, input: Omit<CapturedDispatchRequest, "version" | "termsCommitment">, algorithm: HashAlgorithm): CapturedDispatchRequest {
  const termsCommitment = hash(input.terms, algorithm), record = data<CapturedDispatchRequest>({ version: "irontrellis-mcp-dispatch-request/1", ...input, termsCommitment });
  const path = join(storage, `${stem(input.operationId)}.request-${termsCommitment.slice(2)}.json`);
  try { durableCreate(path, record); } catch (error) { if (codeOf(error) !== "EEXIST") throw error; }
  const retained = readPrivate<CapturedDispatchRequest>(path);
  check(same(retained, record), "ADMISSION_MISMATCH");
  return data<CapturedDispatchRequest>(retained);
}
export function readDispatchRequest(storage: string, operationId: string, termsCommitment: ContentHash, algorithm: HashAlgorithm): CapturedDispatchRequest {
  check(/^0x[0-9a-f]{64}$/.test(termsCommitment), "ADMISSION_MISMATCH");
  return checkDispatchRequest(readPrivate(join(storage, `${stem(operationId)}.request-${termsCommitment.slice(2)}.json`)), operationId, termsCommitment, algorithm);
}
/** The checks of readDispatchRequest on a parsed value: a live file's or a packed item's member (B3 §5.1, one verifier). */
export function checkDispatchRequest(parsed: unknown, operationId: string, termsCommitment: ContentHash, algorithm: HashAlgorithm): CapturedDispatchRequest {
  check(/^0x[0-9a-f]{64}$/.test(termsCommitment), "ADMISSION_MISMATCH");
  const value = data<CapturedDispatchRequest>(parsed);
  exact(value, ["version", "operationId", "termsCommitment", "role", "tenure", "upstream", "terms"]);
  check(value.version === "irontrellis-mcp-dispatch-request/1" && value.operationId === operationId && value.termsCommitment === termsCommitment && hash(value.terms, algorithm) === termsCommitment, "ADMISSION_MISMATCH");
  check([value.role, value.tenure, value.upstream].every((v) => typeof v === "string" && v.length > 0), "ADMISSION_MISMATCH");
  return value;
}

export type BarrierRecord = Readonly<{
  version: "irontrellis-mcp-barrier/1"; operationId: string; admissionHead: HistoryHead;
  statementDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }>;
  profileId: string; chainId: string; label: string; mode: string; reportDigest: ContentHash;
  resumed: boolean; barrierSeq: number; previousBarrierDigest: ContentHash | null;
}>;
export type BarrierEvidence = Pick<BarrierRecord, "statementDigest" | "statementHead" | "profileId" | "chainId" | "label" | "mode" | "reportDigest">;
const isHash = (v: unknown): v is ContentHash => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const u53 = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
/** The profile pair a barrier record must name, the open trust root's (independent review J77-10), and the open barrier's mode (step 5b review). */
export type BarrierProfile = Readonly<{ profileId: string; chainId: string; mode: "CONSENSUS_VERIFIED" | "TRUSTED_NODE" }>;
function validateBarrier(r: BarrierRecord, context: ExecutionDispatchContext, index: number, previousDigest: ContentHash | null, expected?: BarrierProfile): void {
    exact(r, ["version", "operationId", "admissionHead", "statementDigest", "statementHead", "profileId", "chainId", "label", "mode", "reportDigest", "resumed", "barrierSeq", "previousBarrierDigest"]);
    exact(r.admissionHead, ["hash", "position", "canonicalTime"]); exact(r.statementHead, ["hash", "position"]);
    check(r.version === "irontrellis-mcp-barrier/1" && r.operationId === context.operationId && same(r.admissionHead, context.admissionHead) &&
      r.barrierSeq === index && r.previousBarrierDigest === previousDigest &&
      typeof r.resumed === "boolean" && (index === 0 || r.resumed) &&
      isHash(r.statementDigest) && isHash(r.reportDigest) && isHash(r.statementHead.hash) && u53(r.statementHead.position) &&
      r.statementHead.position >= context.admissionHead.position && typeof r.profileId === "string" && r.profileId.length > 0 &&
      typeof r.chainId === "string" && r.chainId.length > 0 && ["L1_FINAL", "CEMENTED"].includes(r.label) &&
      // A-195.1: a TRUSTED_NODE barrier exists only for a TEST-class pair (the record's own chain and profile, Core's table).
      (r.mode === "CONSENSUS_VERIFIED" || (r.mode === "TRUSTED_NODE" && anchoringProfileClass(r.chainId, r.profileId) === "TEST")), "ADMISSION_MISMATCH");
    check(expected === undefined || (r.profileId === expected.profileId && r.chainId === expected.chainId && r.mode === expected.mode), "ADMISSION_MISMATCH");
}
/*
 * B2-PACKING-05 §7.1: no per-call listing of the storage root, and no barrier namespace in the root during a run.
 * - Every chain lives in its own folder, barriers/<stem>/ (barrier-0.json, barrier-<n>.json, at most 1,024). Each call
 *   lists that folder whole, so the cost is bounded by the operation's own chain and every entry is evidence.
 * - A legacy chain (root names <stem>.barrier.json / <stem>.barrier-<n>.json, written before B2) is moved into its
 *   folder once, by openBarrierIndex at open: link each name to its folder name (no-replace), fsync, unlink the root
 *   name, fsync. A crash part way leaves pairs on one inode, which the next open finishes. An operation whose root names
 *   are malformed, over the cap, or collide with a folder entry on a different inode is refused for this open.
 * Readers never consult root names, so a root name planted during a run changes no chain decision; the next open
 * refuses that operation (a root name beside a folder it did not come from).
 */
const BARRIERS = "barriers", FOLDER_LIMIT = 1024;
const LEGACY_NAME = /^([0-9a-f]{64})\.barrier(?:\.json|-[\s\S]*)$/;
type RootIndex = { dev: bigint; ino: bigint; refused: Set<string>; refs: number };
const rootIndexes = new Map<string, RootIndex>();
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(seams, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as T[K]) : undefined;
}
function listDirectory(path: string): string[] {
  const entries = readdirSync(path);
  ownSeam(BARRIER_LISTING, "listed")?.(path, entries.length);
  return entries;
}
/** A regular file's exact BigInt identity (B2 step 1 fix, Astra-Sec 20261111T043629Z), or undefined for anything else. */
const fileIdentity = (path: string): ExactIdentity | undefined => {
  const s = lstatSync(path, { bigint: true });
  return s.isFile() ? exactIdentityOf(s) : undefined;
};
/**
 * Two live names are one file only when their exact identities agree on all six BigInt fields (two names of one inode, read
 * now, agree on every field); no Number device or inode decides. Exported for the 2^53-collision unit row.
 */
export const sameLiveFile = (x: ExactIdentity | undefined, y: ExactIdentity | undefined): boolean => x !== undefined && y !== undefined && sameIdentity(x, y);
const sameFile = (a: string, b: string): boolean => sameLiveFile(fileIdentity(a), fileIdentity(b));
/** The folder name a legacy root name moves to, or undefined when the root name is malformed. */
function folderName(name: string, entry: string): string | undefined {
  if (entry === `${name}.barrier.json`) return "barrier-0.json";
  const match = /^-([1-9][0-9]*)\.json$/.exec(entry.slice(name.length + ".barrier".length));
  return match !== null && u53(Number(match[1])) ? `barrier-${match[1]}.json` : undefined;
}
/** Move one operation's legacy root names into barriers/<stem>/; false when the operation must be refused. */
function convertLegacy(root: string, name: string, entries: readonly string[]): boolean {
  if (entries.length > FOLDER_LIMIT) return false;
  const moves: Array<[string, string]> = [];
  for (const entry of entries) {
    const target = folderName(name, entry);
    if (target === undefined) return false;
    moves.push([join(root, entry), target]);
  }
  const existing = join(root, BARRIERS, name);
  let present: string[] = [];
  try { lstatSync(existing); present = folderEntries(root, name) ?? []; } catch (error) { if (codeOf(error) !== "ENOENT") throw error; }
  // An existing folder is acceptable only as a conversion a crash interrupted: every root name's folder name is absent or
  // the same file, and at least one is the same file. Anything else is a root name beside a folder it did not come from.
  if (present.length > 0) {
    let paired = 0;
    for (const [source, target] of moves) {
      if (!present.includes(target)) continue;
      if (!sameFile(source, join(existing, target))) return false;
      paired += 1;
    }
    if (paired === 0) return false;
  }
  // From the first change on, this stem's conversion is one unit that finishes (PCQ-200-01, Astra-Sec B2/B3): its links,
  // checks and unlinks are fixed by FOLDER_LIMIT, and a stop between a link and its unlink would leave both names.
  return mandatory(() => convertMoves(root, name, moves));
}
function convertMoves(root: string, name: string, moves: readonly (readonly [string, string])[]): boolean {
  const folder = ensureFolder(root, name);
  // Same file or refuse: a name from this open's listing that is gone, or a target that is another file, is not a
  // conversion this open can prove. (A crash leaves no such case: a name already unlinked is not in the next listing.)
  // Each source's exact identity is kept from right after its link (the same file as before, content unchanged, one more
  // link when this open made it), and all six fields are checked again immediately before its unlink. On any difference
  // the operation is refused and both names stay: nothing is lost.
  const kept: ExactIdentity[] = [];
  for (const [source, target] of moves) {
    let before: ExactIdentity | undefined, linkedNow = true;
    try { before = fileIdentity(source); } catch { return false; }
    if (before === undefined) return false;
    try { linkSync(source, join(folder, target)); } catch (error) {
      if (codeOf(error) !== "EEXIST") return false;
      linkedNow = false;
    }
    let now: ExactIdentity | undefined, linked: ExactIdentity | undefined;
    try { now = fileIdentity(source); linked = fileIdentity(join(folder, target)); } catch { return false; }
    if (now === undefined || !sameIdentity(now, before, OWNED_FIELDS) || now.nlink !== before.nlink + (linkedNow ? 1n : 0n) || !sameLiveFile(now, linked)) return false;
    kept.push(now);
  }
  syncDirectory(folder);
  for (const [i, [source]] of moves.entries()) {
    ownSeam(BARRIER_LISTING, "beforeUnlink")?.(source);
    let current: ExactIdentity | undefined;
    try { current = fileIdentity(source); } catch { return false; }
    if (!sameLiveFile(current, kept[i])) return false;
    unlinkSync(source);
  }
  syncDirectory(root);
  return true;
}
function scanRoot(root: string, convert: boolean): Set<string> {
  const byStem = new Map<string, string[]>(), listed = listDirectory(root);
  closeBudgetCheckpoint("barrier-index.group");
  for (const entry of listed) {
    const match = LEGACY_NAME.exec(entry);
    if (match === null) continue;
    const list = byStem.get(match[1]!) ?? [];
    list.push(entry);
    byStem.set(match[1]!, list);
  }
  const refused = new Set<string>();
  for (const [name, entries] of byStem) {
    // Between legacy stems is a safe boundary: each earlier stem is converted or refused, this one is not started.
    closeBudgetCheckpoint("barrier-index.stem");
    if (!convert || !convertLegacy(root, name, entries)) refused.add(name);
  }
  return refused;
}
const reportIndexes = (): void => ownSeam(BARRIER_LISTING, "opened")?.(rootIndexes.size);
/**
 * One listing of the storage root for one open (gateway open; pack and recover-storage from B2 step 3). With `convert`,
 * legacy chains move into their folders (above); the caller passes it only for a history at version set 2.4 or later,
 * which every released older reader refuses before any dispatch (B2-PACKING-06 §7.1, the downgrade fence). Without it,
 * an operation with root barrier names is refused. Returns the release, which the caller runs on close; entries are
 * counted per storage path, so nothing outlives its last open.
 */
export function openBarrierIndex(storage: string, options: Readonly<{ convert: boolean }>): () => void {
  // PCQ-200-01 structural: under pack at close's budget, the root listing, the grouping, each stem, and the union below each
  // start only before the deadline (close-budget.ts). Nothing is registered until all of them finish.
  closeBudgetCheckpoint("barrier-index");
  const root = privateDirectory(storage), s = lstatSync(root, { bigint: true }), refused = scanRoot(root, options.convert);
  const existing = rootIndexes.get(root);
  if (existing !== undefined) closeBudgetCheckpoint("barrier-index.union");
  // A later open never clears what an earlier, still-active open refused (Astra-Sec 20261110T162430Z): the shared entry keeps
  // the union of every active open's refusals until the last reference releases. A union only ever refuses more, so it is
  // kept even when the path now names another directory; the entry then records the directory as it is now.
  if (existing !== undefined) for (const name of existing.refused) refused.add(name);
  rootIndexes.set(root, { dev: s.dev, ino: s.ino, refused, refs: (existing?.refs ?? 0) + 1 });
  reportIndexes();
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const index = rootIndexes.get(root);
    if (index !== undefined && --index.refs <= 0) rootIndexes.delete(root);
    reportIndexes();
  };
}
/** Whether this operation is refused: from its open's index, or, for a caller with no open index, from a fresh listing (not kept). */
function refusedHere(root: string, name: string): boolean {
  const s = lstatSync(root, { bigint: true }), index = rootIndexes.get(root);
  if (index !== undefined && index.dev === s.dev && index.ino === s.ino) return index.refused.has(name);
  closeBudgetCheckpoint("barrier-index.fallback");
  return listDirectory(root).some((entry) => LEGACY_NAME.exec(entry)?.[1] === name);
}
/** The operation's barrier folder entries, or undefined when it has no folder. barriers/ and the folder must be private. */
function folderEntries(root: string, name: string): string[] | undefined {
  const folder = join(root, BARRIERS, name);
  try { lstatSync(folder); } catch (error) { if (codeOf(error) === "ENOENT") return undefined; throw error; }
  privateDirectory(join(root, BARRIERS));
  privateDirectory(folder);
  closeBudgetCheckpoint("barrier-folder");
  const entries = listDirectory(folder);
  check(entries.length <= FOLDER_LIMIT, "ADMISSION_MISMATCH");
  return entries;
}
/** Validate the whole contiguous chain; no first-gap shortcut can hide a later barrier record. */
function readBarrierChainUnsafe(storage: string, context: ExecutionDispatchContext, expected?: BarrierProfile): readonly BarrierRecord[] {
  const root = privateDirectory(storage), name = stem(context.operationId);
  check(!refusedHere(root, name), "ADMISSION_MISMATCH");
  return checkBarrierChainUnsafe(folderEntries(root, name) ?? [], (entry) => readPrivate(join(root, BARRIERS, name, entry)), context, expected);
}
/**
 * The chain checks on a folder's entry names and a loader of each entry's parsed value: a live folder or a packed item's
 * barrier members (B3 §5.1). Names are checked first, then each record in order, as the live reader always has.
 */
function checkBarrierChainUnsafe(entries: readonly string[], load: (entry: string) => unknown, context: ExecutionDispatchContext, expected?: BarrierProfile): readonly BarrierRecord[] {
  const indices: Array<{ index: number; entry: string }> = [];
  // Every name in the operation's folder is evidence to check, including malformed names: ignoring one would make an
  // orphan invisible.
  for (const entry of entries) {
    const match = /^barrier-(0|[1-9][0-9]*)\.json$/.exec(entry);
    check(match !== null && u53(Number(match[1])), "ADMISSION_MISMATCH");
    indices.push({ index: Number(match![1]), entry });
  }
  check(indices.length <= FOLDER_LIMIT, "ADMISSION_MISMATCH");
  indices.sort((a, b) => a.index - b.index);
  const records: BarrierRecord[] = [];
  for (const [index, item] of indices.entries()) {
    check(item.index === index, "ADMISSION_MISMATCH");
    const r = data<BarrierRecord>(load(item.entry));
    validateBarrier(r, context, index, index === 0 ? null : hash(records[index - 1]), expected);
    records.push(r);
  }
  return Object.freeze(records);
}
/** checkBarrierChainUnsafe with readBarrierChain's single refusal (ADMISSION_MISMATCH). Exported for the one verifier. */
export function checkBarrierChain(entries: readonly string[], load: (entry: string) => unknown, context: ExecutionDispatchContext, expected?: BarrierProfile): readonly BarrierRecord[] {
  try { return checkBarrierChainUnsafe(entries, load, context, expected); } catch (error) { rethrowCloseBudget(error); throw new GatewayError("ADMISSION_MISMATCH"); }
}
/** Whether this operation's legacy root chain refuses it in this open (B2-PACKING-05 §7.1); the live family reader asks. */
export function legacyChainRefused(storage: string, operationId: string): boolean {
  return refusedHere(privateDirectory(storage), stem(operationId));
}
/** Whether any barrier record of this operation lies in the storage, valid or not. Asks neither the history nor the record's contents:
 * a damaged record or a history put back from an older copy hides nothing. What can't be read counts as there. */
export function barrierRecordPresent(storage: string, operationId: string): boolean {
  try { const root = privateDirectory(storage), name = stem(operationId); return refusedHere(root, name) || (folderEntries(root, name) ?? []).length > 0; }
  catch (error) { rethrowCloseBudget(error); return true; }
}
/** Whether the kept request of an admitted job is gone, or can't be read as the one its declaration names. With live anchoring the request
 * is kept before the admission is signed, so a job that is admitted and has none has lost files, and perhaps those of a sending too. */
export function dispatchRequestLost(storage: string, operationId: string, termsCommitment: ContentHash | undefined, algorithm: HashAlgorithm): boolean {
  if (termsCommitment === undefined) return true;
  try { readDispatchRequest(storage, operationId, termsCommitment, algorithm); return false; }
  catch (error) { rethrowCloseBudget(error); return true; }
}
/** Create barriers/ and barriers/<stem>/ privately (0700), fsyncing each parent; an existing one is checked, not replaced. */
function ensureFolder(root: string, name: string): string {
  const parent = join(root, BARRIERS), folder = join(parent, name);
  for (const [path, above] of [[parent, root], [folder, parent]] as const) {
    let created = false;
    try { mkdirSync(path, { mode: 0o700 }); created = true; } catch (error) { if (codeOf(error) !== "EEXIST") throw error; }
    privateDirectory(path);
    if (created) syncDirectory(above);
  }
  return folder;
}
export function readBarrierChain(storage: string, context: ExecutionDispatchContext, expected?: BarrierProfile): readonly BarrierRecord[] {
  try { return readBarrierChainUnsafe(storage, context, expected); } catch (error) { rethrowCloseBudget(error); throw new GatewayError("ADMISSION_MISMATCH"); }
}
/** Caller holds the history writer lock. A-168 never appends after any dispatch-start file exists. */
export function appendBarrier(storage: string, context: ExecutionDispatchContext, evidence: BarrierEvidence, expected: BarrierProfile | undefined, present: AttemptPresent): BarrierRecord {
  check(!present(context.operationId), "DISPATCH_STARTED");
  const chain = readBarrierChain(storage, context, expected), barrierSeq = chain.length;
  check(barrierSeq === 0 || context.resumed, "ADMISSION_MISMATCH");
  const next = data<BarrierRecord>({ version: "irontrellis-mcp-barrier/1", operationId: context.operationId, admissionHead: context.admissionHead,
    ...evidence, resumed: context.resumed, barrierSeq, previousBarrierDigest: barrierSeq === 0 ? null : hash(chain[barrierSeq - 1]) });
  try { validateBarrier(next, context, barrierSeq, barrierSeq === 0 ? null : hash(chain[barrierSeq - 1]), expected); } catch { throw new GatewayError("ADMISSION_MISMATCH"); }
  check(barrierSeq < FOLDER_LIMIT, "ADMISSION_MISMATCH");
  durableCreate(join(ensureFolder(privateDirectory(storage), stem(context.operationId)), `barrier-${barrierSeq}.json`), next);
  return next;
}
