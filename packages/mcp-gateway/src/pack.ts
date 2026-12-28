/**
 * B2 packing, step 3: publish, commit and crash recovery (B2-PACKING-06 §4, accepted design; Astra-Sec boundary
 * 20261110T180224Z and ruling 20261110T205237Z (b)).
 *
 * NON-DESTRUCTIVE in B2. Packing publishes and commits a segment and its index beside the live files; it never unlinks an
 * original per-operation file and never deletes a committed pair. Lookup (step 4) keeps preferring live originals. Every
 * deletion (original files, packed items under a retention policy) is B3's, with its own review. Nothing here writes the
 * history: packing is representation.
 *
 * The caller (operations.ts packCase) holds the host lease and the history's exclusive writer lock, and passes the state
 * it read there. Everything is decided from that one verified replay: the history id (boundary item 1), eligibility, the
 * family checks and every item's final reference (checkFinalReference, boundary item 2, again just before the commit).
 *
 * Publication is no-replace (§4.1): a temporary file (O_CREAT|O_EXCL|O_NOFOLLOW, 0600, written and fsynced), then
 * link(tmp, final) — EEXIST aborts — fsync of packed/, unlink of the temporary, fsync. A batch (§4.2): select, write
 * the segment and the pending index, publish both, verify both from new handles (identity, digests, every item against
 * the files still on disk and against the state), then COMMIT by linking the verified pending index to the final index
 * name (the durable commit point), and drop the pending name. A failure before the commit removes only this batch's own
 * names, each checked by (dev, ino) first (§4.3). Recovery (§4.4) runs first on every pack, under the same lock.
 */
import { closeSync, constants, existsSync, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, opendirSync, openSync, readFileSync, readdirSync, unlinkSync, writeSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { canonicalEncode, type ContentHash, type ExecutionDispatchContext, type ReplayState } from "@ramex-labs/irontrellis";
import { openNewFileAtName } from "@ramex-labs/irontrellis/platform";
import { dedicatedBytes, dedicatedRead, stagingBuffer } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { GatewayError, algorithmFor, check, checkAt, codeOf, hash, privateDirectory, privateFileBytes, privateFileRead, readPrivate, same, sameFile, exactIdentityOf, OWNED_FIELDS, syncDirectory, type ExactIdentity } from "./data.ts";
import { dispatchPaths, readBarrierChain, readDispatchRequest } from "./dispatch-files.ts";
import { checkFinalReference, eligibility } from "./eligibility.ts";
import {
  MAX_INDEX_BYTES, MAX_ITEMS, MAX_MEMBER_BYTES, MAX_SEGMENT_BYTES, decodeSegment, encodeSegment, indexName, parseIndex, parsePackedName, pendingIndexName, sameHistory, segmentName,
  type DecodedItem, type ItemHistory, type PackItem, type PackedFile, type SegmentIndex,
} from "./pack-format.ts";
import { readUsedRecoveryPermit } from "./recovery-permit.ts";
import { retentionAt, slotGenerations, slotStorageIds } from "./verify-family.ts";
import { PACK_STEPS } from "#test-seams";
import { LEASE_NAMES, countingTree, storageCensus } from "./storage-census.ts";
import { checkAgreement, loadNamespace, type NamespaceEntry, type NamespaceIdentity } from "./packed-namespace.ts";
import { CloseBudgetExpired, closeBudgetActive, closeBudgetCheckpoint, mandatory, rethrowCloseBudget, withCloseBudget } from "./close-budget.ts";

export const PACKED = "packed";
type Rec = Readonly<Record<string, unknown>>;
/** A file this code observed, by exact BigInt identity (no Number device or inode decides ownership or unlinks). */
type Identity = ExactIdentity;
export type PackContext = Readonly<{
  storage: string; state: ReplayState; historyId: ContentHash; slot: string; storageId: ContentHash;
  /** The host lease's check, called before every change to packed/. */
  assertLease: () => void;
  /** B3-E-03 ruling 3: the lease this run holds. Pairs proven while that same lease is held are reused by exact file identity;
   * a new lease (a new process, a standalone `pack`) starts with no proofs. Absent: every pair is checked, as before. */
  registry?: object;
  /** Pack at close only (B3-E-03 ruling 2): a performance.now() deadline. PCQ-200-01 structural: packStorage runs under it as
   * the close budget (close-budget.ts), checked at the entry of every scale-dependent unit, in this module and in each helper
   * it calls. Past it, no new unit starts and nothing not yet examined is read or encoded (PCQ-88E-01); a unit already
   * started finishes, and an admitted publication is mandatory. `pack` has none. */
  deadline?: number;
  /** The configured admission budget behind `deadline`, reported with a deferral (PCQ-88E-03, Astra-Sec 88E-SEC-02). */
  budgetMs?: number;
}>;
export type PackReport = Readonly<{
  recovered: readonly Readonly<{ seq: number; action: string; operations?: readonly string[] }>[];
  committed: readonly Readonly<{ seq: number; operations: readonly string[]; segmentSha256: string }>[];
  ineligible: readonly Readonly<{ operationId: string; reason: string }>[];
  missingEvidence: readonly string[];
  originalsDeleted: 0;
  /** An interrupted pack's segment that recovery could not commit: nothing new was published (`waiting` calls are ready), and
   * what the owner does about it. */
  held?: Readonly<{ files: readonly string[]; waiting: number; nextStep: string }>;
  /** Pack at close only: work the budget left for the next close or for `pack`; a normal deferral, never a claim that
   * everything was packed. `budgetMs` is the budget that applied. `items` is the selected items not published, present only
   * when it is known (`itemsKnown`): when the budget ran out before or during selection the remainder was deliberately not
   * examined, so no count is claimed (PCQ-88E-01/03). */
  deferred?: Readonly<{ reason: "CLOSE_BUDGET"; stage: PackDeferralStage; budgetMs: number; itemsKnown: boolean; items?: number }>;
}>;
/** DURING_RECOVERY (PCQ-200-01 structural): recovery stopped at a safe boundary between its units; what it finished is in
 * `recovered`, and the next close or `pack` recovers the rest before anything is selected. */
export type PackDeferralStage = "BEFORE_RECOVERY" | "DURING_RECOVERY" | "BEFORE_SELECTION" | "DURING_SELECTION" | "BEFORE_BATCH";

function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const d = Object.getOwnPropertyDescriptor(seams, key);
  return d !== undefined && Object.hasOwn(d, "value") ? (d.value as T[K]) : undefined;
}
const after = (step: string, seq: number): void => { ownSeam(PACK_STEPS, "after")?.(step, seq); };
const stemOf = (operationId: string): string => operationId.slice(operationId.indexOf(":") + 1);
const capFor = (kind: string): number => kind === "segment" || kind === "temporary" ? MAX_SEGMENT_BYTES : MAX_INDEX_BYTES;

// ---------------------------------------------------------------- files in packed/
/** packed/, created privately (0700) when absent, and checked as the attempt directory is. */
function packedDirectory(storage: string): string {
  const path = join(storage, PACKED);
  let created = false;
  try { mkdirSync(path, { mode: 0o700 }); created = true; } catch (error) { if (codeOf(error) !== "EEXIST") throw error; }
  if (created) syncDirectory(storage);
  return privateDirectory(path);
}
export type Entry = NamespaceEntry;
/**
 * The closed grammar of packed/ (B3 spec r3 §3.1, §14) through the one loader (packed-namespace.ts): the high-water record
 * first, then names counted by kind while streaming, dense final indexes, and every entry a private regular file of this
 * user within its cap. `lease`: the caller holds the host lease.
 */
export function listPacked(dir: string, admissions: number, identity: NamespaceIdentity, lease = true): Entry[] {
  return [...loadNamespace(dir, admissions, identity, lease).entries];
}
/** A fresh temporary in packed/ holding `bytes`, written and fsynced; its (dev, ino). */
function writeTemporary(dir: string, bytes: Uint8Array): Readonly<{ path: string; exact: Identity }> {
  const path = join(dir, `.tmp-${randomBytes(16).toString("hex")}`);
  const fd = openNewFileAtName(path, 0o600, (constants.O_NOFOLLOW as number | undefined) ?? 0); // batch 15
  try {
    let done = 0;
    while (done < bytes.length) done += writeSync(fd, bytes, done, bytes.length - done);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  return Object.freeze({ path, exact: exactIdentityOf(lstatSync(path, { bigint: true })) });
}
/**
 * Unlink `path` only while it still names exactly the file we recorded: all six BigInt fields (dev, ino, nlink, size,
 * mtimeNs, ctimeNs), read immediately before the unlink (Astra-Sec 20261111T042359Z). The caller keeps the recorded
 * identity current with `relinked` after each of its own link and unlink calls. Anything else is left and reported.
 * Exported for the ownership unit tests.
 */
export function unlinkOwn(path: string, identity: Identity): boolean {
  let s;
  try { s = lstatSync(path, { bigint: true }); } catch (error) { if (codeOf(error) === "ENOENT") return false; throw error; }
  if (!sameFile(exactIdentityOf(s), identity)) return false;
  unlinkSync(path);
  return true;
}
/**
 * The identity of `path` right after this code's own link (+1) or unlink (-1) of another name of the same file: the same
 * file with unchanged content (OWNED_FIELDS: dev, ino, size, mtimeNs; a non-destructive comparison) and a link count
 * moved by exactly `delta`. Returns the fresh six-field identity that later checks and unlinks must use. Exported for tests.
 */
export function relinked(path: string, previous: Identity, delta: 1n | -1n): Identity {
  const now = exactIdentityOf(lstatSync(path, { bigint: true }));
  checkAt(sameFile(now, previous, OWNED_FIELDS) && now.nlink === previous.nlink + delta, "PACK_TAMPERED", { path }, `a packed file is not the file this transaction ${delta > 0n ? "linked" : "unlinked a name of"}`);
  return now;
}
/** link(from, to), no replace: EEXIST aborts as PACK_EXISTS and touches nothing. */
function linkNoReplace(from: string, to: string): void {
  try { linkSync(from, to); } catch (error) {
    if (codeOf(error) === "EEXIST") throw new GatewayError("PACK_EXISTS", false, `${to} already exists; nothing was replaced`);
    throw error;
  }
}

// ---------------------------------------------------------------- what the history binds
// slotStorageIds, slotGenerations and retentionAt are shared with the reader (verify-family.ts, B3 §5.1).

// ---------------------------------------------------------------- the family of one operation (§1, §2)
type RootIndex = ReadonlyMap<string, readonly string[]>;
/** One listing of the attempt directory, grouped by stem (names `<64 hex>.<rest>`). */
function rootIndex(storage: string): RootIndex {
  closeBudgetCheckpoint("root-index");
  const byStem = new Map<string, string[]>(), names = readdirSync(storage);
  closeBudgetCheckpoint("root-index.group");
  for (const name of names) {
    const m = /^([0-9a-f]{64})\.(.+)$/.exec(name);
    if (m === null) continue;
    const list = byStem.get(m[1]!) ?? [];
    list.push(name);
    byStem.set(m[1]!, list);
  }
  return byStem;
}
/** Every member of `operationId`'s family, read and checked against the history, or why it is ineligible. */
function family(ctx: PackContext, roots: RootIndex, operationId: string, final: ItemHistory["final"]): readonly PackedFile[] | string {
  const { storage, state, historyId, slot } = ctx, stem = stemOf(operationId), alg = algorithmFor(state.genesis.domain);
  const admission = state.intentAdmissions.get(operationId)!;
  const terms = (state.intentDeclarations.get(operationId)?.data as Rec | undefined)?.termsCommitment as ContentHash | undefined;
  if (terms === undefined) return "NO_TERMS_COMMITMENT";
  const files: PackedFile[] = [];
  const read = (relative: string): Uint8Array => dedicatedBytes(privateFileBytes(join(storage, relative), MAX_MEMBER_BYTES));
  let barriers = 0, request = false;
  try {
    // Barrier chain (§2.1.3): the whole contiguous chain, validated as dispatch validates it; every folder entry is in it.
    const context = { operationId, admissionHead: admission.admissionHead } as unknown as ExecutionDispatchContext;
    const chain = readBarrierChain(storage, context);
    barriers = chain.length;
    for (let i = 0; i < chain.length; i += 1) files.push({ name: `barriers/${stem}/barrier-${i}.json`, bytes: read(join("barriers", stem, `barrier-${i}.json`)) });
  } catch (error) { rethrowCloseBudget(error); return "BARRIER_CHAIN_INVALID"; }
  for (const name of roots.get(stem) ?? []) {
    const rest = name.slice(stem.length + 1);
    if (rest === "attempt.json" || rest === "report.json" || rest === "stopping.json") files.push({ name, bytes: read(name) });
    else if (rest === "recovery-used.json") {
      // §2.1.4: the used permit names this operation, history and admission; its approved head is a head of this history
      // at or after the admission; its generation is one recorded for this slot.
      let permit;
      try { permit = readUsedRecoveryPermit(storage, operationId); } catch { return "PERMIT_INVALID"; }
      const approved = permit.approvedHead;
      closeBudgetCheckpoint("item.permit"); // slotGenerations: a scan of every history event
      if (permit.historyId !== historyId || permit.admissionEventId !== admission.admissionEventId || !same(permit.admissionHead, admission.admissionHead) ||
          approved.position < admission.admissionHead.position || state.eventHistoryHashes[approved.position] !== approved.hash ||
          state.events[approved.position]?.timestamp !== approved.canonicalTime || !slotGenerations(state, slot).has(permit.generation)) return "PERMIT_BINDING_MISMATCH";
      files.push({ name, bytes: read(name) });
    } else if (rest === `request-${terms.slice(2)}.json`) {
      try { readDispatchRequest(storage, operationId, terms, alg); } catch { return "REQUEST_INVALID"; }
      request = true;
      files.push({ name, bytes: read(name) });
    } else return `UNKNOWN_MEMBER ${rest.slice(0, 60)}`;
  }
  if (barriers > 0 && !request) return "REQUEST_MISSING";
  if (final.kind === "CONSUMPTION") {
    // §2.1.1: the attempt is valid, and its identity and terms are the admission's.
    let attempt: Rec;
    try { attempt = readPrivate<Rec>(dispatchPaths(storage, operationId).attempt); } catch { return "ATTEMPT_INVALID"; }
    const identity = attempt.identity as Rec | undefined, adapter = admission.adapterIdentity as Rec;
    if (attempt.version !== "irontrellis-mcp-attempt/1" || hash(attempt.terms, alg) !== terms || identity === undefined ||
        identity.idempotencyKey !== adapter.idempotencyKey || identity.submissionFingerprint !== adapter.submissionFingerprint) return "ATTEMPT_MISMATCH";
  }
  return files.sort((a, b) => (a.name < b.name ? -1 : 1));
}
/** The item for an eligible operation, or why not. */
function itemFor(ctx: PackContext, roots: RootIndex, operationId: string): PackItem | string {
  closeBudgetCheckpoint("item");
  const verdict = eligibility(ctx.state, ctx.storage, operationId, ctx.historyId);
  if (!verdict.eligible) return verdict.reason;
  const files = family(ctx, roots, operationId, verdict.final);
  if (typeof files === "string") return files;
  const admission = ctx.state.intentAdmissions.get(operationId)!;
  const terms = (ctx.state.intentDeclarations.get(operationId)!.data as Rec).termsCommitment as ContentHash;
  closeBudgetCheckpoint("item.retention"); // retentionAt: a scan of the history to the final position
  return Object.freeze({ operationId, files, history: Object.freeze({
    admissionEventId: admission.admissionEventId, admissionPosition: admission.admissionEventPosition, final: verdict.final,
    termsCommitment: terms, reportDigest: verdict.reportDigest as ContentHash | null, retention: retentionAt(ctx.state, ctx.slot, verdict.final.position),
  }) });
}

// ---------------------------------------------------------------- checks shared by verify and recovery
/** The decoded items of a segment against its index and this history (§3.1). */
function decode(ctx: PackContext, segment: Uint8Array, index: SegmentIndex, seq: number): readonly DecodedItem[] {
  closeBudgetCheckpoint("decode"); // slotStorageIds: a scan of every history event
  const bound = slotStorageIds(ctx.state, ctx.slot);
  return decodeSegment(segment, index, { seq, historyId: ctx.historyId, storageBound: (id) => bound.has(id) });
}
/**
 * An item is still exactly what packing would write now: the operation is eligible from the current state, its final
 * reference is the one replay re-derives (checkFinalReference), and every original on disk equals the packed bytes, with
 * no member missing and none extra. Returns undefined, or why not.
 */
function itemStillHolds(ctx: PackContext, roots: RootIndex, item: DecodedItem): string | undefined {
  closeBudgetCheckpoint("item.holds");
  if (!checkFinalReference(ctx.state, item.operationId, item.history.final)) return "FINAL_REFERENCE_CHANGED";
  const now = itemFor(ctx, roots, item.operationId);
  if (typeof now === "string") return now;
  // Every history field the item carries must be what replay derives now, not only the files (Astra-Sec 025403Z F3).
  if (!sameHistory(item.history, now.history)) return "HISTORY_CHANGED";
  if (now.files.length !== item.files.length) return "FAMILY_CHANGED";
  for (const [i, f] of now.files.entries()) {
    const packed = item.files[i]!;
    if (f.name !== packed.name || !Buffer.from(f.bytes).equals(Buffer.from(packed.bytes))) return "FAMILY_CHANGED";
  }
  return undefined;
}

// ---------------------------------------------------------------- recovery (§4.4)
type Recovery = { recovered: { seq: number; action: string; operations?: readonly string[] }[]; held: Set<string>; heldFiles: string[]; missing: string[] };
const HELD_STEP = "An interrupted pack left these files in packed/, and a call in them does not match its record files (recovered names it), or the files cannot be read. Nothing new is packed until this is settled. Put that call's record files back, owner-only (0600), then run pack again. If you cannot, stop the gateway, move the files named here out of the record directory, keep them (they may hold the only copy of a lost record), and run pack again.";
/**
 * Recovery (§4.4) into `result`, which the caller owns: when the close budget stops recovery between its units, what it
 * finished is still reported. PCQ-200-01 structural: each unit starts with a checkpoint (the namespace loads in the loader,
 * the temporaries pass, the grouping, the root index, the sorted sequence pass, and each sequence); each mutation and the
 * checks that must follow it run as `mandatory`, so a stop never falls between a durable step and its confirmation.
 */
function recover(ctx: PackContext, dir: string, result: Recovery): Recovery {
  const admissions = ctx.state.intentAdmissions.size;
  const identity = { historyId: ctx.historyId, slot: ctx.slot };
  // The loader's own entries (frozen): no second copy of the namespace (Astra-Review R1).
  let entries: readonly Entry[] = loadNamespace(dir, admissions, identity, true).entries;
  // Temporaries first: an interrupted write or link. Only the temporary name goes (a final name on the same inode stays).
  closeBudgetCheckpoint("recover.temporaries");
  const temps = entries.filter((e) => e.kind === "temporary");
  if (temps.length > 0) {
    mandatory(() => {
      ctx.assertLease();
      for (const t of temps) unlinkOwn(join(dir, t.name), t.exact);
      syncDirectory(dir);
      after("recover-temporaries", 0);
    });
    entries = loadNamespace(dir, admissions, identity, true).entries;
  }
  closeBudgetCheckpoint("recover.group");
  const bySeq = new Map<number, { segment?: Entry; index?: Entry; pending?: Entry }>();
  // B2's own names only: receipts, the marker and the high-water record are checked by checkAgreement after recovery.
  for (const e of entries) { if (e.kind !== "segment" && e.kind !== "index" && e.kind !== "pending") continue; const g = bySeq.get(e.seq) ?? {}; g[e.kind] = e; bySeq.set(e.seq, g); }
  const roots = rootIndex(ctx.storage);
  // The committed segment is gone: its operations' evidence is missing. Nothing is deleted; the index keeps the seq.
  const reportMissing = (seq: number, index: Entry): void => {
    let listed: readonly string[] = [];
    try { listed = parseIndex(privateFileBytes(join(dir, index.name), MAX_INDEX_BYTES)).items.map((i) => i.operationId); } catch { /* listed stays empty */ }
    const admitted = listed.filter((op) => ctx.state.intentAdmissions.has(op));
    result.missing.push(...admitted);
    result.recovered.push({ seq, action: "MISSING_EVIDENCE", operations: admitted });
  };
  closeBudgetCheckpoint("recover.sort");
  const sequences = [...bySeq].sort((a, b) => a[0] - b[0]);
  for (const [seq, g] of sequences) {
    // Between sequences is a safe boundary: each earlier sequence is finished, nothing of this one is started.
    closeBudgetCheckpoint("recover.sequence");
    if (g.index !== undefined && g.pending !== undefined) {
      // A crash inside the commit, after the link: the pair is committed. A pending name on another inode is tamper.
      if (!sameFile(g.index.exact, g.pending.exact)) throw new GatewayError("PACK_TAMPERED", false, `seg ${seq}: a pending index that is not the committed one`);
      mandatory(() => {
        ctx.assertLease();
        unlinkOwn(join(dir, g.pending!.name), g.pending!.exact); syncDirectory(dir);
        result.recovered.push({ seq, action: "COMMIT_FINISHED" });
        after("recover-commit-finished", seq);
        // A committed index whose segment is also gone: report its evidence missing in this same run (Astra-Sec 040224Z).
        if (g.segment === undefined) reportMissing(seq, g.index!);
      });
      continue;
    }
    if (g.index !== undefined && g.segment === undefined) {
      reportMissing(seq, g.index);
      continue;
    }
    if (g.index !== undefined) continue; // a committed pair: loaded below
    if (g.segment === undefined) {
      // A pending index with no segment: uncommitted, nothing was ever published under it. Remove the pending name.
      mandatory(() => {
        ctx.assertLease();
        unlinkOwn(join(dir, g.pending!.name), g.pending!.exact); syncDirectory(dir);
        result.recovered.push({ seq, action: "PENDING_REMOVED" });
        after("recover-pending-removed", seq);
      });
      continue;
    }
    // An uncommitted segment, with or without its pending index: commit it only when every item still holds and every
    // original is present and equal. Otherwise leave the files for inspection and hold its operations out of new batches.
    // Everything up to the commit below reads only: a stop there leaves the segment exactly as it was for the next run.
    const segmentBytes = privateFileBytes(join(dir, g.segment.name), MAX_SEGMENT_BYTES);
    let index: SegmentIndex | undefined, items: readonly DecodedItem[] | undefined, verifiedPending: Verified | undefined;
    try {
      if (g.pending !== undefined) {
        // The inode parsed here is the inode committed: it must be the one listed, and commit rechecks it.
        const read = privateFileRead(join(dir, g.pending.name), MAX_INDEX_BYTES);
        check(sameFile(read.exact, g.pending.exact), "PACK_TAMPERED", `seg ${seq}: the pending index changed while recovery read it`);
        index = parseIndex(read.bytes);
        verifiedPending = verifiedFrom(g.pending.name, read);
      } else index = rebuildIndex(segmentBytes, seq, ctx);
      items = decode(ctx, segmentBytes, index, seq);
    } catch (error) { rethrowCloseBudget(error); /* unreadable: held below */ }
    const failing = items === undefined ? ["(segment)"] : items.filter((i) => itemStillHolds(ctx, roots, i) !== undefined).map((i) => i.operationId);
    if (items === undefined || failing.length > 0) {
      for (const i of items ?? []) result.held.add(i.operationId);
      result.heldFiles.push(g.segment.name, ...(g.pending === undefined ? [] : [g.pending.name]));
      result.recovered.push({ seq, action: "UNCOMMITTED_HELD", operations: failing });
      continue;
    }
    const checked = items;
    mandatory(() => {
      ctx.assertLease();
      let pending = verifiedPending;
      if (pending === undefined) {
        // The rebuilt index, canonical and schema-checked, published like any index: temporary, no-replace link, unlink.
        // Then read back from the published name: the inode whose bytes were checked is the inode committed.
        const encoded = reencodeIndex(index!);
        const tmp2 = writeTemporary(dir, encoded);
        linkNoReplace(tmp2.path, join(dir, pendingIndexName(seq)));
        const linked2 = relinked(tmp2.path, tmp2.exact, 1n); syncDirectory(dir);
        check(unlinkOwn(tmp2.path, linked2), "PACK_TAMPERED", `seg ${seq}: the rebuilt index temporary changed before its unlink`);
        const published2 = relinked(join(dir, pendingIndexName(seq)), linked2, -1n); syncDirectory(dir);
        after("recover-pending-rebuilt", seq);
        const read = privateFileRead(join(dir, pendingIndexName(seq)), MAX_INDEX_BYTES);
        check(sameFile(read.exact, published2) && Buffer.from(read.bytes).equals(encoded), "PACK_TAMPERED", `seg ${seq}: the rebuilt pending index changed after it was published`);
        pending = verifiedFrom(pendingIndexName(seq), read);
      }
      commit(ctx, dir, seq, pending, checked);
      result.recovered.push({ seq, action: "COMMITTED_ON_RECOVERY", operations: checked.map((i) => i.operationId) });
    });
  }
  return result;
}
/** The index of a segment with no index of either kind, rebuilt from its lines (then checked by decode like any other). */
function rebuildIndex(segment: Buffer, seq: number, ctx: PackContext): SegmentIndex {
  const first = segment.indexOf(0x0a);
  check(first > 0, "PACK_INVALID");
  const header = JSON.parse(segment.subarray(0, first).toString("utf8")) as Rec;
  const items: { operationId: string; line: number; offset: number; length: number; itemSha256: ContentHash }[] = [];
  let offset = first + 1, line = 1;
  while (offset < segment.length) {
    const end = segment.indexOf(0x0a, offset);
    check(end > offset, "PACK_INVALID");
    const slice = segment.subarray(offset, end + 1);
    const operationId = (JSON.parse(slice.subarray(0, slice.length - 1).toString("utf8")) as Rec).operationId as string;
    items.push({ operationId, line, offset, length: slice.length, itemSha256: sha256(slice) });
    offset = end + 1; line += 1;
  }
  check(header.seq === seq && header.historyId === ctx.historyId && items.length >= 1 && items.length <= MAX_ITEMS, "PACK_INVALID");
  return { version: "irontrellis-mcp-pack-index/1", seq, historyId: header.historyId as ContentHash, storageId: header.storageId as ContentHash, segmentSha256: sha256(segment), items } as SegmentIndex;
}
const sha256 = (bytes: Uint8Array): ContentHash => `0x${createHash("sha256").update(bytes).digest("hex")}` as ContentHash;
const reencodeIndex = (index: SegmentIndex): Buffer => {
  const bytes = stagingBuffer(canonicalEncode(index, { maxTotalBytes: MAX_INDEX_BYTES }));
  parseIndex(bytes); // the closed schema, canonical form
  return bytes;
};

// ---------------------------------------------------------------- commit (§4.2 step 5)
/**
 * Link the verified pending index (the same inode, rechecked) to the final index name: no-replace, then fsync. That link
 * is the durable commit point. Then the pending name (own inode only), fsync. Every item's final reference is checked
 * against the state once more right before the link (boundary item 2).
 */
/** The pending index that was read and verified: its name, exact identity and bytes. */
type Verified = Readonly<{ name: string; exact: ExactIdentity; bytes: Buffer }>;
const verifiedFrom = (name: string, read: ReturnType<typeof privateFileRead>): Verified => ({ name, exact: read.exact, bytes: read.bytes });
/** The final index right after its link: read no-follow from one descriptor, with its exact identity before and after the read. */
function readLinkedFinal(path: string): Readonly<{ bytes: Buffer; exact: ExactIdentity; named: ExactIdentity }> {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = exactIdentityOf(fstatSync(fd, { bigint: true })), bytes = dedicatedRead(readFileSync(fd)), afterRead = exactIdentityOf(fstatSync(fd, { bigint: true }));
    checkAt(sameFile(before, afterRead), "PACK_TAMPERED", { path }, "a packed file changed while being read");
    return { bytes, exact: afterRead, named: exactIdentityOf(lstatSync(path, { bigint: true })) };
  } finally { closeSync(fd); }
}
function commit(ctx: PackContext, dir: string, seq: number, pending: Verified, items: readonly DecodedItem[], onLinked: () => void = () => {}): void {
  for (const item of items) check(checkFinalReference(ctx.state, item.operationId, item.history.final), "PACK_STALE", `${item.operationId}'s final event is no longer the one packed`);
  ctx.assertLease();
  // F2 (Astra-Sec 20261111T040224Z): the pending name must still be exactly the verified file, compared as BigInt (dev, ino,
  // nlink 1, size, mtime and ctime in nanoseconds), right before the link.
  check(sameFile(exactIdentityOf(lstatSync(join(dir, pending.name), { bigint: true })), pending.exact), "PACK_TAMPERED", `the pending index of seg ${seq} changed before the commit`);
  after("prelink-checked", seq);
  linkNoReplace(join(dir, pending.name), join(dir, indexName(seq)));
  // From here a final index exists: no cleanup may remove this segment. Recovery finishes the pending name if needed.
  onLinked();
  after("linked", seq);
  // The commit is reported only after the final name is confirmed: the verified inode (dev, ino), unchanged in size and
  // mtime (nanoseconds), now with two links, and holding exactly the verified bytes. Its ctime is left out: link(2) itself
  // changes it. Any refusal here keeps the pair and the originals; recovery diagnoses it.
  const linked = readLinkedFinal(join(dir, indexName(seq)));
  check(sameFile(linked.exact, pending.exact, ["dev", "ino", "size", "mtimeNs"]) && linked.exact.nlink === 2n && sameFile(linked.named, linked.exact) &&
    linked.bytes.equals(pending.bytes), "PACK_TAMPERED", `the final index of seg ${seq} is not the verified pending index`);
  syncDirectory(dir);
  after("final-linked", seq);
  // The pending name is unlinked only while it is exactly the file read after the link (six fields).
  check(unlinkOwn(join(dir, pending.name), linked.exact), "PACK_TAMPERED", `seg ${seq}: the pending name changed after the commit link`);
  syncDirectory(dir);
  after("pending-unlinked", seq);
}

// ---------------------------------------------------------------- the batch (§4.2)
function publishBatch(ctx: PackContext, dir: string, seq: number, items: readonly PackItem[]): string {
  // Every name this batch created, with its CURRENT exact identity: refreshed after each of the batch's own link and unlink
  // calls, so a cleanup unlink compares all six fields against what the name should be now (Astra-Sec 042359Z).
  const created = new Map<string, Identity>();
  let committed = false;
  try {
    const encoded = encodeSegment({ seq, historyId: ctx.historyId, storageId: ctx.storageId }, ctx.state.head.canonicalTime, items);
    ctx.assertLease();
    const segTmp = writeTemporary(dir, encoded.bytes); created.set(segTmp.path, segTmp.exact);
    const idxTmp = writeTemporary(dir, encoded.indexBytes); created.set(idxTmp.path, idxTmp.exact);
    after("written", seq);
    // Publish one temporary: link it to its final name (no replace), refresh both names' identity (nlink 2), fsync; unlink
    // the temporary on its exact identity, refresh the final name's (nlink 1), fsync.
    const publish = (tmpPath: string, finalPath: string, step: string): void => {
      linkNoReplace(tmpPath, finalPath);
      const both = relinked(tmpPath, created.get(tmpPath)!, 1n); created.set(tmpPath, both); created.set(finalPath, both);
      syncDirectory(dir);
      after(step, seq);
      checkAt(unlinkOwn(tmpPath, both), "PACK_TAMPERED", { path: tmpPath }, "a temporary file changed before its unlink");
      created.delete(tmpPath);
      created.set(finalPath, relinked(finalPath, both, -1n));
      syncDirectory(dir);
    };
    publish(segTmp.path, join(dir, segmentName(seq)), "segment-linked");
    publish(idxTmp.path, join(dir, pendingIndexName(seq)), "pending-linked");
    after("temporaries-unlinked", seq);
    // Verify from new handles (§4.2 step 4): the published bytes, their identity and every item against disk and state.
    const segment = privateFileBytes(join(dir, segmentName(seq)), MAX_SEGMENT_BYTES);
    const pendingRead = privateFileRead(join(dir, pendingIndexName(seq)), MAX_INDEX_BYTES), pendingBytes = pendingRead.bytes;
    check(sameFile(pendingRead.exact, created.get(join(dir, pendingIndexName(seq)))!), "PACK_TAMPERED", `seg ${seq}: the pending index is not the one this batch wrote`);
    check(Buffer.from(segment).equals(encoded.bytes) && Buffer.from(pendingBytes).equals(encoded.indexBytes), "PACK_TAMPERED", `seg ${seq} changed after it was published`);
    const index = parseIndex(pendingBytes), decoded = decode(ctx, segment, index, seq), roots = rootIndex(ctx.storage);
    for (const item of decoded) { const why = itemStillHolds(ctx, roots, item); check(why === undefined, "PACK_STALE", `${item.operationId}: ${why}`); }
    after("verified", seq);
    // Commit exactly the inode that was read and verified above; `committed` turns true at the final link.
    commit(ctx, dir, seq, verifiedFrom(pendingIndexName(seq), pendingRead), decoded, () => { committed = true; });
    return index.segmentSha256;
  } finally {
    // §4.3: before a successful commit, remove only this batch's own names, each still on the inode we created.
    if (!committed) {
      let removed = false;
      // Each unlink is on the name's current six-field identity; after removing one name of a file, the identity of any
      // other name this batch holds for the same file is refreshed (nlink -1, new ctime) before it is considered.
      for (const [path] of [...created].reverse()) {
        const identity = created.get(path);
        if (identity === undefined) continue;
        try {
          if (!unlinkOwn(path, identity)) continue;
          removed = true; created.delete(path);
          for (const [other, id] of created) if (id.dev === identity.dev && id.ino === identity.ino) created.set(other, relinked(other, id, -1n));
        } catch { /* reported by the caller's error */ }
      }
      if (removed) { try { syncDirectory(dir); } catch { /* best effort */ } }
    }
  }
}

/**
 * B3-E-03 ruling 3 (Astra-Review 131430Z; its basis is §9.5's lease-held registry with exact identity-bound validation, not
 * r3 line 797): proofs of committed pairs, per lease and per (record directory, history, slot, storage id). A proof records
 * the exact identities of the index and segment bytes that were parsed, decoded and bound (digests, offsets, history,
 * storage binding, duplicates), and the operation ids they hold. It is reused only while the same lease is held and both
 * files still have exactly those identities; any change revalidates the pair in full; a proven final index that is gone
 * refuses. Recovery always runs before a proof is consulted, and a new commit is not registered: the next run proves it.
 */
type PairProof = Readonly<{ index: ExactIdentity; segment: ExactIdentity; operations: readonly string[] }>;
const proofs = new WeakMap<object, Map<string, Map<number, PairProof>>>();
function proofsFor(ctx: PackContext): Map<number, PairProof> | undefined {
  if (ctx.registry === undefined) return undefined;
  let byScope = proofs.get(ctx.registry);
  if (byScope === undefined) { byScope = new Map(); proofs.set(ctx.registry, byScope); }
  const scope = `${ctx.storage}\u0000${ctx.historyId}\u0000${ctx.slot}\u0000${ctx.storageId}`;
  let pairs = byScope.get(scope);
  if (pairs === undefined) { pairs = new Map(); byScope.set(scope, pairs); }
  return pairs;
}
/** The operation ids of one committed pair: from its proof when both files are exactly the ones proven, else checked in full. */
function pairOperations(ctx: PackContext, dir: string, pairs: Map<number, PairProof> | undefined, seq: number, index: ExactIdentity, segment: ExactIdentity): readonly string[] {
  const held = pairs?.get(seq);
  if (held !== undefined && sameFile(held.index, index) && sameFile(held.segment, segment)) return held.operations;
  const indexRead = privateFileRead(join(dir, indexName(seq)), MAX_INDEX_BYTES), segmentRead = privateFileRead(join(dir, segmentName(seq)), MAX_SEGMENT_BYTES);
  const operations = Object.freeze(decode(ctx, segmentRead.bytes, parseIndex(indexRead.bytes), seq).map((i) => i.operationId));
  pairs?.set(seq, Object.freeze({ index: indexRead.exact, segment: segmentRead.exact, operations }));
  return operations;
}
/**
 * PCQ-88E-02 (Astra-Review 220609Z): the committed pairs of a namespace, each final index with its segment (or none), and the
 * set of final sequence numbers. One Map and one Set, built in one pass: every join over the namespace is O(entries), never a
 * search per index (gateway open and close both use this). Exported for its large-namespace control only.
 */
export function committedPairs<E extends Readonly<{ kind: string; seq: number }>>(entries: readonly E[]): Readonly<{ pairs: readonly Readonly<{ index: E; segment: E | undefined }>[]; finalSeqs: ReadonlySet<number> }> {
  // PCQ-200-01 structural (Astra-Review J1, Astra-Sec D7): three passes, each started only before the close deadline.
  closeBudgetCheckpoint("pairs");
  const segments = new Map<number, E>(), finals: E[] = [];
  for (const e of entries) { if (e.kind === "segment") segments.set(e.seq, e); else if (e.kind === "index") finals.push(e); }
  closeBudgetCheckpoint("pairs.join");
  const pairs = finals.map((index) => Object.freeze({ index, segment: segments.get(index.seq) }));
  closeBudgetCheckpoint("pairs.seqs");
  return Object.freeze({ pairs, finalSeqs: new Set(finals.map((e) => e.seq)) });
}
/** Prove the committed pairs of `ctx`'s record directory for its lease, writing nothing (the gateway's open, so its close
 * reuses the proofs). A namespace that needs recovery proves nothing here: the close's own recovery comes first. */
export function provePackedPairs(ctx: PackContext): Readonly<{ proven: number }> {
  const dir = join(ctx.storage, PACKED), pairs = proofsFor(ctx);
  if (pairs === undefined || !existsSync(dir)) return Object.freeze({ proven: 0 });
  const namespace = loadNamespace(packedDirectory(ctx.storage), ctx.state.intentAdmissions.size, { historyId: ctx.historyId, slot: ctx.slot }, true);
  if (namespace.entries.some((e) => e.kind === "pending" || e.kind === "temporary" || e.exact.nlink !== 1n)) return Object.freeze({ proven: 0 });
  let proven = 0;
  for (const { index: e, segment } of committedPairs(namespace.entries).pairs) {
    if (segment === undefined) continue;
    pairOperations(ctx, dir, pairs, e.seq, e.exact, segment.exact); proven += 1;
  }
  return Object.freeze({ proven });
}


/**
 * One pack run: recovery, then batches of every eligible operation not yet packed. Writes nothing to the history.
 * `ctx.deadline` (pack at close): run under that close budget unless one is already active (packChecked sets it first).
 */
export function packStorage(ctx: PackContext): PackReport {
  if (ctx.deadline === undefined || closeBudgetActive()) return packUnits(ctx);
  return withCloseBudget(ctx.deadline, () => packUnits(ctx));
}
/**
 * The pack units. PCQ-200-01 structural (Coordinator 111359Z / 121321Z): every scale-dependent unit, here and in each helper
 * it calls, starts with a close-budget checkpoint (close-budget.ts); the table PCQ-200-01-DEADLINE-PATH-02 maps each to the
 * reviewers' unit ids. Past the deadline a checkpoint throws CloseBudgetExpired, and the run returns the ordinary deferral
 * for the stage it had reached: nothing new is read, converted, selected, encoded or published. Refusals are never caught
 * here; a unit already started finishes, and an admitted batch publication (its writes, read-back verification and commit,
 * or its cleanup) is mandatory.
 */
function packUnits(ctx: PackContext): PackReport {
  const dir = packedDirectory(ctx.storage);
  const deferral = (stage: PackDeferralStage, items?: number) => Object.freeze({ reason: "CLOSE_BUDGET" as const, stage, budgetMs: ctx.budgetMs ?? 0, itemsKnown: items !== undefined, ...(items === undefined ? {} : { items }) });
  const recovery: Recovery = { recovered: [], held: new Set(), heldFiles: [], missing: [] };
  const ineligible: { operationId: string; reason: string }[] = [], ready: PackItem[] = [];
  const committed: { seq: number; operations: string[]; segmentSha256: string }[] = [];
  // The stage a stop reports; the selected count is known only after selection (BEFORE_BATCH).
  let stage: PackDeferralStage = "BEFORE_RECOVERY", batch: PackItem[] = [], at = 0;
  const report = (deferred?: PackReport["deferred"]): PackReport => Object.freeze({ recovered: recovery.recovered, committed, ineligible: stage === "BEFORE_BATCH" || deferred === undefined ? ineligible : [],
    missingEvidence: recovery.missing, originalsDeleted: 0 as const, ...(recovery.heldFiles.length === 0 ? {} : { held: Object.freeze({ files: recovery.heldFiles, waiting: ready.length, nextStep: HELD_STEP }) }),
    ...(deferred === undefined ? {} : { deferred }) });
  try {
    closeBudgetCheckpoint("recover");
    stage = "DURING_RECOVERY";
    recover(ctx, dir, recovery);
    stage = "BEFORE_SELECTION";
    // The committed namespace (§3.1, §3.3): bounded, every pair decodes, operation ids are unique across it. The loader and
    // the agreement check carry their own checkpoints between their passes.
    const identity = { historyId: ctx.historyId, slot: ctx.slot }, namespace = loadNamespace(dir, ctx.state.intentAdmissions.size, identity, true);
    const entries = namespace.entries;
    closeBudgetCheckpoint("namespace.links");
    check(entries.every((e) => e.exact.nlink === 1n), "PACK_UNKNOWN_ENTRY", "a file in packed/ has more than one link after recovery");
    // §3.9 (rules 1 to 3, 5, 7) and §10.1 over receipts, the marker and the high-water record, with the full state.
    checkAgreement(dir, namespace, { historyId: ctx.historyId, slot: ctx.slot, state: ctx.state });
    const packed = new Set<string>(), pairs = proofsFor(ctx), { pairs: committedNow, finalSeqs } = committedPairs(entries);
    // Ruling 3: a final index proven while this lease was held never leaves (§3.1); its disappearance refuses.
    closeBudgetCheckpoint("proven");
    if (pairs !== undefined) for (const seq of pairs.keys()) check(finalSeqs.has(seq), "PACK_TAMPERED", `packed/${indexName(seq)} was proven while this lease was held and is gone`);
    for (const { index: e, segment } of committedNow) {
      // Between read-only pair checks is a safe boundary (B3-E-03 ruling 2).
      closeBudgetCheckpoint("pair");
      if (segment === undefined) continue; // MISSING_EVIDENCE, reported by recovery
      for (const operationId of pairOperations(ctx, dir, pairs, e.seq, e.exact, segment.exact)) {
        check(!packed.has(operationId), "PACK_DUPLICATE_OPERATION", `${operationId} is in more than one committed segment`);
        packed.add(operationId);
      }
    }
    // Astra-Sec 065024Z / 091007Z: directly after the last pair check, before the recovered-missing merge.
    closeBudgetCheckpoint("missing-merge");
    for (const op of recovery.missing) packed.add(op);
    // B2-PACKING-06 §7.2 (S9): above 4,096 live orphans packing refuses, with nothing written, as snapshot does.
    storageCensus(countingTree(ctx.storage), ctx.state, LEASE_NAMES, false);
    // Select (§4.2 step 1) from the state read under the lock.
    const roots = rootIndex(ctx.storage);
    closeBudgetCheckpoint("admissions");
    const keys = [...ctx.state.intentAdmissions.keys()];
    closeBudgetCheckpoint("admissions.sort");
    keys.sort();
    stage = "DURING_SELECTION";
    for (const operationId of keys) {
      // Astra-Review Q2: before the skip test, so a long run of skipped admissions is not walked past the deadline.
      closeBudgetCheckpoint("admission");
      if (packed.has(operationId) || recovery.held.has(operationId) || !/^mcp(?:-call)?:[0-9a-f]{64}$/.test(operationId)) continue;
      const item = itemFor(ctx, roots, operationId);
      if (typeof item === "string") { if (item !== "NOT_FINAL") ineligible.push({ operationId, reason: item }); continue; }
      ready.push(item);
    }
    // Batches within the bounds; an item that alone cannot fit is reported, never split or dropped silently. The selected
    // count is known from here.
    stage = "BEFORE_BATCH";
    // A held segment has no final index, and final indexes are a dense run from 1: a batch published after it would leave a gap,
    // which every reader refuses from then on (PACK_INDEX_MISSING). So nothing is published while one is held.
    if (recovery.heldFiles.length > 0) return report();
    // The next sequence number comes from the namespace loaded and validated above (selection publishes nothing).
    closeBudgetCheckpoint("next-seq");
    let next = 1;
    for (const e of entries) if (e.seq >= next) next = e.seq + 1;
    // PCQ-88E-01: checked before each selected item is encoded and before each batch's publication. Once past it, nothing more
    // is encoded or published; the deferred count is the selected items not yet published. An admitted publication is one
    // mandatory unit (B3-E-03 ruling 2: the budget leaves room for one publication already under way).
    const flush = (): void => {
      if (batch.length === 0) return;
      closeBudgetCheckpoint("publish");
      const sha = mandatory(() => publishBatch(ctx, dir, next, batch));
      committed.push({ seq: next, operations: batch.map((i) => i.operationId), segmentSha256: sha });
      next += 1; batch = [];
    };
    while (at < ready.length) {
      closeBudgetCheckpoint("encode.item");
      const item = ready[at]!;
      try { encodeSegment({ seq: next, historyId: ctx.historyId, storageId: ctx.storageId }, 0, [item]); } catch (error) {
        ineligible.push({ operationId: item.operationId, reason: codeOf(error) ?? "PACK_ITEM_TOO_LARGE" }); at += 1; continue;
      }
      // Astra-Sec F2: the second encoding is a unit of its own; the first may end past the deadline.
      closeBudgetCheckpoint("encode.batch");
      let fits = true;
      try { encodeSegment({ seq: next, historyId: ctx.historyId, storageId: ctx.storageId }, 0, [...batch, item]); }
      catch (error) { if (codeOf(error) !== "PACK_SEGMENT_FULL") throw error; fits = false; }
      // A full batch is published first; the item is then taken again (its own check and encoding) into the next batch.
      if (!fits) { flush(); continue; }
      batch.push(item); at += 1;
      if (batch.length >= MAX_ITEMS) flush();
    }
    flush();
    return report();
  } catch (error) {
    if (!(error instanceof CloseBudgetExpired)) throw error;
    return report(deferral(stage, stage === "BEFORE_BATCH" ? batch.length + (ready.length - at) : undefined));
  }
}
