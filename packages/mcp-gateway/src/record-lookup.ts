import {dedicatedBytes,dedicatedRead,type OwnerMemoryLedger} from "@ramex-labs/irontrellis/internal-memory/gateway";
/**
 * B3 spec r3 §9 (B2 step 4, built to B3's reader protocol): one module owns every read of a call's record.
 *
 * - The REGISTRY (§9.5): one per record directory per process (keyed by path, device and inode, counted like the barrier
 *   index). It maps operation id to (seq, index entry) and keeps each final index it has loaded. Indexes are immutable and
 *   never leave, so it only grows; a final index it held that is gone from disk refuses the namespace (PACK_TAMPERED).
 *   `packed/` is listed only by pack.ts's one loader (listPacked), under its bound, before any file is read.
 * - `attemptPresent` is the exactly-once guard now (§9.4): true when the attempt file exists OR an entry exists. Look,
 *   then list: the live name is checked first, and only a listing taken after it can say "no entry".
 * - `resolve` (§9.2) answers LIVE, PACKED, PRUNED, MISSING, INVALID or AHEAD. When an entry exists the item is the
 *   authority. The history facts are asked for AFTER the listing that showed the entry, naming exactly the item read
 *   (format 2: Core's one-item packedItemFacts), so AHEAD can only mean a replaced history, never a slow reader.
 *
 * Readers write nothing. In a process that holds the host lease nothing else changes `packed/`, so `refreshed()` is the
 * registry itself; elsewhere it lists `packed/` again.
 */
import { closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ContentHash, ReplayState } from "@ramex-labs/irontrellis";
import type { PackedItemRequest } from "@ramex-labs/irontrellis/adapter";
import { GatewayError, codeOf, exactIdentityOf, packedUnavailable, withFields, isPrivateMode, privateDirectory, privateFileBytes, privateFileRead, sameFile, type ExactIdentity } from "./data.ts";
import { dispatchPaths, dispatchStarted, legacyChainRefused } from "./dispatch-files.ts";
import { MAX_INDEX_BYTES, MAX_SEGMENT_BYTES, decodeSegment, indexName, parseIndex, segmentName, type DecodedItem, type IndexEntry, type SegmentIndex } from "./pack-format.ts";
import { PACKED } from "./pack.ts";
import { visible, visibleJson } from "./foreign-text.ts";
import { checkAgreement, loadNamespace, strayNameOf, type Namespace, type NamespaceIdentity } from "./packed-namespace.ts";
import { ownOf, verifyFamily, verifyItem, type FileSource, type HistoryView } from "./verify-family.ts";
import { RECORD_LOOKUP } from "#test-seams";
import { createHash } from "node:crypto";

import { requireLiveInspectFacts } from "./inspect-history-facts.ts";
import type { InspectPackedFacts } from "./inspect-facts-types.ts";
import { assertHeldDirectory, inspectStat, openChildDirectory, heldPath, closeHeldChecked, type HeldDirectory } from "./anchored-walk.ts";
import { InspectMetadataWork } from "./inspect-metadata-work.ts";
import { snapshotInspectIndex } from "./inspect-index-stream.ts";
import type { WorkHooks } from "@ramex-labs/irontrellis/internal-memory/work-file";

const sha256 = (bytes: Uint8Array): ContentHash => `0x${createHash("sha256").update(bytes).digest("hex")}` as ContentHash;
const stemOf = (operationId: string): string => operationId.slice(operationId.indexOf(":") + 1);
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const d = Object.getOwnPropertyDescriptor(seams, key);
  return d !== undefined && Object.hasOwn(d, "value") ? (d.value as T[K]) : undefined;
}
const between = (stage: string, operationId: string): void => { ownSeam(RECORD_LOOKUP, "between")?.(stage, operationId); };
const tampered = (detail: string): GatewayError => new GatewayError("STORAGE_UNAVAILABLE", false, detail, "PACK_TAMPERED");

// ---------------------------------------------------------------- the registry (§9.5)
type Segment = Readonly<{ seq: number; index: SegmentIndex; indexSha256: ContentHash }>;
type Registry = { root: string; dev: bigint; ino: bigint; historyId: string; refs: number; entries: Map<string, Readonly<{ seq: number; entry: IndexEntry }>>; segments: Map<number, Segment>;
  decoded: Map<number, Readonly<{ identity: ExactIdentity; items: ReadonlyMap<string, DecodedItem> }>>; stray?: string | undefined };
const registries = new Map<string, Registry>();
/** What the operator reads when a name that packing does not write stops the calls (a Mac's Finder leaves .DS_Store); the client's answer names no file. */
const strayLine = (root: string, name: string): string => JSON.stringify({ notice: "PACKED_FILE_UNKNOWN",
  detail: `calls are refused because ${visible(name) ? name : visibleJson(name)} in ${visible(root) ? join(root, PACKED) : "packed/ of the record directory"} is not a file that packing writes`,
  nextStep: "Move it out of this folder; no restart is needed. Keep the file until you know what it is." }) + "\n";

/** Read one final index by name: no link follow, a private regular file of this user within its cap, unchanged while read.
 * A commit links the final name before it drops the pending one, so up to two links are accepted here. */
function readIndexFile(path: string): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = exactIdentityOf(fstatSync(fd, { bigint: true })), s = fstatSync(fd);
    const owner = typeof process.getuid !== "function" || s.uid === process.getuid();
    if (!s.isFile() || !owner || !isPrivateMode(s.mode) || s.nlink > 2 || s.size > MAX_INDEX_BYTES) throw withFields(tampered("a packed index is not a private index file within its bound"), { path });
    const bytes = dedicatedRead(readFileSync(fd)), after = exactIdentityOf(fstatSync(fd, { bigint: true })), named = lstatSync(path, { bigint: true });
    if (!sameFile(before, after) || named.ino !== before.ino || named.dev !== before.dev || before.size !== BigInt(bytes.length)) throw withFields(tampered("a packed index changed while being read"), { path });
    return bytes;
  } finally { closeSync(fd); }
}
/** Load every final index not yet held; refuse a held one that is gone. `allowance` bounds the listing (§14). */
function load(registry: Registry, historyId: string, allowance: number, slot: string | null, state: (() => ReplayState) | undefined): void {
  const dir = join(registry.root, PACKED);
  try { lstatSync(dir); } catch (error) {
    if (codeOf(error) !== "ENOENT") throw error;
    if (registry.segments.size > 0) throw tampered("packed/ is gone while final indexes were held");
    return;
  }
  privateDirectory(dir);
  let listing;
  try {
    // The one loader (§14), then §3.9 and §10.1 over receipts, the marker and high-water; without the state, N7 refuses them.
    const namespace = loadNamespace(dir, allowance, { historyId, slot }, false);
    checkAgreement(dir, namespace, { historyId, slot, ...(state === undefined ? {} : { state: state() }) });
    listing = namespace.entries;
  } catch (error) {
    if (error instanceof GatewayError && error.code === "STORAGE_UNAVAILABLE") throw error;
    if (error instanceof GatewayError) throw packedUnavailable(error);
    throw error;
  }
  const finals = new Set(listing.filter((e) => e.kind === "index").map((e) => e.seq));
  for (const seq of registry.segments.keys()) if (!finals.has(seq)) throw tampered(`packed/${indexName(seq)} was held and is gone`);
  for (const seq of [...finals].sort((a, b) => a - b)) {
    if (registry.segments.has(seq)) continue;
    const bytes = readIndexFile(join(dir, indexName(seq)));
    let index: SegmentIndex;
    try { index = parseIndex(bytes); } catch { throw tampered(`packed/${indexName(seq)} does not parse`); }
    if (index.seq !== seq || index.historyId !== historyId) throw tampered(`packed/${indexName(seq)} names another sequence number or history`);
    for (const entry of index.items) {
      const held = registry.entries.get(entry.operationId);
      if (held !== undefined && held.seq !== seq) throw tampered(`${entry.operationId} appears in two final indexes`);
      registry.entries.set(entry.operationId, Object.freeze({ seq, entry }));
    }
    registry.segments.set(seq, Object.freeze({ seq, index, indexSha256: sha256(bytes) }));
  }
}

/**
 * Snapshot /2 (spec r3 §15.4): `storage`/packed/ through the same loader (the caller holds the lease), or undefined when
 * there is no packed/.
 */
export function packedEntries(storage: string, allowance: number, identity: NamespaceIdentity): Namespace | undefined {
  const dir = join(storage, PACKED);
  try { lstatSync(dir); } catch (error) { if (codeOf(error) === "ENOENT") return undefined; throw error; }
  privateDirectory(dir);
  return loadNamespace(dir, allowance, identity, true);
}

export type LookupOptions = Readonly<{
  storage: string; historyId: string;
  /** True only in the process holding the host lease: nothing else changes packed/, so refreshes list nothing. */
  lease: boolean;
  /** §14's allowance for the listing with no high-water record: the history's admission count. */
  allowance: () => number;
  /**
   * B3-W0-BOUND-01: a fresh admission count, asked for once when a listing finds more than `allowance` allowed (a count read
   * before a legitimate pack). The listing is retried once with it; a namespace still over that bound refuses as before.
   */
  freshAllowance?: () => number;
  /** The storage slot (the high-water record and the marker must name it); unknown when absent. */
  slot?: string;
  /** The full replay state, for callers that hold it (inspect, reconcile): §10.1 and rule 4 need it; without it those records refuse. */
  state?: () => ReplayState;
  /** A running gateway's line for its operator: said once for each stray name, and again when it comes back. */
  tell?: (line: string) => void;
}>;
export type RecordLookup = Readonly<{
  attemptPresent(operationId: string): boolean;
  /** Whether the call has a packed entry, from a listing taken now (or the lease holder's registry). */
  hasEntry(operationId: string): boolean;
  resolve(operationId: string, query: (request: PackedItemRequest | undefined) => HistoryView): Evidence;
  /** Fill from disk now (gateway open, after each pack). */
  refresh(): void;
  /** Whether packed/ exists at all: with none there is nothing to list and no allowance is needed. */
  packedPresent(): boolean;
  /**
   * The request to name in a format-2 query before resolving this call: the packed item's (final position, used permit)
   * when the call has an entry now, else undefined. Reads the registry and the segment only; no history.
   */
  requestFor(operationId: string): PackedItemRequest | undefined;
  /** For `inspect` (§15.3): final indexes and packed calls, from a listing taken now (counts only). */
  counts(): Readonly<{ indexes: number; operations: number }>;
  release(): void;
}>;
/**
 * H2-STAGE1-01 (a test observable, not a package export): the holds currently open on record registries in this process,
 * summed over every record directory. A closed gateway must return it to what it was before the gateway opened.
 */
export function recordLookupHolds(): number { let n = 0; for (const r of registries.values()) n += r.refs; return n; }
/** One registry per record directory per process; released by the last holder. */
export function openRecordLookup(options: LookupOptions): RecordLookup {
  const root = privateDirectory(options.storage), s = lstatSync(root, { bigint: true });
  let registry = registries.get(root);
  if (registry === undefined || registry.dev !== s.dev || registry.ino !== s.ino) {
    registry = { root, dev: s.dev, ino: s.ino, historyId: options.historyId, refs: 0, entries: new Map(), segments: new Map(), decoded: new Map() };
    registries.set(root, registry);
  }
  // One record directory belongs to one history: a second open naming another history is a configuration error.
  if (registry.historyId !== options.historyId) throw withFields(new GatewayError("STORAGE_UNAVAILABLE", false, "the record directory is open for another history", "PACK_TAMPERED"), { path: root });
  const held = registry;
  held.refs += 1;
  let released = false;
  const current = (): Registry => {
    if (released) throw new GatewayError("STORAGE_UNAVAILABLE");
    let now;
    // As dispatchStarted always has: a missing or unreadable storage directory is STORAGE_UNAVAILABLE, never "absent".
    try { now = lstatSync(root, { bigint: true }); } catch (error) { throw withFields(new GatewayError("STORAGE_UNAVAILABLE", false, `the record directory is ${codeOf(error) ?? "unreadable"}`), { path: root }); }
    if (now.dev !== held.dev || now.ino !== held.ino) {
      // A registry that holds an entry never follows its directory to another inode: that would forget the entry (§9.5).
      // One that holds nothing has nothing to forget. It follows, as the pre-B3 checks did: a recreated directory is fenced
      // by the storage generation binding, and recover-storage --new is what makes it usable (full gate 0729Z).
      if (held.entries.size > 0 || held.segments.size > 0) throw withFields(new GatewayError("STORAGE_UNAVAILABLE", false, "the record directory is another directory now"), { path: root });
      held.dev = now.dev;
      held.ino = now.ino;
      held.decoded.clear();
    }
    return held;
  };
  const slot = options.slot ?? null;
  const loadOnce = (r: Registry): void => {
    try { load(r, options.historyId, options.allowance(), slot, options.state); }
    catch (error) {
      if (options.freshAllowance === undefined || !(error instanceof GatewayError) || error.reason !== "PACK_NAMESPACE_TOO_LARGE") throw error;
      load(r, options.historyId, options.freshAllowance(), slot, options.state);
    }
  };
  const loadNow = (r: Registry): void => {
    try { loadOnce(r); r.stray = undefined; }
    catch (error) {
      const name = strayNameOf(error);
      if (name !== undefined && options.tell !== undefined && r.stray !== name) { r.stray = name; options.tell(strayLine(root, name)); }
      throw error;
    }
  };
  const refreshed = (): Registry => { const r = current(); if (!options.lease) loadNow(r); return r; };
  const lookup: RecordLookup = {
    attemptPresent(operationId) {
      // An entry already held: present, whatever the loose files say.
      if (current().entries.has(operationId)) return true;
      // Look, then list: a live attempt is present; with none, only a listing taken after the look can say "no entry".
      // The look is the pre-B3 check itself: only ENOENT under an intact private storage directory proves absence.
      if (dispatchStarted(dispatchPaths(root, operationId).attempt)) return true;
      between("looked", operationId);
      return refreshed().entries.has(operationId);
    },
    hasEntry(operationId) { return current().entries.has(operationId) || refreshed().entries.has(operationId); },
    resolve(operationId, query) {
      // SNAPSHOT2-CHOICES-03: a reader without the lease and without the full state refuses whenever packed/ holds a
      // receipt, the marker or the high-water record, not only when it first loads: an entry held already would otherwise
      // answer without the namespace being looked at again. One bounded listing (§14) per resolve; none when packed/ is absent.
      if (!options.lease && options.state === undefined) refreshed();
      return resolveIn(current, refreshed, root, options.historyId, operationId, query);
    },
    refresh() { loadNow(current()); },
    requestFor(operationId) {
      const r = refreshed(), held = r.entries.get(operationId);
      if (held === undefined) return undefined;
      const items = segmentItems(r, held.seq);
      if (typeof items === "string") return undefined;
      const item = items.get(operationId);
      return item === undefined ? undefined : packedItemRequestFor(item);
    },
    counts() { const r = refreshed(); return Object.freeze({ indexes: r.segments.size, operations: r.entries.size }); },
    packedPresent() {
      try { lstatSync(join(current().root, PACKED)); return true; } catch (error) { if (codeOf(error) === "ENOENT") return false; throw error; }
    },
    release() {
      if (released) return;
      released = true;
      if (--held.refs <= 0 && registries.get(root) === held) registries.delete(root);
    },
  };
  return Object.freeze(lookup);
}

// ---------------------------------------------------------------- the live family (§9.1)
export type Member = Readonly<{ status: "ABSENT" }> | Readonly<{ status: "PRESENT"; bytes: Uint8Array }> | Readonly<{ status: "UNREADABLE"; code: string }>;
export type LiveFamily = Readonly<{ members: ReadonlyMap<string, Member>; barrier: ReadonlyMap<string, Member> | Readonly<{ status: "UNREADABLE"; code: string }>; legacyRefused: boolean }>;
const MEMBER_LIMIT = 131072, BARRIER_LIMIT = 1024, BARRIER_BUDGET = 4096;
function readMember(path: string): Member {
  try { return Object.freeze({ status: "PRESENT", bytes: dedicatedBytes(privateFileRead(path, MEMBER_LIMIT).bytes) }); }
  catch (error) { return codeOf(error) === "ENOENT" ? Object.freeze({ status: "ABSENT" }) : Object.freeze({ status: "UNREADABLE", code: codeOf(error) ?? "STORAGE_UNAVAILABLE" }); }
}
/** The loose files of one call, by member name, read now. `terms` names the request file (known once the history is read). */
export function readLiveFamily(storage: string, operationId: string, terms?: string): LiveFamily {
  const stem = stemOf(operationId), members = new Map<string, Member>();
  const rests = ["attempt.json", "report.json", "stopping.json", "recovery-permit.json", "recovery-used.json", ...(terms === undefined ? [] : [`request-${terms.slice(2)}.json`])];
  for (const rest of rests) members.set(`${stem}.${rest}`, readMember(join(storage, `${stem}.${rest}`)));
  let barrier: LiveFamily["barrier"];
  const folder = join(storage, "barriers", stem);
  try {
    const entries = new Map<string, Member>();
    const names: string[] = [];
    let present = true;
    try { lstatSync(folder); } catch (error) { if (codeOf(error) !== "ENOENT") throw error; present = false; }
    if (present) {
      privateDirectory(join(storage, "barriers")); privateDirectory(folder);
      // The chain's inspection budget, as the snapshot always bounded it, applied while the folder streams and before any
      // entry is read: at most 4,096 entries and 1 MiB in total. Over it the chain is unavailable, never evidence of an
      // invalid admission. Only then does the chain's own 1,024-entry limit apply (ADMISSION_MISMATCH).
      const handle = opendirSync(folder);
      let total = 0;
      try {
        for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
          total += Number(lstatSync(join(folder, entry.name)).size);
          if (names.length >= BARRIER_BUDGET || total > 1_048_576) throw new GatewayError("STORAGE_UNAVAILABLE");
          names.push(entry.name);
        }
      } finally { handle.closeSync(); }
    }
    if (names.length > BARRIER_LIMIT) throw new GatewayError("ADMISSION_MISMATCH");
    for (const name of names) entries.set(`barriers/${stem}/${name}`, readMember(join(folder, name)));
    barrier = entries;
  } catch (error) { barrier = Object.freeze({ status: "UNREADABLE", code: codeOf(error) ?? "STORAGE_UNAVAILABLE" }); }
  let legacyRefused = false;
  try { legacyRefused = legacyChainRefused(storage, operationId); } catch { legacyRefused = true; }
  return Object.freeze({ members, barrier, legacyRefused });
}
/** The present, readable members of a live family as a file source; undefined when any present member is unreadable. */
export function liveSource(family: LiveFamily): FileSource | undefined {
  if (!(family.barrier instanceof Map) || family.legacyRefused) return undefined;
  const byName = new Map<string, Uint8Array>();
  for (const [name, m] of [...family.members, ...family.barrier]) {
    if (m.status === "UNREADABLE") return undefined;
    if (m.status === "PRESENT") byName.set(name, m.bytes);
  }
  return Object.freeze({ names: () => [...byName.keys()], bytes: (name: string) => { const b = byName.get(name); if (b === undefined) throw new GatewayError("PACK_INVALID"); return b; } });
}

// ---------------------------------------------------------------- resolve (§9.2)
export type Evidence =
  | Readonly<{ kind: "LIVE"; family: LiveFamily; findings: readonly string[] }>
  | Readonly<{ kind: "PACKED"; seq: number; item: DecodedItem; findings: readonly string[] }>
  | Readonly<{ kind: "PRUNED"; seq: number; authorization: Readonly<{ eventId: string; position: number }>; findings: readonly string[] }>
  | Readonly<{ kind: "MISSING"; seq: number; findings: readonly string[] }>
  | Readonly<{ kind: "INVALID"; seq: number; reason: string; findings: readonly string[] }>
  | Readonly<{ kind: "AHEAD"; seq: number; findings: readonly string[] }>;

/** The segment's decoded items, cached only with the identity of the file they were read from (§2.1, §9.2). */
function segmentItems(registry: Registry, seq: number): ReadonlyMap<string, DecodedItem> | "ABSENT" | "INVALID" {
  const path = join(registry.root, PACKED, segmentName(seq)), segment = registry.segments.get(seq)!;
  let read;
  try { read = privateFileRead(path, MAX_SEGMENT_BYTES); } catch (error) { return codeOf(error) === "ENOENT" ? "ABSENT" : "INVALID"; }
  const cached = registry.decoded.get(seq);
  if (cached !== undefined && sameFile(cached.identity, read.exact)) return cached.items;
  let items: readonly DecodedItem[];
  // Structure, digests and the index binding here; whether the segment's storage id was bound to the slot is checked
  // against the history facts the caller reads after the listing.
  try { items = decodeSegment(read.bytes, segment.index, { seq, historyId: segment.index.historyId, storageBound: () => true }); } catch { return "INVALID"; }
  const map = new Map(items.map((i) => [i.operationId, i] as const));
  registry.decoded.set(seq, Object.freeze({ identity: read.exact, items: map }));
  return map;
}
export const packedItemRequestFor = (item: DecodedItem): PackedItemRequest => {
  const used = item.files.find((f) => f.name === `${stemOf(item.operationId)}.recovery-used.json`);
  let permit: PackedItemRequest["permit"];
  if (used !== undefined) {
    try {
      const tuple = permitTuple(JSON.parse(Buffer.from(used.bytes).toString("utf8")));
      if (tuple !== undefined) permit = tuple;
    } catch { /* an unreadable permit is verifyFamily's to refuse */ }
  }
  return nullRecord({ finalPosition: item.history.final.position, ...(permit === undefined ? {} : { permit }) });
};
/** A frozen null-prototype record (the request crosses into Core; nothing inherited may be read from it). */
const nullRecord = <T extends object>(fields: T): T => Object.freeze(Object.assign(Object.create(null) as T, fields));
/** A used permit's (approvedPosition, generationId), read as own members of the parsed file only, or undefined. */
function permitTuple(parsed: unknown): PackedItemRequest["permit"] {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const head = ownOf(parsed as Readonly<Record<string, unknown>>, "approvedHead"), generation = ownOf(parsed as Readonly<Record<string, unknown>>, "generation");
  const position = head !== null && typeof head === "object" && !Array.isArray(head) ? ownOf(head as Readonly<Record<string, unknown>>, "position") : undefined;
  if (!Number.isSafeInteger(position) || (position as number) < 0 || typeof generation !== "string" || !/^0x[0-9a-f]{64}$/.test(generation)) return undefined;
  return nullRecord({ approvedPosition: position as number, generationId: generation });
}
function resolveIn(current: () => Registry, refreshed: () => Registry, root: string, historyId: string, operationId: string, query: (request: PackedItemRequest | undefined) => HistoryView): Evidence {
  // 1, 2. An entry held already, or look (read the live family) and then list.
  let held = current().entries.get(operationId), live: LiveFamily | undefined;
  if (held === undefined) {
    live = readLiveFamily(root, operationId);
    between("live-read", operationId);
    held = refreshed().entries.get(operationId);
    if (held === undefined) return Object.freeze({ kind: "LIVE", family: live, findings: [] });
  }
  const { seq } = held, registry = current(), findings: string[] = [];
  // 3. The item is the authority. The history is read now, after the listing that showed the entry. A segment that
  //    disappears between its presence check and its read sends the resolver round once more with a fresh read.
  for (let round = 0; round < 2; round += 1) {
    between("entry", operationId);
    const items = segmentItems(registry, seq);
    if (items === "ABSENT") {
      if (round === 0) continue;
      // No authorization index before stage B: an index with no segment and no authorization is MISSING.
      return unavailable("MISSING", seq, operationId, root, historyId, query, findings);
    }
    const item = items === "INVALID" ? undefined : items.get(operationId);
    if (item === undefined) return unavailable("INVALID", seq, operationId, root, historyId, query, findings, "ITEM_UNREADABLE");
    const view = query(packedItemRequestFor(item));
    if (!view.storageBound(registry.segments.get(seq)!.index.storageId)) return unavailable("INVALID", seq, operationId, root, historyId, () => view, findings, "PACK_FOREIGN_STORAGE");
    const verdict = verifyItem(view, historyId, item);
    if (verdict.ok) return Object.freeze({ kind: "PACKED", seq, item, findings });
    if (verdict.kind === "FINAL_REFERENCE_NOT_IN_HISTORY") return Object.freeze({ kind: "AHEAD", seq, findings });
    return unavailable("INVALID", seq, operationId, root, historyId, () => view, findings, verdict.reason);
  }
  return unavailable("MISSING", seq, operationId, root, historyId, query, findings);
}
/** §9.2 step 4: before any removal round of the segment the loose files are untouched, so a family that verifies stands. */
function unavailable(kind: "INVALID" | "MISSING", seq: number, operationId: string, root: string, historyId: string, query: (request: PackedItemRequest | undefined) => HistoryView,
  findings: string[], reason = "MISSING_EVIDENCE"): Evidence {
  const fail = (): Evidence => (kind === "MISSING" ? Object.freeze({ kind, seq, findings }) : Object.freeze({ kind, seq, reason, findings }));
  // No removal receipt exists before stage A's removal unit is switched on (W5), so the originals were never touched.
  // First the call's own facts (no item named), then, with the live permit's tuple if there is one, the facts for it.
  const plain = query(undefined), final = plain.final(operationId), terms = plain.termsCommitment(operationId);
  if (final === undefined) return fail();
  const live = readLiveFamily(root, operationId, terms), source = liveSource(live);
  if (source === undefined) return fail();
  const used = source.names().find((n) => n === `${stemOf(operationId)}.recovery-used.json`);
  let request: PackedItemRequest = nullRecord({ finalPosition: final.position });
  if (used !== undefined) {
    let tuple: PackedItemRequest["permit"];
    try { tuple = permitTuple(JSON.parse(Buffer.from(source.bytes(used)).toString("utf8"))); } catch { return fail(); }
    if (tuple === undefined) return fail();
    request = nullRecord({ finalPosition: final.position, permit: tuple });
  }
  let verdict;
  try { verdict = verifyFamily(query(request), historyId, operationId, source); } catch { return fail(); }
  return verdict.ok ? Object.freeze({ kind: "LIVE", family: live, findings: [...findings, "PACK_DAMAGED"] }) : fail();
}

/** Private inspect count path: no global lookup registry or retained parsed item/index entries. */
export function inspectPackedCounts(root: HeldDirectory, facts: InspectPackedFacts, suppliedSlot: string | undefined, metadata: Readonly<{ tempParent: string; hooks?: WorkHooks; memoryLedger?: OwnerMemoryLedger }>): Readonly<{ indexes: number; operations: number }> {
  requireLiveInspectFacts(facts);
  const identity = facts.identity, slot = suppliedSlot ?? null;
  assertHeldDirectory(root);
  try { inspectStat(root, PACKED); } catch (error) { if (codeOf(error) === 'ENOENT') return Object.freeze({ indexes: 0, operations: 0 }); throw error; }
  const packed = openChildDirectory(root, PACKED), dir = heldPath(packed), work = new InspectMetadataWork(metadata.tempParent, metadata.hooks, metadata.memoryLedger);
  const seen = work.table<string, number>('operation-seen'); let operations = 0;
  let failed = false, failure: unknown;
  try {
    const read = (name: string, cap: number): Buffer => {
      requireLiveInspectFacts(facts); assertHeldDirectory(packed);
      let bytes: Buffer;
      try { bytes = privateFileBytes(join(dir, name), cap); } catch (error) { assertHeldDirectory(packed); throw error; }
      assertHeldDirectory(packed); return bytes;
    };
    let namespace;
    try {
      namespace = loadNamespace(dir, identity.admissions, { historyId: identity.historyId, slot }, false, read, work);
      checkAgreement(dir, namespace, { historyId: identity.historyId, slot, facts }, read, work, entry => {
        requireLiveInspectFacts(facts); assertHeldDirectory(packed);
        let snapshot;
        try { snapshot = snapshotInspectIndex(join(dir, entry.name), work); }
        catch (error) { assertHeldDirectory(packed); throw error; }
        try { assertHeldDirectory(packed); return snapshot.validate(); }
        finally { snapshot.close(); }
      });
    } catch (error) {
      if (error instanceof GatewayError && (error.code === 'STORAGE_UNAVAILABLE' || error.code === 'WALK_CHANGED')) throw error;
      if (error instanceof GatewayError) throw packedUnavailable(error);
      throw error;
    }
    let indexes = 0;
    for (const entry of namespace.entries) {
      if (entry.kind !== 'index') continue;
      requireLiveInspectFacts(facts); assertHeldDirectory(packed);
      let snapshot;
      try { snapshot = snapshotInspectIndex(join(dir, entry.name), work); }
      catch (error) { assertHeldDirectory(packed); throw error; }
      try {
        assertHeldDirectory(packed);
        let index;
        try { index = snapshot.validate(); }
        catch (error) { if (error instanceof GatewayError && error.code === 'PACK_INVALID') throw tampered(`packed/${entry.name} does not parse`); throw error; }
        if (index.seq !== entry.seq || index.historyId !== identity.historyId) throw tampered(`packed/${entry.name} names another sequence number or history`);
        snapshot.forEach(item => {
          const previous = seen.get(item.operationId);
          if (previous !== undefined && previous !== entry.seq) throw tampered(`${item.operationId} appears in two final indexes`);
          if (previous === undefined) operations++;
          seen.set(item.operationId, entry.seq);
        });
        indexes += 1;
      } finally { snapshot.close(); }
    }
    assertHeldDirectory(packed); assertHeldDirectory(root);
    return Object.freeze({ indexes, operations });
  } catch (error) { failed = true; failure = error; throw error; }
  finally {
    seen.clear();
    const errors: unknown[] = [];
    try { closeHeldChecked(packed); } catch (error) { errors.push(error); }
    try { work.close(); } catch (error) { errors.push(error); }
    if (errors.length !== 0) {
      const primary = failed ? failure : errors.shift();
      if (errors.length !== 0) {
        if (primary instanceof Error && Object.isExtensible(primary)) {
          const existing = (primary as Error & { cleanupErrors?: unknown }).cleanupErrors;
          Object.defineProperty(primary, 'cleanupErrors', { value: Object.freeze([...(Array.isArray(existing) ? existing : []), ...errors]), configurable: true });
        } else throw new AggregateError([primary, ...errors], 'PACKED_AND_CLOSE_FAILED');
      }
      throw primary;
    }
  }
}
