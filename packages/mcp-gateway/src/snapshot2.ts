import {packedItemRequestFor} from './record-lookup.ts';
import {algorithmFor} from './data.ts';
import type {openCommonInspectHistoryFacts} from './inspect-history-facts.ts';
import {requireLiveInspectFacts} from './inspect-history-facts.ts';
import type {InspectPackedFacts} from './inspect-facts-types.ts';
import {borrowCommandBuffers,borrowCommandText,recordCommandListEntries} from './command-buffer-accounting.ts';
import {throwWithCleanup} from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import {heldDescriptorStats,submitRecordSync} from './record-sync.ts';
/**
 * Private snapshot /2 (B2-PACKING-06 §7.2; B3 spec r3 §15.4; SNAPSHOT2-CHOICES-02, -03 and -04, ruled 11 Nov 2026).
 * operations.ts's snapshotCase and verifySnapshot call these; /1 snapshots are still verified there.
 *
 * Layout: the history, its companions and gateway.json at the top; the record directory's own tree mirrored under records/
 * (live orphans included, D1); packed/ under records/packed/; the manifest snapshot.jsonl.
 * Manifest (02 S4, 04 D2): UTF-8, each line exactly canonicalEncode(value) + LF, at most 4,096 bytes. A header; then one
 * line per directory below records/ ({path, directory: true}, before what it holds) and per file ({path, bytes, sha256});
 * then a trailer {files: n, sha256OfLines} over the header and every entry line, each with its LF. n + 1 <= T(H, A).
 * Every walk is root-anchored with held no-follow descriptors (D3, anchored-walk.ts), on both sides.
 */
import { closeSync, fsyncSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { canonicalEncode, isIdentifier, type HistoryHead, type ReplayState } from "@ramex-labs/irontrellis";
import { dedicatedBuffer, stagingBuffer } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { GatewayError, check, codeOf, fieldsOf, withFields, withInner } from "./data.ts";
import { checkPlannedFile, betweenPlanWalks, closeHeld, children, createChildDirectory, createChildFile, heldChunks, heldPath, inspectStat, lookFailed, openChildDirectory, openChildFile, openRoot, readHeldFile, segmentSafe, streamHeldFile, syncHeld, writeAllHeld, type Expected, type HeldDirectory, type OpenedFile } from "./anchored-walk.ts";
import { parseGatewayConfig, storageBindingOf, type GatewayConfigFile } from "./config.ts";
import { MAX_INDEX_BYTES, MAX_SEGMENT_BYTES, decodeSegment, parseIndex, parsePackedName, type DecodedItem } from "./pack-format.ts";
import { captureAgreementListPeak, captureNamespaceListCensus, checkAgreement, defaultAllowance, loadNamespace, packedBound, type Namespace } from "./packed-namespace.ts";
import { BARRIER_RECORDS_PER_CALL, LEASE_NAMES, storageCensus, captureCensusListPeak, type Census, type CensusCollection, type CensusFile, type CensusTree } from "./storage-census.ts";
import { CensusDirectoryList, CensusFileList } from "./census-list.ts";
import { comparePaths } from "./census-order.ts";
import { parseStrictJson } from "./strict-json.ts";
import { checkLooseCopy, type ListedRecord } from "./snapshot-records.ts";
import { slotStorageIds, stateView, factsView, verifyItem, RequestMismatch } from "./verify-family.ts";

export const SNAPSHOT2_VERSION = "irontrellis-private-snapshot/2";
export const SNAPSHOT2_MANIFEST = "snapshot.jsonl";
const LINE_MAX = 4096;
const RECORD_FILE_LIMIT = 131072;
const MANIFEST_LIMIT = 2 ** 40;

/** 02 S6 / Astra-Sec item 1: T(H, A) = 8 + packed(A) + 1,031·H + 4,096. */
export const snapshotBound = (admissions: number, allowance: number): number => 8 + packedBound(allowance) + 1031 * admissions + 4096;
const invalid = (detail: string, reason?: string): GatewayError => new GatewayError("SNAPSHOT_INVALID", false, detail, reason);
const unsupported = (detail: string, reason: string): GatewayError => new GatewayError("SNAPSHOT_UNSUPPORTED", false, `${detail}; nothing was written.`, reason);

// ---------------------------------------------------------------- the slot (04 D4)
/** The slot's current storage id in the history (its last STORAGE_GENERATION_ADVANCED), or undefined. */
function currentStorageId(state: ReplayState, slot: string): string | undefined {
  let id: string | undefined;
  for (const e of state.events) { const d = e.data as Readonly<Record<string, unknown>>; if (e.type === "STORAGE_GENERATION_ADVANCED" && d.slot === slot) id = d.storageId as string; }
  return id;
}
/** D4: the slot of a gateway.json whose storage binding is valid at `state`'s head, or null (no binding, or not valid there). */
export function boundSlot(config: GatewayConfigFile | undefined, state: ReplayState): string | null {
  if (config === undefined) return null;
  const binding = storageBindingOf(config);
  if (!isIdentifier(binding.slot) || binding.id === undefined || currentStorageId(state, binding.slot) !== binding.id) return null;
  return binding.slot;
}

// ---------------------------------------------------------------- the anchored tree
/** The record directory as a census tree over held no-follow descriptors; any link or odd entry refuses (D1, D3). */
function anchoredTree(root: HeldDirectory, held: Map<string, HeldDirectory>): CensusTree {
  const dirAt = (path: string): HeldDirectory => {
    if (path === "") return root;
    let d = held.get(path);
    if (d === undefined) {
      const i = path.lastIndexOf("/"), parent = dirAt(i < 0 ? "" : path.slice(0, i));
      d = openChildDirectory(parent, i < 0 ? path : path.slice(i + 1));
      held.set(path, d);
    }
    return d;
  };
  return Object.freeze({
    children: (path: string) => children(dirAt(path)),
    // MR-185: the path is a named field, not part of the detail.
    other(path: string) { throw withFields(new GatewayError("PRIVATE_FILE_INVALID", false, "a file in the record directory is a link or not a regular file or directory; nothing was written."), { path }); },
    dirAt,
  }) as CensusTree & { dirAt: (path: string) => HeldDirectory };
}
const parentAndName = (path: string): [string, string] => { const i = path.lastIndexOf("/"); return i < 0 ? ["", path] : [path.slice(0, i), path.slice(i + 1)]; };

// ---------------------------------------------------------------- plan (nothing is written before it returns)
const planListReaders=new WeakMap<object,()=>Readonly<{files:number;directories:number;heldDirectories:number;plannedFiles:number;packedNames:number;entries:number}>>();
const releasedPlans=new WeakSet<object>();
const copyListPeaks=new WeakMap<object,number>();
const planningListPeaks=new WeakMap<object,number>();
/** Completed planning phase only, while the caller's companion-name set is live. */
export function captureSnapshotPlanningListPeak(plan:unknown):number{
 captureSnapshotPlanListEntries(plan);
 const count=planningListPeaks.get(plan as object);if(count===undefined)throw invalid('snapshot planning has not completed','MEMORY_OWNER_UNAVAILABLE');return count;
}
export function captureSnapshotCopyListPeak(plan:unknown):number{
 captureSnapshotPlanListEntries(plan);
 const count=copyListPeaks.get(plan as object);if(count===undefined)throw invalid('snapshot copy has not completed','MEMORY_OWNER_UNAVAILABLE');return count;
}
/** Retained plan collections only; transient planning and copy lists are separate. */
export function captureSnapshotPlanListEntries(owner:unknown){
 if(typeof owner!=='object'||owner===null||releasedPlans.has(owner))throw invalid('snapshot plan list owner unavailable','MEMORY_OWNER_UNAVAILABLE');
 const read=planListReaders.get(owner);if(read===undefined)throw invalid('snapshot plan list owner unavailable','MEMORY_OWNER_UNAVAILABLE');
 return read();
}
export type SnapshotPlan = Readonly<{
  root: HeldDirectory; held: Map<string, HeldDirectory>; tree: CensusTree & { dirAt: (path: string) => HeldDirectory };
  census: Census; lists: CensusLists; packedDirectory: boolean; packedHeld: HeldDirectory | undefined; planned: ReadonlyMap<string, PlannedFile>;
  packed: readonly string[]; slot: string | null; admissions: number; allowance: number; bound: number; lines: number;
}>;
/** The census's files and directories, packed (census-list.ts) right after the census is taken. */
export type CensusLists = Readonly<{ files: CensusFileList; directories: CensusDirectoryList }>;
/** Packs a census's lists in their UTF-8 path order, then empties the census's own arrays (the census keeps its counts and its
 * identity, which the memory figures are keyed by). From here on the plan and the copy read only the packed lists. */
export function packCensusLists(census: Census): CensusLists {
  const files = new CensusFileList(), directories = new CensusDirectoryList();
  let index = 0;
  const barrierNames = census.barrierNames;
  for (const directory of census.directories) {
    directories.push(directory);
    if (barrierNames === undefined) continue;
    const leaves = barrierNames.get(directory);
    if (leaves === undefined) continue;
    // Admitted barrier folders have fixed-width ASCII stems, so their directory
    // order is also the order of their leaf ranges. Merge the other files in.
    for (const name of leaves) {
      const path = `${directory}/${name}`;
      while (index < census.files.length && comparePaths(census.files[index]!.path, path) < 0) {
        const file = census.files[index++]!;
        files.push(file.path, file.kind);
      }
      files.push(path, "barrier");
    }
    barrierNames.delete(directory);
  }
  for (; index < census.files.length; index++) {
    const file = census.files[index]!;
    files.push(file.path, file.kind);
  }
  (census.files as CensusFile[]).length = 0; (census.directories as string[]).length = 0;
  return Object.freeze({ files, directories });
}
/** The bytes of packed census lists (their chunks' full capacities). */
export function captureCensusListsBytes(lists: CensusLists): number { return lists.files.allocatedBytes + lists.directories.allocatedBytes; }
/** A packed file as the plan saw it (device, inode, size, change and modification times), so the copy reads the same file. */
type PlannedFile = Readonly<{ dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint }>;
const PACKED_DIR = "packed";
const identityOf = (s: Readonly<{ dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint }>): PlannedFile =>
  Object.freeze({ dev: s.dev, ino: s.ino, size: s.size, mtimeNs: s.mtimeNs, ctimeNs: s.ctimeNs });
const sameIdentity = (a: PlannedFile, b: PlannedFile): boolean => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
const packedCap = (kind: string): number => (kind === "segment" || kind === "temporary" ? MAX_SEGMENT_BYTES : kind === "index" || kind === "pending" ? MAX_INDEX_BYTES : 4096);
/**
 * The pre-pass (02 S5, 04 D1 to D5). Every refusal happens here, before the target exists: unsafe entries, the orphan and
 * per-call caps, an interrupted pack (PACK_RECOVERY_NEEDED), packed records without a valid gateway.json binding
 * (CONFIGURATION_REQUIRED), §3.9 and §10.1 over packed/, and n + 1 <= T(H, A) (SNAPSHOT_TOO_LARGE).
 */
/**
 * Astra-Sec 203124Z: compare two name sets in linear time (one Set per side, each name looked up once). Returns the first
 * name present in `expected` but not in `actual` (missing) and the first present in `actual` but not in `expected` (extra);
 * a duplicate inside either side is reported too, since a directory listing never repeats a name.
 */
export function compareNameSets(expected: Iterable<string>, actual: Iterable<string>, observe?: (entries:number)=>void): Readonly<{ missing?: string; extra?: string; duplicate?: string }> {
  const want = new Set<string>(), have = new Set<string>();
  for (const n of expected) { if (want.has(n)) return Object.freeze({ duplicate: n }); want.add(n); }
  for (const n of actual) { if (have.has(n)) return Object.freeze({ duplicate: n }); have.add(n); }
  observe?.(want.size+have.size);
  for (const n of want) if (!have.has(n)) return Object.freeze({ missing: n });
  for (const n of have) if (!want.has(n)) return Object.freeze({ extra: n });
  return Object.freeze({});
}
const walkChanged = (delta: ReturnType<typeof compareNameSets>, when: string): void => {
  const name = delta.missing ?? delta.extra ?? delta.duplicate;
  if (name === undefined) return;
  const how = delta.missing !== undefined ? "vanished" : delta.extra !== undefined ? "appeared" : "is listed twice";
  throw new GatewayError("WALK_CHANGED", false, `records/packed/${name.slice(0, 80)} ${how} ${when}`);
};
export function planSnapshot(storage:string,state:ReplayState,slot:string|null,topFiles:number):SnapshotPlan {
 return planSnapshotUsing(storage,state.eventHistoryHashes[0] as string,state.intentAdmissions.size,slot,topFiles,tree=>storageCensus(tree,state,LEASE_NAMES,"snapshot"),state);
}
export function planSnapshotFacts(storage:string,facts:InspectPackedFacts&Readonly<{census(tree:CensusTree,skip:readonly string[],collect:CensusCollection):Census}>,slot:string|null,topFiles:number):SnapshotPlan {
 requireLiveInspectFacts(facts);
 return planSnapshotUsing(storage,facts.identity.historyId,facts.identity.admissions,slot,topFiles,tree=>facts.census(tree,LEASE_NAMES,"snapshot"),undefined,facts);
}
function planSnapshotUsing(storage:string,historyId:string,admissions:number,slot:string|null,topFiles:number,censusFrom:(tree:CensusTree)=>Census,state?:ReplayState,facts?:InspectPackedFacts):SnapshotPlan {
  const root = openRoot(storage), held = new Map<string, HeldDirectory>(), tree = anchoredTree(root, held) as SnapshotPlan["tree"];
  try {
    const census = censusFrom(tree), censusPeak = captureCensusListPeak(census), lists = packCensusLists(census);
    // Every file is opened and checked now (one link, private, regular, within its cap), so an unsafe one refuses here.
    for (const f of lists.files) { const [dir, name] = parentAndName(f.path); checkPlannedFile(tree.dirAt(dir), name, RECORD_FILE_LIMIT); }
    // The copy's bound on one manifest line, before anything is written. A path character takes at most 6 bytes in a line.
    const long = (path: string): boolean => (path.length + 32) * 6 > LINE_MAX;
    for (const d of lists.directories) if (long(d)) encodeLine({ path: `records/${d}`, directory: true });
    for (const f of lists.files) if (long(f.path)) { const [dir, name] = parentAndName(f.path); encodeLine({ path: `records/${f.path}`, bytes: Number(inspectStat(tree.dirAt(dir), name).size), sha256: "0".repeat(64) }); }
    // 69e3565+1 (Astra-Sec 170951Z): the packed semantics are planned through the held packed/ directory that the copy then
    // reads from. Each packed file's identity is recorded at the plan; every read the loader makes is bound to it, and the
    // copy refuses WALK_CHANGED for any file that is not that same unchanged file (a restored swap is the CHOICES-05 residual).
    let namespace: Namespace | undefined, packedHeld: HeldDirectory | undefined;
    const planned = new Map<string, PlannedFile>(), walked = new Set<string>();
    let planningPeak=censusPeak+held.size;
    const observePlanning=(temporary=0)=>{const count=lists.files.length+lists.directories.length+held.size+planned.size+walked.size+temporary;if(!Number.isSafeInteger(count))throw invalid('snapshot planning count unavailable','PROJECTION_UNSUPPORTED');planningPeak=Math.max(planningPeak,count);};
    let packedDirectoryFound=false;
    // Exhaust the iterator, as the old spread did: later walk errors still refuse.
    for (const entry of children(root)) if(entry.name===PACKED_DIR)packedDirectoryFound=true;
    if (packedDirectoryFound) {
      packedHeld = openChildDirectory(root, PACKED_DIR);
      held.set(`\u0000${PACKED_DIR}`, packedHeld);
      for (const c of children(packedHeld)) {
        walked.add(c.name); // every name, whatever it is (3e45156+1: the full namespace, not only the recognized files)
        const parsed = parsePackedName(c.name);
        // Anything else (an unknown name, a directory, a pending index or temporary) is named and refused by the loader or below.
        if (c.kind !== "file" || parsed === undefined || parsed.kind === "pending" || parsed.kind === "temporary") continue;
        const file = openChildFile(packedHeld, c.name, packedCap(parsed.kind));
        try { planned.set(c.name, identityOf(file.stats)); } finally { closeSync(file.fd); }
      }
      betweenPlanWalks(heldPath(packedHeld)); // a test's hook between the plan's two walks of packed/ (published: inert)
      const reader = (name: string, cap: number): Buffer => {
        const file = openChildFile(packedHeld!, name, cap);
        try {
          const want = planned.get(name);
          if (want === undefined || !sameIdentity(want, identityOf(file.stats))) throw new GatewayError("WALK_CHANGED", false, `records/packed/${name} changed while the snapshot was planned`);
          const bytes = dedicatedBuffer(file.size); let offset = 0;
          const release=borrowCommandBuffers([bytes]);
          try {
            streamHeldFile(file, (chunk) => { bytes.set(chunk, offset); offset += chunk.length; });
            return bytes;
          } finally { release(); }
        } finally { closeSync(file.fd); }
      };
      try { namespace = loadNamespace(heldPath(packedHeld), admissions, { historyId, slot }, true, reader); }
      catch (error) { if (error instanceof GatewayError && error.reason === "HIGH_WATER_INVALID" && slot === null) throw unsupported("the case has packed records and no gateway.json with a valid storage binding (pass --config <gateway.json>)", "CONFIGURATION_REQUIRED"); throw error; }
      observePlanning(captureNamespaceListCensus(namespace).peakEntries);
      checkAgreement(heldPath(packedHeld), namespace, { historyId, slot, ...(state===undefined?{}:{state}),...(facts===undefined?{}:{facts}) }, reader);
      observePlanning(namespace.entries.length+captureAgreementListPeak(namespace));
      // 3e45156+1 (Astra-Review 192539Z, Astra-Sec 192638Z): the first walk and the loader's walk saw the same full namespace,
      // pending indexes, temporaries and every other name included, before any of them is judged below.
      walkChanged(compareNameSets(walked, (function*(){for(const entry of namespace!.entries)yield entry.name;})(),count=>observePlanning(namespace!.entries.length+count)), "while the snapshot was planned");
    }
    const listing = namespace?.entries ?? [];
    if (listing.length > 0 && slot === null) throw unsupported("the case has packed records and no gateway.json whose storage binding is valid at this history's head (pass --config <gateway.json>)", "CONFIGURATION_REQUIRED");
    const finals = new Set<number>();
    let segments = 0;
    for(const entry of listing)if(entry.kind==='index')finals.add(entry.seq);else if(entry.kind==='segment')segments+=1;
    for (const e of listing) {
      if (e.kind === "pending" || e.kind === "temporary") throw unsupported(`packed/${e.name} is left from an interrupted pack. Run irontrellis-mcp-ops pack --config <gateway.json> (it finishes or rolls back the batch), then take the snapshot again`, "PACK_RECOVERY_NEEDED");
      if (e.kind === "segment" && !finals.has(e.seq)) throw unsupported(`packed/${e.name} has no final index (an interrupted pack). Run irontrellis-mcp-ops pack --config <gateway.json>, then take the snapshot again`, "PACK_RECOVERY_NEEDED");
    }
    // Every segment has its final index (above), so fewer segments than indexes means that a segment is gone: verify would refuse that copy.
    if (segments < finals.size) {
      const lost = listing.find((e) => e.kind === "index" && !listing.some((s) => s.kind === "segment" && s.seq === e.seq))!;
      throw new GatewayError("PACK_TAMPERED", false, `packed/${lost.name} is there and its segment seg-${String(lost.seq).padStart(8, "0")}.jsonl is missing; verify would refuse this snapshot`, "SEGMENT_MISSING");
    }
    const allowance = namespace?.allowance ?? defaultAllowance(admissions), bound = snapshotBound(admissions, allowance);
    const packed = listing.map((e) => e.name);
    const recordPaths = census.entries + (namespace === undefined ? 0 : 1 + packed.length);
    const lines = topFiles + recordPaths;
    check(lines + 1 <= bound, "SNAPSHOT_TOO_LARGE", `the case holds ${lines} entries; a snapshot of a history with ${admissions} admissions holds at most ${bound - 1} besides its manifest. Nothing was written.`);
    // e023d99+1 (Astra-Review 183146Z): what the identity walk recorded, what the loader listed and what the copy copies are
    // one set. A recorded name the loader did not list vanished between the walks; a listed name that was not recorded appeared.
    walkChanged(compareNameSets(planned.keys(), packed,count=>observePlanning(listing.length+finals.size+packed.length+count)), "while the snapshot was planned");
    const plan=Object.freeze({ root, held, tree, census, lists, packedDirectory: namespace !== undefined, packedHeld, planned, packed, slot, admissions, allowance, bound, lines });
    planListReaders.set(plan,()=>{
      const counts={files:lists.files.length,directories:lists.directories.length,heldDirectories:held.size,plannedFiles:planned.size,packedNames:packed.length};
      const entries=Object.values(counts).reduce((a,b)=>a+b,0);
      if(!Number.isSafeInteger(entries)||entries<0)throw invalid('snapshot plan list count unavailable','PROJECTION_UNSUPPORTED');
      return Object.freeze({...counts,entries});
    });
    observePlanning(listing.length+finals.size+packed.length);
    planningListPeaks.set(plan,planningPeak);
    recordCommandListEntries(recordPaths);
    return plan;
  } catch (error) { releasePlan({ root, held }); throw error; }
}
export function releasePlan(plan: Readonly<{ root: HeldDirectory; held: Map<string, HeldDirectory> }>): void {
  releasedPlans.add(plan);
  for (const d of plan.held.values()) closeHeld(d);
  closeHeld(plan.root);
}

// ---------------------------------------------------------------- copy and manifest
/** Copy one held file into a held directory (created there, never by path), hashing as it goes (04aa0cb+1, IMPL-02). */
export function copyHeld(opened: OpenedFile, into: HeldDirectory, name: string): Readonly<{ bytes: number; sha256: string }> {
  const out = createChildFile(into, name);
  try { const r = streamHeldFile(opened, (chunk) => writeAllHeld(out, chunk)); fsyncSync(out); return r; } finally { closeSync(out); }
}
export type ManifestWriter = Readonly<{ file(path: string, bytes: number, sha256: string): void; directory(path: string): void; finish(): number; closeIncomplete(): void }>;
const encodeLine = (value: unknown): Buffer => {
  const text = `${canonicalEncode(value)}\n`, releaseText=borrowCommandText(text);
  try {
    const line=stagingBuffer(text), releaseLine=borrowCommandBuffers([line]);
    try {check(line.length <= LINE_MAX,"SNAPSHOT_TOO_LARGE",`a manifest line would be ${line.length} bytes; the limit is ${LINE_MAX}`);return line;}
    finally {releaseLine();}
  } finally {releaseText();}
};
/** snapshot.jsonl as a stream: the header now, a line per entry, the trailer at finish (then fsync). */
export function openManifest(target: HeldDirectory, header: Readonly<{ head: HistoryHead; admissions: number; allowance: number; bound: number; slot: string | null }>): ManifestWriter {
  const fd = createChildFile(target, SNAPSHOT2_MANIFEST);
  const lines = createHash("sha256");
  let count = 0, closed = false;
  const write = (line: Buffer, hashed: boolean): void => { const release=borrowCommandBuffers([line]);try {if (hashed) lines.update(line); writeAllHeld(fd, line);}finally {release();} };
  try {
    write(encodeLine({ version: SNAPSHOT2_VERSION, head: { hash: header.head.hash, position: header.head.position, canonicalTime: header.head.canonicalTime }, admissions: header.admissions, allowance: header.allowance, bound: header.bound, slot: header.slot, restoreAuthorized: false }), true);
  } catch (error) { closeSync(fd); throw error; }
  const entry = (value: unknown): void => { count += 1; check(count + 1 <= header.bound, "SNAPSHOT_TOO_LARGE"); write(encodeLine(value), true); };
  return Object.freeze({
    file(p: string, bytes: number, sha256: string) { entry({ path: p, bytes, sha256 }); },
    directory(p: string) { entry({ path: p, directory: true }); },
    closeIncomplete() {
      if (closed) return;
      closed = true;
      closeSync(fd);
    },
    finish() {
      if (closed) return count;
      closed = true;
      try { write(encodeLine({ files: count, sha256OfLines: lines.digest("hex") }), false); fsyncSync(fd); } finally { closeSync(fd); }
      return count;
    },
  });
}
/** Copy the plan's records/ tree into the held `records` directory (directories first, parents before children, each created
 * relative to its held parent), listing each entry; every directory created is fsynced through its descriptor, then closed.
 * Without a window the copy is serial: each file is copied, synced, listed and closed before the next one is opened. With a
 * window (1 to RECORD_SYNC_WINDOW_MAX) it returns a generator that keeps up to that many record syncs in flight (see
 * copyRecordsWindowed); the caller drives it, waiting for each promise it yields before resuming it. */
export function copyRecords(plan: SnapshotPlan, records: HeldDirectory, manifest: ManifestWriter, assertLease: () => void): void;
export function copyRecords(plan: SnapshotPlan, records: HeldDirectory, manifest: ManifestWriter, assertLease: () => void, window: number): Generator<Promise<void>, void, void>;
export function copyRecords(plan: SnapshotPlan, records: HeldDirectory, manifest: ManifestWriter, assertLease: () => void, window?: number): void | Generator<Promise<void>, void, void> {
  if (window !== undefined) return copyRecordsWindowed(plan, records, manifest, assertLease, window);
  copyListPeaks.delete(plan); // A failed later attempt cannot expose an earlier completion.
  const made = new Map<string, HeldDirectory>([["", records]]);
  let peak=planningListPeaks.get(plan)??0;
  const observe=(temporary:number)=>{const total=captureSnapshotPlanListEntries(plan).entries+made.size+temporary;if(!Number.isSafeInteger(total))throw invalid('snapshot copy count unavailable','PROJECTION_UNSUPPORTED');peak=Math.max(peak,total);};
  try {
    for (const d of plan.lists.directories) { const [parent, name] = parentAndName(d); made.set(d, createChildDirectory(made.get(parent)!, name)); manifest.directory(`records/${d}`); }
    for (const f of plan.lists.files) {
      assertLease();
      const [dir, name] = parentAndName(f.path), opened = openChildFile(plan.tree.dirAt(dir), name, RECORD_FILE_LIMIT);
      try { const r = copyHeld(opened, made.get(dir)!, name); manifest.file(`records/${f.path}`, r.bytes, r.sha256); } finally { closeSync(opened.fd); }
    }
    if (plan.packedDirectory) {
      const into = createChildDirectory(records, "packed");
      made.set("packed", into);
      manifest.directory("records/packed");
      // The held packed/ the plan loaded (69e3565+1): each file must still be the file the plan recorded.
      const packedDir = plan.packedHeld!;
      const sameAsPlanned = (when: string): void => {
        // every name: a pending index or temporary appearing is a change too
        walkChanged(compareNameSets(plan.packed, (function*(){for(const entry of children(packedDir))yield entry.name;})(), observe), `between the plan and the copy (${when})`);
      };
      sameAsPlanned("before the copy");
      for (const name of plan.packed) {
        assertLease();
        const opened = openChildFile(packedDir, name, packedCap(parsePackedName(name)!.kind));
        try {
          const want = plan.planned.get(name);
          if (want === undefined || !sameIdentity(want, identityOf(opened.stats))) throw new GatewayError("WALK_CHANGED", false, `records/packed/${name} changed between the plan and the copy`);
          const r = copyHeld(opened, into, name); manifest.file(`records/packed/${name}`, r.bytes, r.sha256);
        } finally { closeSync(opened.fd); }
      }
      sameAsPlanned("after the copy");
    }
    observe(0);
    // Same reverse creation order without a second directory-wide array.
    if(plan.packedDirectory)syncHeld(made.get('packed')!);
    for(const d of plan.lists.directories.reversed())syncHeld(made.get(d)!);
    copyListPeaks.set(plan,peak);
  } finally { for (const [path, d] of made) if (path !== "") closeHeld(d); }
}
/** The most record syncs a windowed copy may keep in flight. */
export const RECORD_SYNC_WINDOW_MAX = 64;
/** One planned file of a windowed copy. The slot exists before anything is opened and owns each descriptor from the moment
 * it is opened until its single close. */
type SyncSlot = {
  readonly path: string; readonly planned: PlannedFile | undefined;
  source: OpenedFile | undefined; sourceOpen: boolean;
  target: number | undefined; targetOpen: boolean;
  copied: Readonly<{ bytes: number; sha256: string }> | undefined;
  state: "pending" | "synced" | "failed"; error: unknown; settled: Promise<void> | undefined;
};
/**
 * copyRecords with up to `window` record syncs in flight. Each file is opened, checked, copied and hashed synchronously, in
 * plan order, exactly as the serial copy does; only the copy's fsync is submitted asynchronously, through a completion that
 * is installed before the call and never throws. Then, in plan order and only once a file's sync has settled: its target is
 * closed, the file is checked again (stillTheCopiedFile), its manifest line is written, its source is closed. The window is drained (every submitted sync joined, every slot
 * finished) before the packed directory's line and checks and before the closing directory syncs, so the manifest bytes are
 * the serial copy's. After any failure nothing more is opened or submitted, every submitted sync is still joined, each
 * descriptor is closed once (a target only after its sync settled), no manifest line follows the failure, and the first
 * failure in plan order is thrown with any later ones attached. Every promise it yields resolves; none rejects.
 */
function* copyRecordsWindowed(plan: SnapshotPlan, records: HeldDirectory, manifest: ManifestWriter, assertLease: () => void, window: number): Generator<Promise<void>, void, void> {
  if (!Number.isSafeInteger(window) || window < 1 || window > RECORD_SYNC_WINDOW_MAX) throw new RangeError(`a record sync window is 1 to ${RECORD_SYNC_WINDOW_MAX}`);
  copyListPeaks.delete(plan); // A failed later attempt cannot expose an earlier completion.
  const made = new Map<string, HeldDirectory>([["", records]]);
  let peak=planningListPeaks.get(plan)??0;
  const observe=(temporary:number)=>{const total=captureSnapshotPlanListEntries(plan).entries+made.size+temporary;if(!Number.isSafeInteger(total))throw invalid('snapshot copy count unavailable','PROJECTION_UNSUPPORTED');peak=Math.max(peak,total);};
  const slots: SyncSlot[] = [], errors: unknown[] = [];
  let stopped = false;
  const fail = (error: unknown): void => { errors.push(error); stopped = true; };
  const closeTarget = (slot: SyncSlot): void => { if (!slot.targetOpen) return; slot.targetOpen = false; try { closeSync(slot.target!); } catch (error) { fail(error); } };
  const closeSource = (slot: SyncSlot): void => { if (!slot.sourceOpen) return; slot.sourceOpen = false; try { closeSync(slot.source!.fd); } catch (error) { fail(error); } };
  /** Finish the oldest slot, whose sync has settled or was never submitted: target close, manifest line, source close. */
  const finishOldest = (): void => {
    const slot = slots.shift()!;
    if (slot.state === "failed") fail(slot.error);
    closeTarget(slot);
    if (errors.length === 0 && slot.state === "synced") {
      try { stillTheCopiedFile(slot, assertLease); manifest.file(slot.path, slot.copied!.bytes, slot.copied!.sha256); } catch (error) { fail(error); }
    }
    closeSource(slot);
  };
  const finishSettled = (): void => { while (slots.length !== 0 && slots[0]!.state !== "pending") finishOldest(); };
  function* waitForRoom(room: number): Generator<Promise<void>, void, void> {
    while (slots.length > room) { const oldest = slots[0]!; if (oldest.state === "pending") yield oldest.settled!; else finishOldest(); }
  }
  const copyFile = (path: string, from: HeldDirectory, name: string, cap: number, into: HeldDirectory, planned: PlannedFile | undefined): void => {
    const slot: SyncSlot = { path, planned, source: undefined, sourceOpen: false, target: undefined, targetOpen: false, copied: undefined, state: "pending", error: undefined, settled: undefined };
    slots.push(slot);
    try {
      slot.source = openChildFile(from, name, cap); slot.sourceOpen = true;
      if (planned !== undefined && !sameIdentity(planned, identityOf(slot.source.stats))) throw new GatewayError("WALK_CHANGED", false, `records/packed/${name} changed between the plan and the copy`);
      slot.target = createChildFile(into, name); slot.targetOpen = true;
      slot.copied = streamHeldFile(slot.source, (chunk) => writeAllHeld(slot.target!, chunk));
    } catch (error) { slot.state = "failed"; slot.error = error; stopped = true; return; }
    let settle!: () => void;
    slot.settled = new Promise<void>((resolve) => { settle = resolve; });
    const completion = (error: NodeJS.ErrnoException | null): void => {
      if (slot.state !== "pending") return;
      if (error === null || error === undefined) slot.state = "synced"; else { slot.state = "failed"; slot.error = error; }
      settle();
    };
    // A submission that throws was not accepted: this slot fails, and nothing further is submitted.
    try { submitRecordSync(slot.target, completion); } catch (error) { slot.state = "failed"; slot.error = error; stopped = true; settle(); }
  };
  let stop: { error: unknown } | undefined;
  try {
    try {
      for (const d of plan.lists.directories) { const [parent, name] = parentAndName(d); made.set(d, createChildDirectory(made.get(parent)!, name)); manifest.directory(`records/${d}`); }
      for (const f of plan.lists.files) {
        yield* waitForRoom(window - 1);
        if (stopped) break;
        assertLease();
        const [dir, name] = parentAndName(f.path);
        copyFile(`records/${f.path}`, plan.tree.dirAt(dir), name, RECORD_FILE_LIMIT, made.get(dir)!, undefined);
        finishSettled();
      }
      yield* waitForRoom(0);
      if (!stopped && plan.packedDirectory) {
        const into = createChildDirectory(records, "packed");
        made.set("packed", into);
        manifest.directory("records/packed");
        const packedDir = plan.packedHeld!;
        const sameAsPlanned = (when: string): void => {
          walkChanged(compareNameSets(plan.packed, (function*(){for(const entry of children(packedDir))yield entry.name;})(), observe), `between the plan and the copy (${when})`);
        };
        sameAsPlanned("before the copy");
        for (const name of plan.packed) {
          yield* waitForRoom(window - 1);
          if (stopped) break;
          assertLease();
          copyFile(`records/packed/${name}`, packedDir, name, packedCap(parsePackedName(name)!.kind), into, plan.planned.get(name) ?? MISSING_PLAN);
          finishSettled();
        }
        yield* waitForRoom(0);
        if (!stopped) sameAsPlanned("after the copy");
      }
      if (!stopped) {
        observe(0);
        if(plan.packedDirectory)syncHeld(made.get('packed')!);
        for(const d of plan.lists.directories.reversed())syncHeld(made.get(d)!);
        copyListPeaks.set(plan,peak);
      }
    } catch (error) { stop = { error }; stopped = true; }
    yield* waitForRoom(0);
    if (stop !== undefined) errors.push(stop.error);
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), "SNAPSHOT_COPY_FAILED");
  } finally { for (const [path, d] of made) if (path !== "") closeHeld(d); }
}
const syncedChange = (path: string, what: string): GatewayError => new GatewayError("WALK_CHANGED", false, `${path} ${what} while its copy was being synced; nothing further was listed. Take the snapshot again with every writer of this directory stopped.`);
/**
 * A windowed file, after its sync has settled and before its manifest line (in plan order): the lease is still held; the
 * source descriptor is still the file that was copied (device, inode, size, mode, one link, modification time); its name
 * still names that file, under the held chain; and a packed file is still the one the plan recorded (its change time too).
 * The serial copy lists each file right after its own checks, so it needs none of this.
 */
function stillTheCopiedFile(slot: SyncSlot, assertLease: () => void): void {
  assertLease();
  const file = slot.source!, s = file.stats, now = heldDescriptorStats(file.fd);
  if (now.dev !== s.dev || now.ino !== s.ino || now.size !== s.size || now.mode !== s.mode || now.nlink !== 1n || now.mtimeNs !== s.mtimeNs) throw syncedChange(slot.path, "changed");
  let named: ReturnType<typeof inspectStat>;
  try { named = inspectStat(file.parent, file.name); }
  catch (error) { if (codeOf(error) === "WALK_CHANGED") throw error; throw syncedChange(slot.path, "stopped naming the file that was copied"); }
  if (named.dev !== s.dev || named.ino !== s.ino || !named.isFile()) throw syncedChange(slot.path, "stopped naming the file that was copied");
  if (slot.planned !== undefined && !sameIdentity(slot.planned, identityOf(now))) throw syncedChange(slot.path, "stopped being the file the plan recorded");
}
/** A planned identity no opened file has: a packed name the plan did not record is WALK_CHANGED at its open, as serially. */
const MISSING_PLAN: PlannedFile = Object.freeze({ dev: -1n, ino: -1n, size: -1n, mtimeNs: -1n, ctimeNs: -1n });

// ---------------------------------------------------------------- verify
type Layout = Readonly<{ kind: "top" | "record" | "packed"; cap: number }>;
/** Where a manifest path may be (02 S3 with 04 D1): a top file, any safe path under records/, or a §3.1 name in records/packed/. */
export function layoutOf(path: string, topFiles: Readonly<Record<string, number>>): Layout | undefined {
  if (Object.hasOwn(topFiles, path)) return { kind: "top", cap: topFiles[path]! };
  const parts = path.split("/");
  if (parts[0] !== "records" || parts.length < 2 || !parts.slice(1).every(segmentSafe)) return undefined;
  if (parts[1] === "packed") {
    if (parts.length !== 3) return undefined;
    const kind = parsePackedName(parts[2]!)?.kind;
    if (kind === "segment") return { kind: "packed", cap: MAX_SEGMENT_BYTES };
    if (kind === "index") return { kind: "packed", cap: MAX_INDEX_BYTES };
    if (kind === undefined || kind === "pending" || kind === "temporary") return undefined;
    return { kind: "packed", cap: 4096 };
  }
  if (parts.length === 2 && LEASE_NAMES.includes(parts[1]!)) return undefined;
  return { kind: "record", cap: RECORD_FILE_LIMIT };
}
type Rec = Readonly<Record<string, unknown>>;
const exactKeys = (value: unknown, keys: readonly string[]): value is Rec =>
  value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === [...keys].sort().join(",");
/** The manifest's lines, read through its held descriptor; each must be canonicalEncode(value) + LF, at most 4 KiB. */
function* manifestLines(file: OpenedFile): Generator<Readonly<{ bytes: Buffer; value: unknown }>> {
  const pending = dedicatedBuffer(LINE_MAX), canonical = dedicatedBuffer(LINE_MAX);
  let pendingBytes = 0;
  const releaseCarry=borrowCommandBuffers([pending, canonical]);
  try {
  const decode = (line: Buffer): unknown => {
    let value: unknown;
    try { value = parseStrictJson(line.subarray(0, line.length - 1), { maxBytes: LINE_MAX, maxDepth: 4, maxNodes: 64 }); } catch { throw invalid("a manifest line is not strict JSON (a duplicate key, a blank line or a malformed value)", "LINE_INVALID"); }
    let again: string;
    try { again = `${canonicalEncode(value)}\n`; } catch { throw invalid("a manifest line is not canonical JSON", "LINE_INVALID"); }
    const releaseText=borrowCommandText(again);
    try {
      if (Buffer.byteLength(again) !== line.length ||
          canonical.write(again, 0, line.length, "utf8") !== line.length ||
          canonical.compare(line, 0, line.length, 0, line.length) !== 0)
        throw invalid("a manifest line is not in its exact canonical form (CRLF, whitespace, key order or an extra byte)", "LINE_INVALID");
    } finally { releaseText(); }
    return value;
  };
  for (const chunk of heldChunks(file)) {
    for (let offset = 0; offset < chunk.length;) {
      const lf = chunk.indexOf(0x0a, offset), end = lf < 0 ? chunk.length : lf + 1;
      const count = end - offset;
      if (pendingBytes + count > LINE_MAX) throw invalid(`a manifest line is longer than ${LINE_MAX} bytes`, "LINE_INVALID");
      pending.set(chunk.subarray(offset, end), pendingBytes); pendingBytes += count; offset = end;
      if (lf >= 0) {
        // The consumer hashes the slice before resuming this generator.
        const line = pending.subarray(0, pendingBytes);
        yield { bytes: line, value: decode(line) };
        pendingBytes = 0;
      }
    }
  }
  if (pendingBytes > 0) throw invalid("the manifest does not end with a complete line (truncated or trailing bytes)", "TRAILING_BYTES");
  } finally { releaseCarry(); }
}
/** Private live-owner census. Covers manifest collections only, not packed semantic work. */
const manifestListReaders=new WeakMap<object,()=>Readonly<{files:number;directories:number;expected:number;heldDirectories:number;entries:number}>>();
export function captureVerifiedManifestListEntries(owner:unknown){
 if(typeof owner!=='object'||owner===null)throw invalid('manifest list owner unavailable','MEMORY_OWNER_UNAVAILABLE');
 const read=manifestListReaders.get(owner);if(read===undefined)throw invalid('manifest list owner unavailable','MEMORY_OWNER_UNAVAILABLE');
 return read();
}
/** The digest over the list's lines, as the first pass checked them. */
const manifestDigests = new WeakMap<object, string>();
/** The list's loose record files, read a second time: the same lines as in the first pass, or SNAPSHOT_MISMATCH at the end. */
export function* listedRecords(root: HeldDirectory, verified: object): Generator<ListedRecord> {
  const m = openChildFile(root, SNAPSHOT2_MANIFEST, MANIFEST_LIMIT), lines = createHash("sha256");
  try {
    for (const { bytes, value } of manifestLines(m)) {
      if (exactKeys(value, ["files", "sha256OfLines"])) continue;
      lines.update(bytes);
      if (exactKeys(value, ["path", "bytes", "sha256"]) && (value.path as string).startsWith("records/") && !(value.path as string).startsWith("records/packed/")) yield value as ListedRecord;
    }
    if (lines.digest("hex") !== manifestDigests.get(verified)) throw new GatewayError("SNAPSHOT_MISMATCH", false, "the snapshot's list changed while its records were compared");
  } finally { closeSync(m.fd); }
}
export type Verified2 = Readonly<{
  header: Readonly<{ head: HistoryHead; admissions: number; allowance: number; bound: number; slot: string | null }>;
  files: ReadonlyMap<string, number>; directories: ReadonlySet<string>; entries: number;
  /** 04aa0cb+1 (Astra-Sec 143004Z, Astra-Review IMPL-01): the top and packed files' manifest sizes and digests, and the listed
   * directories still held, so the semantic pass reads exactly the hashed bytes through the held tree; then release(). */
  expected: ReadonlyMap<string, Expected>; dirAt(path: string): HeldDirectory; release(): void;
}>;
/** Ordinary files need membership only. The common dense barrier numbers fit in
 * a bitmap. Out-of-range and noncanonical names retain their exact leaf spelling. */
class ManifestRecordNames {
  private barriers?: Uint32Array;
  private other?: Set<string>;

  static key(name: string): string | number {
    const match = /^barrier-(0|[1-9][0-9]{0,3})\.json$/.exec(name);
    if (!match) return name;
    const n = Number(match[1]);
    return n < BARRIER_RECORDS_PER_CALL ? n : name;
  }

  has(key: string | number): boolean {
    if (typeof key === "string") return this.other?.has(key) === true;
    return ((this.barriers?.[key >>> 5] ?? 0) & (1 << (key & 31))) !== 0;
  }

  add(key: string | number): void {
    if (typeof key === "number") {
      const bits = this.barriers ??= new Uint32Array(Math.ceil(BARRIER_RECORDS_PER_CALL / 32));
      const word = key >>> 5;
      bits[word] = bits[word]! | (1 << (key & 31));
    } else {
      // A substring can retain the full decoded JSON line. Copy its code units.
      (this.other ??= new Set()).add(Buffer.from(key, "utf16le").toString("utf16le"));
    }
  }
}

type ManifestDirectory = { handle: HeldDirectory; names: ManifestRecordNames | undefined };

/**
 * The manifest and the snapshot tree (02 S4, 04 D1 to D3). Byte-exact lines; closed shapes; a path listed twice, a path
 * outside the layout, a directory before its parent, an entry on disk not listed (an empty directory included), a listed
 * entry missing, a non-private, linked, hard-linked or non-regular file, a size or digest that differs, a missing or
 * edited trailer, reordered or truncated lines: each refuses. Derived fields are checked by the caller with the history.
 */
export function verifyManifest2(root: HeldDirectory, topFiles: Readonly<Record<string, number>>): Verified2 {
  const held = new Map<string, ManifestDirectory>([["", { handle: root, names: undefined }]]), expected = new Map<string, Expected>();
  let kept = false;
  const dirAt = (path: string): HeldDirectory => {
    let d = held.get(path)?.handle;
    if (d === undefined) {
      const [parent, name] = parentAndName(path);
      try { d = openChildDirectory(dirAt(parent), name); } catch (error) { if (lookFailed(error)) throw error; throw withFields(invalid(`a listed directory is not a private directory that opens without a link (${codeOf(error) ?? "error"})`, "ENTRY_INVALID"), { path }); }
      held.set(path, { handle: d, names: undefined });
    }
    return d;
  };
  try {
    const m = openChildFile(root, SNAPSHOT2_MANIFEST, MANIFEST_LIMIT);
    const lines = createHash("sha256"), files = new Map<string, number>(), directories = new Set<string>(["records"]);
    // Top and packed files are read again during semantic verification. For every
    // other file the digest and size have served their purpose at the first read.
    // Keep just its leaf name under the held parent for duplicates and the disk walk.
    let fileCount = 0;
    const listedFile = (dir: string, name: string, path: string): boolean =>
      files.has(path) || held.get(dir)?.names?.has(ManifestRecordNames.key(name)) === true;
    // The manifest itself is read through its held descriptor (its chunks, then confirmFile).
    let header: Verified2["header"] | undefined, trailer: Rec | undefined, count = 0;
    try {
      for (const { bytes, value } of manifestLines(m)) {
        if (trailer !== undefined) throw invalid("the manifest has lines after its trailer", "TRAILER_MISMATCH");
        if (header === undefined) {
          if (!exactKeys(value, ["version", "head", "admissions", "allowance", "bound", "slot", "restoreAuthorized"]) || value.version !== SNAPSHOT2_VERSION || value.restoreAuthorized !== false ||
              !Number.isSafeInteger(value.admissions) || (value.admissions as number) < 0 || !Number.isSafeInteger(value.allowance) || (value.allowance as number) < 0 || (value.allowance as number) > 99_999_999 ||
              !Number.isSafeInteger(value.bound) || (value.bound as number) < 1 || !(value.slot === null || isIdentifier(value.slot)) || !exactKeys(value.head, ["hash", "position", "canonicalTime"]) ||
              typeof (value.head as Rec).hash !== "string" || !Number.isSafeInteger((value.head as Rec).position) || !Number.isSafeInteger((value.head as Rec).canonicalTime)) throw invalid("the manifest header is not a snapshot /2 header", "HEADER_INVALID");
          header = Object.freeze({ head: value.head as HistoryHead, admissions: value.admissions as number, allowance: value.allowance as number, bound: value.bound as number, slot: value.slot as string | null });
          lines.update(bytes);
          continue;
        }
        if (exactKeys(value, ["files", "sha256OfLines"])) { trailer = value; continue; }
        lines.update(bytes);
        count += 1;
        if (count + 1 > header.bound) throw invalid(`lists more than ${header.bound - 1} entries`, "BOUND_EXCEEDED");
        if (exactKeys(value, ["path", "directory"]) && value.directory === true && typeof value.path === "string") {
          const path = value.path, layout = layoutOf(path, topFiles);
          if (layout === undefined || layout.kind === "top" || (layout.kind === "packed" && path !== "records/packed")) {
            if (path !== "records/packed") throw withFields(invalid("lists a directory outside the snapshot layout", "PATH_OUTSIDE_LAYOUT"), { path: path.slice(0, 80) });
          }
          const [dir, name] = parentAndName(path);
          if (listedFile(dir, name, path) || directories.has(path)) throw withFields(invalid("lists a path twice", "PATH_LISTED_TWICE"), { path });
          if (!directories.has(dir)) throw withFields(invalid("lists a path before its parent directory", "PATH_OUTSIDE_LAYOUT"), { path });
          dirAt(path);
          directories.add(path);
          continue;
        }
        if (!exactKeys(value, ["path", "bytes", "sha256"]) || typeof value.path !== "string" || !Number.isSafeInteger(value.bytes) || (value.bytes as number) < 0 || typeof value.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.sha256)) throw invalid("a manifest line is not a file or directory line", "LINE_INVALID");
        const path = value.path, layout = layoutOf(path, topFiles);
        if (layout === undefined) throw withFields(invalid("lists a path outside the snapshot layout", "PATH_OUTSIDE_LAYOUT"), { path: path.slice(0, 80) });
        const [dir, name] = parentAndName(path);
        if (listedFile(dir, name, path) || directories.has(path)) throw withFields(invalid("lists a path twice", "PATH_LISTED_TWICE"), { path });
        if (fileCount === 0 && path !== "history.jsonl") throw invalid("the first file line must be history.jsonl", "LINE_INVALID");
        if (dir !== "" && !directories.has(dir)) throw withFields(invalid("lists a path before its directory", "PATH_OUTSIDE_LAYOUT"), { path });
        let opened;
        try {
          opened = openChildFile(dirAt(dir), name, layout.cap, path === "history.jsonl" ? "history" : undefined);
        } catch (error) {
          if (lookFailed(error) || (path === "history.jsonl" && codeOf(error) === "PRIVATE_FILE_TOO_LARGE")) throw error;
          throw withFields(invalid(`a listed file is not a private regular file with one link within its cap (${codeOf(error) ?? "error"})`, "ENTRY_INVALID"), { path });
        }
        try {
          if (opened.size !== value.bytes) throw withFields(new GatewayError("SNAPSHOT_MISMATCH", false, `a listed file is ${opened.size} bytes; the manifest says ${value.bytes}`), { path });
          if (streamHeldFile(opened, () => {}).sha256 !== value.sha256) throw withFields(new GatewayError("SNAPSHOT_MISMATCH", false, "a listed file does not match its checksum"), { path });
        } finally { closeSync(opened.fd); }
        fileCount++;
        if (layout.kind === "record") {
          const parent = held.get(dir)!;
          (parent.names ??= new ManifestRecordNames()).add(ManifestRecordNames.key(name));
        } else {
          files.set(path, value.bytes as number);
          expected.set(path, Object.freeze({ bytes: value.bytes as number, sha256: value.sha256 }));
        }
      }
    } finally { closeSync(m.fd); }
    if (header === undefined) throw invalid("the manifest is empty", "HEADER_INVALID");
    if (trailer === undefined) throw invalid("the manifest has no trailer (truncated)", "TRAILER_MISSING");
    const sha256OfLines = lines.digest("hex");
    if (trailer.files !== count || trailer.sha256OfLines !== sha256OfLines) throw invalid("the manifest trailer does not match its lines (edited, reordered or truncated)", "TRAILER_MISMATCH");
    // Every entry on disk is listed with its kind; nothing else (an empty directory, a link, a device) is accepted.
    const walk = (path: string): void => {
      for (const c of children(dirAt(path))) {
        const p = path === "" ? c.name : `${path}/${c.name}`;
        if (path === "" && c.name === SNAPSHOT2_MANIFEST) continue;
        if (c.kind === "directory") {
          if (!directories.has(p)) throw invalid(`holds a directory its manifest does not list: ${p.slice(0, 80)}`, "UNLISTED_ENTRY");
          walk(p);
        } else if (c.kind === "file") {
          if (!listedFile(path, c.name, p)) throw invalid(`holds a file its manifest does not list: ${p.slice(0, 80)}`, "UNLISTED_ENTRY");
        } else throw invalid(`holds a link or special file: ${p.slice(0, 80)}`, "ENTRY_INVALID");
      }
    };
    walk("");
    // Freeze the complete file count, drop membership, then close the ordinary
    // directories. Only top-level and packed identities are needed from now on.
    const frozen=Object.freeze({files:fileCount,directories:directories.size,expected:expected.size,heldDirectories:held.size});
    const ordinary=(path:string):boolean=>path.startsWith("records/")&&path!=="records/packed"&&!path.startsWith("records/packed/");
    for (const path of directories) if (ordinary(path)) directories.delete(path);
    for (const [path, d] of held) {
      d.names = undefined;
      if (ordinary(path)) { held.delete(path); closeHeld(d.handle); }
    }
    kept = true;
    let released=false;
    const verified=Object.freeze({ header, files, directories, entries: count, expected, dirAt,
      release() { released=true; for (const [path, d] of held) if (path !== "") closeHeld(d.handle); held.clear(); held.set("", {handle:root,names:undefined}); } });
    manifestDigests.set(verified, sha256OfLines);
    manifestListReaders.set(verified,()=>{
      if(released)throw invalid('manifest list owner released','MEMORY_OWNER_UNAVAILABLE');
      const counts={...frozen};
      const entries=Object.values(counts).reduce((a,b)=>a+b,0);
      if(!Number.isSafeInteger(entries)||entries<0)throw invalid('manifest list count unavailable','PROJECTION_UNSUPPORTED');
      return Object.freeze({...counts,entries});
    });
    return verified;
  } finally {
    if (!kept) for (const [path, d] of held) if (path !== "") closeHeld(d.handle);
  }
}
/** Read one listed file of a held directory: its bytes must be exactly the manifest's (size and digest), read to the end and
 * confirmed (04aa0cb+1: readListed no longer stops at a short read, and never parses unconfirmed bytes). */
export function readListed(dir: HeldDirectory, name: string, cap: number, expected: Expected | undefined): Buffer {
  if (expected === undefined) throw invalid(`${name} is read but not listed in the manifest`, "ENTRY_INVALID");
  return readHeldFile(dir, name, cap, expected);
}
/** D4: the slot of the snapshot's own gateway.json (parsed from its bytes, no key file opened), valid at the snapshot head. */
export function snapshotSlot(root: HeldDirectory, expected: ReadonlyMap<string, Expected>, state: ReplayState): string | null {
  if (!expected.has("gateway.json")) return null;
  const bytes = readListed(root, "gateway.json", RECORD_FILE_LIMIT, expected.get("gateway.json"));
  return slotFromConfigBytes(bytes, state, () => invalid("the snapshot's gateway.json does not parse", "CONFIGURATION_INVALID"));
}
/** D4 from gateway.json's bytes (read through a held root): its slot when its storage binding is valid at `state`'s head. */
export function slotFromConfigBytes(bytes: Uint8Array, state: ReplayState, refuse: () => GatewayError): string | null {
  const releaseInput=borrowCommandBuffers([bytes]);
  try {
    let config: GatewayConfigFile;
    const copy=stagingBuffer(bytes),releaseCopy=borrowCommandBuffers([copy]);
    try {
      try { config = parseGatewayConfig(parseStrictJson(copy, { maxBytes: RECORD_FILE_LIMIT, maxDepth: 24, maxNodes: 8192 })); }
      catch { throw refuse(); }
    } finally { releaseCopy(); }
    return boundSlot(config, state);
  } finally { releaseInput(); }
}
/**
 * 02 S7, N3 to N6, 04 D4/D5: records/packed/ through the one loader with the snapshot's own history and the slot derived
 * from its own gateway.json; §3.9 and §10.1; every segment against its index and the storage ids this history binds to
 * that slot; every item through verifyItem; no call in two indexes; an index without its segment refuses.
 * Returns the allowance A the header must carry.
 */
const packedListPeaks=new WeakMap<object,number>();
/** The operation ids a packed verification found, for the comparison of the loose records. */
const packedCallSets = new WeakMap<object, ReadonlySet<string>>();
export const packedCallsOf = (result: object): ReadonlySet<string> => packedCallSets.get(result) ?? new Set();
/** Private measured collection subtotal; agreement internals remain outside this census. */
export function capturePackedVerificationListPeak(result:unknown):number{
 if(typeof result!=='object'||result===null)throw invalid('packed list result unavailable','MEMORY_OWNER_UNAVAILABLE');
 const count=packedListPeaks.get(result);if(count===undefined)throw invalid('packed list result unavailable','MEMORY_OWNER_UNAVAILABLE');return count;
}
type SnapshotFacts = ReturnType<typeof openCommonInspectHistoryFacts>;
export function verifyPacked2(packed: HeldDirectory | undefined, expected: ReadonlyMap<string, Expected>, state: ReplayState, slot: string | null) {
 return verifyPackedUsing(packed,expected,state,undefined,slot);
}
export function verifyPackedFacts2(packed: HeldDirectory | undefined, expected: ReadonlyMap<string, Expected>, facts: SnapshotFacts, slot: string | null, records?: HeldDirectory) {
 requireLiveInspectFacts(facts);return verifyPackedUsing(packed,expected,undefined,facts,slot,records);
}
function verifyPackedUsing(packed: HeldDirectory | undefined, expected: ReadonlyMap<string, Expected>, state: ReplayState | undefined, facts: SnapshotFacts | undefined, slot: string | null, records?: HeldDirectory): Readonly<{ allowance: number; indexes: number; operations: number }> {
  const admissions = facts?.identity.admissions ?? state!.intentAdmissions.size, historyId = facts?.identity.historyId ?? state!.eventHistoryHashes[0] as string;
  if (packed === undefined) {const result=Object.freeze({ allowance: defaultAllowance(admissions), indexes: 0, operations: 0 });packedListPeaks.set(result,0);return result;}
  let peak=0,namespaceEntries=0;
  const observe=(entries:number):void=>{if(!Number.isSafeInteger(entries)||entries<0)throw invalid('packed list count unavailable','PROJECTION_UNSUPPORTED');peak=Math.max(peak,entries);};
  // 04aa0cb+1: the held records/packed is listed through its descriptor, and every file the loader or this pass reads comes
  // through readListed: exactly the bytes the manifest pass hashed, or SNAPSHOT_MISMATCH / WALK_CHANGED.
  // e2a26df+1 (Astra-Sec 161453Z finding 2): the semantic pass accounts for exactly the manifest's packed set. The held
  // directory's names must equal the manifest's records/packed rows before anything is parsed and again after (children()
  // rechecks the held chain each time, so an emptied or replaced packed/ is WALK_CHANGED); and every listed file must have
  // been read through readListed by the loader or by this pass, so a listed file the loader never selects cannot slip past.
  const listed = new Set<string>();
  for(const path of expected.keys())if(path.startsWith("records/packed/"))listed.add(path.slice("records/packed/".length));
  const consumed = new Set<string>();
  const sameAsListed = (names: ReadonlySet<string>, what: string): void => {
    // Both are actual Sets made in this call; no duplicate-copy sets are needed.
    observe(listed.size+consumed.size+namespaceEntries+(names===consumed?0:names.size));
    let missing:string|undefined,extra:string|undefined;
    for(const name of listed)if(!names.has(name)){missing=name;break;}
    if(missing===undefined)for(const name of names)if(!listed.has(name)){extra=name;break;}
    const d:Readonly<{missing?:string;extra?:string;duplicate?:string}>={...(missing===undefined?{}:{missing}),...(extra===undefined?{}:{extra})};
    if (d.missing !== undefined || d.extra !== undefined || d.duplicate !== undefined) {
      throw new GatewayError("SNAPSHOT_MISMATCH", false, `records/packed ${what} is not the manifest's packed set (${d.missing !== undefined ? `missing ${d.missing.slice(0, 80)}` : d.extra !== undefined ? `unlisted ${d.extra.slice(0, 80)}` : `listed twice ${d.duplicate!.slice(0, 80)}`})`, "PACKED_SET_MISMATCH");
    }
  };
  const names = (): Set<string> => {const result=new Set<string>();for(const entry of children(packed))result.add(entry.name);return result;};
  sameAsListed(names(), "as held before the semantic pass");
  const dir = heldPath(packed), read = (name: string, cap: number): Buffer => { const bytes = readListed(packed, name, cap, expected.get(`records/packed/${name}`)); consumed.add(name); return bytes; };
  let namespace: Namespace;
  try { namespace = loadNamespace(dir, admissions, { historyId, slot }, true, read); observe(listed.size+consumed.size+captureNamespaceListCensus(namespace).peakEntries); checkAgreement(dir, namespace, { historyId, slot, ...(facts===undefined?{state:state!}:{facts}) }, read); observe(listed.size+consumed.size+namespace.entries.length+captureAgreementListPeak(namespace)); }
  catch (error) {
    if (error instanceof GatewayError && (error.code === "SNAPSHOT_MISMATCH" || error.code === "WALK_CHANGED")) throw error;
    const wrapped = invalid(`records/packed does not load against this snapshot's history (${(error as GatewayError).reason ?? codeOf(error) ?? "invalid"})`, (error as GatewayError).reason ?? codeOf(error) ?? "PACK_INVALID");
    // f22 §6 (MR-170): a wrapping wrapper. Verify keeps SNAPSHOT_INVALID and names the loader's innermost subreason (or its
    // code, when it has none) as errorReason, the same token snapshot and inspect name for the same file.
    // MR-185: the cause's named path fields stay on the wrapper.
    throw withFields(withInner(wrapped, error, "wrapping"), fieldsOf(error));
  }
  namespaceEntries=namespace.entries.length;
  const result = verifyPackedEntries(namespace, read, state, facts, slot, historyId, count=>observe(listed.size+consumed.size+namespaceEntries+count), records);
  sameAsListed(names(), "as held after the semantic pass");
  sameAsListed(consumed, "as read by the semantic pass");
  packedListPeaks.set(result,peak);
  return result;
}
/** Keep the issued envelope and its rows in this call's frame. Only the detached view reaches the item loop. */
function readPackedItemView(facts: SnapshotFacts, item: DecodedItem) {
  const request = packedItemRequestFor(item), selector = { operationId: item.operationId, packedItem: request };
  const batch = facts.recordReads([selector]), identity = facts.identity;
  if (!facts.issued(batch) || batch.pass.historyId !== identity.historyId || batch.pass.bytes !== identity.bytes ||
      batch.pass.sha256 !== identity.sha256 || batch.pass.head.hash !== identity.head.hash ||
      batch.pass.head.position !== identity.head.position || batch.pass.head.canonicalTime !== identity.head.canonicalTime ||
      batch.rows.length !== 1)
    throw invalid("record-read batch does not match the verified history", "EVIDENCE_INVALID");
  const row = batch.rows[0]!, echoed = row.selector, packed = echoed.packedItem;
  if (echoed.operationId !== selector.operationId || packed === null || packed.finalPosition !== request.finalPosition ||
      (packed.permit === undefined) !== (request.permit === undefined) ||
      (request.permit !== undefined && (packed.permit!.approvedPosition !== request.permit.approvedPosition ||
       packed.permit!.generationId !== request.permit.generationId)))
    throw invalid("record-read selector does not echo the requested item", "REQUEST_MISMATCH");
  try { return factsView(row.operation, request, algorithmFor(facts.fullIdentity().domain)); }
  catch (error) {
    if (error instanceof RequestMismatch) throw invalid("record-read facts do not echo the requested item", "REQUEST_MISMATCH");
    throw error;
  }
}
function verifyPackedEntries(namespace: Namespace, read: (name: string, cap: number) => Buffer, state: ReplayState | undefined, facts: SnapshotFacts | undefined, slot: string | null, historyId: string, observe:(entries:number)=>void, records?: HeldDirectory): Readonly<{ allowance: number; indexes: number; operations: number }> {
  const entries = namespace.entries;
  if (entries.length === 0) return Object.freeze({ allowance: namespace.allowance, indexes: 0, operations: 0 });
  if (slot === null) throw invalid("the snapshot holds packed records but no gateway.json whose storage binding is valid at its head", "CONFIGURATION_REQUIRED");
  const storage=facts?.storage(slot);
  const bound = storage===undefined?slotStorageIds(state!,slot):new Set([...storage.retiredInSlot.map(row=>row.storageId),...(storage.slotStorageId===null?[]:[storage.slotStorageId])]);
  const view=state===undefined?undefined:stateView(state,slot),seen=new Set<string>();
  const finals: (typeof entries)[number][] = [], segments = new Set<number>();
  for(const entry of entries){if(entry.kind==='index')finals.push(entry);if(entry.kind==='segment')segments.add(entry.seq);}
  observe(bound.size+seen.size+finals.length+segments.size);
  for (const e of entries) if (e.kind === "pending" || e.kind === "temporary") throw invalid(`records/packed/${e.name} must not be in a snapshot`, "PATH_OUTSIDE_LAYOUT");
  for (const s of segments) if (!finals.some((f) => f.seq === s)) throw invalid(`records/packed segment ${s} has no final index`, "INDEX_MISSING");
  for (const f of finals) {
    if (!segments.has(f.seq)) throw invalid(`records/packed/${f.name} has no segment in the snapshot (no authorization index exists before stage B)`, "SEGMENT_MISSING");
    let items;
    try {
      const indexBytes = read(f.name, MAX_INDEX_BYTES),releaseIndex=borrowCommandBuffers([indexBytes]);
      try {
        const segmentBytes = read(`seg-${String(f.seq).padStart(8, "0")}.jsonl`, MAX_SEGMENT_BYTES),releaseSegment=borrowCommandBuffers([segmentBytes]);
        try { items = decodeSegment(segmentBytes, parseIndex(indexBytes), { seq: f.seq, historyId: historyId as never, storageBound: (id) => bound.has(id) }); }
        finally { releaseSegment(); }
      } finally { releaseIndex(); }
    } catch (error) {
      if (error instanceof GatewayError && (error.code === "SNAPSHOT_MISMATCH" || error.code === "WALK_CHANGED")) throw error;
      // f22 §6: a wrapping wrapper, as for the namespace above.
      throw withInner(invalid(`packed segment ${f.seq} does not verify against this snapshot's history and slot (${codeOf(error) ?? "invalid"})`, codeOf(error) ?? "PACK_INVALID"), error, "wrapping");
    }
    const releaseItems=borrowCommandBuffers((function*(){for(const item of items)for(const file of item.files)yield file.bytes;})());
    try {
    observe(bound.size+seen.size+finals.length+segments.size+items.length);
    for (const item of items) {
      if (seen.has(item.operationId)) throw invalid(`${item.operationId} is in two packed indexes`, "PACK_TAMPERED");
      seen.add(item.operationId);
      observe(bound.size+seen.size+finals.length+segments.size+items.length);
      const selectedView = facts === undefined ? view! : readPackedItemView(facts, item);
      const verdict = verifyItem(selectedView, historyId, item);
      if (!verdict.ok) throw invalid(`packed item ${item.operationId} does not verify against this snapshot's history (${verdict.reason})`, verdict.reason);
      // Packing leaves the loose files in place: a loose copy that differs from its packed one is refused.
      if (records !== undefined) for (const file of item.files) checkLooseCopy(records, file.name, file.bytes);
    }    } finally { releaseItems(); }
  }
  const result = Object.freeze({ allowance: namespace.allowance, indexes: finals.length, operations: seen.size });
  packedCallSets.set(result, seen);
  return result;
}
export { openRoot as openSnapshotRoot, closeHeld as closeSnapshotRoot };
