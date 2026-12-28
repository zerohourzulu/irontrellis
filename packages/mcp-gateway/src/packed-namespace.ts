import {borrowCommandBuffers} from './command-buffer-accounting.ts';
/**
 * The one loader of packed/ (B3 spec r3 §14, §3.9, §10.1; SNAPSHOT2-CHOICES-02 N3, N7). Every reader of packed/ comes
 * through here: the gateway's record lookup, pack and its recovery, inspect, recover-storage, snapshot and snapshot verify.
 *
 * 1. The high-water record is read first, when present: §3.1's file checks, its codec (§3.10), and it must name this
 *    history and slot (PACK_TAMPERED {HIGH_WATER_INVALID}). A is its `segments`; with no record, min(admissions, 99,999,999).
 * 2. The directory is streamed (opendir) and counted by name, before any other file is opened (§14): every sequence number
 *    at most A + 1 (none above 99,999,999); at most 8 prune receipts per number; at most 4 temporaries; at most packed(A)
 *    names in all. A reader without the lease that meets final index A + 1 reads the record once more. At the first excess:
 *    PACK_NAMESPACE_TOO_LARGE with the kind as reason; a name outside §3.1: PACK_UNKNOWN_ENTRY.
 * 3. Final indexes are a dense run: 1..A or 1..A-1 with a record, 1..k with k <= A without (PACK_TAMPERED {PACK_INDEX_MISSING}).
 * 4. Each entry is lstat'ed: a private regular file of this user within its kind's cap.
 * `checkAgreement` then applies §3.9 rules 1 to 3 and 5 and §10.1 (with rule 4 as stage 1 must: no authorization event
 * exists before stage B) to the receipts, the marker and the high-water record, after B2's recovery.
 */
import { lstatSync, opendirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import type { ReplayState } from "@ramex-labs/irontrellis";
import { GatewayError, exactIdentityOf, isPrivateMode, privateFileBytes, type ExactIdentity } from "./data.ts";
import { MAX_INDEX_BYTES, MAX_SEGMENT_BYTES, indexName, parseIndex, parsePackedName, type PackedName } from "./pack-format.ts";
import { closeBudgetCheckpoint } from "./close-budget.ts";
import { MAX_RECORD_BYTES, MAX_SEGMENTS, parseNamedRecord, parseRecord, type HighWater, type PackedRecord } from "./pack-records.ts";

import { requireLiveInspectFacts } from "./inspect-history-facts.ts";
import type { InspectPackedFacts } from "./inspect-facts-types.ts";
import { InspectMetadataWork, InspectSequenceSet, type MetadataTable, type MetadataKey } from "./inspect-metadata-work.ts";

export type PackedKind = PackedName["kind"];
export type NamespaceEntry = Readonly<{ name: string; kind: PackedKind; seq: number; exact: ExactIdentity }>;
export type Namespace = Readonly<{ entries: readonly NamespaceEntry[]; allowance: number; highWater: HighWater | null }>;
export type NamespaceSource = Readonly<{ entries: Iterable<NamespaceEntry>; allowance: number; highWater: HighWater | null }>;
export type NamespaceIdentity = Readonly<{ historyId: string; slot: string | null }>;

const HIGH_WATER = "high-water.json", NOT_A_PACKED_NAME = " is not a name packing writes";
/** The name in packed/ that the loader refused because packing writes no such name; undefined for every other refusal. A record's own
 * file with a wrong mode or size is another refusal with the same code: nobody may be told to move that one away. */
export const strayNameOf = (error: unknown): string | undefined => error instanceof GatewayError && error.detail?.startsWith("packed/") === true && error.detail.endsWith(NOT_A_PACKED_NAME)
  ? error.detail.slice("packed/".length, -NOT_A_PACKED_NAME.length) : undefined;
/** §14: the names packed/ may hold in all, after recovery. */
export const packedBound = (allowance: number): number => (allowance >= MAX_SEGMENTS ? 18 * allowance + 2 : 18 * (allowance + 1) + 2);
export const defaultAllowance = (admissions: number): number => Math.min(Math.max(0, admissions), MAX_SEGMENTS);
const capOf = (kind: PackedKind): number => kind === "segment" || kind === "temporary" ? MAX_SEGMENT_BYTES : kind === "index" || kind === "pending" ? MAX_INDEX_BYTES : MAX_RECORD_BYTES;
const tooLarge = (reason: string, detail: string): GatewayError => new GatewayError("PACK_NAMESPACE_TOO_LARGE", false, detail, reason);
const tampered = (reason: string, detail: string, packedFile?: string): GatewayError => new GatewayError("PACK_TAMPERED", false, detail, reason, packedFile);
const sha = (bytes: Uint8Array): string => `0x${createHash("sha256").update(bytes).digest("hex")}`;
const seqOf = (p: PackedName): number => (Object.hasOwn(p, "seq") ? (p as { seq: number }).seq : 0);

/** The high-water record of `dir`, checked against `identity`, or null when there is none. */
/** How the loader reads a named file of packed/: by path in the live directory; through the held, manifest-checked tree in
 * a snapshot's verify (04aa0cb+1, Astra-Sec 143004Z). */
export type PackedReader = (name: string, cap: number) => Buffer;
const byPath = (dir: string): PackedReader => (name, cap) => privateFileBytes(join(dir, name), cap);
export function readHighWater(dir: string, identity: NamespaceIdentity, read: PackedReader = byPath(dir)): HighWater | null {
  try { lstatSync(join(dir, HIGH_WATER)); } catch (error) { if ((error as { code?: string }).code === "ENOENT") return null; throw error; }
  let parsed: PackedRecord;
  try { parsed = parseRecord("high-water", read(HIGH_WATER, MAX_RECORD_BYTES)); }
  // A held reader's own refusal (snapshot /2: SNAPSHOT_MISMATCH against the manifest line, WALK_CHANGED) keeps its code.
  catch (error) { if (error instanceof GatewayError && (error.code === "PACK_TAMPERED" || error.code === "SNAPSHOT_MISMATCH" || error.code === "WALK_CHANGED")) throw error; throw tampered("HIGH_WATER_INVALID", `packed/${HIGH_WATER} is not a private regular file within ${MAX_RECORD_BYTES} bytes`, HIGH_WATER); }
  const record = parsed.record as HighWater;
  if (record.historyId !== identity.historyId || (identity.slot !== null && record.slot !== identity.slot)) throw tampered("HIGH_WATER_INVALID", `packed/${HIGH_WATER} names another history or slot`, HIGH_WATER);
  return record;
}

/** Steps 1 to 4 above. `lease`: the caller holds the host lease (nothing else changes packed/ meanwhile). */
const namespaceListCensus=new WeakMap<object,Readonly<{names:number;entries:number;pruneSequences:number;finalSequences:number;peakEntries:number}>>();
/** Ordinary loader's explicit collections only; sort internals/object widths are not claimed. */
export function captureNamespaceListCensus(source:unknown){
 if(typeof source!=='object'||source===null)throw new GatewayError('READ_UNAVAILABLE',false,'namespace collection census unavailable');
 const counts=namespaceListCensus.get(source);if(counts===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'namespace collection census unavailable');return counts;
}
export function loadNamespace(dir: string, admissions: number, identity: NamespaceIdentity, lease: boolean, read?: PackedReader): Namespace;
export function loadNamespace(dir: string, admissions: number, identity: NamespaceIdentity, lease: boolean, read: PackedReader | undefined, work: InspectMetadataWork): NamespaceSource;
export function loadNamespace(dir: string, admissions: number, identity: NamespaceIdentity, lease: boolean, read: PackedReader = byPath(dir), work?: InspectMetadataWork): NamespaceSource {
  // PCQ-200-01 structural: under pack at close's budget each pass below starts only before the deadline (close-budget.ts);
  // elsewhere the checkpoints do nothing. The high-water read before the stream is one bounded record.
  closeBudgetCheckpoint("namespace");
  let highWater = readHighWater(dir, identity, read), allowance = highWater?.segments ?? defaultAllowance(admissions);
  const maxSeq = (): number => (allowance >= MAX_SEGMENTS ? MAX_SEGMENTS : allowance + 1);
  let temporaries = 0, total = 0;
  type Name = { name: string; parsed: PackedName };
  const prunes = work?.table<number, number>('namespace-prunes') ?? new Map<number, number>();
  const finals = work?.table<number, true>('namespace-finals') ?? new Map<number, true>();
  const names: Name[] = []; // Ordinary callers retain the original array. Inspect never appends to it.
  const groups = work?.table<number, Name[]>('namespace-groups'), sequences = work === undefined ? undefined : new InspectSequenceSet(work);
  const temporariesHeld: Name[] = []; // Protocol bound: at most four.
  let highName: Name | undefined, markerName: Name | undefined, highest = 0;
  const orderedNames = function* (): Generator<Name> {
    if (work === undefined) { yield* names; return; }
    yield* temporariesHeld;
    if (highName !== undefined) yield highName;
    if (markerName !== undefined) yield markerName;
    for (const seq of sequences!.values()) {
      const group = groups!.get(seq)!; // Protocol bound: <=19 distinct names for one sequence.
      group.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0); yield* group;
    }
  };
  const handle = opendirSync(dir, { bufferSize: 32 });
  try {
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
      const parsed = parsePackedName(entry.name);
      if (parsed === undefined) throw new GatewayError("PACK_UNKNOWN_ENTRY", false, `packed/${entry.name.slice(0, 80)}${NOT_A_PACKED_NAME}`);
      if (++total > packedBound(allowance)) throw tooLarge("TOTAL", `packed/ holds more than ${packedBound(allowance)} names`);
      const seq = seqOf(parsed);
      if (seq > maxSeq()) throw tooLarge(parsed.kind.toUpperCase().replace("-", "_"), `packed/${entry.name} carries sequence number ${seq}; at most ${maxSeq()} is allowed`);
      if (parsed.kind === "temporary" && ++temporaries > 4) throw tooLarge("TEMPORARY", "packed/ holds more than 4 temporaries");
      if (parsed.kind === "prune-intent" || parsed.kind === "prune-result") {
        const n = (prunes.get(seq) ?? 0) + 1;
        if (n > 8) throw tooLarge("PRUNE_RECEIPTS", `packed/ holds more than 8 prune receipts for sequence number ${seq}`);
        prunes.set(seq, n);
      }
      if (parsed.kind === "index") { finals.set(seq, true); highest = Math.max(highest, seq); }
      const named = { name: entry.name, parsed };
      if (work === undefined) names.push(named);
      else if (seq > 0) {
        const group = groups!.get(seq);
        if (group === undefined) sequences!.add(seq);
        groups!.set(seq, [...(group ?? []), named]);
      } else if (parsed.kind === 'temporary') temporariesHeld.push(named);
      else if (parsed.kind === 'high-water') highName = named;
      else markerName = named;
    }
  } finally { handle.closeSync(); }
  // Step 3: an index never leaves, so the final indexes are always a dense run from 1.
  closeBudgetCheckpoint("namespace.dense");
  // §14, a reader beside a commit: without the lease, a final index one past the record may be a commit that raised the
  // record meanwhile (the record is raised before the index is linked). Read it once more; it only grows.
  if (!lease && highWater !== null && highest === allowance + 1) {
    highWater = readHighWater(dir, identity, read);
    allowance = highWater?.segments ?? allowance;
  }
  if (highWater !== null) {
    // f22 §6: PACK_INDEX_MISSING, not INDEX_MISSING, which is verify's own SNAPSHOT_INVALID reason (snapshot2.ts) for another
    // finding with another remedy (a listed flip, FLIPS-02 §3 item 5). G2: the finding names its file.
    if (highest > allowance || highest < allowance - 1) throw tampered("PACK_INDEX_MISSING", `packed/ holds final indexes up to ${highest}; its high-water record says ${allowance}`, HIGH_WATER);
  } else if (highest > allowance) {
    // r3 §3.10 and its table (Astra-Review IMPL-03): no record, and a dense run 1..n above what this history accounts for is
    // HIGH_WATER_MISSING, naming n and the remedy; a run with a gap is PACK_INDEX_MISSING (below), never this.
    let dense = true;
    for (let s = 1; s <= highest; s += 1) if (!finals.has(s)) dense = false;
    if (dense) throw tooLarge("HIGH_WATER_MISSING", `packed/ holds ${highest} index files, numbered 1 to ${highest}, and no high-water record; this history accounts for ${allowance}. Nothing was read, deleted or changed. Put back the history and the record directory that belong together, from the same backup.`);
  }
  // The same shape as Astra-Review A5: the maximum above is one pass over the final indexes, this density scan another.
  closeBudgetCheckpoint("namespace.dense.scan");
  for (let s = 1; s <= highest; s += 1) if (!finals.has(s)) throw tampered("PACK_INDEX_MISSING", `an index file is missing from packed/ (sequence number ${s}; ${highest} were committed here)`, indexName(s));
  const entries: NamespaceEntry[] = [];
  const stored = work?.table<string, NamespaceEntry>('namespace-entry');
  closeBudgetCheckpoint("namespace.sort");
  if (work === undefined) names.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  else temporariesHeld.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  closeBudgetCheckpoint("namespace.stat");
  for (const { name, parsed } of orderedNames()) {
    const s = lstatSync(join(dir, name), { bigint: true });
    const owner = typeof process.getuid !== "function" || s.uid === BigInt(process.getuid());
    if (!s.isFile() || !isPrivateMode(Number(s.mode)) || !owner || s.size > BigInt(capOf(parsed.kind)) || s.nlink > 2n) {
      throw new GatewayError("PACK_UNKNOWN_ENTRY", false, `packed/${name} is not a private regular file within its bound`);
    }
    const entry = Object.freeze({ name, kind: parsed.kind, seq: seqOf(parsed), exact: exactIdentityOf(s) });
    if (stored === undefined) entries.push(entry); else stored.set(name, entry);
  }
  const source: Iterable<NamespaceEntry> = stored === undefined ? entries : { *[Symbol.iterator]() { for (const { name } of orderedNames()) yield stored.get(name)!; } };
  const namespace=Object.freeze({ entries: source, allowance, highWater });
  if(work===undefined){
    if(!(prunes instanceof Map)||!(finals instanceof Map))throw new GatewayError('READ_UNAVAILABLE',false,'namespace collection census unavailable');
    const counts={names:names.length,entries:entries.length,pruneSequences:prunes.size,finalSequences:finals.size};
    const peakEntries=Object.values(counts).reduce((a,b)=>a+b,0);
    if(!Number.isSafeInteger(peakEntries)||peakEntries<0)throw new GatewayError('READ_UNAVAILABLE',false,'namespace collection census unavailable');
    // All four collections grow monotonically and coexist here before returning.
    namespaceListCensus.set(namespace,Object.freeze({...counts,peakEntries}));
  }
  return namespace;
}

export type AgreementContext = Readonly<{ historyId: string; slot: string | null; state?: ReplayState; facts?: InspectPackedFacts }>;
/** The slot's current storage id and generation (the last STORAGE_GENERATION_ADVANCED for it), or undefined. */
function currentGeneration(state: ReplayState, slot: string): string | undefined {
  let generation: string | undefined;
  for (const e of state.events) {
    const d = e.data as Readonly<Record<string, unknown>>;
    if (e.type === "STORAGE_GENERATION_ADVANCED" && d.slot === slot) generation = d.generationId as string;
  }
  return generation;
}
/**
 * §3.9 rules 1 to 3 and 5, and §10.1, over the receipts, the marker and the high-water record of a loaded namespace.
 * Rule 4: before stage B the history format has no RECORD_PRUNE_AUTHORIZED event, so a binding prune receipt names no
 * authorization this history holds (PACK_TAMPERED {PRUNE_UNAUTHORIZED}); one that is not binding gets rules 1 to 3 only.
 * N7: without the full state (a format-2 gateway), the binding question cannot be answered, so any such file refuses
 * (STORAGE_UNAVAILABLE {RECORDS_UNVERIFIABLE}); inspect, which reads the state, names the precise finding.
 */
export type InspectIndexEvidence = (entry: NamespaceEntry) => Readonly<{ sha256: string; segmentSha256: string }>;
const agreementListPeaks=new WeakMap<object,number>();
/** Successful in-memory agreement pass; metadata-backed tables are accounted by their owner. */
export function captureAgreementListPeak(source:unknown):number{
 if(typeof source!=='object'||source===null)throw new GatewayError('READ_UNAVAILABLE',false,'agreement census unavailable');
 const peak=agreementListPeaks.get(source);if(peak===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'agreement census unavailable');return peak;
}
export function checkAgreement(dir: string, ns: NamespaceSource, ctx: AgreementContext, read: PackedReader = byPath(dir), work?: InspectMetadataWork, inspectIndex?: InspectIndexEvidence): void {
  // PCQ-200-01 structural (Astra-Review A1-A5, Astra-Sec D3-D6): a checkpoint before each pass. A pass that finds a defect
  // refuses as before; a pass not started past the deadline is done by the next close or `pack`, never reported as passed.
  agreementListPeaks.delete(ns);
  closeBudgetCheckpoint("agreement");
  const descriptor = Object.getOwnPropertyDescriptor(ctx, "facts");
  const facts: InspectPackedFacts | undefined = descriptor !== undefined && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
  if (facts !== undefined) {
    requireLiveInspectFacts(facts);
    if (ctx.state !== undefined) throw new GatewayError("INVALID_INPUT", false, "agreement takes state or full history facts, not both");
    if (facts.identity.historyId !== ctx.historyId) throw new GatewayError("STORAGE_UNAVAILABLE", false, "history facts name another history", "PACK_TAMPERED");
  }

  const records = function* (): Generator<NamespaceEntry> {
    for (const e of ns.entries) if (e.kind !== 'segment' && e.kind !== 'index' && e.kind !== 'pending' && e.kind !== 'temporary') yield e;
  };
  const ordinary=work===undefined;
  if (records().next().done === true && ns.highWater === null) {if(ordinary)agreementListPeaks.set(ns,0);return;}
  const ownedTables:Map<unknown,unknown>[]=[];let groupEntries=0,peak=0;
  const observe=(temporary=0)=>{if(!ordinary)return;const total=ownedTables.reduce((sum,map)=>sum+map.size,groupEntries+temporary);if(!Number.isSafeInteger(total)||total<0)throw new GatewayError('READ_UNAVAILABLE',false,'agreement census unavailable');peak=Math.max(peak,total);};
  const table = <K extends MetadataKey, V>(scope: string): MetadataTable<K, V> => {if(work!==undefined)return work.table<K,V>(scope);const map=new Map<K,V>();ownedTables.push(map as Map<unknown,unknown>);return map;};
  if (ctx.state === undefined && facts === undefined) {
    throw new GatewayError("STORAGE_UNAVAILABLE", false, "packed/ holds receipts, a retention marker or a high-water record, which this gateway cannot check against the history it reads. Nothing was deleted and no call is sent. Run irontrellis-mcp-ops inspect --config <gateway.json>: it checks them against the full history and names what it finds.", "RECORDS_UNVERIFIABLE");
  }
  const parsed = table<string, { record: Readonly<Record<string, unknown>>; sha256: string }>('agreement-parsed');
  closeBudgetCheckpoint("agreement.read");
  for (const e of records()) {
    const bytes = read(e.name, MAX_RECORD_BYTES);
    const release=borrowCommandBuffers([bytes]);
    try {
      const r = parseNamedRecord(e.name, bytes)!;
      parsed.set(e.name, { record: r.record as Readonly<Record<string, unknown>>, sha256:sha(bytes) });
    } finally { release(); }
  }
  const indexes = table<number, { sha256: string; segmentSha256: string }>('agreement-indexes');
  // The final indexes by sequence number, in one pass (Astra-Review A2: no search of the namespace per receipt sequence).
  closeBudgetCheckpoint("agreement.indexes");
  const finalIndexes = table<number, NamespaceEntry>('agreement-final-indexes');
  for (const e of ns.entries) if (e.kind === "index") finalIndexes.set(e.seq, e);
  const indexOf = (seq: number, receiptName: string): { sha256: string; segmentSha256: string } => {
    let i = indexes.get(seq);
    if (i === undefined) {
      const entry = finalIndexes.get(seq);
      if (entry === undefined) throw tampered("RECEIPT_WITHOUT_INDEX", `a receipt of sequence number ${seq} has no final index`, receiptName);
      if (inspectIndex === undefined) {
        const bytes = read(entry.name, MAX_INDEX_BYTES);
        const release=borrowCommandBuffers([bytes]);
        try { i = { sha256: sha(bytes), segmentSha256: parseIndex(bytes).segmentSha256 }; } finally { release(); }
      } else i = inspectIndex(entry);
      indexes.set(seq, i);
    }
    return i;
  };
  const { historyId, slot, state } = ctx;
  closeBudgetCheckpoint("agreement.receipts");
  for (const [name, { record }] of parsed.entries()) {
    if (record.historyId !== historyId) throw tampered("RECORD_INVALID", `packed/${name} names another history`, name);
    if (slot !== null && Object.hasOwn(record, "slot") && record.slot !== slot) throw tampered("RECORD_INVALID", `packed/${name} names another slot`, name);
    // Rule 1: a receipt needs its final index, and an intent's digests are that index's own.
    if (Object.hasOwn(record, "seq")) {
      const index = indexOf(record.seq as number, name);
      if (Object.hasOwn(record, "segment")) {
        const segment = record.segment as Readonly<Record<string, unknown>>;
        if (segment.indexSha256 !== index.sha256 || segment.segmentSha256 !== index.segmentSha256) throw tampered("RECEIPT_MISMATCH", `packed/${name} names another index or segment`, name);
      }
    }
  }
  // Rules 2 and 3: dense removal rounds; every result paired with its intent by intentSha256; intent n+1 after result n.
  closeBudgetCheckpoint("agreement.rounds");
  const bySeq = table<number, NamespaceEntry[]>('agreement-by-seq');
  for (const e of records()) if (e.seq > 0) {
    const previous=bySeq.get(e.seq)??[];
    if(work===undefined){previous.push(e);bySeq.set(e.seq,previous);}else bySeq.set(e.seq,[...previous,e]);
    groupEntries++;
  }
  // The same shape as Astra-Review A5: grouping and walking the groups are two passes, each with its own check.
  closeBudgetCheckpoint("agreement.rounds.groups");
  for (const [seq, list] of bySeq.entries()) {
    const name = (kind: string, tag: number | string): string => `seg-${String(seq).padStart(8, "0")}.${kind}-${tag}.json`;
    const intents:number[]=[];for(const entry of list)if(entry.kind==='removal-intent')intents.push(parsed.get(entry.name)!.record.round as number);intents.sort((a,b)=>a-b);
    observe(intents.length);
    intents.forEach((round, i) => { if (round !== i + 1) throw tampered("RECEIPT_MISMATCH", `sequence number ${seq} has removal round ${round} without round ${i + 1}`, name("removal", round)); });
    for (const e of list) {
      if(e.kind!=="removal-result")continue;
      const round = parsed.get(e.name)!.record.round as number, intent = parsed.get(name("removal", round));
      if (intent === undefined || parsed.get(e.name)!.record.intentSha256 !== intent.sha256) throw tampered("RECEIPT_MISMATCH", `packed/${e.name} has no matching intent`, e.name);
    }
    for (const round of intents) if (round > 1 && !parsed.has(name("removed", round - 1))) throw tampered("RECEIPT_MISMATCH", `sequence number ${seq} has removal round ${round} before the result of round ${round - 1}`, name("removal", round));
    for (const e of list) {
      if(e.kind!=="prune-result")continue;
      const position = (parsed.get(e.name)!.record.authorization as { position: number }).position, intent = parsed.get(name("prune", position));
      if (intent === undefined || parsed.get(e.name)!.record.intentSha256 !== intent.sha256) throw tampered("RECEIPT_MISMATCH", `packed/${e.name} has no matching prune intent`, e.name);
    }
  }
  // §10.1: a binding file (its generation is the slot's current one) names a head this history holds. Rule 4 (stage 1).
  closeBudgetCheckpoint("agreement.generation");
  const storage = slot === null || facts === undefined ? undefined : facts.storage(slot);
  if (storage !== undefined && (storage.historyId !== historyId || storage.slot !== slot ||
      (storage.slotStorageId !== null && (storage.record === null || storage.record.storageId !== storage.slotStorageId || storage.record.retired))))
    throw new GatewayError("READ_UNAVAILABLE", false, "history facts storage view is inconsistent");
  const current = slot === null ? undefined : facts === undefined ? currentGeneration(state!, slot) : storage?.record?.generationId;
  closeBudgetCheckpoint("agreement.binding");
  const binding = function* (): Generator<[string, Readonly<Record<string, unknown>>]> {
    for (const [name, value] of parsed.entries()) yield [name, value.record];
    if (ns.highWater !== null) yield ['high-water.json', ns.highWater as unknown as Readonly<Record<string, unknown>>];
  };
  // Astra-Review A5 (f1418ee AMEND): the list above is built in its own pass; validating it is a second pass with its own check.
  closeBudgetCheckpoint("agreement.binding.validate");
  // Ask each distinct binding (position,hash) pair once, in bounded owner-issued position batches.
  const pairKey = (position: number, hash: string): string => `${position}\0${hash}`;
  const hashes = table<string, string | null>('agreement-hashes');
  if (facts !== undefined && current !== undefined) {
    const distinct = table<string, { position: number; hash: string }>('agreement-distinct');
    for (const [, record] of binding()) {
      if (record.generationId !== current) continue;
      const head = record.head as { position: number; hash: string };
      distinct.set(pairKey(head.position, head.hash), head);
    }
    let requested: { position: number; hash: string }[] = [];
    const consume = (): void => {
      if (requested.length === 0) return;
      observe(requested.length * 2); // Requested rows and the transient positions array.
      const batch = facts.positionsPage(requested.map(row => row.position)), pass = batch.pass, expected = facts.identity;
      if (!facts.issued(batch) || pass.historyId !== expected.historyId || pass.bytes !== expected.bytes || pass.sha256 !== expected.sha256 ||
          pass.events !== expected.events || pass.head.hash !== expected.head.hash || pass.head.position !== expected.head.position ||
          pass.head.canonicalTime !== expected.head.canonicalTime || batch.rows.length !== requested.length)
        throw new GatewayError("EVIDENCE_INVALID", false, "position batch is not issued for this complete history pass");
      for (let i = 0; i < requested.length; i++) {
        const request = requested[i]!, row = batch.rows[i]!;
        if (row.position !== request.position) throw new GatewayError("EVIDENCE_INVALID", false, "position batch echo differs");
        hashes.set(pairKey(request.position, request.hash), row.hash);
      }
      requested = []; // No issued batch or row is retained between calls.
    };
    for (const row of distinct.values()) { requested.push(row); if (requested.length === 64) consume(); }
    consume(); observe(); distinct.clear();
  }
  for (const [name, record] of binding()) {
    if (current === undefined || record.generationId !== current) continue;
    const head = record.head as { position: number; hash: string };
    if (head.position >= (facts === undefined ? state!.eventHistoryHashes.length : facts.identity.events)) throw new GatewayError("STORAGE_UNAVAILABLE", false, `packed/${name} names history position ${head.position}, beyond this history`, "RECORDS_AHEAD_OF_HISTORY", name);
    if ((facts === undefined ? state!.eventHistoryHashes[head.position] : hashes.get(pairKey(head.position, head.hash))) !== head.hash) throw new GatewayError("STORAGE_UNAVAILABLE", false, `A file in packed/ names a point of the history that this history file holds with other content (${name}, position ${head.position}). Nothing was deleted and no call is sent.`, "RECORD_HEAD_MISMATCH", name);
    if (name.includes(".prune-") || name.includes(".pruned-")) throw tampered("PRUNE_UNAUTHORIZED", `packed/${name} is a binding prune receipt, and this history holds no prune authorization (none exists before stage B)`, name);
  }
  observe();if(ordinary)agreementListPeaks.set(ns,peak);
}
