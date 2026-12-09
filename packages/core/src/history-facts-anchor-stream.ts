import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import {dedicatedBuffer,storeOf} from './staging-buffer.ts';
import {BackingVersion} from './backing-version.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
/** Private descriptor-backed anchor companion. No whole-log text/split/entry array. */
import { StringDecoder } from 'node:string_decoder';
import { CompactAnchorJsonText } from './inspect-anchor-json-text.ts';
import { EngineError } from './errors.ts';
import { requireAnchorLineBytes, parseInspectAnchorEntry, type AnchorEntrySequence, type AnchorLogEntry, type InspectAnchorBacking, type InspectAnchorReceiptProbe } from './anchor.ts';
import { InspectMetadataWork } from './inspect-metadata-work.ts';
import {streamBorrowedCompanion} from './history-facts-companion-stream.ts';
export type AnchorChunkSource=(consume:(chunk:Buffer)=>void,chunkBytes:number)=>Readonly<{bytes:number;sha256:string}>;
import type { WorkHooks } from './mem-internal/work-file.ts';
import type { WorkFile } from './s1/work-file.ts';

const CHUNK = 8192;
let anchorMemoryOrdinal = 0;
export interface InspectAnchorSnapshot {
  validate(): AnchorEntrySequence;
  entryAt(index: number): AnchorLogEntry;
  identity(): Readonly<{bytes:number;sha256:string}>;
  stats(): Readonly<{ bytes: number; lines: number; parserReads: number; parserTextCodeUnitsMax: number; compactedCodeUnits: number }>;
  /** The work files this snapshot holds, for the seal registry's OPEN and CLOSE cross-check. */
  workFiles(): Iterable<WorkFile>;
  close(): void;
}

/** Narrow complete-pass scratch for distinct recorded names and per-name receipt probes. Not an authority input.
 * Only the original predicates' detached head and string-vs-nonstring entryHash result are retained; no raw receipt.
 */
export function openInspectAnchorBacking(tempParent: string, hooks: WorkHooks = {},memoryLedger?:OwnerMemoryLedger) {
  const work = new InspectMetadataWork(tempParent, hooks,memoryLedger);
  const backing: InspectAnchorBacking = Object.freeze({
    names(source: Iterable<string>): Iterable<string> {
      const table = work.table<string, true>('anchor-expected');
      for (const name of source) if (!table.has(name)) table.set(name, true);
      return { *[Symbol.iterator]() { for (const [name] of table.entries()) yield name; } };
    },
    receipts(source: Iterable<InspectAnchorReceiptProbe>) {
      const table = work.table<number, InspectAnchorReceiptProbe>('anchor-probes'); let length = 0;
      for (const row of source) table.set(length++, { head: Object.freeze({ hash: row.head.hash, position: row.head.position, canonicalTime: row.head.canonicalTime }), entryHash: row.entryHash });
      return Object.freeze({ length, every(predicate: (row: InspectAnchorReceiptProbe) => boolean) {
        for (const row of table.values()) if (!predicate(row)) return false; return true;
      } });
    },
  });
  return Object.freeze({ backing, stats: () => work.stats(), workFiles: (): Iterable<WorkFile> => work.workFiles(), close: () => work.close() });
}

/** Snapshot raw bytes and line ranges in selected private/unlinked work storage. Source held fd remains caller-owned.
 * Full source completion/final-LF is checked before any line error, as text.split did. Only outside-string JSON
 * whitespace runs are compacted to one separator before the unchanged parser. No tokens/strings/line framing are changed;
 * the shared65,536-byte raw-line limit is checked before decoding/compaction.
 */
export function snapshotAnchorChunks(stream: AnchorChunkSource, path: string, tempParent: string, hooks: WorkHooks & {onEntryReadError?(index:number,error:unknown):AnchorLogEntry} = {},memoryLedger?:OwnerMemoryLedger): InspectAnchorSnapshot {
  const work = new InspectMetadataWork(tempParent, hooks,memoryLedger);
  // Review 3A-02 finding 3: on a stage-3A ledger the work snapshot is under cleanup from its creation: a failure in its
  // tables or the first block allocation closes it (the error primary, close errors attached). Other ledgers: unchanged.
  const acquired = (() => { try { return { raw: work.table<number, Buffer>('anchor-bytes'), ranges: work.table<number, Readonly<{ start: number; end: number }>>('anchor-lines'), block: dedicatedBuffer(CHUNK) }; }
    catch (error) { if (memoryLedger?.stage3A !== true) throw error; const cleanup: unknown[] = []; try { work.close(); } catch (close) { cleanup.push(close); } return throwWithCleanup(error, cleanup, 'ANCHORS_AND_CLOSE_FAILED'); } })();
  const raw = acquired.raw, ranges = acquired.ranges;
  let bytes = 0, start = 0, lines = 0, ordinal = 0, filled = 0, last = -1;
  let block = acquired.block, closed = false;
  // 3A-R10 (RULINGS-07 blind 10): an exact counter on the anchored route; it moves when the block is replaced and when the
  // snapshot closes, before any later sample. Counted only on a stage-3A ledger; any other ledger as before 3A (ruling D7).
  const blockVersion = new BackingVersion();
  // 3A item 5 (review 3A-01): on a stage-3A ledger the registration and its first sample run inside the cleanup block
  // below, so a failure there closes the work snapshot (and empties the block) instead of stranding it. Other ledgers:
  // unchanged (ruling D7).
  const register = () => { if (memoryLedger?.stage3A) memoryLedger.registerCounted(`inspectAnchor:${++anchorMemoryOrdinal}`,()=>closed?[]:[block],()=>blockVersion.value,'buffers');
  else memoryLedger?.register(`inspectAnchor:${++anchorMemoryOrdinal}`,()=>closed?[]:[block],'buffers');
  memoryLedger?.sample(); };
  if (memoryLedger?.stage3A !== true) register();
  const scoped = <T>(text:string,buffers:Uint8Array[],run:()=>T):T => memoryLedger ? memoryLedger.withScratch(text,buffers,run,'buffers') : run();
  let byteIdentity:Readonly<{bytes:number;sha256:string}>;
  try {
    if (memoryLedger?.stage3A === true) register();
    byteIdentity=stream(chunk => scoped('',[chunk],()=>{
      for (let at = 0; at < chunk.length;) {
        const take = Math.min(CHUNK - filled, chunk.length - at); chunk.copy(block, filled, at, at + take); filled += take; at += take;
        if (filled === CHUNK) { raw.set(ordinal++, block); filled = 0; }
      }
      for (let at = chunk.indexOf(10); at !== -1; at = chunk.indexOf(10, at + 1)) {
        ranges.set(lines++, { start, end: bytes + at }); start = bytes + at + 1;
      }
      bytes += chunk.length; if (chunk.length !== 0) last = chunk[chunk.length - 1]!;
    }), CHUNK);
    if (filled !== 0) raw.set(ordinal, block.subarray(0, filled));
    block=dedicatedBuffer(0); blockVersion.bump(); memoryLedger?.sample();
  } catch (error) {
    closed=true; block=dedicatedBuffer(0); blockVersion.bump();
    try { work.close(); } catch (close) {
      if (error instanceof Error && Object.isExtensible(error)) Object.defineProperty(error, 'cleanupErrors', { value: Object.freeze([close]), configurable: true });
      else throw new AggregateError([error, close], 'ANCHORS_AND_CLOSE_FAILED');
    }
    throw error;
  }
  let validated = false, parserReads = 0, parserTextCodeUnitsMax = 0, compactedCodeUnits = 0;
  const live = (): void => { if (closed) throw new EngineError('READ_UNAVAILABLE', 'FACTS_CLOSED', { reason: 'FACTS_CLOSED' }); };
  const entryAt = (index: number): AnchorLogEntry => {
    live(); const range = ranges.get(index)!; requireAnchorLineBytes(range.end-range.start,path,index); const decoder = new StringDecoder('utf8'), compact = new CompactAnchorJsonText(); let text = '';
    for (let at = range.start; at < range.end;) {
      const chunk = raw.get(Math.floor(at / CHUNK))!, inChunk = at % CHUNK, take = Math.min(range.end - at, chunk.length - inChunk);
      text = scoped(text,[storeOf(chunk)],()=>{
        const decoded=decoder.write(chunk.subarray(inChunk,inChunk+take));
        return scoped(decoded,[],()=>{const fragment=compact.push(decoded);return scoped(fragment,[],()=>text+fragment);});
      });
      scoped(text,[storeOf(chunk)],()=>undefined); at += take;
    }
    text += compact.push(decoder.end());
    const counts = compact.stats(); parserReads++; parserTextCodeUnitsMax = Math.max(parserTextCodeUnitsMax, text.length);
    compactedCodeUnits += counts.inputCodeUnits - counts.outputCodeUnits;
    return scoped(text,[],()=>parseInspectAnchorEntry(text, path, index));
  };
  const readEntry = hooks.onEntryReadError === undefined ? entryAt : (index: number) => {
    try { return entryAt(index); } catch (error) { return hooks.onEntryReadError!(index,error); }
  };
  const sequence: AnchorEntrySequence = Object.freeze({
    get length() { live(); return lines; },
    *[Symbol.iterator]() { live(); for (let i = 0; i < lines; i++) yield readEntry(i); },
    find(predicate: (entry: AnchorLogEntry) => boolean) { live(); for (let i = 0; i < lines; i++) { const entry = readEntry(i); if (predicate(entry)) return entry; } return undefined; },
  });
  return Object.freeze({
    entryAt,
    identity() {live();return byteIdentity;},
    validate() {
      live();
      if (bytes !== 0 && last !== 10) throw new EngineError('ANCHOR_LOG_UNREADABLE', `anchor log ${path} ends with an incomplete line`, { location: path });
      if (!validated) { for (let i = 0; i < lines; i++) entryAt(i); validated = true; }
      return sequence;
    },
    stats() { live(); return Object.freeze({ bytes, lines, parserReads, parserTextCodeUnitsMax, compactedCodeUnits }); },
    workFiles() { return work.workFiles(); },
    close() { if (closed) return; closed = true; blockVersion.bump(); validated = false; try { work.close(); } finally { raw.clear(); ranges.clear(); } },
  });
}

/** Borrowed fd is never closed and its cursor is unchanged. Label is diagnostics only. */
export function snapshotBorrowedAnchors(file:Readonly<{fd:number;size:number}>,label:string,tempParent:string,hooks:WorkHooks={},memoryLedger?:OwnerMemoryLedger):InspectAnchorSnapshot {
 return snapshotAnchorChunks((consume,chunkBytes)=>streamBorrowedCompanion(file,consume,chunkBytes,memoryLedger,'anchors'),label,tempParent,hooks,memoryLedger);
}
