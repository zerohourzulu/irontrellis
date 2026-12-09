import {dedicatedBuffer,storeOf,type OwnerMemoryLedger} from "@ramex-labs/irontrellis/internal-memory/gateway";
/** Private raw witness snapshot: no owner-held whole JSON text or parsed-document cache. */
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import { StringDecoder } from 'node:string_decoder';
import { parseInspectWitnessState, parseInspectWitnessReadEvidence, parseInspectWitnessReadSource, parseInspectWitnessReadParts, type WitnessStateDoc } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { partitionInspectWitness } from './inspect-witness-parts.ts';
import { InspectMetadataWork } from './inspect-metadata-work.ts';
import { streamHeldFile, type OpenedFile } from './anchored-walk.ts';
import { RecordStoreError, type WorkHooks } from '@ramex-labs/irontrellis/internal-memory/work-file';

const CHUNK = 8192;
let witnessMemoryOrdinal = 0;
export function snapshotInspectWitness(file: OpenedFile, path: string, tempParent: string, hooks: WorkHooks = {},memoryLedger?:OwnerMemoryLedger) {
  const work = new InspectMetadataWork(tempParent, hooks,memoryLedger), raw = work.table<number, Buffer>('witness-bytes');
  let block = dedicatedBuffer(CHUNK); let filled = 0, count = 0, bytes = 0, closed = false, reads = 0;
  let cachedIndex = -1, cached: Buffer = dedicatedBuffer(0);
  memoryLedger?.register(`inspectWitness:${++witnessMemoryOrdinal}`, () => closed ? [] : [block,storeOf(cached)], 'buffers');
  memoryLedger?.sample();
  const scoped = <T>(text:string, buffers:Uint8Array[], run:()=>T):T => memoryLedger ? memoryLedger.withScratch(text,buffers,run,'buffers') : run();
  let byteIdentity:ReturnType<typeof streamHeldFile>;
  let partsReads = 0, fastSources = 0, fallbackSources = 0, parserTextCodeUnitsMax = 0;
  try {
    byteIdentity=streamHeldFile(file, chunk => scoped('',[chunk],()=>{
      bytes += chunk.length;
      for (let at = 0; at < chunk.length;) {
        const take = Math.min(CHUNK - filled, chunk.length - at); chunk.copy(block, filled, at, at + take); filled += take; at += take;
        if (filled === CHUNK) { raw.set(count++, block); filled = 0; }
      }
    }), CHUNK);
    if (filled !== 0) raw.set(count++, block.subarray(0, filled));
    block=dedicatedBuffer(0); memoryLedger?.sample();
  } catch (error) {
    closed=true; block=dedicatedBuffer(0); cached=dedicatedBuffer(0);
    try { work.close(); } catch (cleanup) {
      throwWithCleanup(error, [cleanup], 'WITNESS_AND_CLOSE_FAILED');
    }
    throw error;
  }
  const readText = (): string => {
      if (closed) throw new RecordStoreError('FACTS_CLOSED');
      const decoder = new StringDecoder('utf8'); let text = '';
      for (let i = 0; i < count; i++) {
        const piece = raw.get(i);
        if (!Buffer.isBuffer(piece) || piece.length !== Math.min(CHUNK, bytes - i * CHUNK)) throw new RecordStoreError('WORK_FILE_MISMATCH');
        text = scoped(text,[piece],()=>text + decoder.write(piece));
        scoped(text,[piece],()=>undefined);
      }
      text += decoder.end(); reads++;
      return text;
  };
  const pieceAt = (index: number): Buffer => {
    if (closed) throw new RecordStoreError('FACTS_CLOSED');
    if (cachedIndex !== index) {
      const piece = raw.get(index);
      if (!Buffer.isBuffer(piece) || piece.length !== Math.min(CHUNK, bytes - index * CHUNK)) throw new RecordStoreError('WORK_FILE_MISMATCH');
      cached = piece; cachedIndex = index; memoryLedger?.sample();
    }
    return cached;
  };
  const textAt = (start: number, end: number): string => {
    // Reauthenticate on EVERY fragment read, including two ranges in one chunk/pass.
    // Only an individual range may reuse its already-authenticated chunk copy.
    cachedIndex = -1; cached = dedicatedBuffer(0);
    const decoder = new StringDecoder('utf8'); let text = '';
    for (let at = start; at < end;) {
      const piece = pieceAt(Math.floor(at / CHUNK)), offset = at % CHUNK, take = Math.min(end - at, piece.length - offset);
      text = scoped(text,[storeOf(piece)],()=>text + decoder.write(piece.subarray(offset, offset + take))); scoped(text,[storeOf(piece)],()=>undefined); at += take;
    }
    text += decoder.end(); partsReads++; parserTextCodeUnitsMax = Math.max(parserTextCodeUnitsMax, text.length); return text;
  };
  const parseText = <T>(parse:(text:string)=>T):T => { const text=readText(); return scoped(text,[],()=>parse(text)); };
  return Object.freeze({
    identity() {if(closed)throw new RecordStoreError('FACTS_CLOSED');return byteIdentity;},
    read(): WitnessStateDoc { return parseText(text=>parseInspectWitnessState(text, path)); },
    /** Full shared parser validation, without constructing fields unused by this fixed private read chain. */
    readReadOnlyEvidence(): WitnessStateDoc { return parseText(text=>parseInspectWitnessReadEvidence(text, path)); },
    readSource() {
      cachedIndex = -1; cached = dedicatedBuffer(0);
      const parts = partitionInspectWitness({ length: bytes, byte: at => pieceAt(Math.floor(at / CHUNK))[at % CHUNK]!, text: textAt, withText: <T>(text:string, read:()=>T):T => scoped(text,[],read) }, work);
      if (parts !== undefined) {
        const source = parseInspectWitnessReadParts({ get headerText() { return parts.headerText; }, witnesses: parts.witnesses, pending: parts.pending, extras: parts.extras, withText: <T>(text:string, read:()=>T):T => scoped(text,[],read) }, path);
        if (source !== undefined) { fastSources++; return source; }
      }
      fallbackSources++;
      return parseText(text=>parseInspectWitnessReadSource(text, path));
    },
    stats() { return Object.freeze({ ...work.stats(), bytes, chunks: count, parsedReads: reads, partsReads, fastSources, fallbackSources, parserTextCodeUnitsMax }); },
    close() { if (closed) return; closed = true; try { work.close(); } finally { raw.clear(); cached = dedicatedBuffer(0); cachedIndex = -1; } },
  });
}
