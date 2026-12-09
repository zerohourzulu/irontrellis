/** Inspect-only canonical SegmentIndex language. parseIndex remains the ordinary oracle. */
import { openSync, closeSync, readSync, fstatSync, lstatSync, constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { GatewayError, exactIdentityOf, sameFile, isPrivateMode, withFields } from './data.ts';
import { INDEX_VERSION, MAX_INDEX_BYTES, MAX_ITEMS, type IndexEntry } from './pack-format.ts';
import { InspectMetadataWork } from './inspect-metadata-work.ts';
import type { ContentHash } from '@ramex-labs/irontrellis';
import { dedicatedBuffer, storeOf } from '@ramex-labs/irontrellis/internal-memory/gateway';

const CHUNK = 8192;
const invalid = (): never => { throw new GatewayError('PACK_INVALID'); };
// MR-185: the path is a named field, not part of the detail.
const changed = (path: string): never => { throw withFields(new GatewayError('STORAGE_UNAVAILABLE', false, 'a packed file changed while being read', 'PACK_TAMPERED'), { path }); };
export type InspectIndexMetadata = Readonly<{ seq: number; historyId: ContentHash; storageId: ContentHash; segmentSha256: ContentHash; sha256: ContentHash; items: number }>;
export interface InspectIndexSnapshot {
  validate(): InspectIndexMetadata;
  forEach(visit: (item: IndexEntry) => void): void;
  close(): void;
}

/** A byte-for-byte descriptor-backed snapshot, closed source fd before validation or item effects.
 * First validate the COMPLETE exact language; then replay that frozen snapshot one item at a time.
 * No whole file/string/items array and no callback before complete validation. At most one8KiB source/parser chunk.
 */
export function snapshotInspectIndex(path: string, work: InspectMetadataWork): InspectIndexSnapshot {
  const chunks = work.table<number, Buffer>('index-bytes');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let failed = false, primary: unknown, bytes = 0, digest: ContentHash;
  try {
    const before = exactIdentityOf(fstatSync(fd, { bigint: true })), s = fstatSync(fd);
    const owner = typeof process.getuid !== 'function' || s.uid === process.getuid();
    if (!s.isFile() || !owner || !isPrivateMode(s.mode) || s.nlink > 2 || s.size > MAX_INDEX_BYTES)
      // MR-185: the path is a named field, not part of the detail.
      throw withFields(new GatewayError('STORAGE_UNAVAILABLE', false, 'a packed index is not a private index file within its bound', 'PACK_TAMPERED'), { path });
    const buffer = dedicatedBuffer(CHUNK), hash = createHash('sha256'); let ordinal = 0;
    const capture = () => {
    while (bytes < s.size) {
      const need = Math.min(CHUNK, s.size - bytes); let got = 0;
      while (got < need) {
        const n = readSync(fd, buffer, got, need - got, bytes + got);
        if (n === 0) return changed(path); got += n;
      }
      const piece = buffer.subarray(0, got); hash.update(piece); chunks.set(ordinal++, piece); bytes += got;
    }
    if (readSync(fd, buffer, 0, 1, bytes) !== 0) return changed(path);
    const after = exactIdentityOf(fstatSync(fd, { bigint: true })), named = lstatSync(path, { bigint: true });
    if (!sameFile(before, after) || named.ino !== before.ino || named.dev !== before.dev || before.size !== BigInt(bytes)) return changed(path);
    return `0x${hash.digest('hex')}` as ContentHash;
    };
    digest = work.memoryLedger ? work.memoryLedger.withScratch('',[buffer],capture,'buffers') : capture();
  } catch (error) { failed = true; primary = error; throw error; }
  finally {
    try { closeSync(fd); } catch (error) {
      if (!failed) throw error;
      if (primary instanceof Error && Object.isExtensible(primary)) Object.defineProperty(primary, 'cleanupErrors', { value: Object.freeze([error]), configurable: true });
      else throw new AggregateError([primary, error], 'INDEX_AND_CLOSE_FAILED');
    }
  }
  let closed = false, validated: InspectIndexMetadata | undefined;
  const live = (): void => { if (closed) throw new GatewayError('READ_UNAVAILABLE', false, 'INDEX_SNAPSHOT_CLOSED'); };
  const parse = (visit?: (item: IndexEntry) => void): InspectIndexMetadata => {
    live(); let at = 0, inChunk = 0; let chunk: Buffer = dedicatedBuffer(0);
    const execute = ():InspectIndexMetadata => {
    const peek = (): number => {
      if (at >= bytes) return -1;
      if (inChunk === chunk.length) {
        chunk = chunks.get(Math.floor(at / CHUNK))!; inChunk = 0;
        if (!Buffer.isBuffer(chunk) || chunk.length !== Math.min(CHUNK, bytes - at)) return invalid();
        work.memoryLedger?.sample();
      }
      return chunk[inChunk]!;
    };
    const next = (): number => { const byte = peek(); if (byte >= 0) { at++; inChunk++; } return byte; };
    const literal = (text: string): void => { for (let i = 0; i < text.length; i++) if (next() !== text.charCodeAt(i)) invalid(); };
    const hex = (): string => {
      let text = '';
      for (let i = 0; i < 64; i++) { const c = next(); if (!(c >= 48 && c <= 57 || c >= 97 && c <= 102)) return invalid(); text += String.fromCharCode(c); }
      return text;
    };
    const hash = (): ContentHash => { literal('"0x'); const value = `0x${hex()}` as ContentHash; literal('"'); return value; };
    const number = (): number => {
      let text = ''; let c = peek();
      while (c >= 48 && c <= 57) { if (text.length === 16) return invalid(); text += String.fromCharCode(next()); c = peek(); }
      if (!/^(?:0|[1-9][0-9]*)$/.test(text)) return invalid();
      const value = Number(text); if (!Number.isSafeInteger(value) || value < 0) return invalid(); return value;
    };
    literal('{"historyId":'); const historyId = hash(); literal(',"items":['); let items = 0;
    do {
      if (items === MAX_ITEMS) return invalid();
      literal('{"itemSha256":'); const itemSha256 = hash(); literal(',"length":'); const length = number();
      literal(',"line":'); const line = number(); literal(',"offset":'); const offset = number(); literal(',"operationId":"mcp');
      let prefix = 'mcp'; if (peek() === 45) { literal('-call'); prefix += '-call'; } literal(':');
      const operationId = `${prefix}:${hex()}`; literal('"}'); items++;
      visit?.(Object.freeze({ itemSha256, length, line, offset, operationId }));
      if (peek() !== 44) break; literal(',');
    } while (true);
    literal('],"segmentSha256":'); const segmentSha256 = hash(); literal(',"seq":'); const seq = number();
    if (seq < 1 || seq > 99999999) return invalid();
    literal(',"storageId":'); const storageId = hash(); literal(',"version":"' + INDEX_VERSION + '"}');
    if (peek() !== -1) return invalid();
    return Object.freeze({ seq, historyId, storageId, segmentSha256, sha256: digest, items });
    };
    return work.memoryLedger ? work.memoryLedger.withProvider(()=>[storeOf(chunk)],execute,'buffers') : execute();
  };
  const snapshot: InspectIndexSnapshot = Object.freeze({
    validate() { live(); return validated ??= parse(); },
    forEach(visit: (item: IndexEntry) => void) { snapshot.validate(); parse(visit); },
    close() { if (closed) return; closed = true; validated = undefined; chunks.clear(); },
  });
  return snapshot;
}
