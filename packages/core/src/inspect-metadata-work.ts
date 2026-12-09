import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
/** Private inspect-only metadata backing; exact keys/values, no externally supplied authority. */
import { createHash } from 'node:crypto';
import { serialize, deserialize } from 'node:v8';
import { WorkFile } from './s1/work-file.ts';
import { workPass } from './s1/work-file-recovery.ts';
import {dedicatedBuffer,dedicatedDigest,serializedBuffer,withSlots} from './staging-buffer.ts';
import {BackingVersion} from './backing-version.ts';
import { RecordStoreError, type WorkHooks } from './mem-internal/work-file.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
export type MetadataKey = string | number;
export interface MetadataTable<K extends MetadataKey, V> {
  get(key: K): V | undefined;
  has(key: K): boolean;
  set(key: K, value: V): unknown;
  entries(): IterableIterator<[K, V]>;
  values(): IterableIterator<V>;
  clear(): void;
}
let memoryOwnerOrdinal=0;
const HEADER = 44, MAX_FRAME = 65536, BUCKETS = 4096;
// 3B-R13 (S7-Q1, Blind-1; RULINGS-07 §1): the authenticator table. One 40-byte row per committed frame, in append order:
// the frame's offset (float64) and the SHA-256 its header carries (of header[0..12] and the payload). Rows live in
// dedicated segments of 32, 64, ... rows, doubling up to 16,384 rows (640 KiB), then 16,384 each; a segment is
// allocated before the append that needs it. Offsets ascend, so a read finds its row by binary search.
const AUTH_ROW = 40, AUTH_FIRST = 32, AUTH_DOUBLINGS = 9, AUTH_MAX = AUTH_FIRST << AUTH_DOUBLINGS, AUTH_GEOMETRIC = AUTH_FIRST * (2 ** AUTH_DOUBLINGS - 1);
const authSegmentOf = (row: number): number => row < AUTH_GEOMETRIC ? 31 - Math.clz32(Math.floor(row / AUTH_FIRST) + 1) : AUTH_DOUBLINGS + Math.floor((row - AUTH_GEOMETRIC) / AUTH_MAX);
const authStartOf = (segment: number): number => segment <= AUTH_DOUBLINGS ? AUTH_FIRST * (2 ** segment - 1) : AUTH_GEOMETRIC + (segment - AUTH_DOUBLINGS) * AUTH_MAX;
const mismatch = (): never => { throw new RecordStoreError('WORK_FILE_MISMATCH'); };
type Row = Readonly<{ key: string; value: unknown; first: number; previous: number; length: number }>;

/** One selected WorkFile: private/unlinked before data, owned descriptor, exact-read/write loops and typed faults.
 * The only key directory is this fixed 32 KiB bucket-head buffer. Every full-key collision is compared exactly.
 * Updates append authenticated frames; ordered table scans retain Map's first-insertion order, not hash order.
 * Append amplification and worst-case collision latency are explicit; there is no all-key heap table.
 */
export class InspectMetadataWork {
  readonly #file: WorkFile;
  #heads = dedicatedBuffer(BUCKETS * 8);
  #closed = false;
  /** 3A-R10 (RULINGS-07 blind 10): on a stage-3A ledger the anchored route's metadata provider is counted; its counter moves
   * when it closes. Any other ledger registers it as before 3A (ruling D7). */
  readonly #version = new BackingVersion();
  #frames = 0;
  #committedFrameBytes = 0;
  #peakFrame = 0;
  #tableOrdinal = 0;
  /** 3B-R13: the authenticator table (above). Trusted process memory: the work file never supplies a row. */
  #auth: Buffer[] = [];
  #authRows = 0;
  readonly memoryLedger:OwnerMemoryLedger|undefined;
  /** 3A item 5 (review 3A-01; PSEUDOCODE-06 common custody: "Close every acquired component, including partially built
   * constructors"; A4): on a stage-3A ledger the work file is under cleanup from its creation: a failed registration or
   * first sample closes it (its accounting retires) and leaves the provider closed and empty, its counter moved; the
   * first error stays primary, close errors attached. Other ledgers: unchanged (ruling D7). */
  constructor(tempParent: string, hooks: WorkHooks = {},memoryLedger?:OwnerMemoryLedger) { this.memoryLedger=memoryLedger;this.#file = new WorkFile({ tempParent, ...hooks,...(memoryLedger===undefined?{}:{[workPass]:memoryLedger,memoryLedger:{stage3A:memoryLedger.stage3A,withScratch:memoryLedger.withScratch.bind(memoryLedger),registerWorkFile:(read,_kind,seal)=>memoryLedger.registerWorkFile(()=>({...read(),dependencyLiveBytes:this.#committedFrameBytes}),'gateway-metadata',seal)}}) });
    const registerAndSample=()=>{if(memoryLedger?.stage3A)memoryLedger.registerCounted('inspectMetadata:'+ ++memoryOwnerOrdinal,()=>this.privateMemoryBuffers(),()=>this.#version.value,'tables');else memoryLedger?.register('inspectMetadata:'+ ++memoryOwnerOrdinal,()=>this.privateMemoryBuffers(),'tables');memoryLedger?.sample();};
    if(memoryLedger?.stage3A){try{registerAndSample();}catch(error){const cleanup:unknown[]=[];this.#closed=true;this.#heads=dedicatedBuffer(0);for(const release of [()=>this.#version.bump(),()=>this.#file.close()])try{release();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'INSPECT_METADATA_CONSTRUCTION_FAILED');}return;}
    registerAndSample(); }
  /** 3B-R13: the authenticator segments are tables of this owner, on the same registration as the bucket heads; on a
   * stage-3A ledger its counter moves when a segment is added (#reserveAuthenticator) and at close. */
  *privateMemoryBuffers(){if(!this.#closed){yield this.#heads;yield* this.#auth;}}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its one metadata file). */
  *workFiles():IterableIterator<WorkFile>{yield this.#file;}
  #live(): void { if (this.#closed) throw new RecordStoreError('FACTS_CLOSED'); }
  #bucket(key: string): number { return createHash('sha256').update(key).digest().readUInt16BE(0) >>> 4; }
  #read(offset: number): Row {
    this.#live();
    if (!Number.isSafeInteger(offset) || offset < 0 || offset + HEADER > this.#file.length) return mismatch();
    const header = this.#file.read(offset, HEADER), length = header.readUInt32LE(0), previousPlus = header.readDoubleLE(4);
    if (length < 1 || length > MAX_FRAME || offset + HEADER + length > this.#file.length ||
        !Number.isSafeInteger(previousPlus) || previousPlus < 0 || previousPlus > offset) return mismatch();
    const payload = this.#file.read(offset + HEADER, length);
    const decode=():Row=>{
    const digest=dedicatedDigest(createHash('sha256').update(header.subarray(0,12)).update(payload));
    // 3B-R13 (S7-Q1): the frame's own checksum is not enough, since a frame and its checksum come from the same file. The
    // digest must also equal the row this owner recorded for this offset when it appended the frame; a frame with no row
    // at this offset (moved, or never appended here) refuses as well.
    const valid=()=>digest.equals(header.subarray(12)) && this.#authenticates(offset,digest);
    if(!(this.memoryLedger?.stage3A?this.memoryLedger.withScratch('',[digest],valid,'buffers'):valid()))return mismatch();
    let value: unknown;
    try { value = deserialize(payload); } catch { return mismatch(); }
    if (!Array.isArray(value) || value.length !== 3 || typeof value[0] !== 'string' ||
        !Number.isSafeInteger(value[1]) || value[1] < 0 || value[1] > offset) return mismatch();
    return { key: value[0], first: value[1] as number, value: value[2], previous: previousPlus - 1, length };
    };return this.memoryLedger?this.memoryLedger.withScratch('',[header,payload],decode,'buffers'):decode();
  }
  /** 3B-R13: true only when this owner appended a frame at exactly this offset and recorded this digest for it. */
  #authenticates(offset: number, digest: Buffer): boolean {
    let low = 0, high = this.#authRows - 1;
    while (low <= high) {
      const row = (low + high) >>> 1, segment = authSegmentOf(row), at = (row - authStartOf(segment)) * AUTH_ROW, rows = this.#auth[segment]!, found = rows.readDoubleLE(at);
      if (found === offset) return digest.compare(rows, at + 8, at + AUTH_ROW) === 0;
      if (found < offset) low = row + 1; else high = row - 1;
    }
    return false;
  }
  /** 3B-R13: room for one more row, allocated before the append (a failed allocation appends nothing). */
  #reserveAuthenticator(): void {
    if (this.#authRows < authStartOf(this.#auth.length)) return;
    this.#auth.push(dedicatedBuffer((AUTH_FIRST << Math.min(this.#auth.length, AUTH_DOUBLINGS)) * AUTH_ROW));
    if (this.memoryLedger?.stage3A) this.#version.bump();
  }
  /** 3B-R13: the row of a frame just appended at offset; the digest is copied out of the header slot. */
  #bind(offset: number, header: Buffer): void {
    const row = this.#authRows, segment = authSegmentOf(row), at = (row - authStartOf(segment)) * AUTH_ROW, rows = this.#auth[segment]!;
    rows.writeDoubleLE(offset, at); header.copy(rows, at + 8, 12, HEADER); this.#authRows = row + 1;
  }
  /** 3B-R13: the authenticator table's size (rows = committed frames; bytes = allocated segments). */
  authenticators(): Readonly<{ rows: number; segments: number; bytes: number }> {
    this.#live(); let bytes = 0; for (const segment of this.#auth) bytes += segment.length;
    return Object.freeze({ rows: this.#authRows, segments: this.#auth.length, bytes });
  }
  #find(key: string): Readonly<{ row: Row; offset: number }> | undefined {
    this.#live(); let offset = this.#heads.readDoubleLE(this.#bucket(key) * 8) - 1;
    while (offset >= 0) {
      const row = this.#read(offset);
      if (row.key === key) return { row, offset };
      offset = row.previous;
    }
    return undefined;
  }
  #put(key: string, value: unknown): number {
    this.#live(); if (Buffer.byteLength(key) > 8192) return mismatch();
    const prior = this.#find(key), start = this.#file.length;
    // 3B S3d (3B note 01 §2.3): the payload, the header and the frame are slots of one scope on line buffers (as their
    // dedicated copies were; a payload or frame over 2,048 bytes takes an exact fallback). The serializer's output is a
    // source only, never shown. Inside the scope the header is filled and hashed, the frame assembled and appended (a
    // synchronous write); only the offset leaves it, and the lengths below are numbers taken before it. 3B-R13: after the
    // append, the digest is copied from the header slot into this offset's authenticator row (a copy; nothing escapes).
    const serialized = serializedBuffer(serialize([key, prior?.row.first ?? start, value])), payloadLength = serialized.length, frameLength = HEADER + payloadLength;
    if (payloadLength > MAX_FRAME || !Number.isSafeInteger(start + frameLength)) return mismatch();
    const bucket = this.#bucket(key), previousHead = this.#heads.readDoubleLE(bucket * 8);
    this.#reserveAuthenticator();
    const ledger=this.memoryLedger;
    const offset=withSlots(ledger,'',[HEADER,ledger?.stage3A?payloadLength:serialized,frameLength],'buffers',views=>{
      const header = views[0]!, payload = views[1]!, frame = views[2]!;
      if(ledger?.stage3A)ledger.withScratch('',[serialized],()=>payload.set(serialized),'buffers');
      header.writeUInt32LE(payloadLength, 0); header.writeDoubleLE(previousHead, 4);
      header.write(createHash('sha256').update(header.subarray(0,12)).update(payload).digest('hex'),12,32,'hex');
      header.copy(frame, 0); frame.set(payload, HEADER); const appended = this.#file.append(frame);
      if (appended === start) this.#bind(appended, header);
      return appended;
    });
    if (offset !== start) return mismatch();
    this.#heads.writeDoubleLE(offset + 1, bucket * 8); this.#committedFrameBytes += frameLength; this.#frames++; this.#peakFrame = Math.max(this.#peakFrame, payloadLength); return offset;
  }
  table<K extends MetadataKey, V>(scope: string): MetadataTable<K, V> {
    this.#live(); if (!/^[a-z-]+$/.test(scope)) return mismatch();
    if (!Number.isSafeInteger(this.#tableOrdinal + 1)) return mismatch();
    const prefix = String(this.#tableOrdinal++) + ':' + scope + '\0'; let cleared = false, first: number | undefined, through = 0; const self = this;
    const encode = (key: K): string => {
      if (typeof key === 'number' && (!Number.isSafeInteger(key) || key < 0)) return mismatch();
      return prefix + (typeof key === 'number' ? 'n' : 's') + String(key);
    };
    const table: MetadataTable<K, V> = {
      get(key) { self.#live(); return cleared ? undefined : self.#find(encode(key))?.row.value as V | undefined; },
      has(key) { self.#live(); return !cleared && self.#find(encode(key)) !== undefined; },
      set(key, value) { if (cleared) return mismatch(); const offset = self.#put(encode(key), value); first ??= offset; through = self.#file.length; return table; },
      *entries() {
        self.#live(); if (cleared) return;
        // Scanning this immutable end permits another table to append during the consumer's iteration.
        if (first === undefined) return;
        const end = through;
        for (let offset = first; offset < end;) {
          const row = self.#read(offset);
          if (row.first === offset && row.key.startsWith(prefix)) {
            const latest = self.#find(row.key); if (latest === undefined) return mismatch();
            const encoded = row.key.slice(prefix.length), key = encoded[0] === 'n' ? Number(encoded.slice(1)) : encoded.slice(1);
            yield [key as K, latest.row.value as V];
          }
          offset += HEADER + row.length;
        }
      },
      *values() { for (const [, value] of table.entries()) yield value; },
      clear() { cleared = true; },
    };
    return table;
  }
  /** Every committed frame remains in a bucket chain, including replaced/cleared table frames. */
  stats(): Readonly<{ bucketBytes: number; maximumFrameBytes: number; frames: number; fileBytes: number; dependencyLiveBytes:number; incompleteTailBytes:number; compactions:0 }> {
    this.#live(); return Object.freeze({ bucketBytes: this.#heads.length, maximumFrameBytes: this.#peakFrame, frames: this.#frames, fileBytes: this.#file.length, dependencyLiveBytes:this.#committedFrameBytes,incompleteTailBytes:this.#file.length-this.#committedFrameBytes,compactions:0 });
  }
  close(): void {
    if (this.#closed) return; this.#closed = true; this.#version.bump();
    try { this.#file.close(); } finally { this.#heads = dedicatedBuffer(0); this.#auth = []; this.#authRows = 0; }
  }
}

/** Four fixed bitmap levels cover the protocol's 1..99,999,999 sequence numbers without a per-sequence heap list. */
export class InspectSequenceSet {
  readonly #tree: MetadataTable<string, Buffer>;
  constructor(work: InspectMetadataWork) { this.#tree = work.table('sequence-tree'); }
  add(seq: number): void {
    const bytes = Buffer.alloc(4); bytes.writeUInt32BE(seq);
    let prefix = '';
    for (const digit of bytes) {
      const bits = this.#tree.get(prefix) ?? Buffer.alloc(32); bits[digit >>> 3]! |= 1 << (digit & 7);
      this.#tree.set(prefix, bits); prefix += digit.toString(16).padStart(2, '0');
    }
  }
  *values(): Generator<number> {
    const tree = this.#tree;
    function* descend(prefix: string, depth: number, value: number): Generator<number> {
      const bits = tree.get(prefix); if (bits === undefined) return;
      if (bits.length !== 32) return mismatch();
      for (let digit = 0; digit < 256; digit++) if ((bits[digit >>> 3]! & (1 << (digit & 7))) !== 0) {
        const next = value * 256 + digit;
        if (depth === 3) yield next; else yield* descend(prefix + digit.toString(16).padStart(2, '0'), depth + 1, next);
      }
    }
    yield* descend('', 0, 0);
  }
}
