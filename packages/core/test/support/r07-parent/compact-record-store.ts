// Test support (MEM-01 3B commit 11, F1 model test of the record-store caches): the 20c92aa8 source of
// packages/core/src/s1/compact-record-store.ts, vendored unchanged except that its imports point at the current src. It is
// the head class (no cache) the cache model test runs against. Do not edit; regenerate with
// git show 20c92aa8:packages/core/src/s1/compact-record-store.ts.
import {dedicatedBuffer,stagingBuffer,withSlots} from '../../../src/staging-buffer.ts';
import type {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import { createHash } from 'node:crypto';
import {
  canonicalRecordText, compareRecordKeys, deriveRecord, positionKey, recordKey, STATE_RECORD_KINDS,
} from '../../../src/state-records.ts';
import type { StateRecordKind } from '../../../src/state-records.ts';
import type { ReplayState } from '../../../src/types.ts';
import { jsonParseWithBigints, LIMITS } from '../../../src/canonical.ts';
import { CompactOrderIndex } from '../../../src/s1/compact-order-index.ts';
import { BackingVersion, CompositeBackingVersion } from '../../../src/backing-version.ts';
import { RecordStoreError, WorkFile } from '../../../src/s1/work-file.ts';
import type { WorkHooks } from '../../../src/s1/work-file.ts';
import { throwWithCleanup } from '../../../src/mem-internal/cleanup-error.ts';
export { RecordStoreError } from '../../../src/s1/work-file.ts';

export type RecordBody = Readonly<Record<string, unknown>>;
export type EventProvider = Readonly<{
  count: () => number;
  leaf: (position: number) => Uint8Array;
  record: (position: number) => RecordBody;
}>;
export type RecordStoreOptions = WorkHooks & Readonly<{
  memoryLedger?: OwnerMemoryLedger;
  bodyBudgetBytes?: number;
  slabBytes?: number;
  compactionAllowanceBytes?: number;
  tempParent?: string;
  eventProvider?: EventProvider;
}>;
const ROW_BYTES = 72, ROWS_PER_SEGMENT = 4096, ACTIVE = 1, DISK = 2;
const COMPACTION_CHUNK_BYTES = 64 * 1024;
const MAX_U32 = 0xffff_ffff, MAX_LOCATION = 0xffff_ffff_ffff;
const HASH_EMPTY = () => createHash('sha256').digest();
const digest = (bytes: Uint8Array): Buffer => createHash('sha256').update(bytes).digest();
const node = (left: Uint8Array, right: Uint8Array): Buffer => createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
const leafBytes = (kind: string, key: Uint8Array, body: Uint8Array): Buffer =>
  createHash('sha256').update(Buffer.from([0])).update(kind, 'utf8').update(Buffer.from([0]))
    .update(key).update(Buffer.from([0])).update(digest(body)).digest();
function integer(value: number, max = MAX_U32): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > max) throw new RecordStoreError('FACTS_UNAVAILABLE');
  return value;
}
function keyBytes(kind: string, key: string): Buffer {
  if (!(STATE_RECORD_KINDS as readonly string[]).includes(kind) || typeof key !== 'string' || Buffer.from(key, 'utf8').toString('utf8') !== key) {
    throw new RecordStoreError('FACTS_UNAVAILABLE');
  }
  return Buffer.from(recordKey(kind, key), 'utf8');
}
type Slab = { id: number; bytes: Buffer; used: number; liveRows: Set<number> };
type Decoded = { kind: string; key: string; keyBytes: Buffer; body: Buffer; payload: Buffer };
type RecordSizes = { kind: string; keyBytes: number; bodyBytes: number };

/** Isolated Stage1 foundation. Logical entity maps remain ordinary.
 *
 * Rows are72-byte segmented buffers and order entries use4KiB prefix pages.
 * The variable key envelope and per-slab row membership are explicitly counted
 * scope limits: this foundation does NOT claim the final176-byte/record ledger.
 * Event bodies are never stored; their provider is the authenticated event reader.
 */
export class CompactRecordStore {
  #options: RecordStoreOptions;
  #segments: Buffer[] = [];
  #next = 0;
  #free = -1;
  #index = new CompactOrderIndex();
  #slabs = new Map<number, Slab>();
  readonly #segmentsVersion = new BackingVersion(); readonly #bodiesVersion = new BackingVersion(); readonly #tablesVersion = new CompositeBackingVersion();
  /** Exact change counters for the ledger's storeTables and storeBodies providers (stage 1). */
  get tableBackingVersion(): number { return this.#tablesVersion.read([this.#segmentsVersion.value, this.#index, this.#index.memoryBackingVersion]); }
  get bodyBackingVersion(): number { return this.#bodiesVersion.value; }
  #current: Slab | undefined;
  #slabSize: number;
  #maxSlabs: number;
  #budget: number;
  #allowance: number;
  #work: WorkFile | undefined;
  #compacting: WorkFile | undefined;
  #closed = false;
  #failed = false;
  #failure: unknown;
  #workLive = 0;
  #memoryLive = 0;
  #canonicalLive = 0;
  #keyEnvelopeLive = 0;
  #appended = 0;
  #workReads = 0;
  #compactions = 0;
  #largestBody = 0;
  #maxCombinedWorkLength = 0;
  #rootScans=0;#lastRoot:Readonly<Record<string,number|boolean>>|undefined;
  #keyRevision=0;
  #lastCompaction: Readonly<Record<string, number | boolean>> | undefined;
  constructor(options: RecordStoreOptions = {}) {
    this.#options = options;
    this.#budget = integer(options.bodyBudgetBytes ?? 64 * 1024 ** 2);
    this.#slabSize = Math.max(1, Math.min(integer(options.slabBytes ?? 1024 ** 2), Math.max(1, this.#budget)));
    this.#maxSlabs = Math.floor(this.#budget / this.#slabSize);
    this.#allowance = integer(options.compactionAllowanceBytes ?? 64 * 1024 ** 2);
  }
  #open(): void {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#failed) {
      if (this.#failure instanceof RecordStoreError) throw this.#failure;
      throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
    }
  }
  #fail(error: unknown): never { this.#failed = true; this.#failure ??= error; throw error; }
  #row(id: number): Buffer {
    return this.#segments[Math.floor(id / ROWS_PER_SEGMENT)]!.subarray((id % ROWS_PER_SEGMENT) * ROW_BYTES, (id % ROWS_PER_SEGMENT + 1) * ROW_BYTES);
  }
  #allocate(): number {
    if (this.#free !== -1) {
      const id = this.#free; this.#free = this.#row(id).readUIntLE(66, 6) - 1; return id;
    }
    integer(this.#next, MAX_U32 - 1);
    const id = this.#next++;
    if (id % ROWS_PER_SEGMENT === 0) { this.#segments.push(dedicatedBuffer(ROW_BYTES * ROWS_PER_SEGMENT)); this.#segmentsVersion.bump(); }
    return id;
  }
  #workFile(): WorkFile {
    return this.#work ??= this.#newWork();
  }
  #newWork(): WorkFile {
    const file = new WorkFile({ ...this.#options, onRead: () => { this.#workReads += 1; }, onWritten: (bytes) => {
      this.#appended += bytes;
      this.#maxCombinedWorkLength = Math.max(this.#maxCombinedWorkLength, (this.#work?.length ?? 0) + (this.#compacting?.length ?? 0));
    } });
    file.setDependencyLiveBytes(0);return file;
  }
  #payload(id: number): Buffer {
    const row = this.#row(id), length = row.readUInt32LE(38), address = row.readUIntLE(32, 6);
    if ((row[59]! & ACTIVE) === 0) throw new RecordStoreError('WORK_FILE_MISMATCH');
    if (row[59]! & DISK) return this.#workFile().read(address, length);
    const slab = this.#slabs.get(Math.floor(address / this.#slabSize)), offset = address % this.#slabSize;
    if (slab === undefined || offset + length > slab.used) throw new RecordStoreError('WORK_FILE_MISMATCH');
    return slab.bytes.subarray(offset, offset + length);
  }
  #read(id: number): Decoded {
    const row = this.#row(id), payload = this.#payload(id);
    if (payload.length < 4 || row[58]! >= STATE_RECORD_KINDS.length) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const kind = STATE_RECORD_KINDS[row[58]!]!, length = payload.readUInt32LE(0);
    if (length > payload.length - 4) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const key = payload.subarray(4, 4 + length), body = payload.subarray(4 + length);
    const text = key.toString('utf8');
    if (!Buffer.from(text, 'utf8').equals(key) ||
        !digest(keyBytes(kind, text)).subarray(0, 16).equals(row.subarray(42, 58)) ||
        !leafBytes(kind, key, body).equals(row.subarray(0, 32))) throw new RecordStoreError('WORK_FILE_MISMATCH');
    return { kind, key: text, keyBytes: key, body, payload };
  }
  /** A yielded projection never keeps its authenticated raw payload in the generator frame. */
  #withDecoded<T>(id:number,project:(entry:Decoded)=>T):T {
    const entry=this.#read(id),run=()=>project(entry);
    return this.#options.memoryLedger?this.#options.memoryLedger.withScratch(entry.key,[entry.payload],run,'buffers'):run();
  }
  /** `unparsable`, when given, replaces only a failure of the body's own parse; a failure of the read or of the memory
   * ledger's scratch scopes around it (a sample included) is thrown as it is. */
  #readRecord(id:number,unparsable?:()=>never):{kind:string;key:string;record:RecordBody}{
    return this.#withDecoded(id,entry=>{
      const text=entry.body.toString('utf8'),parse=()=>{
        let record:RecordBody;
        try{record=jsonParseWithBigints(text) as RecordBody;}catch(error){if(unparsable===undefined)throw error;return unparsable();}
        return {kind:entry.kind,key:entry.key,record};
      };
      return this.#options.memoryLedger?this.#options.memoryLedger.withScratch(text,[],parse,'buffers'):parse();
    });
  }
  /** Proof-only disk access: authenticate every original byte without retaining the body.
   * A comparator needs the full key only while it can satisfy Core's ProtocolString
   * limit. For an overlong key retain an actual over-limit prefix, still authenticate
   * the entire key/body, then let the unchanged Core comparator issue its own refusal.
   */
  #readDiskKey(id: number, retainKey = true): RecordSizes & { key: string; payloadBytes: number } {
    const row = this.#row(id), total = row.readUInt32LE(38), address = row.readUIntLE(32, 6);
    if ((row[59]! & (ACTIVE | DISK)) !== (ACTIVE | DISK) || total < 4 ||
        row[58]! >= STATE_RECORD_KINDS.length) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const kind = STATE_RECORD_KINDS[row[58]!]!, file = this.#workFile();
    const scratch = dedicatedBuffer(Math.min(COMPACTION_CHUNK_BYTES, total));
    const authenticate = () => {
      // Consume each bounded chunk once across the header, key and body. In
      // particular, small envelopes need one syscall, not three. Every byte
      // still reaches the unchanged key/leaf authenticators on every call.
      let bufferedAt = 0, bufferedEnd = 0;
      const read = (at: number, length: number): Buffer => {
        if (at < bufferedAt || at >= bufferedEnd) {
          const count = Math.min(scratch.length, total - at);
          file.readInto(address + at, scratch, count);
          bufferedAt = at; bufferedEnd = at + count;
        }
        return scratch.subarray(at - bufferedAt, Math.min(at + length, bufferedEnd) - bufferedAt);
      };
      const keyLength = read(0, 4).readUInt32LE(0);
      if (keyLength > total - 4) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const prefix = recordKey(kind, ''), prefixBytes = Buffer.byteLength(prefix, 'utf8');
      const keyHash = createHash('sha256').update(prefix, 'utf8');
      const leafHash = createHash('sha256').update(Buffer.from([0])).update(kind, 'utf8').update(Buffer.from([0]));
      const bodyHash = createHash('sha256'), decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
      let at = 4, key = '', retainedBytes = 0;
      for (let remaining = keyLength; remaining > 0;) {
        const bytes = read(at, Math.min(scratch.length, remaining));
        let text: string;
        try { text = decoder.decode(bytes, { stream: true }); }
        catch { throw new RecordStoreError('WORK_FILE_MISMATCH'); }
        const accept = () => {
          keyHash.update(bytes); leafHash.update(bytes);
          if (retainKey && prefixBytes + retainedBytes <= LIMITS.maxStringBytes) {
            key += text; retainedBytes += Buffer.byteLength(text, 'utf8');
          }
        };
        if (this.#options.memoryLedger) this.#options.memoryLedger.withScratch(text, [], accept, 'buffers'); else accept();
        at += bytes.length; remaining -= bytes.length;
      }
      try { decoder.decode(); } catch { throw new RecordStoreError('WORK_FILE_MISMATCH'); }
      leafHash.update(Buffer.from([0]));
      const finish = () => {
        while (at < total) {
          const bytes = read(at, Math.min(scratch.length, total - at)); bodyHash.update(bytes); at += bytes.length;
        }
        leafHash.update(bodyHash.digest());
        if (!keyHash.digest().subarray(0, 16).equals(row.subarray(42, 58)) ||
            !leafHash.digest().equals(row.subarray(0, 32))) throw new RecordStoreError('WORK_FILE_MISMATCH');
        return { kind, key, keyBytes: keyLength, bodyBytes: total - 4 - keyLength, payloadBytes: total };
      };
      return this.#options.memoryLedger ? this.#options.memoryLedger.withScratch(key, [], finish, 'buffers') : finish();
    };
    return this.#options.memoryLedger ? this.#options.memoryLedger.withScratch('', [scratch], authenticate, 'buffers') : authenticate();
  }
  /** Mutation bookkeeping needs authenticated lengths, not a retained old body. */
  #readSizes(id: number): RecordSizes {
    if (this.#row(id)[59]! & DISK) return this.#readDiskKey(id, false);
    const decoded = this.#read(id);
    return { kind: decoded.kind, keyBytes: decoded.keyBytes.length, bodyBytes: decoded.body.length };
  }
  /** Authenticate original key/fingerprint and body/leaf while copying bounded chunks.
   * Fresh bytes are not reachable by any row until every live row is verified.
   */
  #copyDiskRow(id: number, old: WorkFile, fresh: WorkFile, scratch: Buffer,
      stats: { rows: number; payloadBytes: number; bodyBytes: number; keyBytes: number; readChunkPeak: number; keyTextUnitsPeak: number }): number {
    const row = this.#row(id), total = row.readUInt32LE(38), address = row.readUIntLE(32, 6);
    if (total < 4 || row[58]! >= STATE_RECORD_KINDS.length) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const kind = STATE_RECORD_KINDS[row[58]!]!, start = fresh.length;
    const read = (at: number, length: number): Buffer => {
      old.readInto(address + at, scratch, length); stats.readChunkPeak = Math.max(stats.readChunkPeak, length);
      return scratch.subarray(0, length);
    };
    const header = read(0, 4), keyLength = header.readUInt32LE(0);
    if (keyLength > total - 4) throw new RecordStoreError('WORK_FILE_MISMATCH');
    fresh.append(header);
    const keyHash = createHash('sha256').update(recordKey(kind, ''), 'utf8');
    const leafHash = createHash('sha256').update(Buffer.from([0])).update(kind, 'utf8').update(Buffer.from([0]));
    const bodyHash = createHash('sha256');
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    let at = 4;
    for (let remaining = keyLength; remaining > 0;) {
      const bytes = read(at, Math.min(scratch.length, remaining));
      let text: string;
      try { text = decoder.decode(bytes, { stream: true }); }
      catch { throw new RecordStoreError('WORK_FILE_MISMATCH'); }
      stats.keyTextUnitsPeak = Math.max(stats.keyTextUnitsPeak, text.length);
      const append = (): void => { keyHash.update(bytes); leafHash.update(bytes); fresh.append(bytes); };
      if (this.#options.memoryLedger) this.#options.memoryLedger.withScratch(text, [], append, 'staging'); else append();
      at += bytes.length; remaining -= bytes.length;
    }
    try { decoder.decode(); } catch { throw new RecordStoreError('WORK_FILE_MISMATCH'); }
    leafHash.update(Buffer.from([0]));
    while (at < total) {
      const bytes = read(at, Math.min(scratch.length, total - at));
      bodyHash.update(bytes); fresh.append(bytes); at += bytes.length;
    }
    leafHash.update(bodyHash.digest());
    if (!keyHash.digest().subarray(0, 16).equals(row.subarray(42, 58)) ||
        !leafHash.digest().equals(row.subarray(0, 32))) throw new RecordStoreError('WORK_FILE_MISMATCH');
    stats.rows += 1; stats.payloadBytes += total; stats.keyBytes += keyLength; stats.bodyBytes += total - 4 - keyLength;
    return start;
  }
  #compare = (id: number, key: Buffer): number => {
    const decoded = this.#row(id)[59]! & DISK ? this.#readDiskKey(id) : this.#read(id);
    // Reuse Core's exact protocol comparator, including non-BMP strings.
    return compareRecordKeys(recordKey(decoded.kind, decoded.key), key.toString('utf8'));
  };
  #evict(slab: Slab): void {
    for (const id of slab.liveRows) {
      const decoded = this.#read(id), row = this.#row(id);
      const offset = this.#workFile().append(decoded.payload); integer(offset, MAX_LOCATION);
      row.writeUIntLE(offset, 32, 6); row[59] = ACTIVE | DISK;
      this.#workLive += decoded.payload.length;this.#workFile().setDependencyLiveBytes(this.#workLive); this.#memoryLive -= decoded.payload.length;
    }
    slab.liveRows.clear(); slab.used = 0; slab.bytes.fill(0);
    this.#slabs.delete(slab.id); this.#slabs.set(slab.id, slab);
  }
  #store(payload: Buffer, bodyLength: number): { disk: boolean; address: number; slab?: Slab } {
    if (this.#maxSlabs === 0 || payload.length > this.#slabSize || bodyLength > 1024 ** 2) {
      const address = this.#workFile().append(payload); integer(address, MAX_LOCATION);
      return { disk: true, address };
    }
    let slab = this.#current;
    if (slab === undefined || slab.used + payload.length > slab.bytes.length) {
      if (this.#slabs.size < this.#maxSlabs) {
        const id = this.#slabs.size; slab = { id, bytes: dedicatedBuffer(this.#slabSize), used: 0, liveRows: new Set() };
        this.#slabs.set(id, slab); this.#bodiesVersion.bump();
      } else {
        slab = this.#slabs.values().next().value as Slab; this.#evict(slab);
      }
      this.#current = slab;
    }
    const address = slab.id * this.#slabSize + slab.used; integer(address, MAX_LOCATION);
    payload.copy(slab.bytes, slab.used); slab.used += payload.length;
    return { disk: false, address, slab };
  }
  #release(id: number, decoded: RecordSizes): void {
    const row = this.#row(id), length = row.readUInt32LE(38);
    if (row[59]! & DISK) {this.#workLive -= length;this.#workFile().setDependencyLiveBytes(this.#workLive);}
    else {
      this.#memoryLive -= length;
      this.#slabs.get(Math.floor(row.readUIntLE(32, 6) / this.#slabSize))?.liveRows.delete(id);
    }
    this.#canonicalLive -= decoded.bodyBytes;this.#options.memoryLedger?.residentDelta(decoded.kind,-decoded.bodyBytes); this.#keyEnvelopeLive -= decoded.keyBytes + 4;
  }
  put(kind: string, key: string, record: RecordBody, joinedPosition = 0): void {
    this.#open(); integer(joinedPosition);
    if (kind === 'event') throw new RecordStoreError('FACTS_UNAVAILABLE');
    // 3B S3b: the lookup key is only hashed and compared here, as delete() and get() use it; its stored copy is a slot below.
    const probe = keyBytes(kind, key), existing = this.#index.find(probe, this.#compare);
    const previous = existing === undefined ? undefined : this.#readSizes(existing);
    const joined = existing === undefined ? joinedPosition : this.#row(existing).readUInt32LE(62);
    const ledger = this.#options.memoryLedger;
    let text: string | undefined = canonicalRecordText(record);
    const bodyLength = Buffer.byteLength(text, 'utf8'), keyLength = Buffer.byteLength(key, 'utf8');
    integer(keyLength); integer(4 + keyLength + bodyLength);
    // 3B S3b (3B note 01 §2.3): the stored key, the key part and the payload are slots on line staging (as their dedicated
    // copies were). The canonical text is encoded straight into the payload; the separate body copy is gone. 3B slice-A
    // as before 3B, two scopes one after the other, never nested (scopes observed 2, deepest 1 for one put): the
    // first counts the text while it is encoded, and the text dies with it; envelope assembly and the store then run in the
    // second, which holds the payload and the key part, not the text.
    withSlots(ledger, text, [probe, key, 4 + keyLength + bodyLength], 'staging', views => {
      if (views[2]!.write(text!, 4 + keyLength, bodyLength, 'utf8') !== bodyLength) throw Error('STAGING_BUFFER_WRITE');
    }, views => {
    const full = views[0]!, keyPart = views[1]!, payload = views[2]!;
    text = undefined;
    payload.writeUInt32LE(keyLength); keyPart.copy(payload, 4);
    const leaf = leafBytes(kind, keyPart, payload.subarray(4 + keyLength));
    try {
    const stored = this.#store(payload, bodyLength), id = existing ?? this.#allocate();
    if (previous !== undefined) this.#release(id, previous);
    const row = this.#row(id); row.fill(0); leaf.copy(row, 0);
    row.writeUIntLE(stored.address, 32, 6); row.writeUInt32LE(payload.length, 38);
    digest(full).copy(row, 42, 0, 16); row[58] = (STATE_RECORD_KINDS as readonly string[]).indexOf(kind);
    row[59] = ACTIVE | (stored.disk ? DISK : 0); row.writeUInt32LE(joined, 62);
    if (stored.disk) {this.#workLive += payload.length;this.#workFile().setDependencyLiveBytes(this.#workLive);}
    else { this.#memoryLive += payload.length; stored.slab!.liveRows.add(id); }
    this.#canonicalLive += bodyLength;this.#options.memoryLedger?.residentDelta(kind,bodyLength); this.#keyEnvelopeLive += keyPart.length + 4;
    this.#largestBody = Math.max(this.#largestBody, bodyLength);
    if (existing === undefined){this.#index.insert(full, id, this.#compare);this.#keyRevision++;}
    } catch (error) { this.#fail(error); }
    });
  }
  putDerived(state: ReplayState, kind: StateRecordKind, key: string, joinedPosition = 0): void {
    const record = deriveRecord(state, kind, key);
    if (record === undefined) this.delete(kind, key); else this.put(kind, key, record, joinedPosition);
  }
  delete(kind: string, key: string): boolean {
    this.#open(); if (kind === 'event') throw new RecordStoreError('FACTS_UNAVAILABLE');
    const full = keyBytes(kind, key), found = this.#index.find(full, this.#compare);
    if (found === undefined) return false;
    const decoded = this.#readSizes(found);
    try {
    this.#index.delete(full, this.#compare);this.#keyRevision++; this.#release(found, decoded);
    const row = this.#row(found); row.fill(0); row.writeUIntLE(this.#free + 1, 66, 6); this.#free = found;
    return true;
    } catch (error) { this.#fail(error); }
  }
  joinedPosition(kind: string, key: string): number | undefined {
    this.#open(); if (kind === 'event') return this.#eventPosition(key);
    const id = this.#index.find(keyBytes(kind, key), this.#compare);
    return id === undefined ? undefined : this.#row(id).readUInt32LE(62);
  }
  #eventPosition(key: string): number | undefined {
    if (!/^\d{16}$/.test(key)) return undefined;
    const position = Number(key);
    return Number.isSafeInteger(position) && positionKey(position) === key && position < this.#eventCount() ? position : undefined;
  }
  #eventCount(): number { return integer(this.#options.eventProvider?.count() ?? 0); }
  get(kind: string, key: string): RecordBody | undefined {
    this.#open();
    if (kind === 'event') {
      const position = this.#eventPosition(key); if (position === undefined) return undefined;
      const value = this.#options.eventProvider!.record(position), text = canonicalRecordText(value);
      // 3B S3b: the key, the body and the expected leaf in slots of one scope on line buffers (as their dedicated copies
      // were); hashed and compared inside it; the record is parsed from the text, not from a view.
      return withSlots(this.#options.memoryLedger,text,[key,text,this.#eventLeaf(position)],'buffers',([keyBuffer,bodyBuffer,expected])=>{
        if(!leafBytes(kind,keyBuffer!,bodyBuffer!).equals(expected!))throw new RecordStoreError('WORK_FILE_MISMATCH');return jsonParseWithBigints(text) as RecordBody;});
    }
    const id = this.#index.find(keyBytes(kind, key), this.#compare); if (id === undefined) return undefined;
    return this.#readRecord(id, () => { throw new RecordStoreError('WORK_FILE_MISMATCH'); }).record;
  }
  has(kind: string, key: string): boolean {
    this.#open();
    return kind === 'event' ? this.#eventPosition(key) !== undefined : this.#index.find(keyBytes(kind, key), this.#compare) !== undefined;
  }
  get recordCount():number {this.#open();return this.#index.size+this.#eventCount();}
  get keyRevision():number {this.#open();return this.#keyRevision+this.#eventCount();}
  rank(full:string):number {
    this.#open();const raw=Buffer.from(full);if(raw.toString('utf8')!==full)throw new RecordStoreError('FACTS_UNAVAILABLE');
    let low=0,high=this.#eventCount();while(low<high){const mid=Math.floor((low+high)/2);if(compareRecordKeys(recordKey('event',positionKey(mid)),full)<0)low=mid+1;else high=mid;}
    return this.#index.rank(raw,this.#compare)+low;
  }
  *keys():Generator<string> {
    this.#open();const revision=this.keyRevision;let events=false;
    const check=()=>{this.#open();if(this.keyRevision!==revision)throw new RecordStoreError('FACTS_UNAVAILABLE');};
    for(const id of this.#index.rows()){
      check();const full=this.#withDecoded(id,entry=>recordKey(entry.kind,entry.key));
      if(!events&&compareRecordKeys(full,recordKey('event',''))>0){events=true;for(let p=0;p<this.#eventCount();p++){check();yield recordKey('event',positionKey(p));}}
      check();yield full;
    }
    if(!events)for(let p=0;p<this.#eventCount();p++){check();yield recordKey('event',positionKey(p));}
  }
  /** Exact stored leaf without constructing a decoded record object; full-key/body checksum lookup still authenticates disk rows. */
  leaf(kind:string,key:string):Uint8Array|undefined {
    this.#open();if(kind==='event'){const position=this.#eventPosition(key);return position===undefined?undefined:Buffer.from(this.#eventLeaf(position));}
    const id=this.#index.find(keyBytes(kind,key),this.#compare);return id===undefined?undefined:Buffer.from(this.#row(id).subarray(0,32));
  }
  #eventLeaf(position: number): Uint8Array {
    const leaf = this.#options.eventProvider!.leaf(position);
    if (!(leaf instanceof Uint8Array) || leaf.length !== 32) throw new RecordStoreError('FACTS_UNAVAILABLE');
    return leaf;
  }
  /** Completed-pass intent body range; canonical byte order, one authenticated body at a time, no event provider reads. */
  *intentRecordsAfter(after:string|null):Generator<{key:string;record:RecordBody}>{
    this.#open();const revision=this.keyRevision,lower=keyBytes('intent',after??'');
    const check=()=>{this.#open();if(this.keyRevision!==revision)throw new RecordStoreError('FACTS_UNAVAILABLE');};
    for(const id of this.#index.rowsFrom(lower,this.#compare,after===null)){
      check();const entry=this.#withDecoded(id,decoded=>{
        if(decoded.kind!=='intent'){if(compareRecordKeys(decoded.kind,'intent')>0)return undefined;throw new RecordStoreError('FACTS_UNAVAILABLE');}
        if(after!==null&&compareRecordKeys(decoded.key,after)<=0)throw new RecordStoreError('FACTS_UNAVAILABLE');
        const text=decoded.body.toString('utf8'),parse=()=>({key:decoded.key,record:jsonParseWithBigints(text)as RecordBody});
        return this.#options.memoryLedger?this.#options.memoryLedger.withScratch(text,[],parse,'buffers'):parse();
      });
      if(entry===undefined)return;
      check();yield entry;check();
    }
  }
  *entries(): Generator<{ kind: string; key: string; record: RecordBody }> {
    this.#open(); let events = false;
    for (const id of this.#index.rows()) {
      const entry = this.#readRecord(id);
      if (!events && compareRecordKeys(recordKey(entry.kind, entry.key), recordKey('event', '')) > 0) {
        events = true; for (let i = 0; i < this.#eventCount(); i += 1) yield { kind: 'event', key: positionKey(i), record: this.get('event', positionKey(i))! };
      }
      yield { kind: entry.kind, key: entry.key, record: entry.record };
    }
    if (!events) for (let i = 0; i < this.#eventCount(); i += 1) yield { kind: 'event', key: positionKey(i), record: this.get('event', positionKey(i))! };
  }
  root(): `0x${string}` {return this.#streamRoot(false);}
  /** Private head query: authenticate each live non-event payload while folding only its stored leaf. */
  verifiedRoot(): `0x${string}` {return this.#streamRoot(true);}
  rootMetrics():Readonly<Record<string,number|boolean>> {return this.#lastRoot??Object.freeze({scans:this.#rootScans});}
  #streamRoot(authenticateBodies:boolean): `0x${string}` {
    this.#open();this.#rootScans++; const frontier: (Buffer | undefined)[] = [];
    const stats={scans:this.#rootScans,authenticatedBodies:authenticateBodies,authenticatedNonEventRows:0,authenticatedBodyBytes:0,authenticatedPayloadBytesPeak:0,eventLeaves:0,leaves:0,frontierLevelsPeak:0,frontierLiveHashBytesPeak:0,hashes:0,complete:false};
    const push = (leaf: Uint8Array): void => {
      let carry: Buffer = stagingBuffer(leaf), level = 0;
      while (frontier[level] !== undefined) { carry = stagingBuffer(node(frontier[level]!, carry)); frontier[level] = undefined; level += 1;stats.hashes++; }
      frontier[level] = carry;this.#options.memoryLedger?.sample();stats.leaves++;stats.frontierLevelsPeak=Math.max(stats.frontierLevelsPeak,level+1);stats.frontierLiveHashBytesPeak=Math.max(stats.frontierLiveHashBytesPeak,frontier.reduce((n,b)=>n+(b?.length??0),0));
    };
    const pushEvents=()=>{for(let i=0;i<this.#eventCount();i++){push(this.#eventLeaf(i));stats.eventLeaves++;}};
    const run=():`0x${string}`=>{try{
    let events = false;
    for (const id of this.#index.rows()) {
      const row = this.#row(id), kind = STATE_RECORD_KINDS[row[58]!]!;
      if(authenticateBodies){
        // Payload peak describes the authenticated envelope's size, not a new allocation.
        const observe=(bodyBytes:number,payloadBytes:number)=>{stats.authenticatedNonEventRows++;stats.authenticatedBodyBytes+=bodyBytes;stats.authenticatedPayloadBytesPeak=Math.max(stats.authenticatedPayloadBytesPeak,payloadBytes);};
        if(row[59]!&DISK){const entry=this.#readDiskKey(id,false);observe(entry.bodyBytes,entry.payloadBytes);}
        else{const entry=this.#read(id),accept=()=>observe(entry.body.length,entry.payload.length);if(this.#options.memoryLedger)this.#options.memoryLedger.withScratch("",[entry.payload],accept, 'buffers');else accept();}
      }
      if (!events && compareRecordKeys(kind, 'event') > 0) {
        events = true;pushEvents();
      }
      push(row.subarray(0, 32));
    }
    if (!events)pushEvents();
    let accumulator: Buffer | undefined;
    for (const item of frontier) if (item !== undefined){if(accumulator===undefined)accumulator=item;else{accumulator=node(item,accumulator);stats.hashes++;}}
    stats.complete=true;
    return `0x${(accumulator ?? HASH_EMPTY()).toString('hex')}`;
    }finally{this.#lastRoot=Object.freeze({...stats});}};
    const buffers=function*(){for(const b of frontier)if(b!==undefined)yield b;};
    return this.#options.memoryLedger?this.#options.memoryLedger.withProvider(buffers,run, 'tables'):run();
  }
  commit(): void {
    this.#open(); const old = this.#work;
    if (old === undefined) return;
    const dead = old.length - this.#workLive;
    if (dead <= this.#allowance || dead <= this.#workLive) return;
    const fresh = this.#newWork(); this.#compacting = fresh;
    let scratch: Buffer | undefined;
    const stats = { rows: 0, payloadBytes: 0, bodyBytes: 0, keyBytes: 0, readChunkPeak: 0, keyTextUnitsPeak: 0 };
    let complete = false;
    try {
      const buffer = scratch = dedicatedBuffer(COMPACTION_CHUNK_BYTES);
      const copy = (): void => { for (let id = 0; id < this.#next; id += 1) {
        const row = this.#row(id); if ((row[59]! & (ACTIVE | DISK)) !== (ACTIVE | DISK)) continue;
        const offset = this.#copyDiskRow(id, old, fresh, buffer, stats); integer(offset, MAX_LOCATION);fresh.setDependencyLiveBytes(stats.payloadBytes);
        // Active rows' otherwise-free six bytes hold prospective offsets; old locations stay valid until the copy completes.
        row.writeUIntLE(offset, 66, 6);
      } };
      if (this.#options.memoryLedger) this.#options.memoryLedger.withScratch('', [buffer], copy, 'buffers'); else copy();
      // the old file is verified (one RETIRE) while this store still owns it; a failure keeps it and closes the candidate.
      old.retire();
      old.close();
      for (let id = 0; id < this.#next; id += 1) {
        const row = this.#row(id); if ((row[59]! & (ACTIVE | DISK)) !== (ACTIVE | DISK)) continue;
        row.writeUIntLE(row.readUIntLE(66, 6), 32, 6); row.fill(0, 66, 72);
      }
      this.#work = fresh; this.#compactions += 1;this.#options.memoryLedger?.recordWorkFileCompaction(); complete = true;
    } catch (error) {
      const cleanup: unknown[] = [];
      try { fresh.close(); } catch (failure) { cleanup.push(failure); }
      try { throwWithCleanup(error, cleanup, 'WORK_FILE_COMPACTION_FAILED'); }
      catch (failure) { this.#fail(failure); }
    } finally {
      this.#lastCompaction = Object.freeze({ ...stats, scratchBytes: scratch?.byteLength ?? 0, complete });
      this.#compacting = undefined;
    }
  }
  /** Completed or failed attempt scalars only; no retained body, fd or scratch buffer. */
  compactionMetrics(): Readonly<Record<string, number | boolean>> { return this.#lastCompaction ?? Object.freeze({ rows: 0, complete: false }); }
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its record work file, once made, and a compaction candidate while one is being filled). */
  *workFiles():IterableIterator<WorkFile>{if(this.#work!==undefined)yield this.#work;if(this.#compacting!==undefined)yield this.#compacting;}
  *privateTableBuffers():IterableIterator<Uint8Array>{yield* this.#segments;yield* this.#index.privateMemoryBuffers();}
  /** Slabs in id order (ids are 0..size-1), not in the eviction order: a slab reused by #evict moves to the end of #slabs
   * without changing the set of slabs or the version, so the enumeration must not depend on that order (stage-3A audits and
   * dense captures compare the order of an unchanged provider; gate1 regression control at fcab393, 18 Nov 2026). */
  *privateBodyBuffers():IterableIterator<Uint8Array>{for(let id=0;id<this.#slabs.size;id++){const slab=this.#slabs.get(id);if(slab!==undefined)yield slab.bytes;}}
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.privateTableBuffers();yield* this.privateBodyBuffers();}
  metrics(): Readonly<Record<string, number>> {
    this.#open();
    return Object.freeze({
      stateRecords: this.#index.size + this.#eventCount(), nonEventRecords: this.#index.size,
      eventRecords: this.#eventCount(), recordRowAllocatedBytes: this.#segments.length * ROWS_PER_SEGMENT * ROW_BYTES,
      orderedIndexAllocatedBytes: this.#index.allocatedBytes, bodiesInMemory: this.#slabs.size * this.#slabSize,
      bodiesInMemoryLiveBytes: this.#memoryLive, canonicalBodyLiveBytes: this.#canonicalLive,
      keyEnvelopeLiveBytes: this.#keyEnvelopeLive, bodyBudgetBytes: this.#budget,
      workFileLiveBytes: this.#workLive, workFileAppendedBytes: this.#appended,
      workFileLength: (this.#work?.length ?? 0) + (this.#compacting?.length ?? 0),
      workFileReads: this.#workReads, workFileCompactions: this.#compactions,
      maxCombinedWorkFileLength: this.#maxCombinedWorkLength, largestBody: this.#largestBody,
      slabResidentRecordIds: [...this.#slabs.values()].reduce((sum, slab) => sum + slab.liveRows.size, 0),
    });
  }
  /** every resource is released in its own attempt (the files, the row segments, the order index,
   * the body slabs), so one failure never leaves a body or chunk behind. The first file error stays primary, as before;
   * a later failure is attached to it (or thrown, when the files closed). */
  close(): void {
    if (this.#closed) return; this.#closed = true;
    let first: unknown;const later: unknown[] = [];
    for (const file of [this.#work, this.#compacting]) try { file?.close(); } catch (error) { first ??= error; }
    const attempt = (release: () => void): void => { try { release(); } catch (error) { later.push(error); } };
    attempt(() => { this.#segments = []; this.#segmentsVersion.bump(); });
    attempt(() => this.#index.clear());
    attempt(() => { this.#slabs.clear(); this.#bodiesVersion.bump(); });
    this.#current = undefined;
    if (first !== undefined) throwWithCleanup(first, later, 'COMPACT_RECORD_STORE_CLOSE_FAILED');
    if (later.length !== 0) throwWithCleanup(later[0], later.slice(1), 'COMPACT_RECORD_STORE_CLOSE_FAILED');
  }
}
