import {isUtf8} from 'node:buffer';
import {dedicatedBuffer,dedicatedDigest,storeOf,withSlots} from '../staging-buffer.ts';
import type {OwnerMemoryLedger} from '../owner-memory-ledger.ts';
import { createHash, type Hash } from 'node:crypto';
import {
  canonicalRecordText, emitRecordString, measuredRecord, compareRecordKeys, deriveRecord, positionKey, recordKey, STATE_RECORD_KINDS,
} from '../state-records.ts';
import type { StateRecordKind } from '../state-records.ts';
import type { ReplayState } from '../types.ts';
import { jsonParseWithBigints, LIMITS } from '../canonical.ts';
import { CompactOrderIndex } from './compact-order-index.ts';
import { BackingVersion, CompositeBackingVersion, backingEpoch } from '../backing-version.ts';
import { RecordStoreError, WorkFile } from './work-file.ts';
import type { WorkHooks, WorkFileOptions } from './work-file.ts';
import { workPass } from './work-file-recovery.ts';
import { throwWithCleanup } from '../mem-internal/cleanup-error.ts';
import { RowBytesCache } from './row-bytes-cache.ts';
import type { RowBytesCacheCensus } from './row-bytes-cache.ts';
export { RecordStoreError } from './work-file.ts';
export type RecordBody = Readonly<Record<string, unknown>>;
export type EventProvider = Readonly<{
  count: () => number;
  largestBody?: () => number;
  leaf: (position: number) => Uint8Array;
  record: (position: number) => RecordBody;
  withLeaf?: <T>(position: number, use: (leaf: Buffer) => T) => T;
  /** MEM-01 3C-2: the eligible route only (the held event backing's record memo, canonical-record-backing.ts storeLookup).
   * Absent on every other route, whose event branch is as before. */
  stored?: (position: number) => EventStoreLookup;
}>;
/** MEM-01 3C-2: the event branch's memo lookup. hit: value is a fresh mutable copy of the position's checked store decode, the
 * answer. Otherwise value is the table's record for the branch's own head check (text, its own leaf read, parse), and keep is
 * given that check's result (only when it passed). */
export type EventStoreLookup = Readonly<{ value: RecordBody; hit: boolean; keep: (body: RecordBody) => void }>;
export type RecordStoreOptions = WorkHooks & Pick<WorkFileOptions, typeof workPass> & Readonly<{
  memoryLedger?: OwnerMemoryLedger;
  bodyBudgetBytes?: number;
  slabBytes?: number;
  compactionAllowanceBytes?: number;
  tempParent?: string;
  eventProvider?: EventProvider;
  /** Stage-3A owners only (others never cache): the key cache's and the disk extent cache's budgets in bytes (0: none). */
  keyCacheBytes?: number;
  extentCacheBytes?: number;
}>;
/** A stage-3A store's caches when no option sets them: the full keys of rows a checked load read (2 MiB), and the payloads
 * of rows on disk a checked load read (1 MiB, entries up to 64 KiB), each growing by one 256 KiB slab per row segment,
 * plus a 16 KiB address page per cache for every 4,096 rows. */
export const RECORD_KEY_CACHE_BYTES = 2 * 1024 * 1024;
export const RECORD_EXTENT_CACHE_BYTES = 1024 * 1024;
const CACHE_SLAB_BYTES = 256 * 1024, EXTENT_ENTRY_BYTES = 64 * 1024;
const ROW_BYTES = 72, ROWS_PER_SEGMENT = 4096, ACTIVE = 1, DISK = 2;
/** f17 (MR-106, MR-123): a row written since the last verified root (a spare bit of its flags byte: no new memory), listed
 * once in the charged dirty table of DIRTY_ENTRIES ids. A full table makes the next verified root a full sweep. */
const DIRTY = 4, DIRTY_ENTRIES = 4096;
/** f17: a marked row whose own leaf may have changed (a write to a row before the event block, or the row before a deleted
 * one there): its rank bounds the first changed leaf. Other marks (moves, after-block rows, delete neighbours) only check. */
const LEAF = 8, MARKS = DIRTY | LEAF;
/** f17: the fold cache keeps the hash of every aligned complete subtree of 2^FOLD_LEVEL (64) leaves or more, in charged
 * segments of FOLD_SEGMENT_NODES hashes, so a verified root refolds only from the first changed leaf (rounded down to 64). */
const FOLD_LEVEL = 6, FOLD_SEGMENT_NODES = 64;
/** Kinds whose rows sort before the event block (their leaves precede the events'). */
const BEFORE_EVENT: readonly boolean[] = STATE_RECORD_KINDS.map(kind => compareRecordKeys(kind, 'event') < 0);
/** f17 #stamp: the live work file's fstat after this store's own write (or at the start of a verified root), with the wall
 * and monotonic clocks read just before that fstat. */
type Stamp = Readonly<{ file: WorkFile; value: ReturnType<WorkFile['changeStamp']>; wallNs: bigint; monoNs: bigint }>;
const wallNs = (): bigint => BigInt(Date.now()) * 1_000_000n;
const takeStamp = (file: WorkFile): Stamp => { const wall = wallNs(), mono = process.hrtime.bigint(); return { file, value: file.changeStamp(), wallNs: wall, monoNs: mono }; };
/** MR-238, MR-239: a file system stamps a change with its own clock, which moves in steps (a kernel tick of 1 to 10 ms on
 * Linux before 6.13, 2 s on FAT). A write by another process in the same step as the change a stamp shows leaves size,
 * ctime and mtime as they were, so an equal stamp proves "nothing written since" only when the stamp was taken at least
 * STAMP_SETTLED_NS after the change it shows, the change is not in the future, and the wall clock moved with the monotonic
 * one since (no step back or forward; a suspend also fails this, conservatively). Otherwise the stamp is unsettled and the
 * next verified root, before it returns, checks the whole work file against the running digest of what this store wrote
 * (MR-242: WorkFile.verifyAppended, one sequential read), or every live disk row where no digest exists (#incrementalRoot). */
const STAMP_SETTLED_NS = 2_000_000_000n, CLOCK_AGREE_NS = 5_000_000n;
const settled = (s: Stamp): boolean => {
  const v = s.value; if (v === undefined) return true; // never opened: no disk byte exists
  const changed = v.ctimeNs > v.mtimeNs ? v.ctimeNs : v.mtimeNs;
  if (changed > s.wallNs || s.wallNs - changed < STAMP_SETTLED_NS) return false;
  const drift = (wallNs() - s.wallNs) - (process.hrtime.bigint() - s.monoNs);
  return drift <= CLOCK_AGREE_NS && drift >= -CLOCK_AGREE_NS;
};
const sameStamp = (a: Stamp | undefined, b: Stamp | undefined): boolean => {
  if (a === undefined || b === undefined) return a === b;
  if (a.file !== b.file) return false;
  const x = a.value, y = b.value;
  if (x === undefined || y === undefined) return x === y;
  return x.size === y.size && x.ctimeNs === y.ctimeNs && x.mtimeNs === y.mtimeNs && x.ino === y.ino && x.dev === y.dev;
};
const COMPACTION_CHUNK_BYTES = 64 * 1024;
const MAX_U32 = 0xffff_ffff, MAX_LOCATION = 0xffff_ffff_ffff;
const digest = (bytes: Uint8Array): Buffer => createHash('sha256').update(bytes).digest();
const leafBytes = (kind: string, key: Uint8Array, body: Uint8Array): Buffer =>
  createHash('sha256').update('\0').update(kind, 'utf8').update('\0')
    .update(key).update('\0').update(digest(body)).digest();
/** Register the actual native result until its last consumer returns. */
function consumeDigest<T>(ledger: OwnerMemoryLedger | undefined, hash: Hash, line: 'buffers' | 'staging', use: (bytes: Buffer) => T): T {
  const bytes = dedicatedDigest(hash);
  return (ledger?.stage3A || (line === 'staging' && ledger?.boundedStaging)) ? ledger.withScratch('', [bytes], () => use(bytes), line) : use(bytes);
}
function verifiedHashes(ledger: OwnerMemoryLedger | undefined, row: Buffer, key: Hash, outer: Hash, body: Hash): boolean {
  consumeDigest(ledger, body, 'buffers', bytes => outer.update(bytes));
  return consumeDigest(ledger, key, 'buffers', bytes => bytes.subarray(0, 16).equals(row.subarray(42, 58)))
    && consumeDigest(ledger, outer, 'buffers', bytes => bytes.equals(row.subarray(0, 32)));
}
function integer(value: number, max = MAX_U32): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > max) throw new RecordStoreError('FACTS_UNAVAILABLE');
  return value;
}
function validKey(kind:string,key:string):void {
  if (!(STATE_RECORD_KINDS as readonly string[]).includes(kind) || typeof key !== 'string' || /[\ud800-\udfff]/u.test(key)) {
    throw new RecordStoreError('FACTS_UNAVAILABLE');
  }
}
function keyBytes(kind: string, key: string): Buffer {
  validKey(kind,key);
  return Buffer.from(recordKey(kind, key), 'utf8');
}
function writeLookupKey(full: Buffer, kind: string, key: string): void {
  const end = full.write(kind);
  full[end] = 0;
  if (end + 1 + full.write(key, end + 1) !== full.length) throw Error('STAGING_BUFFER_WRITE');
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
  get tableBackingVersion(): number { return this.#tablesVersion.read([this.#segmentsVersion.value, this.#index, this.#index.memoryBackingVersion, this.#cacheVersion.value, this.#foldVersion.value]); }
  /** f17 (MR-106, MR-123). After a verified root that swept every row, a write that changes bytes a root or the order check
   * depends on marks its row (#mark: a put, a replacement, a reuse of a free row, a move from a body slab to disk; a delete
   * marks the rows on either side of it), and the next verified root authenticates only the marked rows and checks each
   * against its index neighbours, with the same reads and refusals as the full sweep. The full sweep instead (#fullPending):
   * the first verified root, after a compaction (every disk row moved), when the dirty table fills, after a failed verified
   * root, on requireFullSweep() (the final root of a pass), and when one fstat of the live work file differs from the one
   * taken after this store's last write to it (#stamp: an external change). Memory: the dirty table (16 KiB), the fold
   * cache's segments and one event leaf, all table memory (privateTableBuffers), made only after a verified root. */
  #dirty: Buffer | undefined;
  #dirtyCount = 0;
  #fullPending = true;
  #foldFromZero = false;
  #stamp: Stamp | undefined;
  /** F17-1: a full sweep is pending because an own write found the file changed (reported as fullSweepsBySignal). */
  #signalled = false;
  /** Live rows whose kind sorts before 'event' (the leaves before the event block). */
  #beforeEvent = 0;
  #foldNodes: (Buffer[] | undefined)[] = [];
  #foldLeaves = 0;
  #foldEvents = 0;
  #foldLastEvent: Buffer | undefined;
  readonly #foldVersion = new BackingVersion();
  /** Stage-3A only (undefined otherwise, or at a zero budget). keys: a row's full key (kind, NUL, key) after a checked load
   * of the row, so a comparison or an enumeration of that row version reads and hashes nothing. extents: a disk row's
   * payload after a checked load, so a read of that row version reads nothing. An entry is admitted only after its row's
   * bytes passed the load's checks (never from the bytes a put wrote), and it is invalidated before a new version of the row
   * is shown (replacement, delete and reuse, a move from a body slab to disk, a move to a compacted file) and at close.
   * Their slabs and address pages are table memory (privateTableBuffers). */
  readonly #keys: RowBytesCache | undefined;
  readonly #extents: RowBytesCache | undefined;
  readonly #cacheVersion = new BackingVersion();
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
    if (options.memoryLedger?.stage3A === true) {
      // ascending inserts at the end of the key order fill its last page (right-edge fill).
      this.#index = new CompactOrderIndex(24, { rightEdgeFill: true });
      const moved = (): void => this.#cacheVersion.bump();
      const keys = integer(options.keyCacheBytes ?? RECORD_KEY_CACHE_BYTES, 0x4000_0000), extents = integer(options.extentCacheBytes ?? RECORD_EXTENT_CACHE_BYTES, 0x4000_0000);
      this.#keys = keys === 0 ? undefined : new RowBytesCache(keys, CACHE_SLAB_BYTES, 8 + LIMITS.maxStringBytes, moved);
      this.#extents = extents === 0 ? undefined : new RowBytesCache(extents, CACHE_SLAB_BYTES, 8 + EXTENT_ENTRY_BYTES, moved);
    }
  }
  /** A new version of the row is about to be shown (or the row leaves): its cache entries go first. */
  #uncache(id: number): void { this.#keys?.invalidate(id); this.#extents?.invalidate(id); }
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
    if (id % ROWS_PER_SEGMENT === 0) {
      this.#segments.push(dedicatedBuffer(ROW_BYTES * ROWS_PER_SEGMENT)); this.#segmentsVersion.bump();
      // the caches' memory is made here, by the write that adds rows, never by a read (a hit or an admission moves no version).
      const rows = this.#segments.length * ROWS_PER_SEGMENT; this.#keys?.reserve(rows); this.#extents?.reserve(rows);
    }
    return id;
  }
  #workFile(): WorkFile {
    return this.#work ??= this.#newWork();
  }
  #newWork(): WorkFile {
    const file: WorkFile = new WorkFile({ ...this.#options, [workPass]: this.#options[workPass] ?? this.#options.memoryLedger ?? this, onRead: () => { this.#workReads += 1; },
      // f17 F17-1 (MR-130): before each own write, the file must still be what this store's last write (or the last verified
      // root) left; otherwise another writer changed it, and the next verified root is a full sweep (it refuses there).
      onBeforeWrite: () => {
        const remembered = this.#stamp;
        if (this.#fullPending || file !== this.#work || remembered?.file !== file || remembered.value === undefined) return;
        try { if (!sameStamp(takeStamp(file), remembered)) { this.#setFullPending(); this.#signalled = true; } } catch { this.#setFullPending(); }
      },
      onWritten: (bytes) => {
      this.#appended += bytes;
      // f17: the descriptor's stamp after this store's own write (a failed fstat makes the next verified root a full sweep).
      if (!this.#fullPending && file === this.#work) { try { this.#stamp = takeStamp(file); } catch { this.#setFullPending(); } }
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
    const row = this.#row(id), extents = this.#extents;
    if (extents !== undefined && (row[59]! & (ACTIVE | DISK)) === (ACTIVE | DISK)) {
      const cached = extents.get(id);
      if (cached !== undefined) {
        // checked when it was admitted, for this row version: a copy, decoded without reading or hashing.
        const payload = dedicatedBuffer(cached.length);
        const decode=()=>{
          cached.copy(payload);
          const length=payload.readUInt32LE(0),key=payload.subarray(4,4+length);
          return {kind:STATE_RECORD_KINDS[row[58]!]!,key:key.toString('utf8'),keyBytes:key,body:payload.subarray(4+length),payload};
        };
        return this.#options.memoryLedger?this.#options.memoryLedger.withScratch('',[payload],decode,'buffers'):decode();
      }
    }
    const payload = this.#payload(id);
    if (payload.length < 4 || row[58]! >= STATE_RECORD_KINDS.length) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const kind = STATE_RECORD_KINDS[row[58]!]!, length = payload.readUInt32LE(0);
    if (length > payload.length - 4) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const key = payload.subarray(4, 4 + length), body = payload.subarray(4 + length);
    const ledger=this.#options.memoryLedger;
    const decode=()=>key.toString('utf8');
    const text=ledger?.stage3A?ledger.withScratch('',[payload],decode,'buffers'):decode();
    const verify = () => {
      const fingerprint = createHash('sha256').update(kind).update('\0').update(key);
      const outer = createHash('sha256').update('\0').update(kind).update('\0').update(key).update('\0');
      if (!isUtf8(key) || !verifiedHashes(ledger, row, fingerprint, outer, createHash('sha256').update(body)))
        throw new RecordStoreError('WORK_FILE_MISMATCH');
    };
    if (ledger?.stage3A) ledger.withScratch(text, [payload], verify, 'buffers'); else verify();
    if (extents !== undefined && row[59]! & DISK) {
      const cache=()=>extents.admit(id,payload.length,(slab,at)=>{payload.copy(slab,at);});
      if(ledger)ledger.withScratch('',[payload],cache,'buffers');else cache();
    }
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
      const leafHash = createHash('sha256').update('\0').update(kind, 'utf8').update('\0');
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
      leafHash.update('\0');
      const finish = () => {
        while (at < total) {
          const bytes = read(at, Math.min(scratch.length, total - at)); bodyHash.update(bytes); at += bytes.length;
        }
        if (!verifiedHashes(this.#options.memoryLedger, row, keyHash, leafHash, bodyHash)) throw new RecordStoreError('WORK_FILE_MISMATCH');
        return { kind, key, keyBytes: keyLength, bodyBytes: total - 4 - keyLength, payloadBytes: total };
      };
      return this.#options.memoryLedger ? this.#options.memoryLedger.withScratch(key, [], finish, 'buffers') : finish();
    };
    return this.#options.memoryLedger ? this.#options.memoryLedger.withScratch('', [scratch], authenticate, 'buffers') : authenticate();
  }
  /** Mutation bookkeeping needs authenticated lengths, not a retained old body. */
  #readSizes(id: number): RecordSizes {
    const row=this.#row(id);
    if(row[59]! & DISK){
      const cached=this.#extents?.get(id);
      if(!cached)return this.#readDiskKey(id,false);
      const keyBytes=cached.readUInt32LE(0);
      return {kind:STATE_RECORD_KINDS[row[58]!]!,keyBytes,bodyBytes:cached.length-4-keyBytes};
    }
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
    const leafHash = createHash('sha256').update('\0').update(kind, 'utf8').update('\0');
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
    leafHash.update('\0');
    while (at < total) {
      const bytes = read(at, Math.min(scratch.length, total - at));
      bodyHash.update(bytes); fresh.append(bytes); at += bytes.length;
    }
    if (!verifiedHashes(this.#options.memoryLedger, row, keyHash, leafHash, bodyHash)) throw new RecordStoreError('WORK_FILE_MISMATCH');
    stats.rows += 1; stats.payloadBytes += total; stats.keyBytes += keyLength; stats.bodyBytes += total - 4 - keyLength;
    return start;
  }
  #withKey<T>(kind:string,key:string,use:(bytes:Buffer)=>T):T {
    const ledger=this.#options.memoryLedger;
    if(!ledger?.stage3A)return use(keyBytes(kind,key));
    validKey(kind,key);
    return withSlots(ledger,'',[recordKey(kind,key)],'buffers',([b])=>use(b!));
  }
  #find(kind:string,key:string){return this.#withKey(kind,key,bytes=>this.#index.find(bytes,this.#compare));}
  #compare = (id: number, key: Buffer): number => {
    const keys = this.#keys;
    // Reuse Core's exact protocol comparator, including non-BMP strings.
    if (keys !== undefined) { const cached = keys.get(id); if (cached !== undefined) return compareRecordKeys(cached.toString('utf8'), key.toString('utf8')); }
    const decoded = this.#row(id)[59]! & DISK && this.#extents?.has(id) !== true ? this.#readDiskKey(id) : this.#read(id);
    const full = recordKey(decoded.kind, decoded.key), order = compareRecordKeys(full, key.toString('utf8'));
    if (keys !== undefined) this.#admitKey(id, full);
    return order;
  };
  /** A full key the comparator accepts (at most its string limit, so a disk read kept all of it) after its row's checked load. */
  #admitKey(id: number, full: string): void {
    const length = Buffer.byteLength(full, 'utf8');
    if (length <= LIMITS.maxStringBytes) this.#keys!.admit(id, length, (slab, at) => { if (slab.write(full, at, length, 'utf8') !== length) throw Error('STAGING_BUFFER_WRITE'); });
  }
  #evict(slab: Slab): void {
    for (const id of slab.liveRows) {
      const decoded = this.#read(id), row = this.#row(id);
      const offset = this.#workFile().append(decoded.payload); integer(offset, MAX_LOCATION);
      this.#uncache(id); row.writeUIntLE(offset, 32, 6); row[59] = ACTIVE | DISK | (row[59]! & MARKS); this.#mark(id, false);
      this.#workLive += decoded.payload.length;this.#workFile().setDependencyLiveBytes(this.#workLive); this.#memoryLive -= decoded.payload.length;
    }
    slab.liveRows.clear(); slab.used = 0; slab.bytes.fill(0);
    this.#slabs.delete(slab.id); this.#slabs.set(slab.id, slab);
  }
  #residentSlab(length: number, bodyLength: number): Slab | undefined {
    if (this.#maxSlabs === 0 || length > this.#slabSize || bodyLength > 1024 ** 2) return undefined;
    let slab = this.#current;
    if (slab === undefined || slab.used + length > slab.bytes.length) {
      if (this.#slabs.size < this.#maxSlabs) {
        const id = this.#slabs.size; slab = { id, bytes: dedicatedBuffer(this.#slabSize), used: 0, liveRows: new Set() };
        this.#slabs.set(id, slab); this.#bodiesVersion.bump();
      } else {
        slab = this.#slabs.values().next().value as Slab; this.#evict(slab);
      }
      this.#current = slab;
    }
    return slab;
  }
  #store(payload: Buffer, bodyLength: number): { disk: boolean; address: number; slab?: Slab } {
    const slab = this.#residentSlab(payload.length, bodyLength);
    if (slab === undefined) {
      const address = this.#workFile().append(payload); integer(address, MAX_LOCATION);
      return { disk: true, address };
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
  /** put(), returning the id of the row that holds the record (a replacement keeps its row). */
  putRow(kind: string, key: string, record: RecordBody, joinedPosition = 0): number { this.#placed = -1; this.put(kind, key, record, joinedPosition); return this.#placed; }
  #placed = -1;
  put(kind: string, key: string, record: RecordBody, joinedPosition = 0): void {
    this.#open(); integer(joinedPosition);
    if (kind === 'event') throw new RecordStoreError('FACTS_UNAVAILABLE');
    const ledger = this.#options.memoryLedger;
    if (ledger?.boundedStaging) {
      if (!(STATE_RECORD_KINDS as readonly string[]).includes(kind) || typeof key !== 'string' ||
          /[\ud800-\udfff]/u.test(key)) throw new RecordStoreError('FACTS_UNAVAILABLE');
      const length = Buffer.byteLength(kind) + 1 + Buffer.byteLength(key);
      const withKey = <T>(use: (full: Buffer) => T) => withSlots(ledger, '', [length], 'staging', ([full]) => {
        writeLookupKey(full!, kind, key);
        return use(full!);
      });
      const keyLength = Buffer.byteLength(key);
      const {publish, fingerprint, bodyLength, stored} = withKey(full => {
        const publish = this.#rowWriter(kind, joinedPosition, full);
        const fingerprint = createHash('sha256').update(full);
        return {publish, fingerprint, ...this.#prepareRecord(ledger, kind, key, record, keyLength, full)};
      });
      // The lookup slot and all encoding text have left scope. Each native digest
      // lives only through its consumer, even when the lookup used the last free slot.
      try {
        const outer = createHash('sha256').update('\0').update(kind).update('\0').update(key).update('\0');
        consumeDigest(ledger, stored.body, 'staging', bytes => outer.update(bytes));
        publish(keyLength, bodyLength, stored, row => {
          consumeDigest(ledger, outer, 'staging', bytes => { bytes.copy(row, 0); });
          consumeDigest(ledger, fingerprint, 'staging', bytes => { bytes.copy(row, 42, 0, 16); });
        }, withKey);
      } catch (error) { this.#fail(error); }
      return;
    }
    const probe = keyBytes(kind, key), write = this.#rowWriter(kind, joinedPosition, probe);
    const keyLength = Buffer.byteLength(key);
    let text: string | undefined = canonicalRecordText(record);
    const bodyLength = Buffer.byteLength(text), length = integer(4 + integer(keyLength) + bodyLength);
    withSlots(ledger, text, [probe, key, length], 'staging', views => {
      if (views[2]!.write(text!, 4 + keyLength, bodyLength, 'utf8') !== bodyLength) throw Error('STAGING_BUFFER_WRITE');
    }, ([full, keyPart, payload]) => {
      text = undefined;
      payload!.writeUInt32LE(keyLength); keyPart!.copy(payload!, 4);
      const leaf = leafBytes(kind, keyPart!, payload!.subarray(4 + keyLength));
      try { write(keyLength, bodyLength, this.#store(payload!, bodyLength), row => {
        leaf.copy(row, 0); digest(full!).copy(row, 42, 0, 16);
      }, use => use(full!)); }
      catch (error) { this.#fail(error); }
    });
  }
  #rowWriter(kind: string, joinedPosition: number, probe: Buffer) {
    const existing = this.#index.find(probe, this.#compare);
    const previous = existing === undefined ? undefined : this.#readSizes(existing);
    const kindIndex = (STATE_RECORD_KINDS as readonly string[]).indexOf(kind);
    const joined = existing === undefined ? joinedPosition : this.#row(existing).readUInt32LE(62);
    return (keyLength: number, bodyLength: number, stored: {disk: boolean; address: number; slab?: Slab},
        copyHashes: (row: Buffer) => void, withKey: (use: (full: Buffer) => void) => void): void => {
      const length = 4 + keyLength + bodyLength, id = existing ?? this.#allocate();
      if (previous !== undefined) this.#release(id, previous);
      this.#uncache(id); const row = this.#row(id), dirty = row[59]! & MARKS; row.fill(0); copyHashes(row);
      row.writeUIntLE(stored.address, 32, 6); row.writeUInt32LE(length, 38);
      row[58] = kindIndex;
      row[59] = ACTIVE | (stored.disk ? DISK : 0) | dirty; row.writeUInt32LE(joined, 62);
      if (stored.disk) {this.#workLive += length;this.#workFile().setDependencyLiveBytes(this.#workLive);}
      else { this.#memoryLive += length; stored.slab!.liveRows.add(id); }
      this.#canonicalLive += bodyLength;this.#options.memoryLedger?.residentDelta(kind,bodyLength); this.#keyEnvelopeLive += keyLength + 4;
      this.#largestBody = Math.max(this.#largestBody, bodyLength);
      if (existing === undefined){withKey(full => { this.#index.insert(full, id, this.#compare); });this.#keyRevision++;if(BEFORE_EVENT[kindIndex])this.#beforeEvent++;}
      this.#mark(id, BEFORE_EVENT[kindIndex] === true);
      this.#placed = id;
    };
  }
  #prepareRecord(ledger: OwnerMemoryLedger, kind: string, key: string, record: RecordBody, keyLength: number, lookup: Buffer) {
    const live = ledger.currentStagingBytes();
    const knownLargest = Math.max(this.#largestBody, this.#options.eventProvider?.largestBody?.() ?? 0);
    // UTF-16 costs at most twice the body's UTF-8 size. If live <= knownLargest,
    // the full string fits even when this write establishes a new largest body.
    const source = (live === 0 || live < knownLargest)
      ? canonicalRecordText(record)
      : measuredRecord(record, (decimal, use) => ledger.withScratch(decimal, [], use, 'staging'));
    const bodyLength = typeof source === 'string' ? Buffer.byteLength(source) : source.bytes;
    const length = integer(4 + integer(keyLength) + bodyLength);
    const budget = 3 * Math.max(bodyLength, knownLargest) - live;
    try { return {bodyLength, stored: this.#encodeRecord(ledger, kind, key, source, keyLength, bodyLength, length, budget, lookup)}; }
    catch (error) { return this.#fail(error); }
  }
  /** Stage 3A writes to the final slab or streams into the final disk extent. No row
   * points at the destination until the entire envelope and its leaf are ready. */
  #encodeRecord(ledger: OwnerMemoryLedger, kind: string, key: string,
      source: string | ReturnType<typeof measuredRecord>, keyLength: number, bodyLength: number,
      length: number, budget: number, lookup: Buffer) {
    const text = typeof source === 'string' ? source : '';
    return ledger.withScratch(text, [], () => {
      const fill = (payload: Buffer) => {
        payload.writeUInt32LE(keyLength);
        if (payload.write(key, 4, keyLength) !== keyLength) throw Error('STAGING_BUFFER_WRITE');
        let end = 4 + keyLength;
        if (typeof source === 'string') end += payload.write(source, end, bodyLength);
        else source.visit(byte => { payload[end++] = byte; });
        if (end !== length) throw Error('STAGING_BUFFER_WRITE');
        return createHash('sha256').update(payload.subarray(4 + keyLength));
      };
      const slab = this.#residentSlab(length, bodyLength);
      if (slab !== undefined) {
        const address = integer(slab.id * this.#slabSize + slab.used, MAX_LOCATION);
        const body = fill(slab.bytes.subarray(slab.used, slab.used + length));
        slab.used += length;
        return {disk: false, address, slab, body};
      }
      const file = this.#workFile();
      // Budget for a dedicated fallback even when the pool supplies an already charged slab.
      const available = budget - (typeof source === 'string' ? 2 * source.length : source.decimalBytes);
      if (length <= available) {
        return withSlots(ledger, '', [length], 'staging', ([payload]) => {
          const body = fill(payload!);
          return {disk: true, address: integer(file.append(payload!), MAX_LOCATION), body};
        });
      }
      const address = integer(file.length, MAX_LOCATION);
      const body = createHash('sha256');
      const stream = (buffer: Buffer) => {
        let used = 0, written = 0, hashing = false;
        const flush = () => {
          if (!used) return;
          const bytes = buffer.subarray(0, used);
          if (hashing) body.update(bytes);
          file.append(bytes); written += used; used = 0;
        };
        const emit = (byte: number) => {
          buffer[used++] = byte;
          if (used === buffer.length) flush();
        };
        for (let shift = 0; shift < 32; shift += 8) emit((keyLength >>> shift) & 255);
        emitRecordString(key, false, emit); flush(); hashing = true;
        if (typeof source === 'string') emitRecordString(source, false, emit);
        else source.visit(emit);
        flush();
        if (written !== length) throw Error('STAGING_BUFFER_WRITE');
      };
      const capacity = Math.min(64 * 1024, available);
      if (capacity > lookup.length) withSlots(ledger, '', [capacity], 'staging', ([slot]) => stream(slot!));
      else {
        // Lookup has finished. Reuse its charged slot even when a dedicated fallback
        // would be one byte too many, then restore the key for row publication.
        stream(lookup);
        writeLookupKey(lookup, kind, key);
      }
      return {disk: true, address, body};
    }, 'staging');
  }
  putDerived(state: ReplayState, kind: StateRecordKind, key: string, joinedPosition = 0): void {
    const record = deriveRecord(state, kind, key);
    if (record === undefined) this.delete(kind, key); else this.put(kind, key, record, joinedPosition);
  }
  delete(kind: string, key: string): boolean {
    this.#open(); if (kind === 'event') throw new RecordStoreError('FACTS_UNAVAILABLE');
    return this.#withKey(kind,key,full=>{
    const at=this.#index.locateEntry(full,this.#compare),found=at.row;
    if (found === undefined) return false;
    const decoded = this.#readSizes(found);
    try {
    this.#index.delete(full, this.#compare);this.#keyRevision++; this.#release(found, decoded);
    this.#uncache(found); const row = this.#row(found), before = BEFORE_EVENT[row[58]!] === true, dirty = row[59]! & MARKS;
    row.fill(0); row[59] = dirty; row.writeUIntLE(this.#free + 1, 66, 6); this.#free = found;
    if (before) this.#beforeEvent--;
    // f17: the rows on either side now meet; the next verified root checks that order (and refolds from the earlier one).
    if (at.prev !== undefined) this.#mark(at.prev, before); else if (before && !this.#fullPending) this.#foldFromZero = true;
    if (at.next !== undefined) this.#mark(at.next, false);
    return true;
    } catch (error) { this.#fail(error); }
    });
  }
  /** The id of the row that holds a (non-event) record, by an exact find; undefined when absent. */
  rowOf(kind: string, key: string): number | undefined {
    this.#open(); if (kind === 'event') return undefined;
    return this.#find(kind,key);
  }
  /** The full key (kind, NUL, key) of an active row: its cached entry, or a checked load of the row (admitted to the key
   * cache after it, as keys() does). */
  keyOfRow(id: number): string {
    this.#open(); integer(id);
    if (id >= this.#next || (this.#row(id)[59]! & ACTIVE) === 0) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const cached = this.#keys?.get(id), full = cached !== undefined ? cached.toString('utf8') : this.#withDecoded(id, entry => recordKey(entry.kind, entry.key));
    if (cached === undefined && this.#keys !== undefined) this.#admitKey(id, full);
    return full;
  }
  joinedPosition(kind: string, key: string): number | undefined {
    this.#open(); if (kind === 'event') return this.#eventPosition(key);
    const id = this.#find(kind,key);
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
      // MEM-01 3C-2: on the eligible route the memo answers a hit; otherwise this branch's head check runs as before.
      const provider = this.#options.eventProvider!, stored = provider.stored?.(position);
      if (stored?.hit === true) return stored.value;
      const value = stored === undefined ? provider.record(position) : stored.value, text = canonicalRecordText(value);
      const ledger = this.#options.memoryLedger;
      if (ledger?.boundedStaging && provider.withLeaf) {
        const body = provider.withLeaf(position, expected => withSlots(ledger, text, [key,text], 'buffers', ([keyBytes,raw]) => {
          const outer=createHash('sha256').update('\0').update(kind).update('\0').update(keyBytes!).update('\0');
          consumeDigest(ledger, createHash('sha256').update(raw!), 'buffers', bytes => outer.update(bytes));
          const valid=consumeDigest(ledger, outer, 'buffers', actual => actual.equals(expected));
          if(!valid)throw new RecordStoreError('WORK_FILE_MISMATCH');
          return jsonParseWithBigints(text) as RecordBody;
        }));
        stored?.keep(body);
        return body;
      }
      // 3B S3b: the key, the body and the expected leaf in slots of one scope on line buffers (as their dedicated copies
      // were); hashed and compared inside it; the record is parsed from the text, not from a view.
      const body = withSlots(this.#options.memoryLedger,text,[key,text,this.#eventLeaf(position)],'buffers',([keyBuffer,bodyBuffer,expected])=>{
        if(!leafBytes(kind,keyBuffer!,bodyBuffer!).equals(expected!))throw new RecordStoreError('WORK_FILE_MISMATCH');return jsonParseWithBigints(text) as RecordBody;});
      stored?.keep(body); return body;
    }
    const id = this.#find(kind,key); if (id === undefined) return undefined;
    return this.#readRecord(id, () => { throw new RecordStoreError('WORK_FILE_MISMATCH'); }).record;
  }
  /** Compare a projection to the authenticated envelope. Neither side needs another
   * canonical string. The source is read with the same verification as get(). */
  matchesRecord(kind: string, key: string, record: RecordBody | undefined): boolean {
    this.#open();
    const ledger = this.#options.memoryLedger;
    return withSlots(ledger, '', [Buffer.byteLength(kind)+1+Buffer.byteLength(key)], 'buffers', ([lookup]) => {
      writeLookupKey(lookup!,kind,key);
      const id = this.#index.find(lookup!, this.#compare);
      if (id === undefined) return record === undefined;
      return this.#withDecoded(id, entry => {
        if (record === undefined) return false;
        const canonical = measuredRecord(record, (text,use) => ledger ? ledger.withScratch(text, [], use, 'staging') : use());
        if (canonical.bytes !== entry.body.length) return false;
        let i = 0, equal = true;
        canonical.visit(byte => { if (entry.body[i++] !== byte) equal = false; });
        return equal;
      });
    });
  }
  has(kind: string, key: string): boolean {
    this.#open();
    return kind === 'event' ? this.#eventPosition(key) !== undefined : this.#find(kind,key) !== undefined;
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
      check();const cached=this.#keys?.get(id),full=cached!==undefined?cached.toString('utf8'):this.#withDecoded(id,entry=>recordKey(entry.kind,entry.key));
      if(cached===undefined&&this.#keys!==undefined)this.#admitKey(id,full);
      if(!events&&compareRecordKeys(full,recordKey('event',''))>0){events=true;for(let p=0;p<this.#eventCount();p++){check();yield recordKey('event',positionKey(p));}}
      check();yield full;
    }
    if(!events)for(let p=0;p<this.#eventCount();p++){check();yield recordKey('event',positionKey(p));}
  }
  /** Exact stored leaf without constructing a decoded record object; full-key/body checksum lookup still authenticates disk rows. */
  leaf(kind:string,key:string):Uint8Array|undefined {
    this.#open();if(kind==='event'){const position=this.#eventPosition(key);return position===undefined?undefined:Buffer.from(this.#eventLeaf(position));}
    const id=this.#find(kind,key);return id===undefined?undefined:Buffer.from(this.#row(id).subarray(0,32));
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
  root(): `0x${string}` {return this.#streamRoot('unverified');}
  /** Private head query: authenticate each live non-event payload while folding only its stored leaf, and check the order
   * it folds: each row's authenticated full key must lie strictly above the one before it. A row out of that order (a
   * comparison that read a key the row no longer holds, for example) refuses WORK_FILE_MISMATCH and the store stays failed.
   * The sweep holds the previous row's full key (at most the comparator's 4,096 bytes) until the next row.
   * f17 (MR-106, MR-123): after one full sweep, a verified root authenticates only the rows written since the last
   * verified root (#incrementalRoot: the same reads and refusals, each row's key checked against the authenticated keys of
   * its index neighbours) and refolds from the first changed leaf with the fold cache; a full sweep as described at #dirty. */
  verifiedRoot(): `0x${string}` {
    this.#open();
    const work = this.#work, stamp: Stamp | undefined = work === undefined ? undefined : takeStamp(work);
    let signal = this.#signalled ? 1 : 0;
    if (!this.#fullPending && !sameStamp(stamp, this.#stamp)) { this.#setFullPending(); signal = 1; }
    try {
      // MR-238: an equal stamp that is not settled proves nothing about the same clock step: every live disk row is checked.
      const root = this.#fullPending ? this.#streamRoot('full', 0, { fullSweeps: 1, fullSweepsBySignal: signal }) : this.#incrementalRoot(this.#stamp !== undefined && !settled(this.#stamp));
      // nothing is written during a root: the stamp taken before it is the file as this root read it.
      this.#clearDirty(); this.#fullPending = false; this.#foldFromZero = false; this.#stamp = stamp; this.#signalled = false;
      return root;
    } catch (error) { this.#setFullPending(); this.#foldLeaves = 0; throw error; }
  }
  rootMetrics():Readonly<Record<string,number|boolean>> {return this.#lastRoot??Object.freeze({scans:this.#rootScans});}
  /** f17: the next verified root is a full sweep (RULINGS-07 F1: the final verified-root sweep of a pass). */
  requireFullSweep(): void { this.#open(); this.#setFullPending(); }
  /** f17: when no verified root ran since requireFullSweep() (the pass's final root was already known), the full sweep runs
   * now and must give that root. */
  confirmFullSweep(root: string | undefined): void {
    this.#open(); if (!this.#fullPending) return;
    const full = this.verifiedRoot();
    if (root !== undefined && full !== root) this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
  }
  #mark(id: number, leaf: boolean): void {
    if (this.#fullPending) return;
    const row = this.#row(id);
    if ((row[59]! & DIRTY) === 0) {
      if (this.#dirtyCount === DIRTY_ENTRIES) { this.#setFullPending(); return; }
      if (this.#dirty === undefined) { this.#dirty = dedicatedBuffer(4 * DIRTY_ENTRIES); this.#foldVersion.bump(); }
      this.#dirty.writeUInt32LE(id, 4 * this.#dirtyCount++); row[59] = row[59]! | DIRTY;
    }
    if (leaf) row[59] = row[59]! | LEAF;
  }
  #clearDirty(): void {
    for (let i = 0; i < this.#dirtyCount; i++) { const id = this.#dirty!.readUInt32LE(4 * i); if (id < this.#next) { const row = this.#row(id); row[59] = row[59]! & ~MARKS; } }
    this.#dirtyCount = 0;
  }
  #setFullPending(): void { this.#clearDirty(); this.#fullPending = true; this.#foldFromZero = false; }
  /** One row's checked load as the full sweep makes it (a disk row: #readDiskKey; a slab row: #read), never the key cache. */
  #authenticate(id: number, observe: (bodyBytes: number, payloadBytes: number) => void): { kind: string; key: string; full: string; whole: boolean } {
    const row = this.#row(id);
    if (row[59]! & DISK) {
      const entry = this.#readDiskKey(id); observe(entry.bodyBytes, entry.payloadBytes);
      return { kind: entry.kind, key: entry.key, full: recordKey(entry.kind, entry.key), whole: Buffer.byteLength(entry.key, 'utf8') === entry.keyBytes };
    }
    const entry = this.#read(id), accept = () => observe(entry.body.length, entry.payload.length);
    if (this.#options.memoryLedger) this.#options.memoryLedger.withScratch("", [entry.payload], accept, 'buffers'); else accept();
    return { kind: entry.kind, key: entry.key, full: recordKey(entry.kind, entry.key), whole: true };
  }
  /** f17: the rows marked since the last verified root, each authenticated and placed: the index finds it at its own key,
   * and its key lies strictly between its neighbours' authenticated keys (WORK_FILE_MISMATCH otherwise, the store failed, as
   * the full sweep's order check). Then the fold resumes at the first leaf any of them (or an event append) can change. */
  #incrementalRoot(unsettled: boolean): `0x${string}` {
    const counters = { dirtyAuthenticated: 0, orderNeighbourReads: 0, authenticatedNonEventRows: 0, authenticatedBodyBytes: 0, authenticatedPayloadBytesPeak: 0, unsettledChecks: 0, unsettledDigestBytes: 0, unsettledDiskRows: 0 };
    const observe = (bodyBytes: number, payloadBytes: number) => { counters.authenticatedNonEventRows++; counters.authenticatedBodyBytes += bodyBytes; counters.authenticatedPayloadBytesPeak = Math.max(counters.authenticatedPayloadBytesPeak, payloadBytes); };
    const neighbour = (id: number): string => { counters.orderNeighbourReads++; return this.#authenticate(id, () => {}).full; };
    let first = this.#foldFromZero || this.#foldLeaves === 0 ? 0 : Infinity, streaming = false;
    try {
    // MR-238, MR-242: the stamp left by the last own write (or root) was unsettled: another writer may have changed any byte
    // of the file in that clock step. The whole file is checked against the digest of what this store appended to it; a file
    // without one has each live disk row authenticated (the full sweep's checked load). Both before the marked rows.
    if (unsettled) {
      counters.unsettledChecks = 1; const work = this.#work;
      if (work !== undefined) counters.unsettledDigestBytes = work.length; // shown also when the check refuses
      if (work === undefined || !work.verifyAppended()) { counters.unsettledDigestBytes = 0; for (let id = 0; id < this.#next; id++) if ((this.#row(id)[59]! & (ACTIVE | DISK)) === (ACTIVE | DISK)) { this.#authenticate(id, () => {}); counters.unsettledDiskRows++; } }
    }
    for (let i = 0; i < this.#dirtyCount; i++) {
      const id = this.#dirty!.readUInt32LE(4 * i), row = this.#row(id);
      if ((row[59]! & ACTIVE) === 0) continue; // deleted: the rows on either side of it are marked
      const self = this.#authenticate(id, observe); counters.dirtyAuthenticated++;
      // a key over the comparator's limit is not held whole: the full sweep gives its refusal as before.
      if (!self.whole) return this.#streamRoot('full', 0, { fullSweeps: 1, fullSweepsBySignal: 0 });
      const leaf = (row[59]! & LEAF) !== 0;
      const at = this.#withKey(self.kind, self.key, bytes => this.#index.locateEntry(bytes, this.#compare, leaf));
      if (at.row !== id) this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
      if (at.prev !== undefined && compareRecordKeys(neighbour(at.prev), self.full) >= 0) this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
      if (at.next !== undefined && compareRecordKeys(self.full, neighbour(at.next)) >= 0) this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
      if (leaf) first = Math.min(first, at.rank);
    }
    const events = this.#eventCount(), last = this.#foldLastEvent;
    // event leaves are append-only; a shorter or different event block refolds from the start.
    // (the cached last event leaf is compared with the provider's inside the fold, which refolds from 0 when it differs.)
    if (events < this.#foldEvents || (this.#foldEvents > 0 && last === undefined)) first = 0;
    first = Math.min(first, this.#beforeEvent + this.#foldEvents, this.#foldLeaves);
    const from = Math.floor(first / 2 ** FOLD_LEVEL) * 2 ** FOLD_LEVEL;
    streaming = true;
    return this.#streamRoot('resume', from, { ...counters, fullSweeps: 0, fullSweepsBySignal: 0 });
    } catch (error) {
      // refused before the fold: the counters of this root, not the last one's.
      if (!streaming) this.#lastRoot = Object.freeze({ scans: this.#rootScans, authenticatedBodies: true, ...counters, fullSweeps: 0, fullSweepsBySignal: 0, complete: false });
      throw error;
    }
  }
  #foldNode(level: number, index: number): Buffer {
    const segment = this.#foldNodes[level]?.[Math.floor(index / FOLD_SEGMENT_NODES)];
    if (segment === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
    const at = (index % FOLD_SEGMENT_NODES) * 32; return segment.subarray(at, at + 32);
  }
  /** Keeps a subtree hash; true when it made a new segment (table memory grew). */
  #keepNode(level: number, index: number, hash: Buffer): boolean {
    const segments = this.#foldNodes[level] ??= [], at = Math.floor(index / FOLD_SEGMENT_NODES);
    let grew = false;
    while (segments.length <= at) { segments.push(dedicatedBuffer(32 * FOLD_SEGMENT_NODES)); this.#foldVersion.bump(); grew = true; }
    hash.copy(segments[at]!, (index % FOLD_SEGMENT_NODES) * 32);
    return grew;
  }
  /** unverified: root(), unchanged (no authentication, no cache). full: the full verified sweep, which also fills the fold
   * cache. resume (from a multiple of 64 the cache covers): the fold only, from leaf from, the marked rows already
   * authenticated by #incrementalRoot. */
  #streamRoot(mode: 'unverified' | 'full' | 'resume', start = 0, extra: Readonly<Record<string, number>> = {}): `0x${string}` {
    let from = start;
    const authenticateBodies = mode === 'full', record = mode !== 'unverified';
    this.#open();this.#rootScans++; const frontier: (Buffer | undefined)[] = [];
    const stats:Record<string,number|boolean>={scans:this.#rootScans,authenticatedBodies:record,authenticatedNonEventRows:0,authenticatedBodyBytes:0,authenticatedPayloadBytesPeak:0,eventLeaves:0,leaves:0,frontierLevelsPeak:0,frontierLiveHashBytesPeak:0,hashes:0,complete:false,
      ...(record?{dirtyAuthenticated:0,orderNeighbourReads:0,fullSweeps:0,fullSweepsBySignal:0,unsettledChecks:0,unsettledDigestBytes:0,unsettledDiskRows:0,resumedAtLeaf:from,totalLeaves:0,suffixLeaves:0,cachedBlocks:0,cacheBytes:0,dirtyTableBytes:0}:{}),...extra};
    let active:Buffer|undefined,source:Uint8Array|undefined,leafAt=from,sampledPeak=-1,sampledEpoch=-1;
    const sampleLedger=():void=>{this.#options.memoryLedger?.sample();sampledEpoch=backingEpoch();};
    // f17: a verified root samples the ledger when the frontier's bytes pass the most it held since counted memory last
    // changed, not after every leaf. Counted memory changing is seen by construction: any counted provider change moves the
    // process-wide backingEpoch() (a fold cache segment does too), and a moved epoch restarts the mark, so every state the
    // per-leaf sample would record as a peak is still sampled (MR-130), at a fraction of the samples. root() samples every leaf.
    const push = (leaf: Uint8Array): void => {
      let carry=active=dedicatedBuffer(leaf.length),level=0;
      source=storeOf(leaf);carry.set(leaf);source=undefined;
      while (frontier[level] !== undefined) {
        carry = active = dedicatedDigest(createHash('sha256').update('\x01').update(frontier[level]!).update(carry)); frontier[level] = undefined; level += 1;stats.hashes=(stats.hashes as number)+1;
        if (record && level >= FOLD_LEVEL && this.#keepNode(level, Math.floor((leafAt + 1) / 2 ** level) - 1, carry)) sampledPeak = -1;
      }
      frontier[level] = carry;active=undefined;leafAt++;
      const live=frontier.reduce((n,b)=>n+(b?.length??0),0);
      if(record&&backingEpoch()!==sampledEpoch)sampledPeak=-1;
      if(!record||live>sampledPeak){sampleLedger();sampledPeak=live;}
      stats.leaves=(stats.leaves as number)+1;stats.frontierLevelsPeak=Math.max(stats.frontierLevelsPeak as number,level+1);stats.frontierLiveHashBytesPeak=Math.max(stats.frontierLiveHashBytesPeak as number,live);
    };
    const eventCount=this.#eventCount(),beforeEvent=this.#beforeEvent;
    const pushEvents=(start:number)=>{for(let i=start;i<eventCount;i++){push(this.#eventLeaf(i));stats.eventLeaves=(stats.eventLeaves as number)+1;}};
    const mismatch=()=>this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
    const run=():`0x${string}`=>{try{
    // resume: event leaves are append-only; the last one the cache covers must still be the provider's, else refold all.
    if (mode === 'resume' && from > 0 && this.#foldEvents > 0) {
      const leaf = this.#eventLeaf(this.#foldEvents - 1); source = storeOf(leaf);
      const same = this.#foldLastEvent !== undefined && this.#foldLastEvent.equals(leaf); source = undefined;
      if (!same) { from = 0; leafAt = 0; stats.resumedAtLeaf = 0; }
    }
    // resume: the frontier after leaf from is the cached aligned subtrees that make up [0, from).
    for (let level = FOLD_LEVEL; from > 0 && 2 ** level <= from; level++) {
      const count = Math.floor(from / 2 ** level);
      if (count % 2 === 1) { const node = this.#foldNode(level, count - 1), copy = active = dedicatedBuffer(32); node.copy(copy); frontier[level] = copy; active = undefined; }
    }
    let events = false, previous: string | undefined, rank = 0, eventStart = 0;
    if (mode === 'resume') { if (from <= beforeEvent) rank = from; else if (from <= beforeEvent + eventCount) { rank = beforeEvent; eventStart = from - beforeEvent; } else { rank = from - eventCount; events = true; } }
    for (const id of this.#index.rows(rank)) {
      const row = this.#row(id), kind = STATE_RECORD_KINDS[row[58]!]!;
      if(authenticateBodies){
        // Payload peak describes the authenticated envelope's size, not a new allocation.
        const observe=(bodyBytes:number,payloadBytes:number)=>{stats.authenticatedNonEventRows=(stats.authenticatedNonEventRows as number)+1;stats.authenticatedBodyBytes=(stats.authenticatedBodyBytes as number)+bodyBytes;stats.authenticatedPayloadBytesPeak=Math.max(stats.authenticatedPayloadBytesPeak as number,payloadBytes);};
        const full=this.#authenticate(id,observe).full;
        // keys read from the authenticated rows, never from the key cache: strictly ascending, or the order is broken.
        if(previous!==undefined&&compareRecordKeys(previous,full)>=0)this.#fail(new RecordStoreError('WORK_FILE_MISMATCH'));
        previous=full;
      }
      if (!events && compareRecordKeys(kind, 'event') > 0) {
        if (record && rank !== beforeEvent) mismatch();
        events = true;pushEvents(eventStart);
      } else if (record && events && BEFORE_EVENT[row[58]!]) mismatch();
      push(row.subarray(0, 32)); rank++;
    }
    if (!events){if (record && rank !== beforeEvent) mismatch();pushEvents(eventStart);}
    if (record) {
      this.#foldLeaves = leafAt; this.#foldEvents = eventCount;
      if (eventCount > 0) {
        if (this.#foldLastEvent === undefined) { this.#foldLastEvent = dedicatedBuffer(32); this.#foldVersion.bump(); sampledPeak = -1; }
        const leaf = this.#eventLeaf(eventCount - 1); source = storeOf(leaf); this.#foldLastEvent.set(leaf); source = undefined;
      }
      // table memory made since the last sample is seen with the whole frontier held, as a per-leaf sample would have.
      if (sampledPeak === -1 || backingEpoch() !== sampledEpoch) sampleLedger();
      let segments = 0; for (const level of this.#foldNodes) segments += level?.length ?? 0;
      Object.assign(stats, { totalLeaves: leafAt, suffixLeaves: this.#index.size - beforeEvent, cachedBlocks: Math.floor(leafAt / 2 ** FOLD_LEVEL), cacheBytes: segments * 32 * FOLD_SEGMENT_NODES + (this.#foldLastEvent?.length ?? 0), dirtyTableBytes: this.#dirty?.length ?? 0 });
    }
    let accumulator: Buffer | undefined;
    for (const item of frontier) if (item !== undefined){if(accumulator===undefined)accumulator=item;else{accumulator=active=dedicatedDigest(createHash('sha256').update('\x01').update(item).update(accumulator));stats.hashes=(stats.hashes as number)+1;}}
    stats.complete=true;
    return accumulator===undefined?`0x${createHash('sha256').digest('hex')}`:`0x${accumulator.toString('hex')}`;
    }finally{this.#lastRoot=Object.freeze({...stats});}};
    const buffers=function*(){if(active)yield active;if(source)yield source;for(const b of frontier)if(b!==undefined)yield b;};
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
        this.#uncache(id); row.writeUIntLE(row.readUIntLE(66, 6), 32, 6); row.fill(0, 66, 72);
      }
      this.#work = fresh; this.#compactions += 1;this.#options.memoryLedger?.recordWorkFileCompaction(); complete = true;
      // f17: every disk row now lives in the new file: the next verified root authenticates every row.
      this.#setFullPending();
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
  *privateTableBuffers():IterableIterator<Uint8Array>{yield* this.#segments;yield* this.#index.privateMemoryBuffers();if(this.#keys!==undefined)yield* this.#keys.buffers();if(this.#extents!==undefined)yield* this.#extents.buffers();
    if(this.#dirty!==undefined)yield this.#dirty;for(const level of this.#foldNodes)if(level!==undefined)yield* level;if(this.#foldLastEvent!==undefined)yield this.#foldLastEvent;}
  /** The caches of a stage-3A store (undefined: none), for tests and receipts. */
  cacheCensus(): Readonly<{ keys: RowBytesCacheCensus | undefined; extents: RowBytesCacheCensus | undefined }> {
    return Object.freeze({ keys: this.#keys?.census(), extents: this.#extents?.census() });
  }
  /** Tests: every cached key and extent against its row's checked load as it is now, bypassing the caches (a load that
   * fails, or an entry that differs, is counted stale). Reads the work file. */
  cacheAudit(): Readonly<{ keys: number; extents: number; stale: number }> {
    this.#open(); let keys = 0, extents = 0, stale = 0;
    const load = (id: number): Decoded | undefined => {
      const row = this.#row(id); if ((row[59]! & ACTIVE) === 0) return undefined;
      try {
        // a load of the bytes as they are (slab or disk), never of an entry under audit
        const payload = this.#payload(id), length = payload.readUInt32LE(0), key = payload.subarray(4, 4 + length), body = payload.subarray(4 + length), kind = STATE_RECORD_KINDS[row[58]!]!;
        if (!digest(keyBytes(kind, key.toString('utf8'))).subarray(0, 16).equals(row.subarray(42, 58)) || !leafBytes(kind, key, body).equals(row.subarray(0, 32))) return undefined;
        return { kind, key: key.toString('utf8'), keyBytes: key, body, payload };
      } catch { return undefined; }
    };
    for (const [id, bytes] of this.#keys?.entries() ?? []) { keys++; const d = load(id); if (d === undefined || recordKey(d.kind, d.key) !== bytes.toString('utf8')) stale++; }
    for (const [id, bytes] of this.#extents?.entries() ?? []) { extents++; const d = load(id); if (d === undefined || !d.payload.equals(bytes) || (this.#row(id)[59]! & DISK) === 0) stale++; }
    return Object.freeze({ keys, extents, stale });
  }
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
    attempt(() => { this.#keys?.close(); this.#extents?.close(); });
    attempt(() => { this.#dirty = undefined; this.#dirtyCount = 0; this.#foldNodes = []; this.#foldLastEvent = undefined; this.#foldLeaves = 0; this.#beforeEvent = 0; this.#foldVersion.bump(); });
    this.#current = undefined;
    if (first !== undefined) throwWithCleanup(first, later, 'COMPACT_RECORD_STORE_CLOSE_FAILED');
    if (later.length !== 0) throwWithCleanup(later[0], later.slice(1), 'COMPACT_RECORD_STORE_CLOSE_FAILED');
  }
}
