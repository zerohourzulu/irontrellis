import { moveBackingEpoch,BackingVersion } from '../backing-version.ts'; // MEM-01 Stage 2C
import type {OwnerMemoryLedger} from "../owner-memory-ledger.ts";
import {copyLedgerBytes,dedicatedArray,dedicatedBuffer,dedicatedDigest,stagingBuffer} from "../staging-buffer.ts";
/** Isolated Stage-1 foundation. Protocol parsing and event transitions stay caller-supplied. */
import { createHash } from "node:crypto";
import { fstatSync, readSync } from "node:fs";
import { EngineError, historySizeLimitError } from "../errors.ts";
import { closedReason } from "../history-reader-text.ts";
import { captureValue } from "../canonical.ts";
import { MAX_EVENT_DATA_BYTES } from "../events.ts";
import {EVENT_TYPE_CODES,type EventType} from "../types.ts";

export const SEGMENT_ROWS = 4096;
export const POSITION_ROW_BYTES = 96;
export const LINE_LIMIT = 8_388_608;
export const CHUNK_LIMIT = 1_048_576;
export const FORMAT2 = "irontrellis-event/2";
const CAPS: Readonly<Record<string, number>> = Object.freeze({
  "continuity-event/0.2": 64 * 1024 * 1024,
  "irontrellis-event/1": 1024 * 1024 * 1024,
  [FORMAT2]: 1024 * 1024 * 1024,
});
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export type Identity = Readonly<Record<"dev" | "ino" | "size" | "mode" | "uid" | "gid" | "nlink" | "mtimeNs" | "ctimeNs", bigint>>;
const ID_FIELDS = ["dev", "ino", "size", "mode", "uid", "gid", "nlink", "mtimeNs", "ctimeNs"] as const;
const invalid = (reason: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", reason, detail);
const changed = (position?: number): EngineError => new EngineError("HISTORY_CONFLICT", "history changed during run", { reason: "CHANGED_DURING_RUN", ...(position === undefined ? {} : { position }) });
const unavailable = (): EngineError => new EngineError("READ_UNAVAILABLE", "cannot read history");
const message = (error: unknown): string => error instanceof Error ? error.message : String(error);
function identity(fd: number): Identity {
  let stat;
  try { stat = fstatSync(fd, { bigint: true }); } catch { throw unavailable(); }
  if (!stat.isFile() || stat.size < 0n || stat.size > BigInt(Number.MAX_SAFE_INTEGER)) throw unavailable();
  return Object.freeze(Object.fromEntries(ID_FIELDS.map(key => [key, stat[key]]))) as Identity;
}
function sameIdentity(a: Identity, b: Identity): boolean { return ID_FIELDS.every(key => a[key] === b[key]); }
function read(fd: number, buffer: Buffer, offset: number, length: number, at: number): number {
  try { return readSync(fd, buffer, offset, length, at); } catch { throw unavailable(); }
}
/** MEM-01 3C (C2): the held event backing checks the held history with this reader's own identity functions, so a stat
 * failure there is "cannot read history" and a changed identity "history changed during run" (no position). */
export { identity as historyIdentity, sameIdentity as sameHistoryIdentity, changed as historyChanged };
export function lineTooLong(position: number): never { throw invalid("LINE_TOO_LONG", { position, reason: "LINE_TOO_LONG" }); }
function decode(bytes: Buffer, position: number): string {
  try { return UTF8.decode(bytes); } catch { throw invalid(`record ${position}: not valid UTF-8`, { position, reason: "INVALID_UTF8" }); }
}
export type ParsedLine<E = unknown> = Readonly<{ event: E; recordHash: string }>;
export type Parser<E = unknown> = (line: string, format: any, previousHash: any, position: number, ending?: any, first?: any) => ParsedLine<E>;
export type ScannedLine<E> = Readonly<{ position: number; offset: number; endOffset: number; bytes: Buffer; event: E; recordHash: string; format: string }>;
export type ScanOptions<E> = Readonly<{
  memoryLedger?:OwnerMemoryLedger;
  /** Internal synchronous consumer: line bytes must not escape onLine. Default retains owned-copy behavior. */
  borrowLineBytes?:boolean;
  lineFormatOf: (text: string) => string;
  /** F1C: line 0 read once (store.ts readFirstLine); its parsed value is handed to parseLine for line 0. Preferred over lineFormatOf. */
  readFirstLine?: (text: string) => Readonly<{ format: string; raw: unknown }>;
  parseLine: Parser<E>;

  /** MEM-01 3C (C1): called once with the scan's own entry identity (no further stat), before any line is read. The held
   * driver takes the held history's size from it for the backing's offers (PSEUDOCODE-06 C2). */
  onIdentity?: (identity: Identity) => void;
  /** A smaller read size is useful for transport tests; it cannot widen the fixed 1MiB ceiling. */
  chunkBytes?: number;
}> & ({onLine: (line: ScannedLine<E>) => void; onParsedLine?: never}
  | {onParsedLine: (line: Omit<ScannedLine<E>, "bytes">) => void; onLine?: never});
export type ScanResult =
  | Readonly<{ disposition: "EMPTY"; size: 0; lineCount: 0; digest: string; identity: Identity }>
  | Readonly<{ disposition: "ORDINARY"; format: string; size: number; identity: Identity }>
  | Readonly<{ disposition: "FORMAT2"; format: string; size: number; lineCount: number; digest: string; identity: Identity }>;

/** Caller owns fd. endOffset is exclusive and includes LF; bytes excludes LF. */
export function scanHistory<E>(fd: number, options: ScanOptions<E>): ScanResult {
  // 3A-R09: on a stage-3A ledger the scan's buffers are a counted temporary provider; its counter moves between each change
  // of last, chunk or carry (growth included) and the next sample, and the provider is removed on every exit. Any other
  // ledger gets today's plain temporary (ruling D7).
  const counted=options.memoryLedger?.stage3A===true,owned:Buffer[]=[],version=new BackingVersion(),moved=()=>{if(counted)version.bump();};const run=()=>scanHistoryBody(fd,options,owned,moved);
  return options.memoryLedger?(counted?options.memoryLedger.withCountedProvider(()=>owned,()=>version.value,run,'buffers'):options.memoryLedger.withProvider(()=>owned,run,'buffers')):run();
}
function scanHistoryBody<E>(fd: number, options: ScanOptions<E>,owned:Buffer[],moved:()=>void): ScanResult {
  const before = identity(fd), size = Number(before.size);
  options.onIdentity?.(before);
  const chunkBytes = options.chunkBytes ?? CHUNK_LIMIT;
  if (!Number.isSafeInteger(chunkBytes) || chunkBytes < 1 || chunkBytes > CHUNK_LIMIT) throw new RangeError("invalid chunk size");
  const digest = createHash("sha256");
  if (size === 0) {
    if (!sameIdentity(before, identity(fd))) throw changed();
    return { disposition: "EMPTY", size: 0, lineCount: 0, digest: digest.digest("hex"), identity: before };
  }
  const last = dedicatedBuffer(1);owned.push(last);moved();options.memoryLedger?.sample();
  if (read(fd, last, 0, 1, size - 1) !== 1) throw changed();
  if (last[0] !== 10) throw invalid("history file has an incomplete record", { reason: "INCOMPLETE_RECORD" });
  const chunk = dedicatedBuffer(chunkBytes);owned.push(chunk);moved();
  let carry = dedicatedBuffer(Math.min(65536, LINE_LIMIT));owned.push(carry);moved();options.memoryLedger?.sample();
  let carried = 0, position = 0, lineStart = 0, format: string | undefined, previousHash: string | null = null;
  let first: Readonly<{ format: string; raw: unknown }> | undefined;
  for (let at = 0; at < size;) {
    const got = read(fd, chunk, 0, Math.min(chunk.length, size - at), at);
    if (got === 0) throw changed();
    digest.update(chunk.subarray(0, got));
    let from = 0;
    while (from < got) {
      const lf = chunk.indexOf(10, from);
      const end = lf === -1 || lf >= got ? got : lf;
      const amount = end - from;
      if (carried + amount > LINE_LIMIT) lineTooLong(position);
      if (carried + amount > carry.length) {
        const next = dedicatedBuffer(Math.min(LINE_LIMIT, Math.max(carried + amount, carry.length * 2)));
        const grow=()=>{carry.copy(next, 0, 0, carried);carry=next;owned[2]=carry;moved();};
        if(options.memoryLedger)options.memoryLedger.withScratch('',[next],grow,'buffers');else grow();
      }
      chunk.copy(carry, carried, from, end); carried += amount;
      if (end === got) break;
      const endOffset = at + end + 1;
      let parsed: ParsedLine<E> | ScanResult;
      {
        const bytes = options.onParsedLine || options.borrowLineBytes ? carry.subarray(0, carried) : stagingBuffer(carry.subarray(0, carried));
        const text = decode(bytes, position);
        const parse = (): ParsedLine<E> | ScanResult => {
          if (position === 0) {
            if (options.readFirstLine !== undefined) { first = options.readFirstLine(text); format = first.format; }
            else format = options.lineFormatOf(text);
            const limit = CAPS[format];
            if (limit === undefined) throw invalid("unknown history format", { position: 0, reason: "UNKNOWN_FORMAT" });
            if (size > limit) throw historySizeLimitError(size, limit);
            if (format !== FORMAT2) {
              if (!sameIdentity(before, identity(fd))) throw changed();
              return { disposition: "ORDINARY", format, size, identity: before };
            }
          }
          const mark = options.memoryLedger?.stage3A ? options.memoryLedger.failureMark() : undefined;
          try { return position === 0 && first !== undefined ? options.parseLine(text, format!, previousHash, position, undefined, first) : options.parseLine(text, format!, previousHash, position); }
          catch (error) {
            const failure = mark === undefined ? undefined : options.memoryLedger?.failureSince(mark);
            if (failure) throw failure.value;
            const formatLabel = error instanceof EngineError ? (error.detail as { formatLabel?: unknown } | undefined)?.formatLabel : undefined;
            // MR-341 (P2): the inner refusal's closed reason stays with the position, as in store.ts (f22 MR-190).
            const innerReason = error instanceof EngineError ? (error.detail as { reason?: unknown } | undefined)?.reason : undefined;
            // MR-346: only a code of the closed set passes on (closedReason); anything else is READER_FAILURE.
            throw invalid(`record ${position}: ${message(error)}`, { position, ...(formatLabel === undefined ? {} : { formatLabel }), reason: closedReason(innerReason) });
          }
        };
        const consume = () => {
          const result = parse();
          if (options.onLine && 'event' in result)
            options.onLine({position, offset:lineStart, endOffset, bytes, ...result, format:format!});
          return result;
        };
        parsed = options.memoryLedger ? options.memoryLedger.withScratch(text,[bytes],consume,'buffers') : consume();
      }
      if ('disposition' in parsed) return parsed;
      first = undefined;
      if (options.onParsedLine) {
        // The consumer needs only the authenticated value. A cold lookup may need
        // another full line, so release the previous line's enlarged store first.
        if (carry.length > 65536) {
          const next = dedicatedBuffer(65536);
          const replace = () => { carry = next; owned[2] = next; moved(); };
          if (options.memoryLedger) options.memoryLedger.withScratch('', [next], replace, 'buffers');
          else replace();
        }
        options.onParsedLine({position,offset:lineStart,endOffset,...parsed,format:format!});
      }
      previousHash = parsed.recordHash; position++; carried = 0; lineStart = endOffset; from = end + 1;
    }
    at += got;
  }
  if (carried !== 0 || lineStart !== size) throw changed();
  if (!sameIdentity(before, identity(fd))) throw changed();
  return { disposition: "FORMAT2", format: format!, size, lineCount: position, digest: digest.digest("hex"), identity: before };
}

export type PositionInput = Readonly<{ recordHash: string; offset: number; typeCode: number; timestamp: number; eventLeaf: string; id: string }>;
export type PositionRow = Readonly<{ recordHash: string; offset: number; typeCode: number; timestamp: number; eventLeaf: string; idFingerprint: Buffer }>;
function hashHex(value: string): string {
  if (typeof value !== "string" || !/^(?:0x)?[0-9a-f]{64}$/.test(value)) throw new TypeError("expected 32-byte lowercase hash");
  return value.startsWith("0x") ? value.slice(2) : value;
}
function fingerprint(id: string): Buffer { return dedicatedDigest(createHash("sha256").update(id, "utf8")); }
function bucketStart(digest: Buffer): number { return digest.readUInt32LE(1); }

/** 96-byte rows; no event objects or full ids are retained in the table. */
export class SegmentedPositionTable {
readonly ledger: OwnerMemoryLedger | undefined;

  #backingVersion=0;
  /** Changes only when fixed-size backing allocations are replaced or released. */
  get memoryBackingVersion(){return this.#backingVersion;}
  private coverageMode=false;
  /** Private bounded replay mode: six type bits, ten per-type coverage bits, no row expansion. */
  enableCoverageMarks(){if(this.count!==0)throw new Error('POSITION_MARK_MODE_REQUIRES_EMPTY');this.coverageMode=true;}
  coverageMarksAt(position:number):number{if(!this.coverageMode)throw new Error('POSITION_MARK_MODE_REQUIRED');const {segment,at}=this.bytes(position);return segment.readUInt16LE(at+38)>>>6;}
  setCoverageMarks(position:number,marks:number):void{if(!this.coverageMode||!Number.isInteger(marks)||marks<0||marks>1023)throw new Error('POSITION_MARK_DOMAIN');const {segment,at}=this.bytes(position);const type=segment.readUInt16LE(at+38)&63;segment.writeUInt16LE(type|(marks<<6),at+38);}

  
 
constructor( ledger?:OwnerMemoryLedger){this.ledger=ledger;}
  *privateMemoryBuffers():IterableIterator<{readonly buffer:ArrayBufferLike}>{yield* this.segments;yield this.partCounts;for(const part of this.parts)if(part!==undefined)yield part;}
  releaseBuffers(){(this.#backingVersion++,moveBackingEpoch());this.segments=[];this.parts=[];this.partCounts=dedicatedArray(Uint32Array,0);} // Closed table keeps only its original scalar length.

  private segments: Buffer[] = [];
  private parts: (Uint32Array | undefined)[] = new Array(256);
  private partCounts = dedicatedArray(Uint32Array,256);
  private count = 0;
  get length(): number { return this.count; }
  get allocatedBytes(): number {
    return this.segments.length * SEGMENT_ROWS * POSITION_ROW_BYTES + this.partCounts.byteLength + this.parts.reduce((n, p) => n + (p?.byteLength ?? 0), 0);
  }
  get rowAllocatedBytes(): number { return this.segments.length * SEGMENT_ROWS * POSITION_ROW_BYTES; }
  private bytes(position: number): { segment: Buffer; at: number } {
    if (!Number.isSafeInteger(position) || position < 0 || position >= this.count) throw new RangeError("position outside table");
    return { segment: this.segments[Math.floor(position / SEGMENT_ROWS)]!, at: (position % SEGMENT_ROWS) * POSITION_ROW_BYTES };
  }
  private readRow(position: number, borrow: boolean): PositionRow {
    const { segment: b, at } = this.bytes(position);
    return Object.freeze({ recordHash: `0x${b.subarray(at, at + 32).toString("hex")}`, offset: b.readUIntLE(at + 32, 6), typeCode: b.readUInt16LE(at + 38) & (this.coverageMode?63:65535), timestamp: b.readDoubleLE(at + 40), eventLeaf: `0x${b.subarray(at + 48, at + 80).toString("hex")}`, idFingerprint: borrow ? b.subarray(at + 80, at + 96) : Buffer.from(b.subarray(at + 80, at + 96)) });
  }
  get(position: number):PositionRow {return this.readRow(position,false);}
  /** Borrowed only by the synchronous authenticator. Public get keeps copy ownership. */
  authenticationRow(position:number):PositionRow {return this.readRow(position,true);}
  copyLeaf(position: number): Buffer {
    const {segment, at} = this.bytes(position);
    return copyLedgerBytes(segment.subarray(at + 48, at + 80),this.ledger);
  }
  typeCodeAt(position:number):number{const {segment,at}=this.bytes(position);return segment.readUInt16LE(at+38)&(this.coverageMode?63:65535);}
  private insert(part: Uint32Array, digest: Buffer, row: number): void {
    let slot = bucketStart(digest) & (part.length - 1);
    while (part[slot] !== 0) slot = (slot + 1) & (part.length - 1);
    part[slot] = row + 1;
  }
  append(input: PositionInput): number {
    if (this.count >= 0xffffffff) throw new RangeError("position index exhausted");
    if (!Number.isSafeInteger(input.offset) || input.offset < 0 || input.offset >= 2 ** 48 || (this.count > 0 && input.offset <= this.authenticationRow(this.count - 1).offset)) throw new RangeError("invalid line offset");
    if (!Number.isInteger(input.typeCode) || input.typeCode < 0 || input.typeCode > (this.coverageMode?63:65535) || !Number.isSafeInteger(input.timestamp) || input.timestamp < 0 || typeof input.id !== "string") throw new TypeError("invalid row identity");
    const hash = hashHex(input.recordHash), leaf = hashHex(input.eventLeaf), id = fingerprint(input.id), partNo = id[0]!;
    let part = this.parts[partNo];
    if (part === undefined || (this.partCounts[partNo]! + 1) * 3 > part.length * 2) {
      const next = dedicatedArray(Uint32Array,part === undefined ? 16 : part.length * 2);
      const grow=()=>{if(part!==undefined)for(const encoded of part)if(encoded!==0)this.insert(next,this.authenticationRow(encoded-1).idFingerprint,encoded-1);this.parts[partNo]=part=next;(this.#backingVersion++,moveBackingEpoch());};
      if(this.ledger)this.ledger.withScratch("",[next],grow, 'tables');else grow();
    }
    if (this.count % SEGMENT_ROWS === 0) {this.segments.push(dedicatedBuffer(SEGMENT_ROWS * POSITION_ROW_BYTES));(this.#backingVersion++,moveBackingEpoch());}
    const position = this.count, b = this.segments[Math.floor(position / SEGMENT_ROWS)]!, at = (position % SEGMENT_ROWS) * POSITION_ROW_BYTES;
    b.write(hash,at,32,"hex"); b.writeUIntLE(input.offset, at + 32, 6); b.writeUInt16LE(input.typeCode, at + 38); b.writeDoubleLE(input.timestamp, at + 40); b.write(leaf,at+48,32,"hex");
    const copyId=()=>id.copy(b,at+80,0,16);
    if(this.ledger?.stage3A)this.ledger.withScratch("",[id],copyId,"buffers");else copyId();
    if(part===undefined)throw new Error("POSITION_PARTITION_MISSING");
    this.insert(part, id, position); this.partCounts[partNo] = this.partCounts[partNo]! + 1; this.count += 1;
    return position;
  }
  /** Prefix hits are only candidates. Never return a row until the authenticated full id agrees. */
  findId(id: string, readId: (position: number) => string): number | undefined {
    const digest = fingerprint(id), part = this.parts[digest[0]!];
    if (part === undefined) return undefined;
    const search=()=>{
    let slot = bucketStart(digest) & (part.length - 1);
    for (let examined = 0; examined < part.length; examined += 1) {
      const encoded = part[slot]!;
      if (encoded === 0) return undefined;
      const row = encoded - 1;
      if (this.authenticationRow(row).idFingerprint.equals(digest.subarray(0,16)) && readId(row) === id) return row;
      slot = (slot + 1) & (part.length - 1);
    }
    return undefined;
    };
    return this.ledger?.stage3A ? this.ledger.withScratch("",[digest],search,"buffers") : search();
  }
}

export type EventIdentity = Readonly<{ id: string; type: string; timestamp: number; data: unknown }>;
const sameTypeCode=(event:EventIdentity,typeCode:number):boolean=>{const expected=EVENT_TYPE_CODES.get(event.type as EventType);return expected!==undefined&&expected===typeCode;};
/** MEM-01 3C (C3), PSEUDOCODE-06 C1/C3: the reader's optional construction settings. byteLimit: a cap on the cached line bytes
 * (LF included), a safe integer 1..LINE_LIMIT; given, a cold-loaded line longer than it is returned uncached and older entries
 * stay, and one that fits evicts the least recently used entries until both the entry and the byte cap hold (C3). Not given:
 * the head's rule, unchanged (evict to fit LINE_LIMIT, then cache a line of at most LINE_LIMIT bytes). identity: the identity
 * the reader is bound to (the scan's own entry identity) instead of a fresh one taken at construction. The held event backing
 * gives both; every other reader gives neither and keeps the head's stat schedule and eviction rule (RULINGS-07 Blind-8). */
export type EventReaderOptions = Readonly<{ byteLimit?: number; identity?: Identity }>;
/** Held descriptor, table and parser are borrowed; ownership/close stays with the pass. */
export class AuthenticatedEventReader<E extends EventIdentity = EventIdentity> {
private readonly cacheEntryLimit: number;
  private readonly byteLimit: number | undefined;
  private hits = 0;
  private provisionalReads = 0;

  private cache = new Map<number, { event: E; bytes: number; memo?: unknown }>();
  private cacheBytes = 0;
  private provisional: { event: E; row: PositionInput } | undefined;
  private before: Identity;
  private reads = 0;
  private readBoundary: number;
  private fd: number;
  private table: SegmentedPositionTable;
  private format: string;
  private parseLine: Parser<E>;
  private fileSize: number;
  
 
constructor(fd: number, table: SegmentedPositionTable, format: string, parseLine: Parser<E>, fileSize: number,   cacheEntryLimit=1024, options?: EventReaderOptions) {this.cacheEntryLimit=cacheEntryLimit;
    if(!Number.isSafeInteger(cacheEntryLimit)||cacheEntryLimit<1||cacheEntryLimit>1024)throw new RangeError("invalid event cache entry limit");
    const byteLimit = options?.byteLimit;
    if (byteLimit !== undefined && (!Number.isSafeInteger(byteLimit) || byteLimit < 1 || byteLimit > LINE_LIMIT)) throw new RangeError("invalid event cache byte limit");
    this.byteLimit = byteLimit;
    this.fd = fd; this.table = table; this.format = format; this.parseLine = parseLine; this.fileSize = fileSize;
    this.before = options?.identity ?? identity(fd);
    this.readBoundary = fileSize;
    if (this.before.size !== BigInt(fileSize)) throw changed();
  }
  get length(): number { return this.table.length + (this.provisional === undefined ? 0 : 1); }
  get eventRereads(): number { return this.reads; }
  /** MEM-01 3C (C3): reads served from the cache, and reads of the provisional event (counts only; they change nothing). */
  get cacheHits(): number { return this.hits; }
  get provisionalEventReads(): number { return this.provisionalReads; }
  get cachedLineBytes(): number { return this.cacheBytes; }
  get cachedEvents(): number { return this.cache.size; }
  /** MEM-01 3C-2 (PSEUDOCODE-06 C3: "attach memo only to this reader's current committed cache entry for p"): a private value
   * the held event backing attaches to a committed cache entry after a full record computation whose leaf check passed. It
   * lives on the entry and dies with it: eviction, clearReadCache and the reader's end. memoAt gives it only while the entry
   * for p is committed and holds this very event object (the one the checked access just returned); attachMemo refuses a
   * provisional, missing or uncached (oversized) entry. None of these reads, touches the LRU order or counts. Only the held
   * backing calls them, so every other reader's stat schedule, cache and eviction rule are as before (RULINGS-07 Blind-8). */
  memoAt(position: number, event: E): unknown {
    if (!Number.isSafeInteger(position) || position < 0 || position >= this.table.length) return undefined;
    const entry = this.cache.get(position);
    return entry !== undefined && entry.event === event ? entry.memo : undefined;
  }
  attachMemo(position: number, event: E, memo: unknown): boolean {
    if (!Number.isSafeInteger(position) || position < 0 || position >= this.table.length || memo === undefined) return false;
    const entry = this.cache.get(position);
    if (entry === undefined || entry.event !== event) return false;
    entry.memo = memo; return true;
  }
  detachMemo(position: number, event: E): void { const entry = this.cache.get(position); if (entry !== undefined && entry.event === event) entry.memo = undefined; }
  /** The cache entries that carry a memo now (counted on demand; at most the entry cap). */
  get memoEntries(): number { let n = 0; for (const entry of this.cache.values()) if (entry.memo !== undefined) n += 1; return n; }
  /** Drop decoded objects between owner reads; preserve authenticated backing, provisional row and reread counters. */
  clearReadCache(): void { this.cache.clear(); this.cacheBytes = 0; }
  /** Before applying the next scanned line, its start closes the preceding committed line. */
  setReadBoundary(endOffset: number): void {
    if (!Number.isSafeInteger(endOffset) || endOffset < 0 || endOffset > this.fileSize) throw new RangeError("invalid read boundary");
    this.readBoundary = endOffset;
  }
  publishProvisional(event: E, row: PositionInput): void {
    if (this.provisional !== undefined || event.id !== row.id || event.timestamp !== row.timestamp || !sameTypeCode(event,row.typeCode)) throw new Error("invalid provisional row");
    this.provisional = { event, row };
  }
  /** Derivation computes the leaf after the engine's push; all row identity fields stay fixed. */
  updateProvisionalLeaf(eventLeaf: string): void {
    if (this.provisional === undefined) throw new Error("no provisional row");
    hashHex(eventLeaf);
    this.provisional = { event: this.provisional.event, row: { ...this.provisional.row, eventLeaf } };
  }
  commitProvisional(): number {
    if (this.provisional === undefined) throw new Error("no provisional row");
    const current = this.provisional;
    if(!sameTypeCode(current.event,current.row.typeCode))throw new Error("invalid provisional row");
    const position = this.table.append(current.row);
    this.provisional = undefined;
    return position;
  }
  discardProvisional(): void { this.provisional = undefined; }
  get(position: number): E | undefined {
    if (!Number.isSafeInteger(position) || position < 0 || position >= this.length) return undefined;
    if (position === this.table.length) {const current=this.provisional!;if(!sameTypeCode(current.event,current.row.typeCode))throw changed(position);this.provisionalReads += 1;return current.event;}
    const cached = this.cache.get(position);
    if (cached !== undefined) { if(!sameTypeCode(cached.event,this.table.typeCodeAt(position)))throw changed(position);this.cache.delete(position); this.cache.set(position, cached); this.hits += 1; return cached.event; }
    const row = this.table.authenticationRow(position);
    const end = position + 1 < this.table.length ? this.table.authenticationRow(position + 1).offset : this.provisional?.row.offset ?? this.readBoundary;
    const length = end - row.offset;
    if (!Number.isSafeInteger(length) || length < 1 || length > LINE_LIMIT + 1 || !sameIdentity(this.before, identity(this.fd))) throw changed(position);
    const ledger = this.table.ledger?.stage3A ? this.table.ledger : undefined, bytes = dedicatedBuffer(length);
    const load = () => {
      for (let got = 0; got < length;) {
        const count = read(this.fd, bytes, got, Math.min(CHUNK_LIMIT, length - got), row.offset + got);
        if (count === 0) throw changed(position);
        got += count;
      }
      this.reads += 1;
      try {
        if (bytes[length - 1] !== 10) throw changed(position);
        const previousHash = position === 0 ? null : this.table.authenticationRow(position - 1).recordHash;
        const text = UTF8.decode(bytes.subarray(0, length - 1));
        const parse = () => this.parseLine(text, this.format, previousHash, position);
        return ledger ? ledger.withScratch(text, [], parse, "buffers") : parse();
      } catch { throw changed(position); }
    };
    let parsed = ledger ? ledger.withScratch("", [bytes], load, "buffers") : load();
    try {
      const matchesFingerprint = () => {
        const actual = dedicatedDigest(createHash('sha256').update(parsed.event.id,'utf8'));
        const matches = () => actual.subarray(0,16).equals(row.idFingerprint);
        return ledger ? ledger.withScratch('',[actual],matches,'buffers') : matches();
      };
      if ((parsed.recordHash !== row.recordHash && parsed.recordHash !== row.recordHash.slice(2)) || typeof parsed.event !== "object" || parsed.event === null || parsed.event.timestamp !== row.timestamp || !matchesFingerprint() || !sameTypeCode(parsed.event,row.typeCode)) throw changed(position);
      parsed = { event: Object.freeze({ id: parsed.event.id, type: parsed.event.type, timestamp: parsed.event.timestamp, data: captureValue(parsed.event.data, { maxTotalBytes: MAX_EVENT_DATA_BYTES, maxDepth: 29 }) }) as E, recordHash: parsed.recordHash };
    } catch { throw changed(position); }
    if (!sameIdentity(this.before, identity(this.fd))) throw changed(position);
    // MEM-01 3C (C3), PSEUDOCODE-06 C3: admitted only here, after every check above passed. With a byte limit the size is
    // tested first: a line longer than the limit is returned uncached and older entries stay; one that fits evicts the least
    // recently used entries until both caps hold, then is cached.
    const byteLimit = this.byteLimit;
    if (byteLimit !== undefined) {
      if (length <= byteLimit) {
        while (this.cache.size >= this.cacheEntryLimit || this.cacheBytes + length > byteLimit) {
          const first = this.cache.entries().next().value;
          if (first === undefined) break;
          this.cache.delete(first[0]); this.cacheBytes -= first[1].bytes;
        }
        this.cache.set(position, { event: parsed.event, bytes: length }); this.cacheBytes += length;
      }
      return parsed.event;
    }
    while (this.cache.size >= this.cacheEntryLimit || this.cacheBytes + length > LINE_LIMIT) {
      const first = this.cache.entries().next().value;
      if (first === undefined) break;
      this.cache.delete(first[0]); this.cacheBytes -= first[1].bytes;
    }
    // One exactly-8MiB line plus LF is valid but cannot occupy an 8MiB cache.
    if (length <= LINE_LIMIT) { this.cache.set(position, { event: parsed.event, bytes: length }); this.cacheBytes += length; }
    return parsed.event;
  }
}
