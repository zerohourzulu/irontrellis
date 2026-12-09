// Test support (MEM-01 3C-2, RULINGS-07 F1: the event-record memo's model test runs against the unmodified head class): the
// 873f1319 source of EventRecordTable (packages/core/src/canonical-record-backing.ts lines 1-81: the class, the leaf port it
// takes and the two checks it uses), vendored unchanged except that its imports point at the current src and only the names
// the class uses are imported. Do not edit; regenerate with
// git show 873f1319:packages/core/src/canonical-record-backing.ts.
import {dedicatedBuffer} from '../../../src/staging-buffer.ts';
import { eventHash } from "../../../src/hash.ts";
import { wireAmounts } from "../../../src/canonical.ts";
import { canonicalRecordText, eventRecord, leafOf, positionKey, recordKey, STATE_RECORD_KINDS } from "../../../src/state-records.ts";
import { BackingVersion } from "../../../src/backing-version.ts";
import { RecordStoreError } from "../../../src/s1/work-file.ts";
import type { MutableReplayState } from "../../../src/state.ts";
import type { ContentHash, StateRecordEntry } from "../../../src/types.ts";

const require = (value: unknown) => { if (!value) throw new RecordStoreError("WORK_FILE_MISMATCH"); };
const parts = (full: string): readonly [string, string] => {
  require(typeof full === "string"); const at = full.indexOf("\0");
  const kind = full.slice(0, at), key = full.slice(at + 1);
  require(at > 0 && (STATE_RECORD_KINDS as readonly string[]).includes(kind)); return [kind, key];
};
const checkEntry = (full: string, value: StateRecordEntry) => {
  const [kind, key] = parts(full);
  require(value !== null && typeof value === "object" && value.kind === kind && value.key === key &&
    value.leaf instanceof Uint8Array && value.leaf.length === 32 && Buffer.from(value.leaf).equals(Buffer.from(leafOf(kind, key, value.record))));
};

/** Private same-owner event leaf port. The indexed reader retains committed leaves; one provisional leaf is staged. */
export interface EventLeafBacking { stage(position:number,leaf:Uint8Array):void; leaf(position:number):Uint8Array; }
/** Standalone fallback uses 64 bytes/position; indexed mainline shares its already-owned position table instead. */
export class EventRecordTable {
readonly state: MutableReplayState;
readonly backing: EventLeafBacking | undefined;

  readonly #segments: Buffer[] = []; #count = 0; #closed=false;
  readonly #segmentsVersion = new BackingVersion();
  /** Exact change counter for the ledger's eventRows provider (stage 1). */
  get memoryBackingVersion(): number { return this.#segmentsVersion.value; }
  #largestCanonicalBody = 0;
  
 
 
constructor( state: MutableReplayState, backing?:EventLeafBacking) {this.state=state;this.backing=backing;}
  get length() { return this.#count; }
  get largestCanonicalBodyBytes(){return this.#largestCanonicalBody;}
  get allocatedBytes() { return this.#segments.length * 4096 * 64; }
  #row(position: number) {
    require(Number.isSafeInteger(position) && position >= 0 && position < this.#count);
    return this.#segments[Math.floor(position / 4096)]!.subarray((position % 4096) * 64, (position % 4096 + 1) * 64);
  }
  append(entry: StateRecordEntry) {
    const position = this.#count, event = this.state.events[position], recordHash = this.state.eventHistoryHashes[position];
    checkEntry(recordKey("event", positionKey(position)), entry);
    require(event !== undefined && recordHash !== undefined);
    const expectedHash = eventHash(event), expected = eventRecord(event!, position, expectedHash, recordHash!);
    const bodyText=canonicalRecordText(entry.record);
    require(bodyText === canonicalRecordText(expected));
    this.#largestCanonicalBody=Math.max(this.#largestCanonicalBody,Buffer.byteLength(bodyText));
    if(this.backing!==undefined){this.backing.stage(position,entry.leaf);this.#count++;return;}
    if (position % 4096 === 0) { this.#segments.push(dedicatedBuffer(4096 * 64)); this.#segmentsVersion.bump(); }
    this.#count++; const row = this.#row(position);
    Buffer.from(expectedHash.slice(2), "hex").copy(row); Buffer.from(entry.leaf).copy(row, 32);
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#segments;}
  close(){this.#closed=true;this.#segments.length=0;this.#segmentsVersion.bump();this.#count=0;}
  leaf(position: number) {
    if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");
    require(Number.isSafeInteger(position)&&position>=0&&position<this.#count);
    return this.backing===undefined?Buffer.from(this.#row(position).subarray(32)):Buffer.from(this.backing.leaf(position));
  }
  record(position: number) {
    const leaf=this.leaf(position),row=this.backing===undefined?this.#row(position):undefined;
    const event = this.state.events[position], hash = this.state.eventHistoryHashes[position];
    require(event !== undefined && hash !== undefined);
    const eventDigest=row===undefined?eventHash(event!):`0x${row.subarray(0,32).toString("hex")}` as ContentHash;
    const record = wireAmounts(eventRecord(event!, position, eventDigest, hash!));
    require(Buffer.from(leafOf("event", positionKey(position), record)).equals(leaf)); return record;
  }
}
