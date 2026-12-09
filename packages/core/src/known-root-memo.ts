import {dedicatedBuffer,withSlots} from './staging-buffer.ts';
/** Private root memo representation, not authentication of a source/runtime/caller or fresh underlying record bodies. */
import {createHash} from "node:crypto";
import {PackedLogicalRows} from "./packed-logical-rows.ts";
import {CompactOrderIndex} from "./s1/compact-order-index.ts";
import {WorkFile,RecordStoreError,type WorkHooks} from "./s1/work-file.ts";
import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
import {CompositeBackingVersion} from "./backing-version.ts";
import type {KnownRootBacking} from "./state-roots.ts";
import type {ContentHash} from "./types.ts";
const require=(ok:unknown)=>{if(!ok)throw new RecordStoreError("WORK_FILE_MISMATCH");};
const validPosition=(p:number)=>Number.isSafeInteger(p)&&p>=0;
const digest=(raw:Buffer)=>createHash("sha256").update(raw).digest("hex");
/** 3B S3a: the 8-byte big-endian position key, written into a caller's buffer (a probe or a slot). */
const encodeInto=(p:number,key:Buffer)=>{require(validPosition(p));key.writeBigUInt64BE(BigInt(p));return key;};
const validRoot=(value:unknown):value is ContentHash=>typeof value==="string"&&/^0x[0-9a-f]{64}$/.test(value);

export class KnownRootMemo implements KnownRootBacking {
readonly ledger: OwnerMemoryLedger | undefined;

  readonly file:WorkFile;readonly rows=new PackedLogicalRows();readonly lookup=new CompactOrderIndex();
  #liveBytes=0;#closed=false;#writes=0;#replacements=0;
  /** 3B S3a: two 8-byte probes, one per memo, for the keys no ledger ever sees: the lookup key of get() and set(), and the
   * row key of compare(). Each is written and consumed before the next write (CompactOrderIndex copies a key's prefix and
   * keeps no key), and compare() never runs get() or set(). They replace one dedicated 8-byte store per lookup and per
   * comparison. The key set() inserts is shown to the ledger, so it takes a slot. */
  readonly #probe=dedicatedBuffer(8);readonly #rowKey=dedicatedBuffer(8);
  /** lookups in progress. The probe belongs to the outermost one; a lookup that starts while another
   * is running (a work-file read hook that looks up a root inside the comparator's read) uses its own dedicated 8-byte
   * key, so the outer key stays stable for its whole lookup. */
  #lookups=0;
  #find(position:number):number|undefined{
    const key=this.#lookups===0?this.#probe:dedicatedBuffer(8);this.#lookups++;
    try{return this.lookup.find(encodeInto(position,key),this.compare);}finally{this.#lookups--;}
  }
  readonly #backingVersion=new CompositeBackingVersion();
  /** Exact change counter for the ledger's knownRoots provider (stage 1). */
  get memoryBackingVersion():number{return this.#backingVersion.read([this.rows.memoryBackingVersion,this.lookup.memoryBackingVersion]);}
  
 
constructor(tempParent:string, ledger?:OwnerMemoryLedger,hooks:WorkHooks={}){this.ledger=ledger;this.file=new WorkFile({...hooks,tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its memo file). */
  *workFiles():IterableIterator<WorkFile>{yield this.file;}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  #read(row:number):readonly[number,ContentHash]{
    const d=this.rows.get(row);require(d!==undefined);const raw=this.file.read(d!.offset,d!.bytes);
    const read=()=>{require(digest(raw)===d!.sha256);const packet:unknown=JSON.parse(raw.toString("utf8"));
      require(Array.isArray(packet)&&packet.length===2&&packet[0]===d!.sequence&&validPosition(packet[0])&&validRoot(packet[1]));
      return packet as readonly[number,ContentHash];};
    return this.ledger?this.ledger.withScratch("",[raw],read, 'buffers'):read();
  }
  readonly compare=(row:number,key:Buffer)=>Buffer.compare(encodeInto(this.#read(row)[0],this.#rowKey),key);
  get(position:number):ContentHash|undefined{
    this.#open();if(!validPosition(position))return undefined;const row=this.#find(position);
    if(row===undefined)return undefined;const packet=this.#read(row);require(packet[0]===position);return packet[1];
  }
  set(position:number,root:ContentHash):void{
    this.#open();require(validPosition(position)&&validRoot(root));const found=this.#find(position);
    if(found!==undefined&&this.#read(found)[1]===root)return;
    const row=found??this.rows.length;require(row<0x100000000);const text=JSON.stringify([position,root]);
    const oldBytes=found===undefined?0:this.rows.get(found)!.bytes;
    // 3B S3a: the packet and the inserted key in slots, shown by one scope on line staging (as their dedicated copies
    // were). The packet is appended (a synchronous write), hashed and measured; the key is inserted (CompactOrderIndex
    // copies its prefix). Nothing keeps either view. Without a ledger each is a dedicated copy, as before.
    withSlots(this.ledger,text,[text,8],'staging',([raw,slot])=>{const key=encodeInto(position,slot!);
      this.rows.set(row,{offset:this.file.append(raw!),bytes:raw!.length,sha256:digest(raw!),sequence:position});
      if(found===undefined)this.lookup.insert(key,row,this.compare);else this.#replacements++;this.#writes++;this.#liveBytes+=raw!.length-oldBytes;this.file.setDependencyLiveBytes(this.#liveBytes);});
  }
  /** the memo's own stores, the two 8-byte keys included (instance-owned for the memo's lifetime, so
   * they never move the version); an empty memo yields exactly these two. */
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield*this.rows.buffers();yield*this.lookup.privateMemoryBuffers();yield this.#probe;yield this.#rowKey;}
  metrics(){return {knownPositions:this.lookup.size,descriptorAllocatedBytes:this.rows.allocatedBytes,lookupAllocatedBytes:this.lookup.allocatedBytes,fileBytes:this.file.length,fileReads:this.file.reads,writes:this.#writes,replacements:this.#replacements,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;try{this.file.close();}finally{this.rows.close();this.lookup.clear();}}
}
