/** Historical admission metadata only: canonical intent bodies never acquire auxiliary facts. */
import {isUtf8} from 'node:buffer';
import {withSlots} from './staging-buffer.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import {createHash} from "node:crypto";
import {PagedLogicalRows} from "./paged-logical-rows.ts";
import {SelectorIndex} from "./selector-index.ts";
import {CompositeBackingVersion} from "./backing-version.ts";
import {WorkFile,RecordStoreError} from "./s1/work-file.ts";
import {throwWithCleanup} from "./mem-internal/cleanup-error.ts";
export type FactDescriptor=Readonly<{offset:number;bytes:number;entries:number;sha256:string}>;
const require=(ok:unknown,code:string)=>{if(!ok)throw new Error(code);};
const sha=(raw:Buffer)=>createHash("sha256").update(raw).digest("hex");
function checkKey(key:string):void{
  require(typeof key==="string","ADMISSION_FACT_INDEX_KEY");let pair:unknown;
  try{pair=JSON.parse(key);}catch{throw new Error("ADMISSION_FACT_INDEX_KEY");}
  require(Array.isArray(pair)&&pair.length===2&&pair.every(x=>typeof x==="string")&&JSON.stringify(pair)===key,"ADMISSION_FACT_INDEX_KEY");
}

export class AdmissionFactIndex {
  readonly keyFile:WorkFile;readonly keyRows:PagedLogicalRows;readonly valueRows:PagedLogicalRows;readonly lookup:SelectorIndex;
  #size=0;#entries=0;#liveValueBytes=0;#closed=false;
  readonly #backingVersion=new CompositeBackingVersion();
  /** Exact change counter for the ledger's factIndex provider (descriptor rows and lookup pages; stage 1). */
  get memoryBackingVersion():number{return this.#backingVersion.read([this.keyRows.memoryBackingVersion,this.valueRows.memoryBackingVersion,this.lookup.memoryBackingVersion]);}
  /** Review 3A-02 finding 3: on a stage-3A ledger a partly built index closes what it already created (key file, value rows,
   * key rows), the construction error primary, close errors attached. Other ledgers: unchanged (ruling D7). */
  readonly #ledger:OwnerMemoryLedger;
  constructor(tempParent:string,memoryLedger:OwnerMemoryLedger){
    this.#ledger=memoryLedger;
    try{this.keyRows=new PagedLogicalRows(tempParent,memoryLedger);this.valueRows=new PagedLogicalRows(tempParent,memoryLedger);this.lookup=new SelectorIndex(undefined,memoryLedger);this.keyFile=new WorkFile({tempParent,memoryLedger});this.keyFile.setDependencyLiveBytes(0);}
    catch(error){if(memoryLedger?.stage3A!==true)throw error;const cleanup:unknown[]=[];for(const release of [()=>(this.keyFile as WorkFile|undefined)?.close(),()=>(this.valueRows as PagedLogicalRows|undefined)?.close(),()=>(this.keyRows as PagedLogicalRows|undefined)?.close()])try{release();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'ADMISSION_FACT_INDEX_CONSTRUCTION_FAILED');}}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its key file and both descriptor rows). */
  *workFiles():IterableIterator<WorkFile>{yield this.keyFile;yield* this.keyRows.workFiles();yield* this.valueRows.workFiles();}
  get size(){return this.#size;}
  get entryCount(){return this.#entries;}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  #readKey<T>(row:number,use:(raw:Buffer)=>T):T {
    const descriptor=this.keyRows.get(row);require(descriptor!==undefined&&descriptor.sequence===row,"ADMISSION_FACT_INDEX_ROW");
    const raw=this.keyFile.read(descriptor!.offset,descriptor!.bytes);
    const read=()=>{
      require(sha(raw)===descriptor!.sha256,"ADMISSION_FACT_INDEX_CHECKSUM");
      const text=raw.toString('utf8');
      const checked=()=>{checkKey(text);require(isUtf8(raw),"ADMISSION_FACT_INDEX_ENVELOPE");return use(raw);};
      return this.#ledger?.stage3A?this.#ledger.withScratch(text,[],checked,'buffers'):checked();
    };
    return this.#ledger?.stage3A?this.#ledger.withScratch('',[raw],read,'buffers'):read();
  }
  readonly compare=(row:number,key:Buffer)=>this.#readKey(row,raw=>Buffer.compare(raw,key));
  #withKey<T>(key:string,use:(raw:Buffer)=>T):T {
    checkKey(key);
    return withSlots(this.#ledger?.stage3A?this.#ledger:undefined,'',[key],'buffers',([raw])=>use(raw!));
  }
  get(key:string):FactDescriptor|undefined{
    this.#open();const row=this.#withKey(key,raw=>this.lookup.find(raw,this.compare));if(row===undefined)return undefined;
    const descriptor=this.valueRows.get(row);require(descriptor!==undefined,"ADMISSION_FACT_INDEX_VALUE");
    return {offset:descriptor!.offset,bytes:descriptor!.bytes,entries:descriptor!.sequence,sha256:descriptor!.sha256};
  }
  set(key:string,value:FactDescriptor):this{
    this.#open();return this.#withKey(key,raw=>this.#store(raw,value));
  }
  #store(raw:Buffer,value:FactDescriptor):this{
    require(value!==null&&typeof value==="object"&&Object.keys(value).join(",")==="offset,bytes,entries,sha256"&&
      Number.isSafeInteger(value.offset)&&value.offset>=0&&Number.isSafeInteger(value.bytes)&&value.bytes>0&&
      Number.isInteger(value.entries)&&value.entries>=0&&value.entries<=16&&typeof value.sha256==="string"&&/^[0-9a-f]{64}$/.test(value.sha256),"ADMISSION_FACT_INDEX_DESCRIPTOR");
    let row=this.lookup.find(raw,this.compare);const fresh=row===undefined;if(fresh){row=this.#size;require(row<0x100000000,"ADMISSION_FACT_INDEX_RANGE");}
    const old=fresh?undefined:this.valueRows.get(row!);require(fresh||old!==undefined,"ADMISSION_FACT_INDEX_VALUE");
    if(fresh)this.keyRows.set(row!,{offset:this.keyFile.append(raw),bytes:raw.length,sha256:sha(raw),sequence:row!});
    this.valueRows.set(row!,{offset:value.offset,bytes:value.bytes,sha256:value.sha256,sequence:value.entries});
    if(fresh){this.lookup.insert(raw,row!,this.compare);this.#size++;this.keyFile.setDependencyLiveBytes(this.keyFile.length);}
    const live=this.#liveValueBytes+value.bytes-(old?.bytes??0);require(Number.isSafeInteger(live)&&live>=0,"ADMISSION_FACT_INDEX_BYTES");this.#liveValueBytes=live;this.#entries+=value.entries-(old?.sequence??0);return this;
  }
  *entries():IterableIterator<[string,FactDescriptor]>{
    this.#open();for(let row=0;row<this.#size;row++){
      const key=this.#readKey(row,raw=>raw.toString("utf8")),descriptor=this.valueRows.get(row);require(descriptor!==undefined,"ADMISSION_FACT_INDEX_VALUE");
      yield[key,{offset:descriptor!.offset,bytes:descriptor!.bytes,entries:descriptor!.sequence,sha256:descriptor!.sha256}];
    }
  }
  *keys():IterableIterator<string>{this.#open();for(let row=0;row<this.#size;row++)yield this.#readKey(row,raw=>raw.toString("utf8"));}
  *values():IterableIterator<FactDescriptor>{for(const[,value]of this.entries())yield value;}
  [Symbol.iterator](){return this.entries();}
  *descriptorBuffers():IterableIterator<Buffer>{yield* this.keyRows.buffers();yield* this.valueRows.buffers();}
  metrics(){return {liveValueBytes:this.#liveValueBytes,pairs:this.#size,factEntries:this.#entries,keyDescriptorAllocatedBytes:this.keyRows.allocatedBytes,valueDescriptorAllocatedBytes:this.valueRows.allocatedBytes,lookupPageBytes:this.lookup.allocatedBytes,keyFileBytes:this.keyFile.length,keyFileReads:this.keyFile.reads,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;try{this.keyFile.close();}finally{this.keyRows.close();this.valueRows.close();this.lookup.close();}}
}
