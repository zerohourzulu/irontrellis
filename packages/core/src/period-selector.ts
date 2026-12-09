/** Private budget-period selector. Preserve original encoded-key order and live index cursors.
 * Numeric descriptors reuse deleted slots; one shared ID per live budget replaces per-period full keys.
 */
import {CompactOrderIndex} from "./s1/compact-order-index.ts";
import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
import {compareWellFormed} from "./canonical.ts";
import {dedicatedBuffer,withSlots} from './staging-buffer.ts';
import {RecordStoreError} from "./s1/work-file.ts";
import {BackingVersion,CompositeBackingVersion} from "./backing-version.ts";
const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
const u53=(n:number)=>Number.isSafeInteger(n)&&n>=0;
const ROW_BYTES=16,ROWS_PER_BLOCK=256,NONE=0xffffffff;
type Group={id:string;ordinal:number;entries:number};
class PeriodRows {
  readonly blocksVersion=new BackingVersion();
  #blocks:Buffer[]=[];length=0;active=0;peak=0;#free=NONE;
  get allocatedBytes(){return this.#blocks.length*ROW_BYTES*ROWS_PER_BLOCK;}
  #at(row:number):[Buffer,number]{if(!u53(row)||row>=this.length)throw unavailable();return[this.#blocks[Math.floor(row/ROWS_PER_BLOCK)]!,row%ROWS_PER_BLOCK*ROW_BYTES];}
  put(group:number,period:number):number{
    let row:number;
    if(this.#free!==NONE){row=this.#free;const[b,o]=this.#at(row);this.#free=b.readUInt32BE(o);}
    else{if(this.length>=NONE)throw unavailable();row=this.length++;if(row%ROWS_PER_BLOCK===0){this.#blocks.push(dedicatedBuffer(ROW_BYTES*ROWS_PER_BLOCK));this.blocksVersion.bump();}this.peak=Math.max(this.peak,this.length);}
    const[b,o]=this.#at(row);b.fill(0,o,o+ROW_BYTES);b.writeUInt32BE(group,o);b.writeBigUInt64BE(BigInt(period),o+4);b[o+12]=1;this.active++;return row;
  }
  get(row:number):{group:number;period:number}{const[b,o]=this.#at(row),period=b.readBigUInt64BE(o+4);if(b[o+12]!==1||period>BigInt(Number.MAX_SAFE_INTEGER))throw unavailable();return{group:b.readUInt32BE(o),period:Number(period)};}
  delete(row:number){const[b,o]=this.#at(row);if(b[o+12]!==1)throw unavailable();b.fill(0,o,o+ROW_BYTES);b.writeUInt32BE(this.#free,o);this.#free=row;this.active--;}
  *buffers():IterableIterator<Uint8Array>{yield* this.#blocks;}
  clear(){this.#blocks=[];this.blocksVersion.bump();this.length=0;this.active=0;this.#free=NONE;}
}
export class PeriodSelector {
  readonly tree=new CompactOrderIndex();readonly #rows=new PeriodRows();readonly #groups=new Map<string,Group>();readonly #byOrdinal=new Map<number,Group>();#nextGroup=0;#closed=false;
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  readonly #ledger:OwnerMemoryLedger|undefined;
  constructor(ledger?:OwnerMemoryLedger){this.#ledger=ledger;}
  #spelling(id:string,period:number){return `${JSON.stringify(id)}\0${String(period).padStart(16,"0")}`;}
  #withKey<T>(id:string,period:number,use:(bytes:Buffer)=>T):T {
    const text=this.#spelling(id,period);
    return withSlots(this.#ledger,text,[text],'buffers',([bytes])=>use(bytes!));
  }
  #value(row:number):{id:string;period:number}{const value=this.#rows.get(row),group=this.#byOrdinal.get(value.group);if(group===undefined)throw unavailable();return{id:group.id,period:value.period};}
  readonly compare=(row:number,key:Buffer)=>{const value=this.#value(row);return this.#withKey(value.id,value.period,bytes=>Buffer.compare(bytes,key));};
  add(id:string,period:number):void{
    this.#open();if(typeof id!=="string"||!u53(period))throw unavailable();let group=this.#groups.get(id);
    if(group===undefined){if(this.#nextGroup>0xffffffff)throw unavailable();group={id,ordinal:this.#nextGroup++,entries:0};this.#groups.set(id,group);this.#byOrdinal.set(group.ordinal,group);}
    this.#withKey(id,period,key=>{
      if(this.tree.find(key,this.compare)!==undefined)return;
      const row=this.#rows.put(group.ordinal,period);
      this.tree.insert(key,row,this.compare);group.entries++;
    });
  }
  delete(id:string,period:number):boolean{
    this.#open();if(typeof id!=="string"||!u53(period))throw unavailable();const group=this.#groups.get(id);if(group===undefined)return false;
    const row=this.#withKey(id,period,key=>this.tree.delete(key,this.compare));if(row===undefined)return false;this.#rows.delete(row);
    if(--group.entries===0){this.#groups.delete(id);this.#byOrdinal.delete(group.ordinal);}
    if(this.tree.size===0)this.#rows.clear();return true;
  }
  *range(id:string,from:number,to:number):IterableIterator<number>{
    this.#open();if(typeof id!=="string"||!u53(from)||!u53(to)||to<from)throw unavailable();const low=this.#spelling(id,from),high=this.#spelling(id,to);
    for(const row of this.tree.rows()){
      this.#open();const value=this.#value(row),key=this.#spelling(value.id,value.period);if(compareWellFormed(key,low)<0)continue;if(compareWellFormed(key,high)>=0)break;
      // Preserve original UTF-8 byte-offset/JS string-slice conversion, including its legacy Unicode behavior.
      yield Number(key.slice(Buffer.byteLength(key.slice(0,key.indexOf("\0")))+1));this.#open();
    }
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.tree.privateMemoryBuffers();yield* this.#rows.buffers();}
  readonly #backingVersion=new CompositeBackingVersion();
  /** Exact change counter for the ledger's selector provider (stage 1). */
  get memoryBackingVersion():number{return this.#backingVersion.read([this.tree.memoryBackingVersion,this.#rows.blocksVersion.value]);}
  metrics(){return{entries:this.tree.size,activeBudgetGroups:this.#groups.size,groupOrdinalHighwater:this.#nextGroup,numericRowActive:this.#rows.active,numericRowHighwater:this.#rows.length,numericRowPeak:this.#rows.peak,numericRowAllocatedBytes:this.#rows.allocatedBytes,retainedStandaloneKeyBuffers:0,indexAllocatedBytes:this.tree.allocatedBytes,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;this.tree.clear();this.#rows.clear();this.#groups.clear();this.#byOrdinal.clear();}
}
