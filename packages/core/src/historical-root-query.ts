import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
/** Root-only query scratch: compact undo leaf overrides and streaming RFC6962 MTH, never record bodies. */
import {createHash} from "node:crypto";
import {compareRecordKeys} from "./state-records.ts";
import {CompactOrderIndex} from "./s1/compact-order-index.ts";
import {dedicatedBuffer,stagingBuffer} from "./staging-buffer.ts";
import {WorkFile,RecordStoreError} from "./s1/work-file.ts";
import type {WorkHooks} from "./s1/work-file.ts";
import type {ContentHash} from "./types.ts";
const ROW_BYTES=80, SEGMENT_ROWS=4096;
const require=(value:unknown)=>{if(!value)throw new RecordStoreError("WORK_FILE_MISMATCH");};
const digest=(bytes:Uint8Array)=>createHash("sha256").update(bytes).digest();
const node=(a:Uint8Array,b:Uint8Array)=>createHash("sha256").update(Buffer.from([1])).update(a).update(b).digest();

class StreamMTH {
readonly ledger: OwnerMemoryLedger | undefined;

  
 
constructor( ledger?:OwnerMemoryLedger){this.ledger=ledger;}
  readonly frontier:(Buffer|undefined)[]=[];leaves=0;levelsPeak=0;hashes=0;liveHashBytesPeak=0;
  push(leaf:Uint8Array){
    require(leaf instanceof Uint8Array&&leaf.length===32&&Number.isSafeInteger(this.leaves+1));
    let carry:Buffer=stagingBuffer(leaf),level=0;this.leaves++;
    while(this.frontier[level]!==undefined){carry=stagingBuffer(node(this.frontier[level]!,carry));this.frontier[level]=undefined;level++;this.hashes++;}
    this.frontier[level]=carry;this.levelsPeak=Math.max(this.levelsPeak,level+1);this.liveHashBytesPeak=Math.max(this.liveHashBytesPeak,this.frontier.reduce((n,b)=>n+(b?.length??0),0));this.ledger?.sample();
  }
  root():ContentHash{
    let result:Buffer|undefined;
    for(const item of this.frontier)if(item!==undefined){if(result===undefined)result=item;else{result=node(item,result);this.hashes++;}}
    return `0x${(result??digest(Buffer.alloc(0))).toString("hex")}`;
  }
}

/** Key bytes on descriptor file; fixed80-byte rows and4KiB prefix pages in memory. */
export class HistoricalLeafQuery {
readonly ledger: OwnerMemoryLedger | undefined;

  readonly file:WorkFile;readonly index=new CompactOrderIndex();readonly #segments:Buffer[]=[];
  #rows=0;#closed=false;updates=0;keyBytes=0;maxKeyBytes=0;currentLeaves=0;overrideLeaves=0;
  readonly mth:StreamMTH;
  
 
constructor(tempParent:string,hooks:WorkHooks={}, ledger?:OwnerMemoryLedger){this.ledger=ledger;this.mth=new StreamMTH(ledger);this.file=new WorkFile({...hooks,tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  #row(id:number){return this.#segments[Math.floor(id/SEGMENT_ROWS)]!.subarray((id%SEGMENT_ROWS)*ROW_BYTES,(id%SEGMENT_ROWS+1)*ROW_BYTES);}
  #key(id:number):string{
    this.#open();const row=this.#row(id),raw=this.file.read(row.readUIntLE(0,6),row.readUInt32LE(6));
    require(digest(raw).equals(row.subarray(10,42)));const key=raw.toString("utf8");require(Buffer.from(key).equals(raw));return key;
  }
  readonly compare=(id:number,key:Buffer)=>compareRecordKeys(this.#key(id),key.toString("utf8"));
  set(key:string,leaf:Uint8Array|undefined){
    this.#open();require(typeof key==="string"&&(leaf===undefined||(leaf instanceof Uint8Array&&leaf.length===32)));
    const raw=Buffer.from(key);require(raw.toString("utf8")===key&&raw.length<=0xffffffff);
    let id=this.index.find(raw,this.compare);
    if(id===undefined){
      require(this.#rows<0xffffffff);id=this.#rows++;
      if(id%SEGMENT_ROWS===0)this.#segments.push(dedicatedBuffer(ROW_BYTES*SEGMENT_ROWS));
      const at=this.file.append(raw);require(Number.isSafeInteger(at)&&at<2**48);
      const row=this.#row(id);row.writeUIntLE(at,0,6);row.writeUInt32LE(raw.length,6);digest(raw).copy(row,10);
      this.index.insert(raw,id,this.compare);this.keyBytes+=raw.length;this.file.setDependencyLiveBytes(this.keyBytes);this.maxKeyBytes=Math.max(this.maxKeyBytes,raw.length);
    }
    const row=this.#row(id);row[42]=leaf===undefined?0:1;row.fill(0,43,75);if(leaf!==undefined)Buffer.from(leaf).copy(row,43);this.updates++;this.ledger?.sample();
  }
  *overrides(){this.#open();for(const id of this.index.rows()){const row=this.#row(id);require(row[42]===0||row[42]===1);yield {key:this.#key(id),leaf:row[42]===0?undefined:Buffer.from(row.subarray(43,75))};}}
  putIndexed(key:string,leaf:Uint8Array|undefined):number{this.set(key,leaf);const id=this.index.find(Buffer.from(key),this.compare);require(id!==undefined);return id!;}
  *indexedOverrides(){this.#open();for(const id of this.index.rows()){const row=this.#row(id);require(row[42]===0||row[42]===1);yield {id,key:this.#key(id),leaf:row[42]===0?undefined:Buffer.from(row.subarray(43,75))};}}
  root(keys:Iterable<string>,leafOfCurrent:(key:string)=>Uint8Array|undefined):ContentHash{
    this.#open();const stream=this.overrides(),next=()=>stream.next();let prior=next();
    const pushOverride=()=>{if(prior.done)return;if(prior.value.leaf!==undefined){this.mth.push(prior.value.leaf);this.overrideLeaves++;}prior=next();};
    try{
      for(const key of keys){
        while(!prior.done&&compareRecordKeys(prior.value.key,key)<0)pushOverride();
        if(!prior.done&&prior.value.key===key){pushOverride();continue;}
        const leaf=leafOfCurrent(key);require(leaf!==undefined);this.mth.push(leaf!);this.currentLeaves++;
      }
      while(!prior.done)pushOverride();return this.mth.root();
    }finally{stream.return();}
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#segments;yield* this.index.privateMemoryBuffers();for(const b of this.mth.frontier)if(b!==undefined)yield b;}
  metrics(){return {distinctOverrideKeys:this.index.size,allocatedRowCount:this.#rows,undoOccurrences:this.updates,rowAllocatedBytes:this.#segments.length*ROW_BYTES*SEGMENT_ROWS,indexAllocatedBytes:this.index.allocatedBytes,keyFileBytes:this.file.length,keyFileReads:this.file.reads,maxKeyBytes:this.maxKeyBytes,leaves:this.mth.leaves,currentLeaves:this.currentLeaves,overrideLeaves:this.overrideLeaves,frontierLevelsPeak:this.mth.levelsPeak,frontierLiveHashBytes:this.mth.frontier.reduce((n,b)=>n+(b?.length??0),0),frontierLiveHashBytesPeak:this.mth.liveHashBytesPeak,hashes:this.mth.hashes,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;this.file.close();}
}
