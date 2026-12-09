/** Private descriptor rows; full logical keys remain authenticated in the existing WorkFile. */
import {RecordStoreError} from "./s1/work-file.ts";
import {dedicatedBuffer} from './staging-buffer.ts';
import {BackingVersion} from "./backing-version.ts";
export type LogicalRow=Readonly<{offset:number;bytes:number;sha256:string;sequence:number}>;
const ROWS=64,BYTES=64;
const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
export class PackedLogicalRows {
readonly allocate: (bytes:number)=>Buffer;

  #segments:Buffer[]=[];#length=0;#active=0;#closed=false;
  readonly #segmentsVersion=new BackingVersion();
  /** Exact change counter over the yielded segments (stage 1). */
  get memoryBackingVersion():number{return this.#segmentsVersion.value;}
  
 
constructor( allocate:(bytes:number)=>Buffer=bytes=>dedicatedBuffer(bytes)){this.allocate=allocate;}
  get length(){return this.#length;}
  get activeCount(){return this.#active;}
  get allocatedBytes(){return this.#segments.length*ROWS*BYTES;}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  get(row:number):LogicalRow|undefined{
    this.#open();if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return undefined;
    const buffer=this.#segments[Math.floor(row/ROWS)]!,at=row%ROWS*BYTES;if(buffer[at+56]!==1)return undefined;
    return {offset:buffer.readDoubleLE(at),bytes:buffer.readDoubleLE(at+8),sha256:buffer.subarray(at+24,at+56).toString("hex"),sequence:buffer.readDoubleLE(at+16)};
  }
  set(row:number,value:LogicalRow):void{
    this.#open();if(!Number.isSafeInteger(row)||row<0||row>this.#length||value===null||typeof value!=="object"||
      Object.keys(value).join(",")!=="offset,bytes,sha256,sequence"||
      !Number.isSafeInteger(value.offset)||value.offset<0||!Number.isSafeInteger(value.bytes)||value.bytes<=0||
      !Number.isSafeInteger(value.sequence)||value.sequence<0||typeof value.sha256!=="string"||!/^[0-9a-f]{64}$/.test(value.sha256))throw unavailable();
    const digest=Buffer.from(value.sha256,"hex"),part=Math.floor(row/ROWS);
    if(part===this.#segments.length){const next=this.allocate(ROWS*BYTES);if(!Buffer.isBuffer(next)||next.length!==ROWS*BYTES)throw unavailable();this.#segments.push(next);this.#segmentsVersion.bump();}
    const buffer=this.#segments[part]!,at=row%ROWS*BYTES,active=row<this.#length&&buffer[at+56]===1;
    buffer.writeDoubleLE(value.offset,at);buffer.writeDoubleLE(value.bytes,at+8);buffer.writeDoubleLE(value.sequence,at+16);digest.copy(buffer,at+24);buffer[at+56]=1;
    if(row===this.#length)this.#length++;if(!active)this.#active++;
  }
  delete(row:number):boolean{
    this.#open();if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return false;
    const buffer=this.#segments[Math.floor(row/ROWS)]!,at=row%ROWS*BYTES;if(buffer[at+56]!==1)return false;
    buffer.fill(0,at,at+BYTES);this.#active--;return true;
  }
  *buffers():IterableIterator<Buffer>{yield* this.#segments;}
  metrics(){return {descriptorHighwater:this.#length,logicalActiveRows:this.#active,residentActiveRows:this.#closed?0:this.#active,allocatedBytes:this.allocatedBytes,segments:this.#segments.length,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;this.#segments=[];this.#segmentsVersion.bump();}
}
