/** Owner-private append-only source-head hashes. No retained hex-string population. */
import {RecordStoreError} from "./s1/work-file.ts";
import {dedicatedBuffer} from './staging-buffer.ts';
import {BackingVersion} from "./backing-version.ts";
import type {ContentHash} from "./types.ts";
const ROWS=16,BYTES=32;
const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
const indexOf=(p:PropertyKey)=>typeof p==="string"&&/^(?:0|[1-9][0-9]*)$/.test(p)&&Number(p)<0xffffffff?Number(p):undefined;

export class PackedShadowHashes {
readonly writable: ()=>void;
readonly allocate: (bytes:number)=>Buffer;

  readonly values:ContentHash[];
  #segments:Buffer[]=[];#count=0;#closed=false;
  readonly #segmentsVersion=new BackingVersion();
  /** Exact change counter over the yielded segments (stage 1). */
  get memoryBackingVersion():number{return this.#segmentsVersion.value;}
  
 
 
constructor( writable:()=>void, allocate:(bytes:number)=>Buffer=bytes=>dedicatedBuffer(bytes)){this.writable=writable;this.allocate=allocate;
    const owner=this,target:ContentHash[]=[];
    this.values=new Proxy(target,{
      get(t,p,r){if(p==="length")return owner.length;const at=indexOf(p);return at===undefined?Reflect.get(t,p,r):owner.at(at);},
      has(t,p){const at=indexOf(p);return at===undefined?Reflect.has(t,p):at<owner.length;},
      set(_t,p,value){const at=indexOf(p);if(at===owner.length){owner.append(value as ContentHash);return true;}if(p==="length"&&value===owner.length)return true;throw unavailable();},
      deleteProperty(){throw unavailable();},defineProperty(){throw unavailable();},setPrototypeOf(){throw unavailable();},preventExtensions(){throw unavailable();},
      ownKeys(){return [...Array.from({length:owner.length},(_,p)=>String(p)),"length"];},
      getOwnPropertyDescriptor(t,p){if(p==="length")return {value:owner.length,writable:true,enumerable:false,configurable:false};const at=indexOf(p);if(at!==undefined&&at<owner.length)return {value:owner.at(at),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);},
    });
  }
  get length(){return this.#count;}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  append(hash:ContentHash){
    this.writable();this.#open();if(typeof hash!=="string"||!/^0x[0-9a-f]{64}$/.test(hash)||this.#count>=0xffffffff)throw unavailable();
    const bytes=Buffer.from(hash.slice(2),"hex"),segment=Math.floor(this.#count/ROWS);
    if(segment===this.#segments.length){const next=this.allocate(ROWS*BYTES);if(!Buffer.isBuffer(next)||next.length!==ROWS*BYTES)throw unavailable();this.#segments.push(next);this.#segmentsVersion.bump();}
    bytes.copy(this.#segments[segment]!,this.#count%ROWS*BYTES);this.#count++;
  }
  at(position:number):ContentHash|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.#count)return undefined;
    const at=position%ROWS*BYTES;return `0x${this.#segments[Math.floor(position/ROWS)]!.subarray(at,at+BYTES).toString("hex")}`;
  }
  *buffers():IterableIterator<Buffer>{yield* this.#segments;}
  metrics(){return {hashes:this.#count,livePackedBytes:this.#closed?0:this.#count*BYTES,allocatedBytes:this.#segments.length*ROWS*BYTES,segments:this.#segments.length,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;this.#segments=[];this.#segmentsVersion.bump();}
}
