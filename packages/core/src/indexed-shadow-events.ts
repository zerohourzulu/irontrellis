/** Immutable source-event values over the same owner's authenticated transcribed-event backing. */
import {canonicalEncode} from "./canonical.ts";
import {invertTranscription} from "./transcription.ts";
import {RecordStoreError} from "./s1/work-file.ts";
import type {EventPayloadBacking} from "./held-event-backing.ts";
import type {CanonicalEvent,HistoryFormat} from "./types.ts";
const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
const indexOf=(p:PropertyKey)=>typeof p==="string"&&/^(?:0|[1-9][0-9]*)$/.test(p)&&Number(p)<0xffffffff?Number(p):undefined;

export class IndexedShadowEvents {
readonly host: EventPayloadBacking;
readonly format: HistoryFormat;
readonly until: number;
readonly writable: ()=>void;

  readonly events:CanonicalEvent[];
  #genesis:CanonicalEvent|undefined;#pending:CanonicalEvent|undefined;#pendingAt=0;#count=1;#closed=false;#retired=false;
  #decoded=0;#resolved=0;#pendingBytes=0;#pendingBytesPeak=0;
  
 
 
 
 
constructor( host:EventPayloadBacking,genesis:CanonicalEvent, format:HistoryFormat, until:number, writable:()=>void){this.host=host;this.format=format;this.until=until;this.writable=writable;
    if(!Number.isSafeInteger(until)||until<0||host.length!==0)throw unavailable();this.#genesis=genesis;
    const owner=this,target:CanonicalEvent[]=[];
    this.events=new Proxy(target,{
      get(t,p,r){if(p==="length")return owner.length;const at=indexOf(p);return at===undefined?Reflect.get(t,p,r):owner.get(at);},
      has(t,p){const at=indexOf(p);return at===undefined?Reflect.has(t,p):at<owner.length;},
      set(_t,p,value){const at=indexOf(p);if(at===owner.length){owner.append(value as CanonicalEvent);return true;}if(p==="length"&&value===owner.length)return true;if(p==="length"&&value===0){owner.retire();return true;}throw unavailable();},
      deleteProperty(){throw unavailable();},defineProperty(){throw unavailable();},setPrototypeOf(){throw unavailable();},preventExtensions(){throw unavailable();},
      ownKeys(){return [...Array.from({length:owner.length},(_,p)=>String(p)),"length"];},
      getOwnPropertyDescriptor(t,p){if(p==="length")return {value:owner.length,writable:true,enumerable:false,configurable:false};const at=indexOf(p);if(at!==undefined&&at<owner.length)return {value:owner.get(at),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);},
    });
  }
  get length(){return this.#count;}
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  append(event:CanonicalEvent){
    this.writable();this.#open();this.host.assertStable();
    if(this.#retired||this.#pending!==undefined||this.#count>this.until||this.host.hasProvisional||this.host.table.length!==this.#count)throw unavailable();
    const bytes=Buffer.byteLength(canonicalEncode(event));this.#pending=event;this.#pendingAt=this.#count;this.#count++;this.#pendingBytes=bytes;this.#pendingBytesPeak=Math.max(this.#pendingBytesPeak,bytes);
  }
  get(position:number):CanonicalEvent|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.#count)return undefined;this.host.assertStable();
    if(position===0)return this.#genesis;
    if(this.#pending!==undefined&&position===this.#pendingAt)return this.#pending;
    const event=this.host.get(position);if(event===undefined)throw unavailable();this.#decoded++;return invertTranscription(event,this.format);
  }
  committed(){
    this.#open();if(this.#pending===undefined)return;this.host.assertStable();
    if(this.#pendingAt>=this.host.table.length)throw unavailable();const event=this.host.get(this.#pendingAt);if(event===undefined)throw unavailable();
    if(canonicalEncode(invertTranscription(event,this.format))!==canonicalEncode(this.#pending))throw new RecordStoreError("WORK_FILE_MISMATCH");
    this.#pending=undefined;this.#pendingBytes=0;this.#resolved++;
  }
  retire(){
    this.writable();this.#open();if(this.#retired||this.#count!==this.until+1)throw unavailable();
    this.#count=0;this.#genesis=undefined;this.#pending=undefined;this.#pendingBytes=0;this.#retired=true;
  }
  metrics(){return {sourceEvents:this.#count,retainedGenesisEvents:Number(this.#genesis!==undefined),pendingProjectedEvents:Number(this.#pending!==undefined),pendingCanonicalBytes:this.#pendingBytes,pendingCanonicalBytesPeak:this.#pendingBytesPeak,decodedCommittedEvents:this.#decoded,resolvedPendingEvents:this.#resolved,retired:this.#retired,closed:this.#closed,residentWholeSourceEventArray:false};}
  close(){if(this.#closed)return;this.#closed=true;this.#genesis=undefined;this.#pending=undefined;this.#pendingBytes=0;}
}
