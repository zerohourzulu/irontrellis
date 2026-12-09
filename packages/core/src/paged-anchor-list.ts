/** Append-only array facade; serialized anchor bodies live in authenticated private work files. */
import {SourceIntentIndex} from './source-intent-index.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {WorkFile} from './s1/work-file.ts';
import type {MutableReplayState} from './state.ts';
type Anchor=MutableReplayState['anchors'][number];
const indexOf=(p:PropertyKey)=>typeof p==='string'&&/^(?:0|[1-9][0-9]*)$/.test(p)&&Number(p)<0xffffffff?Number(p):undefined;
export class PagedAnchorList {
readonly readGuard: ()=>void;
readonly failed: ()=>void;

 readonly backing:SourceIntentIndex;readonly values:Anchor[];
 /** Exact change counter for the ledger's anchors provider: the backing never changes identity (stage 1). */
 get memoryBackingVersion():number{return this.backing.memoryBackingVersion;}
 
 
 
constructor(tempParent:string,ledger:OwnerMemoryLedger, readGuard:()=>void,writeGuard:()=>void, failed:()=>void){this.readGuard=readGuard;this.failed=failed;
  this.backing=new SourceIntentIndex(tempParent,ledger,readGuard,writeGuard,failed);
  const owner=this;
  this.values=new Proxy([] as Anchor[],{
   get(t,p,r){owner.readGuard();if(p==='length')return owner.backing.size;const i=indexOf(p);return i===undefined?Reflect.get(t,p,r):owner.get(i);},
   has(t,p){owner.readGuard();const i=indexOf(p);return i===undefined?Reflect.has(t,p):i<owner.backing.size;},
   set(_t,p,v){writeGuard();const i=indexOf(p);if(i===owner.backing.size){owner.append(v);return true;}if(p==='length'&&v===owner.backing.size)return true;throw Error('ANCHOR_LIST_APPEND_ONLY');},
   deleteProperty(){throw Error('ANCHOR_LIST_APPEND_ONLY');},defineProperty(){throw Error('ANCHOR_LIST_APPEND_ONLY');},setPrototypeOf(){throw Error('ANCHOR_LIST_APPEND_ONLY');},preventExtensions(){throw Error('ANCHOR_LIST_APPEND_ONLY');},
   ownKeys(){owner.readGuard();return [...Array.from({length:owner.backing.size},(_,i)=>String(i)),'length'];},
   getOwnPropertyDescriptor(t,p){owner.readGuard();if(p==='length')return {value:owner.backing.size,writable:true,enumerable:false,configurable:false};const i=indexOf(p);if(i!==undefined&&i<owner.backing.size)return {value:owner.get(i),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);},
  });
 }
 append(value:Anchor){this.backing.set(String(this.backing.size),JSON.stringify(value));}
 get(i:number):Anchor|undefined{const raw=this.backing.get(String(i));if(raw===undefined)return undefined;try{const value=JSON.parse(raw) as Anchor;Object.freeze(value.head);return Object.freeze(value);}catch(e){this.failed();throw e;}}
 *privateMemoryBuffers(){yield* this.backing.privateMemoryBuffers();}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its backing index). */
 *workFiles():IterableIterator<WorkFile>{yield* this.backing.workFiles();}
 close(){this.backing.close();}
}
