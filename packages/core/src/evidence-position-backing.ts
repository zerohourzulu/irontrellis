/** Selector position lists over authenticated file packets; no retained JS list population. */
import {SourceIntentIndex} from './source-intent-index.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {WorkFile} from './s1/work-file.ts';
import {BackingVersion} from './backing-version.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
const indexOf=(p:PropertyKey)=>typeof p==='string'&&/^(?:0|[1-9][0-9]*)$/.test(p)&&Number(p)<0xffffffff?Number(p):undefined;
export class EvidencePositionBacking {
readonly temp: string;
readonly ledger: OwnerMemoryLedger;
readonly check: ()=>void;
readonly failed: ()=>void;

 store:SourceIntentIndex;
 readonly children:EvidencePositionBacking[]=[];
 #closed=false;
 #generation=0;
 /** AMEND-S1 item 1 (DESIGN-02 s2.3 form 1): one counter owned by the registration, shared by this backing, every
  * descendant and every store they create. It moves at every change of the yielded buffer set: a store's rows or lookup
  * pages (inside PagedLogicalRows and SelectorIndex), a store swap (compaction or reset), a child added, and close.
  * Reading it reads no child, so its cost does not grow with the number of children. */
 readonly #shared:BackingVersion;
 get memoryBackingVersion():number{return this.#shared.value;}
 
 
 
 
 
constructor( temp:string, ledger:OwnerMemoryLedger, check:()=>void, failed:()=>void, shared:BackingVersion=new BackingVersion()){this.temp=temp;this.ledger=ledger;this.check=check;this.failed=failed;this.#shared=shared;this.store=new SourceIntentIndex(temp,ledger,check,check,failed,shared);}
 private key(ns:string,part:string){return JSON.stringify([ns,part]);}
 list(ns:string):number[]{
  const owner=this,epoch=this.#generation;const check=()=>{owner.check();if(epoch!==owner.#generation)throw Error('EVIDENCE_POSITION_CONTEXT_EXPIRED');};
  const length=()=>{check();return Number(owner.store.get(owner.key(ns,'length'))??0);};
  const get=(i:number)=>{check();if(i>=length())return undefined;const raw=owner.store.get(owner.key(ns,String(i)));const n=Number(raw);if(raw===undefined||!Number.isSafeInteger(n)||n<0)throw Error('EVIDENCE_POSITION_VALUE');return n;};
  return new Proxy([] as number[],{
   get(t,p,r){check();if(p==='length')return length();const i=indexOf(p);return i===undefined?Reflect.get(t,p,r):get(i);},
   has(t,p){check();const i=indexOf(p);return i===undefined?Reflect.has(t,p):i<length();},
   set(_t,p,v){check();const i=indexOf(p);if(i===length()&&Number.isSafeInteger(v)&&v>=0){owner.store.set(owner.key(ns,String(i)),String(v));owner.store.set(owner.key(ns,'length'),String(i+1));return true;}if(p==='length'&&v===length())return true;throw Error('EVIDENCE_POSITION_APPEND_ONLY');},
   deleteProperty(){throw Error('EVIDENCE_POSITION_APPEND_ONLY');},defineProperty(){throw Error('EVIDENCE_POSITION_APPEND_ONLY');},setPrototypeOf(){throw Error('EVIDENCE_POSITION_APPEND_ONLY');},preventExtensions(){throw Error('EVIDENCE_POSITION_APPEND_ONLY');},
  });
 }
 /** 3A item 7 residual (Coordinator ruling, decided by observation against aa004ae): a failed child build stops the owner
  * (failed()) only on a stage-3A ledger; any other ledger behaves as at aa004ae (the error alone; ruling D7). */
 index(ns:string){this.check();if(this.#closed)throw Error("EVIDENCE_POSITION_CLOSED");let owner:EvidencePositionBacking;if(this.ledger?.stage3A!==true)owner=new EvidencePositionBacking(this.temp,this.ledger,this.check,this.failed,this.#shared);else try{owner=new EvidencePositionBacking(this.temp,this.ledger,this.check,this.failed,this.#shared);}catch(e){this.failed();throw e;}this.children.push(owner);this.#shared.bump();const prefix=()=>ns;return {
  get(key:string){const n=JSON.stringify([prefix(),key]);return owner.store.has(owner.key(n,'length'))?owner.list(n):undefined;},
  set(key:string,value:number[]){const n=JSON.stringify([prefix(),key]);if(owner.store.has(owner.key(n,'length')))throw Error('EVIDENCE_POSITION_REPLACE_UNSUPPORTED');owner.store.set(owner.key(n,'length'),'0');const list=owner.list(n);for(const v of value)list.push(v);},
  clear(){owner.reset();},
 };}
 *workFileBackings():IterableIterator<SourceIntentIndex>{this.check();if(this.#closed)throw Error('EVIDENCE_POSITION_CLOSED');yield this.store;for(const child of this.children)yield* child.workFileBackings();}
 entryCounts():Readonly<{indexes:number;entries:number}>{
  this.check();if(this.#closed)throw Error('EVIDENCE_POSITION_CLOSED');
  let indexes=1,entries=this.store.size;
  for(const child of this.children){const value=child.entryCounts();indexes+=value.indexes;entries+=value.entries;}
  if(!Number.isSafeInteger(indexes)||!Number.isSafeInteger(entries)||entries<0)throw Error('EVIDENCE_POSITION_COUNT');
  return Object.freeze({indexes,entries});
 }
 *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.store.privateMemoryBuffers();for(const child of this.children)yield* child.privateMemoryBuffers();}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its store and every descendant's; none once closed. No guard runs: the check reads ownership only). */
 *workFiles():IterableIterator<WorkFile>{if(this.#closed)return;yield* this.store.workFiles();for(const child of this.children)yield* child.workFiles();}
 /** 3A-R03 (A2 bullet 1; A7; IMP-1): the successor is built while the old store stays owned here, then swapped and
  * published (bump), and only then is the old store closed. A failed build leaves the old store in place, owned once;
  * a failed close of the old store keeps its error primary. Either failure stops the owner. */
 reset(){this.check();if(this.#closed)throw Error('EVIDENCE_POSITION_CLOSED');this.#generation++;
  // 3A item 7 residual (Coordinator ruling, decided by observation against aa004ae: the old store's close and the provider
  // walks differ): any ledger other than stage-3A resets as at aa004ae (close the old store, then build; ruling D7).
  if(this.ledger?.stage3A!==true){this.store.close();try{this.store=new SourceIntentIndex(this.temp,this.ledger,this.check,this.check,this.failed,this.#shared);this.#shared.bump();}catch(e){this.failed();throw e;}return;}
  const old=this.store;try{this.store=new SourceIntentIndex(this.temp,this.ledger,this.check,this.check,this.failed,this.#shared);this.#shared.bump();}catch(e){this.failed();throw e;}try{old.close();}catch(e){this.failed();throw e;}}
 /** Every child and the store are closed once. On a stage-3A ledger the first error is primary and later ones are
  * attached in order; on any other ledger the errors are thrown as before 3A, as AggregateError('EVIDENCE_POSITION_CLOSE')
  * at every level (3A item 7, review 3A-01 finding 7, ruling D7). */
 close(){if(this.#closed)return;this.#closed=true;this.#generation++;const errors:unknown[]=[];for(const child of this.children)try{child.close();}catch(e){errors.push(e);}try{this.store.close();}catch(e){errors.push(e);}this.#shared.bump();if(errors.length){if(this.ledger?.stage3A===true)throwWithCleanup(errors[0],errors.slice(1),'EVIDENCE_POSITION_CLOSE');throw new AggregateError(errors,'EVIDENCE_POSITION_CLOSE');}}
}
