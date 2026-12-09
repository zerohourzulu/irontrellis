/** Mainline order reuses the canonical compact index; forks retain only their changed-key delta. */
import {compareRecordKeys} from "./state-records.ts";
import {OrderedRecordKeys} from "./ordered-record-keys.ts";
import type {OrderedKeyAccess} from "./ordered-record-keys.ts";
import {CompactRecordStore} from "./s1/compact-record-store.ts";
import {RecordStoreError} from "./s1/work-file.ts";
const brands=new WeakSet<object>();
const parts=(full:string):[string,string]=>{const at=full.indexOf("\0");if(at<1)throw new RecordStoreError("FACTS_UNAVAILABLE");return [full.slice(0,at),full.slice(at+1)];};
interface Versioned extends OrderedKeyAccess {readonly revision:number;}
export const isCompactSortedKeys=(value:unknown):value is OrderedKeyAccess=>typeof value==="object"&&value!==null&&brands.has(value);

export class CompactSortedKeys implements Versioned {
readonly store: CompactRecordStore;
readonly readable: ()=>void;
readonly failed: ()=>void;

  
 
 
 
constructor( store:CompactRecordStore, readable:()=>void, failed:()=>void){this.store=store;this.readable=readable;this.failed=failed;brands.add(this);}
  #port<T>(operation:()=>T):T{this.readable();try{return operation();}catch(error){this.failed();throw error;}}
  get revision(){return this.#port(()=>this.store.keyRevision);}
  get length(){return this.#port(()=>this.store.recordCount);}
  has(key:string){return this.#port(()=>{const[kind,id]=parts(key);return this.store.has(kind,id);});}
  rank(key:string){return this.#port(()=>this.store.rank(key));}
  // Original applyStateRecords writes/deletes the canonical row first. No second key population is maintained.
  add(key:string){if(!this.has(key))throw new RecordStoreError("FACTS_UNAVAILABLE");}
  delete(key:string){if(this.has(key))throw new RecordStoreError("FACTS_UNAVAILABLE");}
  *[Symbol.iterator](){this.readable();try{yield* this.store.keys();}catch(error){this.failed();throw error;}}
  map<T>(fn:(key:string)=>T):T[]{return Array.from(this,fn);}
  clone():OrderedKeyAccess{return new DeltaSortedKeys(this);}
}

class DeltaSortedKeys implements Versioned {
readonly base: Versioned;
readonly added: OrderedRecordKeys;
readonly removed: Set<string>;

  readonly baseRevision:number;#revision=0;
  
 
 
 
constructor( base:Versioned, added=new OrderedRecordKeys(), removed=new Set<string>()){this.base=base;this.added=added;this.removed=removed;this.baseRevision=base.revision;brands.add(this);}
  #stable(){if(this.base.revision!==this.baseRevision)throw new RecordStoreError("FACTS_UNAVAILABLE");}
  get revision(){this.#stable();return this.#revision;}
  get length(){this.#stable();return this.base.length+this.added.length-this.removed.size;}
  has(key:string){this.#stable();return this.added.has(key)||(!this.removed.has(key)&&this.base.has(key));}
  add(key:string){this.#stable();if(this.base.has(key)){if(this.removed.delete(key))this.#revision++;}else if(!this.added.has(key)){this.added.add(key);this.#revision++;}}
  delete(key:string){this.#stable();if(this.added.has(key)){this.added.delete(key);this.#revision++;}else if(this.base.has(key)&&!this.removed.has(key)){this.removed.add(key);this.#revision++;}}
  rank(key:string){this.#stable();let rank=this.base.rank(key)+this.added.rank(key);for(const removed of this.removed)if(compareRecordKeys(removed,key)<0)rank--;return rank;}
  *[Symbol.iterator](){
    this.#stable();const removed=new Set(this.removed),additions=this.added.clone()[Symbol.iterator]();let next=additions.next();
    try{for(const key of this.base){this.#stable();while(!next.done&&compareRecordKeys(next.value,key)<0){yield next.value;next=additions.next();}if(!removed.has(key))yield key;}while(!next.done){this.#stable();yield next.value;next=additions.next();}}finally{additions.return?.();}
  }
  map<T>(fn:(key:string)=>T):T[]{return Array.from(this,fn);}
  clone():OrderedKeyAccess{this.#stable();return new DeltaSortedKeys(this.base,this.added.clone(),new Set(this.removed));}
}
