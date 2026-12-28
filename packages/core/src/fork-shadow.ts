import { SetOperations } from "./set-operations.ts";
/** Private component only: authenticated read ports + touched-key COW drafts.
 * Base stays stable during a synchronous trial. No durable/cache/commit writer is accepted.
 */
export interface MapRead<K,V> { readonly size:number; has(key:K):boolean; get(key:K):V|undefined; keys():Iterable<K>; }
export interface SetRead<T> { readonly size:number; has(value:T):boolean; values():Iterable<T>; }
export interface ListRead<T> { readonly length:number; get(index:number):T|undefined; }
export type Primitive=string|number|bigint|boolean|null|undefined;
class Life {
  active=true;
  check():void { if(!this.active)throw new Error("FORK_DISCARDED"); }
}
const safeCount=(n:number):number=>{if(!Number.isSafeInteger(n)||n<0)throw new Error("FORK_COUNT");return n;};

/** Replacements retain base order; delete/re-add moves a key to the appended tail.
 * delete/clear never materialize the base. Base values must be immutable unless projected.
 */
export class MapOverlay<K,V,B=V> implements Map<K,V> {
  readonly [Symbol.toStringTag]="Map";
  readonly #base:MapRead<K,B>;
  readonly #project:((value:B)=>V)|undefined;
  readonly #life:Life;
  readonly #changed=new Map<K,V>();
  readonly #added=new Map<K,V>();
  readonly #deleted=new Set<K>();
  #cleared=false;
  #size:number;
  constructor(base:MapRead<K,B>,project?:((value:B)=>V),life?:Life){this.#base=base;this.#project=project;this.#life=life??new Life();this.#size=safeCount(base.size);}
  get size():number {this.#life.check();return this.#size;}
  has(key:K):boolean {this.#life.check();return this.#added.has(key)||(!this.#cleared&&!this.#deleted.has(key)&&this.#base.has(key));}
  get(key:K):V|undefined {
    this.#life.check();
    if(this.#added.has(key))return this.#added.get(key);
    if(this.#cleared||this.#deleted.has(key))return undefined;
    if(this.#changed.has(key))return this.#changed.get(key);
    if(!this.#base.has(key))return undefined;
    const value=this.#base.get(key) as B;
    if(this.#project===undefined)return value as unknown as V;
    const own=this.#project(value);this.#changed.set(key,own);return own;
  }
  set(key:K,value:V):this {
    this.#life.check();
    if(this.#added.has(key)){this.#added.set(key,value);return this;}
    if(!this.#cleared&&!this.#deleted.has(key)&&this.#base.has(key)){this.#changed.set(key,value);return this;}
    safeCount(this.#size+1);this.#added.set(key,value);this.#size++;return this;
  }
  delete(key:K):boolean {
    this.#life.check();
    if(this.#added.delete(key)){this.#size--;return true;}
    if(this.#cleared||this.#deleted.has(key)||!this.#base.has(key))return false;
    this.#deleted.add(key);this.#changed.delete(key);this.#size--;return true;
  }
  clear():void {this.#life.check();this.#cleared=true;this.#changed.clear();this.#added.clear();this.#deleted.clear();this.#size=0;}
  *keys():MapIterator<K> {
    this.#life.check();
    if(!this.#cleared)for(const key of this.#base.keys()){
      this.#life.check();if(!this.#cleared&&!this.#deleted.has(key))yield key;
    }
    for(const key of this.#added.keys()){this.#life.check();yield key;}
  }
  /** Internal read-only traversal: unchanged immutable projections do not become fork-owned population. */
  *readOnlyValues():IterableIterator<V>{for(const key of this.keys()){
    if(this.#added.has(key)){yield this.#added.get(key)!;continue;}
    if(this.#changed.has(key)){yield this.#changed.get(key)!;continue;}
    const value=this.#base.get(key) as B;yield this.#project===undefined?value as unknown as V:this.#project(value);
  }}
  *entries():MapIterator<[K,V]>{for(const key of this.keys())yield [key,this.get(key) as V];}
  *values():MapIterator<V>{for(const [,value]of this.entries())yield value;}
  [Symbol.iterator]():MapIterator<[K,V]>{return this.entries();}
  forEach(callback:(value:V,key:K,map:Map<K,V>)=>void,thisArg?:unknown):void{for(const [key,value]of this.entries())callback.call(thisArg,value,key,this);}
  /** Additive adapter port: touched operations only, delete before set/re-add. */
  delta(){this.#life.check();return {cleared:this.#cleared,deleted:this.#deleted.values(),changed:this.#changed.entries(),added:this.#added.entries()};}
  stats():Readonly<{replacedOrProjected:number;added:number;deletedBase:number;cleared:boolean}>{this.#life.check();return Object.freeze({replacedOrProjected:this.#changed.size,added:this.#added.size,deletedBase:this.#deleted.size,cleared:this.#cleared});}
}
export class SetOverlay<T> extends SetOperations<T> implements Set<T> {
  readonly [Symbol.toStringTag]="Set";
  readonly #map:MapOverlay<T,T>;
  constructor(base:SetRead<T>,life?:Life){super();this.#map=new MapOverlay({get size(){return base.size;},has:v=>base.has(v),get:v=>base.has(v)?v:undefined,keys:()=>base.values()},undefined,life);}
  get size():number{return this.#map.size;}
  has(value:T):boolean{return this.#map.has(value);}
  add(value:T):this{this.#map.set(value,value);return this;}
  delete(value:T):boolean{return this.#map.delete(value);}
  clear():void{this.#map.clear();}
  *values():SetIterator<T>{yield* this.#map.keys();}
  keys():SetIterator<T>{return this.values();}
  *entries():SetIterator<[T,T]>{for(const value of this.values())yield [value,value];}
  [Symbol.iterator]():SetIterator<T>{return this.values();}
  forEach(callback:(value:T,value2:T,set:Set<T>)=>void,thisArg?:unknown):void{for(const value of this.values())callback.call(thisArg,value,value,this);}
  delta(){return this.#map.delta();}
  stats(){return this.#map.stats();}
}
/** Dense list COW view for session IDs: sparse index replacements + private append tail.
 * No Array brand/ownKeys/length-set facade is claimed. Source mutations use push.
 */
export class ListOverlay<T> implements Iterable<T> {
  readonly #base:ListRead<T>;readonly #length:number;readonly #life:Life;
  readonly #changed=new Map<number,T>();readonly #tail:T[]=[];
  constructor(base:ListRead<T>,life?:Life){this.#base=base;this.#length=safeCount(base.length);this.#life=life??new Life();}
  get length():number{this.#life.check();return this.#length+this.#tail.length;}
  get(index:number):T|undefined{this.#life.check();if(!Number.isSafeInteger(index)||index<0||index>=this.length)return undefined;if(index>=this.#length)return this.#tail[index-this.#length];return this.#changed.has(index)?this.#changed.get(index):this.#base.get(index);}
  at(index:number):T|undefined{return this.get(index<0?this.length+index:index);}
  set(index:number,value:T):void{this.#life.check();if(!Number.isSafeInteger(index)||index<0||index>=this.length)throw new Error("FORK_LIST_INDEX");if(index>=this.#length)this.#tail[index-this.#length]=value;else this.#changed.set(index,value);}
  push(...values:T[]):number{this.#life.check();safeCount(this.length+values.length);for(const value of values)this.#tail.push(value);return this.length;}
  includes(value:T):boolean{for(const item of this)if(item===value||(item!==item&&value!==value))return true;return false;}
  *[Symbol.iterator]():Iterator<T>{for(let i=0;i<this.length;i++)yield this.get(i) as T;}
  delta(){this.#life.check();return {changed:this.#changed.entries(),appended:this.#tail.values()};}
  stats():Readonly<{changed:number;appended:number}>{this.#life.check();return Object.freeze({changed:this.#changed.size,appended:this.#tail.length});}
}
export const arrayRead=<T>(array:readonly T[]):ListRead<T>=>({get length(){return array.length;},get:index=>array[index]});
/** Prospective position rows can only be appended; historical rows remain read-only. */
export class PositionOverlay<T> implements Iterable<T> {
  readonly #base:ListRead<T>;readonly #baseLength:number;readonly #life:Life;readonly #tail:T[]=[];
  constructor(base:ListRead<T>,life?:Life){this.#base=base;this.#baseLength=safeCount(base.length);this.#life=life??new Life();}
  get length():number{this.#life.check();return this.#baseLength+this.#tail.length;}
  get(index:number):T|undefined{this.#life.check();if(!Number.isSafeInteger(index)||index<0||index>=this.length)return undefined;return index<this.#baseLength?this.#base.get(index):this.#tail[index-this.#baseLength];}
  append(row:T):number{this.#life.check();const index=this.length;safeCount(index+1);this.#tail.push(row);return index;}
  get appendedCount():number{this.#life.check();return this.#tail.length;}
  *[Symbol.iterator]():Iterator<T>{for(let i=0;i<this.length;i++)yield this.get(i) as T;}
}
export type Reservation=Readonly<{intentId:string;[field:string]:unknown}>;
export interface NestedSources {
  readonly reservedAgentIds:MapRead<string,SetRead<string>>;
  readonly currentTenureIdsByAgent:MapRead<string,SetRead<string>>;
  readonly credentialAddressKeysByAgent:MapRead<string,SetRead<string>>;
  readonly runtimeSessionIdsByAgent:MapRead<string,ListRead<string>>;
  readonly nonceReservationsByActor:MapRead<string,MapRead<string,Reservation>>;
  readonly capacityIntents:MapRead<string,SetRead<string>>;
}
export interface ForkSource<P,R> {
  readonly records:MapRead<string,R>;
  readonly positions:ListRead<P>;
  readonly eventsLength:number;
  readonly shadow:Readonly<{until:number}>|undefined;
  /** A finite registered field schema; values shared only if immutable ordinary records. */
  readonly immutableMaps:Readonly<Record<string,MapRead<string,unknown>>>;
  readonly sets:Readonly<Record<string,SetRead<string>>>;
  readonly nested:NestedSources;
  readonly scalars:Readonly<Record<string,Primitive>>;
}
const NESTED_NAMES=Object.freeze(["reservedAgentIds","currentTenureIdsByAgent","credentialAddressKeysByAgent","runtimeSessionIdsByAgent","nonceReservationsByActor","capacityIntents"] as const);
function build<P,R>(source:ForkSource<P,R>) {
  const life=new Life();
  const maps:Record<string,MapOverlay<string,unknown>>=Object.create(null);
  for(const [name,backend]of Object.entries(source.immutableMaps)){
    if((NESTED_NAMES as readonly string[]).includes(name)||name==="stateRecords")throw new Error("FORK_MUTABLE_FAMILY_POLICY");
    maps[name]=new MapOverlay(backend,undefined,life);
  }
  const sets:Record<string,SetOverlay<string>>=Object.create(null);
  for(const [name,backend]of Object.entries(source.sets))sets[name]=new SetOverlay(backend,life);
  const n=source.nested;
  const nested=Object.freeze({
    reservedAgentIds:new MapOverlay<string,Set<string>,SetRead<string>>(n.reservedAgentIds,v=>new SetOverlay(v,life),life),
    currentTenureIdsByAgent:new MapOverlay<string,Set<string>,SetRead<string>>(n.currentTenureIdsByAgent,v=>new SetOverlay(v,life),life),
    credentialAddressKeysByAgent:new MapOverlay<string,Set<string>,SetRead<string>>(n.credentialAddressKeysByAgent,v=>new SetOverlay(v,life),life),
    runtimeSessionIdsByAgent:new MapOverlay(n.runtimeSessionIdsByAgent,v=>new ListOverlay(v,life),life),
    nonceReservationsByActor:new MapOverlay<string,Map<string,Reservation>,MapRead<string,Reservation>>(n.nonceReservationsByActor,v=>new MapOverlay(v,undefined,life),life),
    capacityIntents:new MapOverlay<string,Set<string>,SetRead<string>>(n.capacityIntents,v=>new SetOverlay(v,life),life),
  });
  const scalars:Record<string,Primitive>=Object.create(null);
  for(const [name,value]of Object.entries(source.scalars)){
    if(value!==null&&!["string","number","bigint","boolean","undefined"].includes(typeof value))throw new Error("FORK_SCALAR_POLICY");
    scalars[name]=value;
  }
  const records=new MapOverlay(source.records,undefined,life),positions=new PositionOverlay(source.positions,life);
  return Object.freeze({maps:Object.freeze(maps),sets:Object.freeze(sets),nested,scalars,records,positions,
    get recordCount(){return records.size;},
    discard():void{life.active=false;},
    get discarded(){return !life.active;},
  });
}
export type ForkFrame<P,R>=ReturnType<typeof build<P,R>>;
/** Exact original condition: a next event still inside a migrated prefix has no private fork. */
export function forkPrivate<P,R>(source:ForkSource<P,R>):ForkFrame<P,R>|undefined {
  if(source.shadow!==undefined&&source.eventsLength<=source.shadow.until)return undefined;
  return build(source);
}
/** Scratch view is always separate, even when the host still has a migrated prefix. */
export const scratchShadow=<P,R>(view:ForkSource<P,R>):ForkFrame<P,R>=>build(view);
/** Same base-substitution direction as replay.ts271–274; other states pass through. */
export function redirectValidation<S,A extends unknown[],B extends unknown[],R1,R2>(hooks:Readonly<{
  validateIntentAdmissionTransition:(state:S,...args:A)=>R1;
  validateAdministrativeTransition:(state:S,...args:B)=>R2;
}>,own:S,base:S){
  return Object.freeze({
    validateIntentAdmissionTransition:(state:S,...args:A):R1=>hooks.validateIntentAdmissionTransition(state===own?base:state,...args),
    validateAdministrativeTransition:(state:S,...args:B):R2=>hooks.validateAdministrativeTransition(state===own?base:state,...args),
  });
}
