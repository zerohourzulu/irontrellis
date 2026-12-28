import { SetOperations } from "./set-operations.ts";
import {EngineError} from './errors.ts';
import {PAGED_LOGICAL_FIELD} from "./paged-logical-field.ts";
/** Isolated source-specific adapters; no validated-State/Facts or operator admission. */
import {EntityFrame} from './entity-frame.ts';
import {MapOverlay,SetOverlay,ListOverlay,arrayRead,type MapRead,type SetRead,type ListRead} from './fork-shadow.ts';
import {derivePrincipal,deriveAgent,deriveRole,deriveTenure,deriveSession,deriveAgentReferences,deriveRoleReferences,deriveTenureReferences,type EntityContext} from './entity-hydration-extended.ts';
import {deriveRecord,recordKey} from './state-records.ts';
import {canonicalEncode} from './canonical.ts';
import type {ReplayState,PrincipalRecord,AgentRecord,RoleRecord,RoleTenureRecord,RuntimeSessionRecord} from './types.ts';
export type Kind='principal'|'agent'|'role'|'tenure'|'session';
type Rec=Readonly<Record<string,unknown>>;
type Values={principal:PrincipalRecord;agent:AgentRecord;role:RoleRecord;tenure:RoleTenureRecord;session:RuntimeSessionRecord};
export interface LogicalIndex {has(id:string):boolean;size():number;keys():Iterable<string>;put(id:string):void;delete(id:string):boolean;}
export type SetChange=Readonly<{mode:'replace';values:Iterable<string>}>|Readonly<{mode:'delta';cleared:boolean;deleted:Iterable<string>;changed:Iterable<[string,string]>;added:Iterable<[string,string]>}>;
export type ListChange=Readonly<{mode:'replace';values:Iterable<string>}>|Readonly<{mode:'delta';changed:Iterable<[number,string]>;appended:Iterable<string>}>;
export interface OwnerIndex {
  has(owner:string):boolean;size():number;keys():Iterable<string>;put(owner:string):void;delete(owner:string):boolean;
}
export interface OwnerSets extends OwnerIndex {read(owner:string):SetRead<string>;stage(owner:string,change:SetChange|undefined):void;}
export interface OwnerLists extends OwnerIndex {read(owner:string):ListRead<string>;stage(owner:string,change:ListChange|undefined):void;}
export interface AdapterPorts {
  /** Authenticated canonical staged row if present, otherwise committed row. */
  read(kind:Kind,id:string):Readonly<{record:Rec;bodyBytes:number}>|undefined;
  index(kind:Kind):LogicalIndex;
  context:EntityContext;
  refs(kind:Kind,id:string):Rec|undefined;
  latestTenureNumber(roleId:string):number;
  trackProjection?(kind:Kind,id:string,value:unknown,newborn:boolean):void;
  assertOpen?():void;
  beginEvent():void;
  stageRecord(kind:Kind,id:string,record:Rec|undefined,metadata:Readonly<{roleLatestTenureNumber?:number}>):void;
  commitEvent():void;
  currentTenures:OwnerSets;
  reservedAgents:OwnerSets;
  agentCredentials:OwnerSets;
  agentSessions:OwnerLists;
  credentialKeys:Readonly<{size():number;has(key:string):boolean;keys():Iterable<string>;add(key:string):void;delete(key:string):boolean}>;
}
export type AdapterCell={kind:Kind;id:string;value:Values[Kind];present:boolean;record:Rec|undefined;bodyBytes:number|undefined;refs?:Rec};
const fields={principal:'principals',agent:'agents',role:'roles',tenure:'tenures',session:'runtimeSessions'} as const;
function fail(code:string):never{throw new Error(code);}
const bytes=(r:Rec)=>Buffer.byteLength(canonicalEncode(r));
class FieldMap<K extends Kind> implements Map<string,Values[K]> {
  readonly [Symbol.toStringTag]="Map";readonly [PAGED_LOGICAL_FIELD]=true;
  readonly owner:EntityAdapters;readonly kind:K;
  constructor(owner:EntityAdapters,kind:K){this.owner=owner;this.kind=kind;}
  get size(){return this.owner.ports.index(this.kind).size();}
  has(id:string){return this.owner.ports.index(this.kind).has(id);}
  get(id:string):Values[K]|undefined{return this.owner.get(this.kind,id);}
  set(id:string,value:Values[K]):this{this.owner.set(this.kind,id,value);return this;}
  delete(id:string){return this.owner.delete(this.kind,id);}
  clear():never{return fail('ENTITY_CLEAR_UNSUPPORTED');}
  *keys():MapIterator<string>{yield* this.owner.ports.index(this.kind).keys();}
  entries():MapIterator<[string,Values[K]]>{return this.owner.entries(this.kind);}
  *values():MapIterator<Values[K]>{for(const [,value]of this.entries())yield value;}
  [Symbol.iterator](){return this.entries();}
  forEach(fn:(value:Values[K],key:string,map:Map<string,Values[K]>)=>void,thisArg?:unknown){for(const [key,value]of this)fn.call(thisArg,value,key,this);}
}
class IndexedSet extends SetOperations<string> implements Set<string> {
  readonly [Symbol.toStringTag]="Set";readonly [PAGED_LOGICAL_FIELD]=true;
  readonly check:()=>void;readonly port:AdapterPorts['credentialKeys'];
  constructor(check:()=>void,port:AdapterPorts['credentialKeys']){super();this.check=check;this.port=port;}
  get size(){return this.port.size();}has(v:string){return this.port.has(v);}
  add(v:string):this{this.check();this.port.add(v);return this;}delete(v:string){this.check();return this.port.delete(v);}
  clear():never{return fail('CREDENTIAL_CLEAR_UNSUPPORTED');}
  *values():SetIterator<string>{yield* this.port.keys();}keys(){return this.values();}
  *entries():SetIterator<[string,string]>{for(const value of this.values())yield [value,value];}[Symbol.iterator](){return this.values();}
  forEach(fn:(v:string,v2:string,s:Set<string>)=>void,thisArg?:unknown){for(const v of this)fn.call(thisArg,v,v,this);}
}
type Handle={view:Set<string>|SessionList|readonly string[];change:()=>SetChange|ListChange};
/** Only source-reached list operations; whole materializing map/slice are explicit traps. */
class SessionList implements Iterable<string> {
  readonly check:()=>void;readonly overlay:ListOverlay<string>;
  constructor(check:()=>void,overlay:ListOverlay<string>){this.check=check;this.overlay=overlay;}
  get length(){this.check();return this.overlay.length;}get(i:number){this.check();return this.overlay.get(i);}
  push(...values:string[]){this.check();return this.overlay.push(...values);}
  some(fn:(value:string,index:number,list:SessionList)=>unknown,thisArg?:unknown){this.check();for(let i=0;i<this.length;i++)if(fn.call(thisArg,this.get(i)!,i,this))return true;return false;}
  includes(value:string){this.check();return this.overlay.includes(value);}
  *[Symbol.iterator](){for(let i=0;;i++){this.check();if(i>=this.overlay.length)return;yield this.overlay.get(i)!;}}
  map():never{return fail('SESSION_LIST_MATERIALIZATION_UNSUPPORTED');}slice():never{return fail('SESSION_LIST_MATERIALIZATION_UNSUPPORTED');}
}
class OwnerMap implements Map<string,unknown> {
  readonly [Symbol.toStringTag]="Map";readonly [PAGED_LOGICAL_FIELD]=true;
  readonly owner:EntityAdapters;readonly name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions';
  constructor(owner:EntityAdapters,name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions'){this.owner=owner;this.name=name;}
  get port(){return this.owner.ports[this.name];}
  get size(){return this.port.size();}has(id:string){return this.port.has(id);}
  get(id:string){return this.owner.ownerGet(this.name,id);}
  set(id:string,value:unknown):this{this.owner.ownerSet(this.name,id,value);return this;}
  delete(id:string){return this.owner.ownerDelete(this.name,id);}
  clear():never{return fail('OWNER_CLEAR_UNSUPPORTED');}
  *keys():MapIterator<string>{yield* this.port.keys();}
  private unavailable():never{const field={currentTenures:'currentTenureIdsByAgent',reservedAgents:'reservedAgentIds',agentCredentials:'credentialAddressKeysByAgent',agentSessions:'runtimeSessionIdsByAgent'}[this.name];throw new EngineError('READ_UNAVAILABLE','logical field does not support value enumeration',{reason:'PROJECTION_UNSUPPORTED',field});}
  entries():never{return this.unavailable();}values():never{return this.unavailable();}
  [Symbol.iterator]():never{return this.unavailable();}forEach():never{return this.unavailable();}
}
export interface AdapterFrame {beginEvent():void;get(key:string):AdapterCell|undefined;set(key:string,value:AdapterCell,bytes:number):AdapterCell;entries(keys:Iterable<string>):Generator<readonly[string,AdapterCell]>;commitEvent():void;trimBetweenRequests(bytes:number):void;counts():ReturnType<EntityFrame<string,AdapterCell>["counts"]>;}
export class EntityAdapters {
  readonly frame:AdapterFrame;
  readonly principals=new FieldMap(this,'principal');readonly agents=new FieldMap(this,'agent');readonly roles=new FieldMap(this,'role');
  readonly tenures=new FieldMap(this,'tenure');readonly runtimeSessions=new FieldMap(this,'session');
  readonly reservedAgentIds=new OwnerMap(this,'reservedAgents');
  readonly currentTenureIdsByAgent=new OwnerMap(this,'currentTenures');readonly credentialAddressKeysByAgent=new OwnerMap(this,'agentCredentials');readonly runtimeSessionIdsByAgent=new OwnerMap(this,'agentSessions');
  readonly credentialKeyIds:IndexedSet;
  #phase:'idle'|'event'|'poisoned'|'closed'='idle';#epoch=0;
  readonly #new=new Map<string,AdapterCell>();readonly #observed=new Map<string,AdapterCell>();#transient:AdapterCell|undefined;
  readonly #owners=new Map<string,{name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions';id:string;handle:Handle|undefined}>();
  readonly ports:AdapterPorts;
  constructor(ports:AdapterPorts,cacheBodyBytes=8*1024*1024,externalFrame?:AdapterFrame){this.ports=ports;
    this.frame=externalFrame??new EntityFrame({hydrate:key=>{const [kind,id]=this.#split(key);const cell=this.#hydrate(kind,id);return cell===undefined?undefined:{value:cell,bodyBytes:cell.bodyBytes!};}},
      {beginEvent:()=>ports.beginEvent(),stage:(_key,cell)=>this.#stage(cell),commitEvent:()=>ports.commitEvent()},cacheBodyBytes);
    this.credentialKeyIds=new IndexedSet(()=>this.check(),ports.credentialKeys);
  }
  hydrateForOwner(kind:Kind,id:string){return this.#hydrate(kind,id);}
  stageForOwner(cell:AdapterCell){return this.#stage(cell);}
  /** Pure dependency read avoids pinning an actor population during tenure iteration. */
  peekReferences(kind:Kind,id:string):Rec|undefined{
    this.ports.assertOpen?.();const key=recordKey(kind,id),cell=this.#new.get(key)??this.#observed.get(key)??(this.#transient?.kind===kind&&this.#transient.id===id?this.#transient:undefined);
    if(cell!==undefined)return cell.refs;
    const input=this.ports.read(kind,id);if(input===undefined)return undefined;
    switch(kind){case'agent':return deriveAgentReferences(input.record);case'role':return deriveRoleReferences(input.record);case'tenure':return deriveTenureReferences(input.record);default:return undefined;}
  }
  getReferences(kind:Kind,id:string):Rec|undefined{this.check();return this.#cell(kind,id)?.refs;}
  setReferences(kind:Kind,id:string,refs:Rec){
    this.check();const key=recordKey(kind,id),cell=this.#cell(kind,id);if(cell===undefined||!cell.present)fail('ENTITY_REFERENCE_MEMBER_MISSING');
    cell.refs=refs;this.ports.trackProjection?.(kind,id,{value:cell.value,refs},this.#new.has(key));
  }
  *referenceEntries(kind:Kind,id:string):Generator<Rec>{
    this.check();const key=recordKey(kind,id),pending=this.#new.get(key);
    if(pending){if(pending.refs===undefined)fail('ENTITY_REFERENCE_SOURCE_MISSING');yield pending.refs;return;}
    function* one(){yield key;}
    let found=false;for(const[,cell]of this.frame.entries(one())){this.#transient=cell;try{if(!cell.present||cell.refs===undefined)fail('ENTITY_REFERENCE_SOURCE_MISSING');found=true;yield cell.refs;}finally{this.#transient=undefined;}}
    if(!found)fail('ENTITY_REFERENCE_SOURCE_MISSING');
  }

  #split(key:string):[Kind,string]{const at=key.indexOf('\0'),kind=key.slice(0,at) as Kind;if(at<0||!Object.hasOwn(fields,kind))return fail('ENTITY_KEY');return [kind,key.slice(at+1)];}
  check():void{this.ports.assertOpen?.();if(this.#phase!=='event')fail('ENTITY_ADAPTER_PHASE');}
  #hydrate(kind:Kind,id:string):AdapterCell|undefined{
    const input=this.ports.read(kind,id);if(input===undefined)return undefined;
    if(!Number.isSafeInteger(input.bodyBytes)||input.bodyBytes<1)fail('ENTITY_BODY_BYTES');
    const r=input.record,c=this.ports.context;let value:Values[Kind],refs:Rec|undefined;
    switch(kind){case'principal':value=derivePrincipal(r).value;break;case'agent':{const h=deriveAgent(r);value=h.entry.value;refs=h.refs;break;}case'role':{const h=deriveRole(r,this.ports.latestTenureNumber(id));value=h.entry.value;refs=h.refs;break;}
      case'tenure':{const h=deriveTenure(r,this.peek('role',r.roleId as string),this.ports.refs('agent',r.agentId as string),c);value=h.entry.value;refs=h.refs;break;}case'session':value=deriveSession(r,c).entry.value;break;}
    if(value.id!==id)fail('ENTITY_ID_MISMATCH');return {kind,id,value,present:true,record:r,bodyBytes:input.bodyBytes,...(refs===undefined?{}:{refs})};
  }
  /** Pure projection for hydration dependencies and forks: never pins/changes the base frame. */
  peek<K extends Kind>(kind:K,id:string):Values[K]|undefined{
    if(!this.ports.index(kind).has(id))return undefined;const key=recordKey(kind,id),cell=this.#new.get(key)??this.#observed.get(key)??(this.#transient?.kind===kind&&this.#transient.id===id?this.#transient:undefined)??this.#hydrate(kind,id);if(cell===undefined||!cell.present)fail('ENTITY_MEMBER_MISSING');return cell.value as Values[K];
  }
  beginEvent(){if(this.#phase!=='idle')fail('ENTITY_ADAPTER_PHASE');this.#phase='event';this.#epoch++;try{this.frame.beginEvent();}catch(e){this.#phase='poisoned';throw e;}}
  #cell(kind:Kind,id:string){const key=recordKey(kind,id),cell=this.#new.get(key)??this.frame.get(key);if(cell!==undefined&&!this.#new.has(key))this.#observed.set(key,cell);return cell;}
  get<K extends Kind>(kind:K,id:string):Values[K]|undefined{if(!this.ports.index(kind).has(id))return undefined;this.check();const cell=this.#cell(kind,id);if(cell===undefined||!cell.present)fail('ENTITY_MEMBER_MISSING');return cell.value as Values[K];}
  set<K extends Kind>(kind:K,id:string,value:Values[K]){this.check();if(value===null||typeof value!=='object'||value.id!==id)fail('ENTITY_ID_MISMATCH');if(!Object.isFrozen(value))fail('ENTITY_SOURCE_VALUE_NOT_FROZEN');const key=recordKey(kind,id);let cell=this.#cell(kind,id);if(cell===undefined){cell={kind,id,value,present:true,record:undefined,bodyBytes:undefined};this.#new.set(key,cell);}else{cell.value=value;cell.present=true;}this.ports.index(kind).put(id);this.ports.trackProjection?.(kind,id,cell.refs===undefined?value:{value,refs:cell.refs},this.#new.has(key));}
  delete(kind:Kind,id:string){this.check();if(!this.ports.index(kind).has(id))return false;const cell=this.#cell(kind,id);if(cell===undefined)fail('ENTITY_MEMBER_MISSING');cell.present=false;return this.ports.index(kind).delete(id);}
  *entries<K extends Kind>(kind:K):MapIterator<[string,Values[K]]>{this.check();for(const id of this.ports.index(kind).keys()){
    if(!this.ports.index(kind).has(id))fail('ENTITY_ORDER_MEMBER_MISSING');const key=recordKey(kind,id),pending=this.#new.get(key);
    if(pending){yield [id,pending.value as Values[K]];continue;}
    function* one(){yield key;}
    for(const [,cell]of this.frame.entries(one())){this.#transient=cell;try{if(!cell.present)fail('ENTITY_MEMBER_MISSING');yield [id,cell.value as Values[K]];}finally{this.#transient=undefined;}}
  }}
  #serialize(cell:AdapterCell):Rec|undefined{
    if(!cell.present)return undefined;
    const field=fields[cell.kind],maps=new Proxy({},{get:(_target,p)=>{if(p===field)return {get:(id:string)=>id===cell.id?cell.value:undefined};if(p==='recordRefs')return {get:(_key:string)=>this.ports.refs(cell.kind,cell.id)};return fail('ENTITY_SERIALIZER_FIELD_UNSUPPORTED');}});
    const record=deriveRecord(maps as ReplayState,cell.kind,cell.id);if(record===undefined)fail('ENTITY_SERIALIZER_MISSING');return record;
  }
  #stage(cell:AdapterCell){const r=this.#serialize(cell);this.ports.stageRecord(cell.kind,cell.id,r,cell.kind==='role'?{roleLatestTenureNumber:(cell.value as RoleRecord).latestTenureNumber}:{});if(r!==undefined){cell.record=r;cell.bodyBytes=bytes(r);}return cell.bodyBytes??fail('ENTITY_BODY_BYTES');}
  #ownerKey(name:string,id:string){return `${name}\0${id}`;}
  ownerGet(name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions',id:string):unknown{
    if(!this.ports[name].has(id))return undefined;this.check();const k=this.#ownerKey(name,id),known=this.#owners.get(k);if(known?.handle)return known.handle.view;
    const epoch=this.#epoch,check=()=>{this.check();if(this.#epoch!==epoch)fail('OWNER_VIEW_EXPIRED');};let handle:Handle;
    if(name==='agentSessions'){const overlay=new ListOverlay(this.ports.agentSessions.read(id)),view=new SessionList(check,overlay);handle={view,change:()=>({mode:'delta',...overlay.delta()})};}
    else {const overlay=new SetOverlay(this.ports[name].read(id));const view=new Proxy(overlay,{get(target,p){check();if(p===Symbol.iterator||p==='values'||p==='keys'||p==='entries')return function*(){check();const method=Reflect.get(target,p,target) as ()=>Iterable<unknown>,iterator=method.call(target)[Symbol.iterator]();try{while(true){check();const next=iterator.next();if(next.done)return;yield next.value;}}finally{iterator.return?.();}};if(p==='forEach')return (fn:(v:string,v2:string,s:Set<string>)=>void,thisArg?:unknown)=>{for(const v of view)fn.call(thisArg,v,v,view);};const v=Reflect.get(target,p,target);if(typeof v==='function')return (...args:unknown[])=>{check();const result=Reflect.apply(v,target,args);return result===target?view:result;};return v;}});handle={view,change:()=>({mode:'delta',...overlay.delta()})};}
    this.#owners.set(k,{name,id,handle});return handle.view;
  }
  ownerSet(name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions',id:string,value:unknown){this.check();const k=this.#ownerKey(name,id),current=this.#owners.get(k)?.handle;if(current?.view===value){this.ports[name].put(id);return;}
    if(value===null||typeof value!=='object'||!(Symbol.iterator in value))fail('OWNER_VALUE_REQUIRED');
    // Adopt a fresh source-owned Set/array exactly; do not clone an actor collection.
    const handle:Handle={view:value as Set<string>|readonly string[],change:()=>({mode:'replace',values:value as Iterable<string>})};this.#owners.set(k,{name,id,handle});this.ports[name].put(id);
  }
  ownerDelete(name:'currentTenures'|'reservedAgents'|'agentCredentials'|'agentSessions',id:string){this.check();if(!this.ports[name].has(id))return false;this.#owners.set(this.#ownerKey(name,id),{name,id,handle:undefined});return this.ports[name].delete(id);}
  commitEvent(){this.check();try{
    for(const [key,cell]of this.#new){const r=this.#serialize(cell);if(r===undefined)this.ports.stageRecord(cell.kind,cell.id,undefined,{});else this.frame.set(key,cell,bytes(r));}
    for(const {name,id,handle}of this.#owners.values()){if(name==='agentSessions')this.ports.agentSessions.stage(id,handle?.change() as ListChange|undefined);else this.ports[name].stage(id,handle?.change() as SetChange|undefined);}
    this.frame.commitEvent();this.#phase='idle';this.#new.clear();this.#observed.clear();this.#owners.clear();
  }catch(e){this.#phase='poisoned';throw e;}}
  discardOwnerEvent(){this.check();this.#new.clear();this.#observed.clear();this.#owners.clear();this.#transient=undefined;this.#phase='idle';this.#epoch++;}
  trimBetweenRequests(retain=0){if(this.#phase!=='idle')fail('ENTITY_ADAPTER_PHASE');this.frame.trimBetweenRequests(retain);}
  close(){this.#new.clear();this.#observed.clear();this.#owners.clear();this.#transient=undefined;this.#phase="closed";}
  counts(){return {...this.frame.counts(),newUnserializedAdapterCells:this.#new.size,ownerViewHandles:this.#owners.size,adapterPhase:this.#phase};}
  /** Supported field-level fork only, not a fabricated full ReplayState or cache fork. */
  forkFields(){this.check();const primary={} as {[K in Kind]:MapOverlay<string,Values[K]>};for(const kind of Object.keys(fields) as Kind[]){const idx=this.ports.index(kind),base={get size(){return idx.size();},has:(id:string)=>idx.has(id),get:(id:string)=>this.peek(kind,id),keys:()=>idx.keys()};(primary as Record<string,unknown>)[kind]=new MapOverlay(base,v=>v);}
    const setSource=(name:'currentTenures'|'reservedAgents'|'agentCredentials',owner:string):SetRead<string>=>{
      const handle=this.#owners.get(this.#ownerKey(name,owner))?.handle;if(handle){const view=handle.view as Set<string>;return {get size(){return view.size;},has:k=>view.has(k),values:()=>view.values()};}return this.ports[name].read(owner);
    };
    const sets=(name:'currentTenures'|'reservedAgents'|'agentCredentials')=>{const port=this.ports[name];return new MapOverlay<string,Set<string>,SetRead<string>>({get size(){return port.size();},has:id=>port.has(id),get:id=>port.has(id)?setSource(name,id):undefined,keys:()=>port.keys()},v=>new SetOverlay(v));};
    const lists=this.ports.agentSessions,listBase={get size(){return lists.size();},has:(id:string)=>lists.has(id),get:(id:string)=>{const view=this.#owners.get(this.#ownerKey('agentSessions',id))?.handle?.view;if(view instanceof SessionList)return {get length(){return view.length;},get:(i:number)=>view.get(i)};if(view!==undefined)return arrayRead(view as readonly string[]);return lists.has(id)?lists.read(id):undefined;},keys:()=>lists.keys()};
    const thisPort=this.ports.credentialKeys;
    return Object.freeze({credentialKeyIds:new SetOverlay({get size(){return thisPort.size();},has:k=>thisPort.has(k),values:()=>thisPort.keys()}),principals:primary.principal,agents:primary.agent,roles:primary.role,tenures:primary.tenure,runtimeSessions:primary.session,reservedAgentIds:sets('reservedAgents'),currentTenureIdsByAgent:sets('currentTenures'),credentialAddressKeysByAgent:sets('agentCredentials'),runtimeSessionIdsByAgent:new MapOverlay(listBase,v=>new ListOverlay(v))});
  }
}
