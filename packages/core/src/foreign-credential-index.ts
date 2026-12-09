/** Exact foreign credential membership. Persistent counts are file-backed; trial deltas stay private. */
import {SourceIntentIndex} from './source-intent-index.ts';
import {credentialId} from './owner-policy.ts';
import {ownerKeyDigest} from './events.ts';
import type {SignatureScheme} from './types.ts';
export type ForeignMode='identity'|'digest';
type Credential=Readonly<{scheme:SignatureScheme;credential:string}>;
export interface ForeignMembership { count(key:string):number; entity(key:string):readonly string[]; setEntity(key:string,keys:readonly string[]):void; }
const views=new WeakMap<object,ForeignMembership>();
export const foreignMembershipOf=(state:object)=>views.get(state);
export const bindForeignMembership=(state:object,view:ForeignMembership)=>{views.set(state,view);};
export const foreignMemberKey=(mode:ForeignMode,value:string)=>JSON.stringify([mode,value]);
export function foreignEntityKeys(kind:'session'|'counterparty',record:Readonly<Record<string,unknown>>|undefined):readonly string[]{
 if(record===undefined)return [];
 const credentials:readonly Credential[]=kind==='session'?[{scheme:record.credentialScheme as SignatureScheme,credential:(record.credential??record.credentialAddressKey) as string}]:record.keys as readonly Credential[];
 return [...new Set(credentials.flatMap(k=>[foreignMemberKey('identity',credentialId(k)),foreignMemberKey('digest',ownerKeyDigest(k))]))];
}
export class FileForeignMembership implements ForeignMembership {
readonly backing: SourceIntentIndex;

 
 
constructor( backing:SourceIntentIndex){this.backing=backing;}
 count(key:string){const value=this.backing.get('count:'+key);if(value===undefined)return 0;const n=Number(value);if(!Number.isSafeInteger(n)||n<=0||String(n)!==value)throw Error('FOREIGN_INDEX_COUNT');return n;}
 entity(key:string):readonly string[]{const value=this.backing.get('entity:'+key);if(value===undefined)return [];const keys:unknown=JSON.parse(value);if(!Array.isArray(keys)||!keys.every(k=>typeof k==='string')||new Set(keys).size!==keys.length)throw Error('FOREIGN_INDEX_ENTITY');return keys;}
 setEntity(key:string,keys:readonly string[]){const before=this.entity(key),after=[...new Set(keys)];for(const member of before)if(!after.includes(member)){const n=this.count(member);if(n<=0)throw Error('FOREIGN_INDEX_UNDERFLOW');if(n===1)this.backing.delete('count:'+member);else this.backing.set('count:'+member,String(n-1));}for(const member of after)if(!before.includes(member))this.backing.set('count:'+member,String(this.count(member)+1));if(after.length)this.backing.set('entity:'+key,JSON.stringify(after));else this.backing.delete('entity:'+key);}
}
export class ForkForeignMembership implements ForeignMembership {
readonly base: ForeignMembership;

 readonly changes=new Map<string,readonly string[]>();readonly deltas=new Map<string,number>();
 
 
constructor( base:ForeignMembership){this.base=base;}
 count(key:string){return this.base.count(key)+(this.deltas.get(key)??0);}
 entity(key:string){return this.changes.get(key)??this.base.entity(key);}
 setEntity(key:string,keys:readonly string[]){const before=this.entity(key),after=[...new Set(keys)];for(const k of before)if(!after.includes(k))this.deltas.set(k,(this.deltas.get(k)??0)-1);for(const k of after)if(!before.includes(k))this.deltas.set(k,(this.deltas.get(k)??0)+1);this.changes.set(key,after);}
}
