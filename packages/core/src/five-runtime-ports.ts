/** Private routing into the existing ONE owner frame/store/index; no second cache or auth boundary. */
import type { EntityRuntime } from "./entity-runtime.ts";
import type { AdapterPorts, Kind, OwnerSets, OwnerLists, SetChange, ListChange } from "./five-entity-adapters.ts";
import { canonicalBodyBytes, canonicalRecordText, recordKey } from "./state-records.ts";
const ns=(kind:string,id?:string)=>JSON.stringify(["five",kind,...(id===undefined?[]:[id])]);
export function fivePorts(r:EntityRuntime):AdapterPorts {
  const idx=r.index;
  const named=(name:string)=>({has:(id:string)=>{r.assertReadableMetadata();return idx.has(name,id);},size:()=>{r.assertReadableMetadata();return idx.size(name);},keys:()=>idx.keys(name),put:(id:string)=>{r.assertOpen();idx.set(name,id);},delete:(id:string)=>{r.assertOpen();return idx.delete(name,id);}});
  const clear=(name:string)=>{for(const key of idx.keys(name))idx.delete(name,key);};
  const member=(name:string,id:string)=>ns(name+"/members",id);
  const setPort=(name:string):OwnerSets=>({...named(ns(name)),read:id=>{const n=member(name,id);return {get size(){return idx.size(n);},has:k=>idx.has(n,k),values:()=>idx.keys(n)};},stage:(id:string,c:SetChange|undefined)=>{
    const n=member(name,id);if(c===undefined){clear(n);return;}
    if(c.mode==='replace'){clear(n);for(const k of c.values)idx.set(n,k);}
    else {if(c.cleared)clear(n);for(const k of c.deleted)idx.delete(n,k);for(const [k] of c.changed)idx.set(n,k);for(const [k] of c.added)idx.set(n,k);}
  }});
  const agentSessions:OwnerLists={...named(ns('agentSessions')),read:id=>{const n=member('agentSessions',id);return {get length(){return idx.size(n);},get:i=>{if(!Number.isSafeInteger(i)||i<0)return undefined;let at=0;for(const key of idx.keys(n))if(at++===i)return key;return undefined;}};},stage:(id:string,c:ListChange|undefined)=>{
    const n=member('agentSessions',id);if(c===undefined){clear(n);return;}
    if(c.mode==='replace'){clear(n);for(const key of c.values){if(idx.has(n,key))throw Error('SESSION_LIST_DUPLICATE_SOURCE_ID');idx.set(n,key);}}
    else {for(const _ of c.changed)throw Error('SESSION_LIST_REPLACEMENT_UNSUPPORTED');for(const key of c.appended){if(idx.has(n,key))throw Error('SESSION_LIST_DUPLICATE_SOURCE_ID');idx.set(n,key);}}
  }};
  const credential=named(ns('credentialKeys'));
  return {
    read:(kind:Kind,id:string)=>{const record=r.store.get(kind,id);return record===undefined?undefined:{record,bodyBytes:canonicalBodyBytes(record,r.ledger)};},
    index:kind=>named(ns(kind)),context:r.eventContext(),refs:(kind,id)=>r.outcomeReferences===undefined?r.state.recordRefs.get(recordKey(kind,id)):r.outcomeReferences.peek(recordKey(kind,id)),
    latestTenureNumber:id=>{
      // a single-value read closes its cursor (return()), so no index cursor stays suspended.
      const it=idx.keys(ns('roleLatest',id));let k:string|undefined;try{k=it.next().value;}finally{it.return?.();}if(k===undefined)throw Error('ROLE_LATEST_METADATA_MISSING');const n=Number(k);if(!Number.isSafeInteger(n)||n<0)throw Error('ROLE_LATEST_METADATA_DOMAIN');return n;},
    trackProjection:(kind,id,value,newborn)=>r.ledger.track(newborn?"newbornProjection":"writtenProjection",JSON.stringify([kind,id]),value),
    assertOpen:()=>r.assertOpen(),beginEvent:()=>{},commitEvent:()=>{},
    stageRecord:(kind,id,record,metadata)=>{
      // Original applyStateRecords already committed the exact source serializer output.
      if (r.ledger.stage3A) {
        if (!r.store.matchesRecord(kind,id,record)) throw Error('FIVE_CANONICAL_WRITEBACK_MISMATCH');
      } else {
        const actual=r.store.get(kind,id);
        if((record===undefined)!==(actual===undefined)||(record!==undefined&&canonicalRecordText(record)!==canonicalRecordText(actual!)))throw Error('FIVE_CANONICAL_WRITEBACK_MISMATCH');
      }
      r.ledger.releaseProjection(JSON.stringify([kind,id]));
      if(kind==='role'&&record!==undefined){const n=metadata.roleLatestTenureNumber;if(!Number.isSafeInteger(n)||n!<0)throw Error('ROLE_LATEST_METADATA_DOMAIN');const name=ns('roleLatest',id);clear(name);idx.set(name,String(n));}
    },reservedAgents:setPort('reservedAgents'),currentTenures:setPort('currentTenures'),agentCredentials:setPort('agentCredentials'),agentSessions,
    credentialKeys:{...credential,add:key=>credential.put(key)},
  };
}
