// Test support (MEM-01 3C-2, the event-record memo's tests): the held driver over a format-2 history file, the two record
// entry points (the table, EventRecordTable.record, and the store, the store's event branch), the memo's counters, and
// in-memory faults written into one committed position row (its type code only, or its leaf only). No seam key.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {recordHash} from '../../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../../src/store.ts';
import * as driver from '../../src/replay-held-combined-owner.ts';
import {entityRuntime} from '../../src/entity-runtime.ts';
import {positionKey} from '../../src/state-records.ts';
import {tracked} from './tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../../..');
export const HELD=driver.HELD_EVENT_SOURCE;
export const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-3c-2-')));
export const fixture=name=>JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories',name+'.json'),'utf8'));
/** A format-2 history file of these events (a valid record chain), each line written by serialize(row, position). */
export function historyFile(events,serialize=row=>JSON.stringify(row)){
  let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return serialize(row,position);}).join('\n')+'\n');
  return file;
}
/** As historyFile, the lines at the given positions padded with spaces after their first brace to exactly the given byte
 * length (LF included): the same JSON value, a longer held line. */
export function paddedFile(events,sizes){
  return historyFile(events,(row,position)=>{const text=JSON.stringify(row),want=sizes.get(position);if(want===undefined)return text;
    const pad=want-1-Buffer.byteLength(text);if(pad<0)throw new Error('line '+position+' is already '+(Buffer.byteLength(text)+1)+' bytes');return '{'+' '.repeat(pad)+text.slice(1);});
}
/** The held driver over a file: by default the eligible route (the private bit on a stage-3A ledger). The descriptor stays
 * open for the owner's life; close() closes both. */
export function open(file,{eligible=true,ledger=()=>new OwnerMemoryLedger({stage3A:true}),storeOptions={},onFd}={}){
  const fd=fs.openSync(file,'r');onFd?.(fd);let r;
  try{r=driver.replayHeldWithCombinedOwner(fd,{memoryLedger:ledger(),plannedRoots:[],storeOptions:{tempParent:temp(),...storeOptions},...(eligible?{[HELD]:true}:{})});}
  catch(error){fs.closeSync(fd);throw error;}
  const runtime=entityRuntime(r.state);
  return {r,fd,runtime,backing:runtime?.eventPayloads,table:runtime?.eventRecords,store:runtime?.store,
    record:p=>runtime.eventRecords.record(p),storeGet:p=>runtime.store.get('event',positionKey(p)),
    read:operation=>r.withRead(operation),close(){try{r.recordView?.close();}finally{fs.closeSync(fd);}}};
}
/** The memo's counters as the backing exposes them (undefined on a tree without the memo). */
export const memo=backing=>{const m=backing.metrics();return {hits:m.recordMemoHits,firstUses:m.recordMemoFirstUses,storeHits:m.recordMemoStoreHits,storeFirstUses:m.recordMemoStoreFirstUses,entries:m.recordMemoEntries,bytes:m.recordMemoBytes,bytesPeak:m.recordMemoBytesPeak};};
export const tuple=error=>error===undefined?undefined:{name:error?.name,code:error?.code,message:error?.message,reason:error?.detail?.reason,position:error?.detail?.position};
export const outcome=fn=>{try{return {ok:fn()};}catch(error){return {error:tuple(error)};}};
/** The committed position row's bytes (the table's private row view; a test-side in-memory fault, no seam). */
const rowBytes=(table,p)=>table.bytes(p);
/** Vary only the type code of committed position p (the low six bits of its type/coverage word; its coverage marks, hash,
 * offset, timestamp, leaf and id fingerprint unchanged). Returns the restore function. */
export function varyTypeCode(table,p,to){
  const {segment,at}=rowBytes(table,p),word=segment.readUInt16LE(at+38),code=word&63,next=to??((code+1)%64||1);
  if(next===code)throw new Error('the same type code');segment.writeUInt16LE((word&~63)|next,at+38);
  return ()=>segment.writeUInt16LE(word,at+38);
}
/** Flip one bit of committed position p's event leaf (its row only). Returns the restore function. */
export function flipLeaf(table,p){
  const {segment,at}=rowBytes(table,p),before=segment[at+48];segment[at+48]=before^1;
  return ()=>{segment[at+48]=before;};
}
export {positionKey};
