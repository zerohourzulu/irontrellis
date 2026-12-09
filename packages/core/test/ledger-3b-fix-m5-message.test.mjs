// MEM-01 3B slice-A review M5, follow-up (Coordinator, item 4): the refusal of a cursor whose private page copy could not be
// made says so plainly and says to reopen the cursor.
// Rows (the 4 KiB copy allocation fails once):
//  INDEX  a CompactOrderIndex rows() cursor suspended across clear(): its next step throws the plain message, with the
//         allocation failure as cause; a new cursor reads the index as it is now.
//  STORE  a CompactRecordStore keys() cursor suspended across close(): the close completes and the cursor's next step
//         throws the same message.
// Red on the parent (944441c): the message is the bare code INDEX_CURSOR_INVALID.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {CompactOrderIndex} from '../src/s1/compact-order-index.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {tracked} from './support/tmp.mjs';

const MESSAGE='INDEX_CURSOR_INVALID: a page this suspended cursor still needed was released, and its private copy of that page could not be made (the allocation failed, see cause); the cursor cannot continue. Reopen the cursor (start a new enumeration) to read the index as it is now.';
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-m5-message-')));
const key=i=>{const b=Buffer.alloc(4);b.writeUInt32BE(i);return b;},full=(r,q)=>r-q.readUInt32BE();
function failingCopy(run){const alloc=Buffer.alloc;let failed=false;
  Buffer.alloc=function(n,...args){if(n===4096&&!failed){failed=true;throw Error('PROBE_ALLOC');}return alloc.call(this,n,...args);};
  try{run();}finally{Buffer.alloc=alloc;}return failed;}
const refusal=it=>{try{it.next();return null;}catch(e){return {message:e.message,cause:e.cause?.message};}};

test('INDEX: a cursor whose page copy failed says so and says to reopen it; a new cursor works',()=>{
  const idx=new CompactOrderIndex();for(let i=0;i<300;i++)idx.insert(key(i),i,full);
  const it=idx.rows();assert.equal(it.next().value,0);
  const failed=failingCopy(()=>idx.clear());
  const got=refusal(it);try{it.return();}catch{}
  for(let i=0;i<3;i++)idx.insert(key(i+10),i+10,full);
  assert.deepEqual({failed,got,reopened:[...idx.rows()]},{failed:true,got:{message:MESSAGE,cause:'PROBE_ALLOC'},reopened:[10,11,12]});
  idx.clear();
});

test('STORE: a keys() cursor across a close whose page copy failed gets the same message',()=>{
  const store=new CompactRecordStore({tempParent:temp(),bodyBudgetBytes:4096,slabBytes:4096});
  for(let i=0;i<12;i++)store.put('agent','a'+i,{i});
  const it=store.keys();it.next();
  const failed=failingCopy(()=>store.close());
  const got=refusal(it);try{it.return();}catch{}
  assert.deepEqual({failed,got},{failed:true,got:{message:MESSAGE,cause:'PROBE_ALLOC'}});
});
