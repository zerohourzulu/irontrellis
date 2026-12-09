// MEM-01 3B slice-A review, finding Low 4 (REVIEW-3B-SLICE-A-01): KnownRootMemo's two instance-owned 8-byte keys (the
// lookup probe and the comparator's row key) are part of its backing inventory.
// Rows:
//  EMPTY  every dedicated store a new, empty memo allocates for itself (outside its work file) is yielded by
//         privateMemoryBuffers, and nothing else: exactly the two 8-byte keys.
//  USED   after sets and gets the two keys are still yielded, and the memo's version does not move for them; on a ledger
//         with the memo registered as a counted tables provider (as entity-runtime.ts registers it), the owned tables
//         bytes include the 16 bytes.
// Red on the parent (L2 commit): the empty memo yields nothing (the two 8-byte stores are missing), and the owned tables
// bytes are 16 short.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {KnownRootMemo} from '../src/known-root-memo.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-l4-')));
const root=c=>'0x'+c.repeat(64);

test('EMPTY: an empty memo yields every dedicated store it allocated for itself, and only those',()=>{
  const alloc=Buffer.alloc,mine=[];
  Buffer.alloc=function(n,...args){const b=alloc.call(this,n,...args);const stack=new Error().stack??'';
    if(stack.includes('known-root-memo.ts')&&!stack.includes('work-file.ts'))mine.push(b.buffer);return b;};
  let m;try{m=new KnownRootMemo(temp());}finally{Buffer.alloc=alloc;}
  const yielded=[...m.privateMemoryBuffers()].map(v=>v.buffer);
  m.close();
  assert.deepEqual({allocated:mine.map(b=>b.byteLength),yielded:yielded.map(b=>b.byteLength),allYielded:mine.every(b=>yielded.includes(b)),onlyThose:yielded.every(b=>mine.includes(b))},
    {allocated:[8,8],yielded:[8,8],allYielded:true,onlyThose:true});
});

test('USED: the keys stay in the inventory without moving the version; a counted tables provider owns their 16 bytes',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),m=new KnownRootMemo(temp(),l);
  l.registerCounted('knownRoots',()=>m.privateMemoryBuffers(),()=>m.memoryBackingVersion,'tables');
  for(let p=0;p<40;p++)m.set(p,root((p%16).toString(16)));
  const version=m.memoryBackingVersion;for(let p=0;p<40;p++)assert.equal(m.get(p),root((p%16).toString(16)));
  const stores=[...m.privateMemoryBuffers()],isKey=v=>v.byteLength===8&&v.buffer.byteLength===8;
  // The rows' and lookup's stores, plus the two 8-byte keys.
  let others=0;for(const b of new Set(stores.filter(v=>!isKey(v)).map(v=>v.buffer)))others+=b.byteLength;
  const owned=l.classifiedBacking().totals.tables;
  assert.deepEqual({eightByteStores:stores.filter(isKey).length,versionMovedByGets:m.memoryBackingVersion!==version,ownedTables:owned},
    {eightByteStores:2,versionMovedByGets:false,ownedTables:others+16});
  m.close();l.close();
});
