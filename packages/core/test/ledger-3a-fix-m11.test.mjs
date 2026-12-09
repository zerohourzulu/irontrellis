// MEM-01 Stage 3A, fix M11 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). Q1; the 3A overlap and
// accounting evidence (G2/G4). IndexedEventBacking.append copied encodeLine's whole line into a dedicated store while the
// encoder's own object (needed for its hash) kept the original reachable: two line-sized stores at a boundary whose
// scratch scope reported one. Now a line of at least Buffer.poolSize/2 bytes is the encoder's own whole allocation and is
// adopted, so the store the ledger sees IS the encoder's (an independent observation: Buffer.from's result, intercepted);
// a pooled-size line is copied (its original stays inside the shared pool slab). Appended bytes, record hash and the
// scratch peak are compared with an independent encodeLine and with the base (aa004ae) peak rule (one line-sized store).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {encodeLine} from '../src/store.ts';
import {FORMAT2,LINE_LIMIT} from '../src/s1/foundation.ts';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_GOLDACL = process.platform === "win32" && "the pinned figures are Linux figures; on Windows each new work-file folder adds the ACL-note scopes and bytes of f21 section 3A";

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-m11-')));
/** An event of about n encoded bytes (protocol strings are at most 4,096 bytes, so the body is a list of them). */
const event=n=>({id:'event:m11-'+n,type:'PRINCIPAL_CREATED',timestamp:1,data:{blob:Array.from({length:Math.max(1,Math.floor(n/4002))},(_,i)=>(i%10+'').repeat(n<4000?n:4000))}});
/** Runs one append; records every store Buffer.from returned for a string during it, and the stores of the append's scratch. */
function appendObserved(ledger,e){
  const backing=new IndexedEventBacking(temp(),()=>{},ledger);backing.bindReplayMetadata();
  const fromStores=[],scratch=[],originalFrom=Buffer.from,originalScratch=ledger.withScratch;
  Buffer.from=function(value,...rest){const out=originalFrom.call(this,value,...rest);if(typeof value==='string')fromStores.push(out);return out;};
  ledger.withScratch=function(text,buffers,operation,line){if(/at IndexedEventBacking\.append /.test(new Error().stack??''))scratch.push(...buffers);return originalScratch.call(this,text,buffers,operation,line);};
  try{backing.append(e);}finally{Buffer.from=originalFrom;ledger.withScratch=originalScratch;}
  return {backing,fromStores,scratch};
}
test('M11 near-limit line: the store shown to the ledger is the encoder\'s own allocation (one line-sized store); bytes, hash and scratch peak as the base',{ skip: WIN_SKIP_GOLDACL }, ()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),e=event(LINE_LIMIT-65536),expected=encodeLine(FORMAT2,null,e,0);
  assert.ok(expected.bytes.length>LINE_LIMIT-131072&&expected.bytes.length<=LINE_LIMIT+1,'within 128 KiB of the limit: '+expected.bytes.length);
  const {backing,fromStores,scratch}=appendObserved(l,e);
  const encoded=fromStores.filter(b=>b.length===expected.bytes.length);assert.equal(encoded.length,1,'the encoder made one line-sized buffer');
  assert.equal(scratch.length,1);assert.equal(scratch[0].buffer,encoded[0].buffer,'the scratch store is the encoder\'s store: no second line-sized copy');
  assert.ok(Buffer.from(backing.file.read(0,expected.bytes.length)).equals(expected.bytes),'appended bytes');
  assert.doesNotThrow(()=>backing.registerHash(expected.recordHash),'record hash');
  assert.equal(l.snapshot().scratchBackingBytesPeak,expected.bytes.length,'scratch peak: one line (as at aa004ae, whose scope showed the encoder\'s buffer itself)');
  backing.close();l.close();
});
// 3B S3d (D40-S3d-1): a line of at most 2,048 bytes is now copied into a slot of the ledger's scratch pool, not a dedicated
// store: the view is exact, its store is a 16 KiB slab (never the Buffer.poolSize pool slab), and the scratch peak counts the
// whole slab (D40-S2-3). Bytes and hash are unchanged.
test('M11 pooled-size line: copied into a slot of the scratch pool (exact view of a 16 KiB slab, not the Buffer.poolSize pool slab); bytes and hash unchanged',{ skip: WIN_SKIP_GOLDACL }, ()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),e=event(100),expected=encodeLine(FORMAT2,null,e,0);
  assert.ok(expected.bytes.length<=2048,'a slot-sized line');
  const {backing,scratch}=appendObserved(l,e);
  assert.equal(scratch.length,1);assert.equal(scratch[0].byteLength,expected.bytes.length,'an exact view');assert.equal(scratch[0].buffer.byteLength,16384,'of a scratch slab');assert.notEqual(scratch[0].buffer.byteLength,Buffer.poolSize);
  assert.ok(Buffer.from(backing.file.read(0,expected.bytes.length)).equals(expected.bytes));assert.doesNotThrow(()=>backing.registerHash(expected.recordHash));
  assert.equal(l.snapshot().scratchBackingBytesPeak,16384,'D40-S2-3: the whole slab');
  backing.close();l.close();
});
// Review 3A-02 finding 10 (Low; Coordinator RULINGS-10): the cutoff is Buffer.poolSize/2 (H). Encoded lines of exactly H-1, H
// and H+1 bytes: below H the encoder's line is a slice of the shared pool slab (Buffer.poolSize bytes) and the ledger sees an
// exact dedicated copy; at and above H the encoder's line is its own whole allocation and is adopted. Bytes, record hash and
// the scratch peak (one line) at each.
/** An event whose encoded first line is exactly n bytes (the last protocol string is lengthened or shortened to fit). */
function eventOfLength(n){
  const strings=Array.from({length:Math.ceil(n/4000)},()=>'7'.repeat(4000));
  for(let round=0;round<8;round++){const e={id:'event:m11-boundary',type:'PRINCIPAL_CREATED',timestamp:1,data:{blob:strings}},d=n-encodeLine(FORMAT2,null,e,0).bytes.length;if(d===0)return e;
    const last=strings.length-1,want=strings[last].length+d;if(want<1){strings.pop();continue;}if(want>4096){strings.push('7');continue;}strings[last]='7'.repeat(want);}
  throw new Error('no event of '+n+' encoded bytes');
}
const H=Buffer.poolSize>>>1;
for(const [n,adopted] of [[H-1,false],[H,true],[H+1,true]])
test(`delta finding 10: an encoded line of ${n} bytes (Buffer.poolSize/2 ${n<H?'- 1':n===H?'exactly':'+ 1'}): ${adopted?'the encoder\'s own store is adopted':'a pooled slice, copied into an exact dedicated store'}`,{ skip: WIN_SKIP_GOLDACL }, ()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),e=eventOfLength(n),expected=encodeLine(FORMAT2,null,e,0);assert.equal(expected.bytes.length,n);
  const {backing,fromStores,scratch}=appendObserved(l,e);
  const encoded=fromStores.filter(b=>b.length===n);assert.equal(encoded.length,1,'the encoder made one line-sized buffer');
  assert.equal(encoded[0].buffer.byteLength,adopted?n:Buffer.poolSize,adopted?'its own whole allocation':'a slice of the pool slab');
  assert.equal(scratch.length,1);
  if(adopted)assert.equal(scratch[0].buffer,encoded[0].buffer,'adopted: no second line-sized store');
  else{assert.notEqual(scratch[0].buffer,encoded[0].buffer);assert.equal(scratch[0].buffer.byteLength,n,'an exact dedicated copy');}
  assert.ok(Buffer.from(backing.file.read(0,n)).equals(expected.bytes),'appended bytes');assert.doesNotThrow(()=>backing.registerHash(expected.recordHash),'record hash');
  assert.equal(l.snapshot().scratchBackingBytesPeak,n,'scratch peak: one line');
  backing.close();l.close();
});
