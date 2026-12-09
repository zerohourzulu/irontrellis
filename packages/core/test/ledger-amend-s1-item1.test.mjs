// MEM-01 AMEND-S1 item 1 (Builder, 18 Nov 2026): Astra's Stage 1 review (20261118T012649Z), item 1.
// Item 1 (DESIGN-02 s2.3 form 1): evidencePositions reads one registration-owned counter; an unchanged read costs no
//   child read at 1 and at 64 children; every structure under it moves the shared counter in lock step with its own.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {BackingVersion} from '../src/backing-version.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {EvidencePositionBacking} from '../src/evidence-position-backing.ts';
import {PagedLogicalRows} from '../src/paged-logical-rows.ts';
import {SelectorIndex} from '../src/selector-index.ts';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url));
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-amend-')));
const ok=()=>{};
const sha=n=>String(n%10).repeat(64);
const setOf=it=>new Set([...it].map(v=>v.buffer));
const same=(a,b)=>a.size===b.size&&[...a].every(x=>b.has(x));

class WalkEveryTime extends OwnerMemoryLedger{registerVersioned(name,provider,_version,line){this.register(name,provider,line);}}
/** Trust-the-counter vs walk-every-time, and "the buffer set moved => the counter moved". */
function differential(provider,version){
  const trusted=new OwnerMemoryLedger(),walked=new WalkEveryTime();
  trusted.registerCounted('p',provider,version,'tables');walked.registerVersioned('p',provider,version,'tables');
  let lastV=version(),lastSet=setOf(provider()),moves=0;
  return {check(label){
    trusted.sample();walked.sample();
    assert.deepEqual(trusted.classifiedBacking(),walked.classifiedBacking(),label);
    const v=version(),s=setOf(provider());
    assert.ok(Number.isSafeInteger(v)&&v>=lastV,label+': monotonic');
    if(!same(s,lastSet)){assert.notEqual(v,lastV,label+': buffer set changed without a counter move');moves++;}
    lastV=v;lastSet=s;
  },get moves(){return moves;}};
}

// ---- Item 1 ----
for(const n of [1,64])test(`item 1: an unchanged evidencePositions read reads no child and no store (${n} children)`,()=>{
  const e=new EvidencePositionBacking(temp(),new OwnerMemoryLedger(),ok,ok);
  for(let i=0;i<n;i++)e.index('ns'+i).set('k',[i,i+1]);
  let reads=0;
  const spy=o=>Object.defineProperty(o,'memoryBackingVersion',{configurable:true,get(){reads++;return 0;}});
  spy(e.store);for(const c of e.children){spy(c);spy(c.store);}
  const v1=e.memoryBackingVersion,v2=e.memoryBackingVersion;
  assert.equal(v1,v2);assert.equal(reads,0,'child or store readers called on an unchanged read');
});

test('item 1: PagedLogicalRows moves a shared counter in lock step with its own (scratch page, hash slab, close)',()=>{
  const shared=new BackingVersion(),rows=new PagedLogicalRows(temp(),new OwnerMemoryLedger(),shared);
  const d=differential(()=>rows.buffers(),()=>shared.value);
  const lock=label=>assert.equal(shared.value,rows.memoryBackingVersion,label+': shared and own counters differ');
  // 8,256 rows cross the 128-page hash slab boundary (64 rows per page).
  for(let i=0;i<8256;i++){rows.set(i,{offset:i,bytes:1,sha256:sha(i),sequence:i});if(i===0||i===8191||i===8192||i===8255){d.check('set '+i);lock('set '+i);}}
  rows.close();d.check('close');lock('close');assert.ok(d.moves>=3);
});

test('item 1: SelectorIndex moves a shared counter in lock step with its own (first page, redistribution, clear)',()=>{
  const shared=new BackingVersion(),idx=new SelectorIndex(undefined,new OwnerMemoryLedger(),shared);
  const d=differential(()=>idx.privateMemoryBuffers(),()=>shared.value);
  const lock=label=>assert.equal(shared.value,idx.memoryBackingVersion,label+': shared and own counters differ');
  const keys=[];const full=(row,key)=>Buffer.compare(keys[row],key);
  for(let i=0;i<700;i++){const k=Buffer.from('key-'+i);keys.push(k);idx.insert(k,i,full);if(i%25===0){d.check('insert '+i);lock('insert '+i);}}
  for(let i=0;i<700;i+=2){idx.delete(keys[i],full);if(i%50===0){d.check('delete '+i);lock('delete '+i);}}
  idx.clear();d.check('clear');lock('clear');assert.ok(d.moves>=4);
});

test('item 1: EvidencePositionBacking with 64 children: growth, child reset, root reset, compaction swap, close (differential)',()=>{
  const shared=new BackingVersion(),e=new EvidencePositionBacking(temp(),new OwnerMemoryLedger(),ok,ok,shared);
  const d=differential(()=>e.privateMemoryBuffers(),()=>e.memoryBackingVersion);
  assert.equal(e.memoryBackingVersion,shared.value,'the backing reads the shared counter');
  const idx=[];
  for(let i=0;i<64;i++){idx.push(e.index('ns'+i));d.check('child '+i+' added');}
  for(let i=0;i<64;i++){idx[i].set('k',[i]);d.check('child '+i+' first write');}
  const top=e.list('top');for(let i=0;i<300;i++){top.push(i);if(i%20===0)d.check('push '+i);}
  idx[3].clear();d.check('child reset swaps its store');idx[3].set('again',[1]);d.check('child set after reset');
  const small=e.children[10].store; // holds two keys, so deleting the 120 below crosses the compaction threshold
  for(let i=0;i<120;i++)small.set('c'+i,'v'+i);d.check('store fill');
  const before=small.workFileMetrics().publishedCompactions;
  for(let i=0;i<120;i++){small.delete('c'+i);d.check('store delete '+i);}
  assert.ok(small.workFileMetrics().publishedCompactions>before,'a compaction swap happened');
  e.reset();d.check('reset');e.reset();d.check('second reset');
  e.close();d.check('close');assert.equal(e.memoryBackingVersion,shared.value);
});

test('item 1: entity runtime registers evidencePositions on its own counter, not a walk of the backing', ()=>{
  const src=fs.readFileSync(path.join(here,'../src/entity-runtime.ts'),'utf8');
  assert.ok(/registerCounted\('evidencePositions',[^\n]*,\(\)=>this\.evidenceBackingVersion\.value,"tables"\)/.test(src),'source pattern missing');
  assert.ok(/new EvidencePositionBacking\([^\n]*this\.evidenceBackingVersion\);this\.evidenceBackingVersion\.bump\(\)/.test(src),'source pattern missing');
  const epb=fs.readFileSync(path.join(here,'../src/evidence-position-backing.ts'),'utf8');
  assert.ok(/get memoryBackingVersion\(\):number\{return this\.#shared\.value;\}/.test(epb),'source pattern missing');
});
