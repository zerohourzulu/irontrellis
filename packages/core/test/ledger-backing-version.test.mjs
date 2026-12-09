// MEM-01 stage 1 (Builder): exact change counters for owner-memory-ledger providers.
// 1. The counter contract (backing-version.ts).
// 2. An isolated control per converted provider: after every operation, a ledger that trusts the counter and a
//    ledger that walks the provider every time report identical classified backing, the audit passes, the counter
//    moved whenever the yielded buffer set moved, and it never went backwards.
// 3. Change during enumeration is refused, and a provider that forgets its counter is caught by the audit.
// 4. Whole-replay parity: a full combined replay reports identical ledger values (snapshot, classified backing,
//    classified samples, memory inputs) with counters trusted and with every provider walked (T-EQ-01).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {BackingVersion,CompositeBackingVersion,optionalBackingVersion} from '../src/backing-version.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {PackedLogicalRows} from '../src/packed-logical-rows.ts';
import {PackedShadowHashes} from '../src/packed-shadow-hashes.ts';
import {PeriodSelector} from '../src/period-selector.ts';
import {KnownRootMemo} from '../src/known-root-memo.ts';
import {PlannedRootTable} from '../src/planned-root-table.ts';
import {PagedAnchorList} from '../src/paged-anchor-list.ts';
import {AdmissionFactIndex} from '../src/admission-fact-index.ts';
import {EvidencePositionBacking} from '../src/evidence-position-backing.ts';
import {FileUndoBacking} from '../src/canonical-record-backing.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {tracked} from './support/tmp.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-bv-')));
const hash=n=>'0x'+String(n).padStart(64,'0');
const sha=n=>String(n%10).repeat(64);
const ok=()=>{};

class WalkEveryTime extends OwnerMemoryLedger{registerVersioned(name,provider,_version,line){this.register(name,provider,line);}}

/** Differential control for one provider: trust-the-counter vs walk-every-time. */
function control(provider,version){
  const trusted=new OwnerMemoryLedger(),walked=new WalkEveryTime();
  trusted.registerVersioned('p',provider,version,'tables');walked.registerVersioned('p',provider,version,'tables');
  let lastVersion=version(),lastSet=new Set([...provider()].map(v=>v.buffer)),steps=0,moves=0;
  const check=label=>{
    trusted.sample();walked.sample();
    assert.deepEqual(trusted.classifiedBacking(),walked.classifiedBacking(),label); // classifiedBacking runs the audit
    trusted.audit();
    const now=version(),set=new Set([...provider()].map(v=>v.buffer));
    assert.ok(Number.isSafeInteger(now)&&now>=lastVersion,label+': counter monotonic safe integer');
    const changed=set.size!==lastSet.size||[...set].some(b=>!lastSet.has(b));
    if(changed){assert.notEqual(now,lastVersion,label+': buffer set changed without a counter change');moves++;}
    assert.equal(version(),now,label+': reading twice is stable');
    lastVersion=now;lastSet=set;steps++;
  };
  check('initial');
  return {check,get moves(){return moves;},trusted,walked};
}

test('counter contract: BackingVersion and CompositeBackingVersion',()=>{
  const v=new BackingVersion();assert.equal(v.value,0);v.bump();v.bump();assert.equal(v.value,2);
  const c=new CompositeBackingVersion(),a={},b={};
  const r0=c.read([a,1]);assert.equal(c.read([a,1]),r0,'unchanged parts keep the value');
  const r1=c.read([a,2]);assert.ok(r1>r0,'a part version step changes it');
  const r2=c.read([b,2]);assert.ok(r2>r1,'an identity swap changes it');
  const r3=c.read([a,2]);assert.ok(r3>r2,'swapping back changes it again (compared with the last read)');
  const r4=c.read([a,2,b,0]);assert.ok(r4>r3,'a part added changes it');
  const r5=c.read([a,2]);assert.ok(r5>r4,'a part removed changes it');
  assert.equal(c.read([a,2]),r5);
});

test('control: optional swappable owner (entity runtime evidencePositions and shadowHashes wiring)',()=>{
  const counter=new CompositeBackingVersion();let owner;
  const k=control(function*(){if(owner!==undefined)yield*owner.buffers();},()=>optionalBackingVersion(counter,owner));
  owner=new PackedShadowHashes(ok);k.check('present, empty');
  for(let i=0;i<40;i++){owner.append(hash(i));k.check('grow '+i);}
  const first=owner;owner=new PackedShadowHashes(ok);owner.append(hash(1));k.check('replaced');
  owner=first;k.check('swapped back');owner=undefined;k.check('absent');assert.ok(k.moves>=5);
});

test('control: PackedLogicalRows (add, close)',()=>{
  const rows=new PackedLogicalRows(),k=control(()=>rows.buffers(),()=>rows.memoryBackingVersion);
  for(let i=0;i<200;i++){rows.set(i,{offset:i,bytes:1,sha256:sha(i),sequence:i});k.check('set '+i);}
  for(let i=0;i<70;i++){rows.delete(i);k.check('delete '+i);} // delete keeps the segment: no set change
  rows.set(10,{offset:1,bytes:2,sha256:sha(3),sequence:4});k.check('replace');
  rows.close();k.check('close');assert.ok(k.moves>=4);
});

test('control: PackedShadowHashes (add, close)',()=>{
  const h=new PackedShadowHashes(ok),k=control(()=>h.buffers(),()=>h.memoryBackingVersion);
  for(let i=0;i<70;i++){h.append(hash(i));k.check('append '+i);}
  h.close();k.check('close');assert.ok(k.moves>=5);
});

test('control: PeriodSelector (add, remove, remove-plus-add, clear by emptying, close)',()=>{
  const s=new PeriodSelector(),k=control(()=>s.privateMemoryBuffers(),()=>s.memoryBackingVersion);
  for(let i=0;i<600;i++){s.add('b'+(i%7),i);k.check('add '+i);}
  for(let i=0;i<300;i++){s.delete('b'+(i%7),i);k.check('delete '+i);}
  for(let i=0;i<300;i++){s.add('c'+(i%5),1000+i);k.check('re-add '+i);}
  for(let i=300;i<600;i++){s.delete('b'+(i%7),i);k.check('delete '+i);}
  for(let i=0;i<300;i++){s.delete('c'+(i%5),1000+i);k.check('empty '+i);}
  s.add('d',1);k.check('add after empty');s.close();k.check('close');assert.ok(k.moves>=4);
});

test('control: KnownRootMemo (add, replace, close)',()=>{
  const m=new KnownRootMemo(temp(),new OwnerMemoryLedger()),k=control(()=>m.privateMemoryBuffers(),()=>m.memoryBackingVersion);
  for(let i=0;i<300;i++){m.set(i,hash(i));k.check('set '+i);}
  for(let i=0;i<50;i++){m.set(i,hash(i+1));k.check('replace '+i);}
  m.close();k.check('close');assert.ok(k.moves>=4);
});

test('control: PlannedRootTable (fixed buffers, close)',()=>{
  const positions=new Float64Array([0,5,9]);let head=-1;
  const t=new PlannedRootTable(positions,3,ok,()=>head),k=control(()=>t.privateMemoryBuffers(),()=>t.memoryBackingVersion);
  for(let i=0;i<10;i++){head=i;t.append(hash(i));t.set(i,hash(i+100));k.check('append '+i);}
  t.close();k.check('close');assert.ok(k.moves>=1);
});

test('control: PagedAnchorList (append, close)',()=>{
  const a=new PagedAnchorList(temp(),new OwnerMemoryLedger(),ok,ok,ok),k=control(()=>a.privateMemoryBuffers(),()=>a.memoryBackingVersion);
  for(let i=0;i<300;i++){a.append({position:i,head:{n:i}});k.check('append '+i);}
  a.close();k.check('close');assert.ok(k.moves>=2);
});

// Key and value descriptor rows always grow together (a fresh key sets both), so dropping either one from the
// counter cannot change what this class yields through its API; both stay in the counter by contract.
test('control: AdmissionFactIndex (add, replace value, close)',()=>{
  const f=new AdmissionFactIndex(temp(),new OwnerMemoryLedger());
  const k=control(function*(){yield*f.descriptorBuffers();yield*f.lookup.privateMemoryBuffers();},()=>f.memoryBackingVersion);
  for(let i=0;i<300;i++){f.set(JSON.stringify(['a'+i,'b']),{offset:i,bytes:1,entries:1,sha256:sha(i)});k.check('set '+i);}
  for(let i=0;i<30;i++){f.set(JSON.stringify(['a'+i,'b']),{offset:i,bytes:2,entries:2,sha256:sha(i+1)});k.check('replace '+i);}
  f.close();k.check('close');assert.ok(k.moves>=3);
});

test('control: EvidencePositionBacking (children, store swap on reset, shared ledger, close)',()=>{
  const e=new EvidencePositionBacking(temp(),new OwnerMemoryLedger(),ok,ok),k=control(()=>e.privateMemoryBuffers(),()=>e.memoryBackingVersion);
  const top=e.list('top');for(let i=0;i<200;i++){top.push(i);k.check('push '+i);}
  const idx=e.index('ns');k.check('child added');
  for(let i=0;i<40;i++){idx.set('k'+i,[i,i+1,i+2]);k.check('child set '+i);}
  idx.clear();k.check('child reset swaps its store');
  idx.set('again',[1]);k.check('child set after reset');
  e.reset();k.check('reset swaps the store');
  e.close();k.check('close');assert.ok(k.moves>=4);
});

test('control: FileUndoBacking (segment add, close)',()=>{
  const u=new FileUndoBacking(temp(),{},new OwnerMemoryLedger()),k=control(()=>u.privateMemoryBuffers(),()=>u.memoryBackingVersion);
  for(let i=0;i<4100;i++){u.set(i,[]);if(i%512===0||i>=4094)k.check('set '+i);}
  u.close();k.check('close');assert.ok(k.moves>=3);
});

test('control: CompactRecordStore tables and bodies (add, delete, eviction to disk, close)',()=>{
  const s=new CompactRecordStore({tempParent:temp(),bodyBudgetBytes:64*1024,slabBytes:16*1024});
  const t=control(()=>s.privateTableBuffers(),()=>s.tableBackingVersion),b=control(()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion);
  const both=l=>{t.check(l);b.check(l);};
  // 4,200 rows cross the 4,096-row segment boundary; check every put around it so an order-index split cannot
  // mask the segment step.
  for(let i=0;i<4200;i++){s.put('authority','k'+String(i).padStart(5,'0'),{n:i,pad:'x'.repeat(100)});if(i%200===0||(i>=4090&&i<=4100))both('put '+i);}
  s.commit();both('commit');
  for(let i=0;i<4200;i+=2){s.delete('authority','k'+String(i).padStart(5,'0'));if(i%400===0)both('delete '+i);}
  for(let i=0;i<400;i++){s.put('authority','z'+i,{n:i});if(i%40===0)both('re-add '+i);}
  s.close();both('close');assert.ok(t.moves>=3&&b.moves>=2);
});

test('change during enumeration is refused (OWNER_LEDGER_VERSION_CHANGED)',()=>{
  const rows=new PackedLogicalRows(),l=new OwnerMemoryLedger();
  l.registerVersioned('p',function*(){yield*rows.buffers();rows.set(rows.metrics().descriptorHighwater+64,{offset:0,bytes:1,sha256:sha(1),sequence:0});},()=>rows.memoryBackingVersion,'tables');
  rows.set(0,{offset:0,bytes:1,sha256:sha(0),sequence:0});
  assert.throws(()=>l.sample(),/OWNER_LEDGER_VERSION_CHANGED|FACTS_UNAVAILABLE/);
});

test('a provider that changes its buffers without its counter is caught by the audit (OWNER_LEDGER_AUDIT_MISMATCH)',()=>{
  const buffers=[Buffer.alloc(8)],l=new OwnerMemoryLedger();
  l.registerVersioned('liar',()=>buffers,()=>0,'tables');l.sample();
  buffers.push(Buffer.alloc(8));
  assert.throws(()=>l.audit(),/OWNER_LEDGER_AUDIT_MISMATCH/);
  assert.throws(()=>l.snapshot(),/OWNER_LEDGER_AUDIT_MISMATCH/,'external reports run the audit');
  assert.throws(()=>l.classifiedAllocationSamples(),/OWNER_LEDGER_AUDIT_MISMATCH/);
  assert.throws(()=>l.classifiedBacking(),/OWNER_LEDGER_AUDIT_MISMATCH/);
  const r=new OwnerMemoryLedger(),ab=new ArrayBuffer(8,{maxByteLength:16});r.registerVersioned('resizable',()=>[new Uint8Array(ab)],()=>0,'tables');r.sample();
  assert.throws(()=>r.audit(),/OWNER_LEDGER_AUDIT_MISMATCH/,'a versioned provider may not yield a resizable buffer');
});

function history(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return {file,events:events.length};
}
function replayReports(file,ledger,storeOptions){
  const fd=fs.openSync(file,'r');
  try{
    const replay=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,plannedRoots:[0],storeOptions:{tempParent:temp(),...storeOptions}});
    try{
      const reports={snapshot:ledger.snapshot(),backing:ledger.classifiedBacking(),samples:ledger.classifiedAllocationSamples(),inputs:replay.memoryInputs(),planning:replay.planningSamples,root:replay.withRead(()=>replay.store.verifiedRoot())};
      return JSON.parse(JSON.stringify(reports,(_k,v)=>typeof v==='bigint'?String(v):v));
    }finally{replay.recordView?.close();}
  }finally{fs.closeSync(fd);}
}
for(const [label,storeOptions] of [['default body budget',{}],['every body on disk',{bodyBudgetBytes:0}]]){
  test('T-EQ-01 parity, '+label+': a full combined replay reports identical ledger values with counters trusted and with every provider walked',()=>{
    const h=history();assert.ok(h.events>100);
    const trusted=replayReports(h.file,new OwnerMemoryLedger(),storeOptions),walked=replayReports(h.file,new WalkEveryTime(),storeOptions);
    assert.deepEqual(trusted,walked);
    assert.ok(trusted.samples.samples>0);
  });
}
