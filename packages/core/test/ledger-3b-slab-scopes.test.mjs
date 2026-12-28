// MEM-01 3B commit S2 (3B note 01 §2.2-§2.6, §5 row S2; RULINGS-09 Q2, Q3; S1 review 01, open question 1 and R5).
// The ledger side of the slab allocator: the stage-3A 'slabPool' provider and its grants, withScratchSlots, and the pin of
// the slab set during a stable read frame. No call site uses withScratchSlots yet (S3a-d move them), so every existing
// ledger output is unchanged at this commit; these rows drive the new path directly.
// Rows:
//  SL-2   release, force a drop, show the old view: stage-3A test build OWNER_LEDGER_SHARED_BACKING; option-off as head.
//  A1     slot views are live subviews of a whole slab the ledger's own provider grants; each slab counted once, as owned
//         'buffers'; a slot view of another ledger's pool has no grant there; an oversized source is an exact dedicated
//         store; the option-off twin registers nothing.
//  A1b    every exit releases every slot: an operation fault, an observer (provider) fault at the entry and at the exit
//         sample; the primary error stays, no scope, slot or fallback is left, and the next scope works.
//  PIN    a stable frame pins the slab set: growth inside it is a counted dedicated fallback (no
//         OWNER_LEDGER_STABLE_BACKING_CHANGED); a drop waits for the frame to end; contrast: an unpinned counted pool fails.
//  R5     the pool closes only after every slab scope (and frame) has ended.
//  Q3     the census is the oracle for the slab-changed figures.
// D40 rows (resource fields only, D42; RULINGS-09 Q2 and Q3; none changes at S2, they change when S3 moves call sites):
//  D40-S2-1 option-off ledgers: the empty slab reserve (at most 8 x 16 KiB, census reserveBytes) is untracked; a slab is
//           counted only while a scope shows one of its slots, as activeScratchBackingBytes and on the scope's line.
//  D40-S2-2 stage-3A ledgers: pooled scratch bytes are owned 'buffers' (trackedOwnedBackingBytes, classified buffers line,
//           classifiedBacking totals.buffers), equal to census slabBytes; owned bytes rise by at most 1 MiB.
//  D40-S2-3 both: a scope that shows a slot counts its whole 16 KiB slab in activeScratchBackingBytes and
//           scratchBackingBytesPeak (census: 16 KiB per distinct slab shown), not the slot's length.
// Contrasts: each row is red on 34dd178 (no withScratchSlots, no pin); the mutants are listed in the commit message.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SlabPool} from '../src/slab-pool.ts';
import {ALLOCATION_ORIGINS} from '#test-seams';

const SLAB=16*1024;
const shared=e=>e instanceof Error&&e.message==='OWNER_LEDGER_SHARED_BACKING'&&e.code===undefined&&!Object.hasOwn(e,'position');
const changed=e=>e instanceof Error&&e.message==='OWNER_LEDGER_STABLE_BACKING_CHANGED';
const ledger3a=()=>new OwnerMemoryLedger({stage3A:true});
const ledgerOff=()=>new OwnerMemoryLedger();
const bytes=(n,v)=>new Uint8Array(n).fill(v);
/** Names registered on each ledger (registerCounted goes through register). */
const P=OwnerMemoryLedger.prototype,originalRegister=P.register,registered=new WeakMap();
P.register=function(name,provider,line){let l=registered.get(this);if(!l)registered.set(this,l=[]);l.push(String(name));return originalRegister.call(this,name,provider,line);};
test.after(()=>{P.register=originalRegister;});
const names=l=>(registered.get(l)??[]).filter(n=>n==='slabPool');

// ---------- SL-2 ----------
/** Nine 2,048-byte slots: eight fill slab A, the ninth opens slab B. Releasing them in order makes A the reserve and drops B. */
const nine=()=>Array.from({length:9},(_,i)=>bytes(2048,i+1));
test('SL-2 stage-3A: release, force a drop, show the old view: OWNER_LEDGER_SHARED_BACKING, the operation does not run',()=>{
  const l=ledger3a();let stale;
  l.withScratchSlots('',nine(),'buffers',views=>{assert.equal(new Set(views.map(v=>v.buffer)).size,2);assert.equal(l.slabCensus().slabs,2);stale=views[8];});
  assert.equal(l.slabCensus().slabs,1,'the second slab dropped at release; the first is the reserve');
  assert.throws(()=>l.withScratch('',[stale],()=>assert.fail('the operation must not run'),'buffers'),shared);
  assert.equal(l.sample().activeScratchScopes,0);
});
test('SL-2 option-off: the same stale view is accepted as at head (no origin check) and counted as scratch only',()=>{
  const l=ledgerOff();let stale;
  l.withScratchSlots('',nine(),'buffers',views=>{stale=views[8];});
  assert.equal(l.slabCensus().slabs,1);
  const s=l.withScratch('',[stale],()=>l.sample(),'buffers');
  assert.equal(s.trackedOwnedBackingBytes,0);assert.equal(s.activeScratchBackingBytes,SLAB);assert.equal(s.ownedAndScratchBackingBytes,SLAB);
});

// ---------- A1 ----------
test('A1 stage-3A: slot views are live subviews granted by the ledger\'s own slabPool provider; each slab counted once as owned buffers (census oracle, Q3)',()=>{
  const l=ledger3a();
  const inside=l.withScratchSlots('t',['héllo',bytes(16,3),bytes(17,4),'x'.repeat(2048)],'buffers',views=>{
    assert.deepEqual(views.map(v=>v.byteLength),[6,16,17,2048]);
    assert.equal(views[0].toString('utf8'),'héllo');assert.deepEqual([...views[1]],new Array(16).fill(3));assert.deepEqual([...views[2]],new Array(17).fill(4));assert.equal(views[3].toString(),'x'.repeat(2048));
    assert.ok(views.every(v=>v.byteLength<v.buffer.byteLength),'slot views are subviews of a slab');
    const c=l.slabCensus(),s=l.sample(),k=l.classifiedBacking(),a=l.classifiedAllocationSamples();
    return {c,s,k,a,shown:new Set(views.map(v=>v.buffer)).size};
  });
  const {c,s,k,a,shown}=inside;
  assert.equal(c.slabs,3,'classes 16, 32 and 2048');assert.equal(shown,3);
  assert.equal(s.trackedOwnedBackingBytes,c.slabBytes);assert.equal(s.trackedOwnedBackingCount,c.slabs);
  assert.equal(s.activeScratchBackingBytes,shown*SLAB,'D40-S2-3: whole slabs');assert.equal(s.ownedAndScratchBackingBytes,c.slabBytes,'D40-S2-2: scratch slabs are owned');
  assert.equal(k.totals.buffers,c.slabBytes);assert.equal(k.buffers,c.slabs);assert.equal(a.current.buffers,c.slabBytes);
  const after=l.sample(),c2=l.slabCensus();
  assert.equal(c2.liveSlotBytes,0);assert.equal(c2.reserveBytes,c2.slabBytes);
  assert.equal(after.trackedOwnedBackingBytes,c2.slabBytes,'the reserve is owned on stage-3A');assert.equal(after.activeScratchBackingBytes,0);
  for(let i=0;i<5;i++)l.withScratchSlots('',['again'],'buffers',()=>{});
  assert.deepEqual(names(l),['slabPool'],'registered once, by the first scope');
});
test('A1 option-off twin: no registration (the provider-walk control); slabs count only while shown; the reserve is untracked (D40-S2-1)',()=>{
  const l=ledgerOff();
  const s=l.withScratchSlots('',['abc',bytes(2048,1)],'staging',views=>{assert.equal(views[0].toString(),'abc');return [l.sample(),l.classifiedAllocationSamples().current];});
  assert.deepEqual(names(l),[]);
  assert.equal(s[0].trackedOwnedBackingBytes,0);assert.equal(s[0].activeScratchBackingBytes,2*SLAB);assert.equal(s[0].ownedAndScratchBackingBytes,2*SLAB);assert.equal(s[1].staging,2*SLAB);
  const after=l.sample();assert.equal(after.trackedOwnedBackingBytes,0);assert.equal(after.ownedAndScratchBackingBytes,0);
  assert.equal(l.slabCensus().reserveBytes,2*SLAB,'the reserve exists, untracked');assert.equal(l.classifiedBacking().allocatedBytes,0);
});
test('A1: a slot view of another ledger\'s pool has no grant there (stage-3A refuses; option-off accepts as head)',()=>{
  const a=ledger3a(),b=ledger3a(),off=ledgerOff();
  a.withScratchSlots('',['foreign'],'buffers',([v])=>{
    assert.throws(()=>b.withScratch('',[v],()=>assert.fail('the operation must not run'),'buffers'),shared);
    assert.equal(off.withScratch('',[v],()=>off.sample().activeScratchBackingBytes,'buffers'),SLAB);
  });
});
test('A1: a source over 2,048 bytes is one exact dedicated store, accepted whole and counted as scratch, not as a slab',()=>{
  const l=ledger3a();
  const s=l.withScratchSlots('',[bytes(2049,9)],'buffers',([v])=>{assert.equal(v.byteOffset,0);assert.equal(v.buffer.byteLength,2049);return l.sample();});
  assert.equal(s.trackedOwnedBackingBytes,0);assert.equal(s.activeScratchBackingBytes,2049);
  const c=l.slabCensus();assert.equal(c.slabs,0);assert.equal(c.fallbackCount,1);assert.equal(c.capFallbackCount,0);assert.equal(c.liveFallbacks,0);
});

// ---------- A1b ----------
const clean=(l)=>{const c=l.slabCensus();assert.equal(c.liveSlotBytes,0,'no live slot');assert.equal(c.liveFallbacks,0,'no live fallback');assert.equal(l.sample().activeScratchScopes,0,'no scope left');};
for(const [label,make] of [['stage-3A',ledger3a],['option-off',ledgerOff]]){
  test('A1b '+label+': an operation fault stays primary; every slot is released and poisoned in the test build',()=>{
    const l=make();let kept;
    assert.throws(()=>l.withScratchSlots('',['abc',bytes(4096,2)],'buffers',views=>{kept=views[0];throw Error('OP_FAULT');}),e=>e instanceof Error&&e.message==='OP_FAULT'&&e.cleanupErrors===undefined&&!Object.hasOwn(e,'position'));
    clean(l);assert.deepEqual([...kept],[0xa5,0xa5,0xa5],'the released slot was poisoned');
    assert.equal(l.withScratchSlots('',['next'],'buffers',([v])=>v.toString()),'next');
  });
  test('A1b '+label+': an observer fault at the entry sample: primary OBSERVER_FAULT, the operation does not run, nothing is left',()=>{
    const l=make();let arm=false,ran=false;
    l.withProvider(function*(){if(arm){arm=false;throw Error('OBSERVER_FAULT');}},()=>{
      arm=true;
      assert.throws(()=>l.withScratchSlots('',['abc','def'],'buffers',()=>{ran=true;}),e=>e instanceof Error&&e.message==='OBSERVER_FAULT'&&!Object.hasOwn(e,'position'));
    },'tables');
    assert.equal(ran,false);clean(l);
    assert.equal(l.withScratchSlots('',['next'],'buffers',([v])=>v.toString()),'next','no stray grant or refusal');
  });
  test('A1b '+label+': an observer fault at the exit sample after the operation: primary OBSERVER_FAULT, every slot released',()=>{
    const l=make();let arm=false;
    l.withProvider(function*(){if(arm){arm=false;throw Error('OBSERVER_FAULT');}},()=>{
      assert.throws(()=>l.withScratchSlots('',['abc',bytes(3000,1)],'buffers',()=>{arm=true;return 1;}),e=>e instanceof Error&&e.message==='OBSERVER_FAULT');
    },'tables');
    clean(l);
  });
}
test('A1b: every byte is written: a reused slot holds exactly the new source, never earlier bytes',()=>{
  const l=ledger3a();let first;
  l.withScratchSlots('',[bytes(40,0xff)],'buffers',([v])=>{first=[v.buffer,v.byteOffset];});
  const source=Uint8Array.from({length:34},(_,i)=>i+1);
  l.withScratchSlots('',[source,'é€'],'buffers',([v,w])=>{assert.deepEqual([v.buffer,v.byteOffset],first,'the same 64-byte slot is reused');
    assert.deepEqual([...v],[...source]);assert.deepEqual([...w],[...Buffer.from('é€','utf8')]);});
});

// ---------- PIN (stable read frames) ----------
for(const [label,make] of [['stage-3A',ledger3a],['option-off',ledgerOff]]){
  test('PIN '+label+': the first allocation ever, inside a stable frame on an empty pool, is a counted dedicated fallback; no OWNER_LEDGER_STABLE_BACKING_CHANGED',()=>{
    const l=make();
    const got=l.withStableBacking(()=>l.withScratchSlots('',['key'],'buffers',([v])=>{assert.equal(v.byteOffset,0);assert.equal(v.buffer.byteLength,3);return v.toString();}));
    assert.equal(got,'key');
    let c=l.slabCensus();assert.equal(c.slabs,0);assert.equal(c.pinnedFallbackCount,1);assert.equal(c.fallbackCount,1);assert.equal(c.capFallbackCount,0);
    assert.deepEqual(names(l),[],'nothing registered inside the frame');
    l.withScratchSlots('',['key'],'buffers',()=>{});
    c=l.slabCensus();assert.equal(c.slabs,1,'outside the frame the pool grows');assert.equal(c.pinnedFallbackCount,1);
    assert.deepEqual(names(l),label==='stage-3A'?['slabPool']:[]);
    // A frame with a free slot available reuses it: no fallback.
    l.withStableBacking(()=>l.withScratchSlots('',['k2'],'buffers',([v])=>assert.equal(v.buffer.byteLength,SLAB)));
    assert.equal(l.slabCensus().pinnedFallbackCount,1);
  });
  test('PIN '+label+': a full class inside a frame takes a counted fallback; the slab set and the owned figures are unchanged at the exit check',()=>{
    const l=make();
    l.withScratchSlots('',Array.from({length:8},()=>bytes(2048,1)),'buffers',()=>{
      const before=l.sample();
      l.withStableBacking(()=>l.withScratchSlots('',[bytes(2000,2)],'buffers',([v])=>{assert.equal(v.buffer.byteLength,2000);}));
      assert.equal(l.slabCensus().slabs,1);assert.equal(l.slabCensus().pinnedFallbackCount,1);
      assert.equal(l.sample().trackedOwnedBackingBytes,before.trackedOwnedBackingBytes);
      l.withScratchSlots('',[bytes(2000,2)],'buffers',()=>{});
      assert.equal(l.slabCensus().slabs,2,'outside the frame the class grows a slab; at release it becomes the class reserve');
    });
  });
}
test('PIN stage-3A without the origin reader (the production check path): growth of a registered pool inside a frame raises no OWNER_LEDGER_STABLE_BACKING_CHANGED',()=>{
  // The test build's origin reader would refuse an ungranted new slab inside the frame first (SHARED_BACKING); without it
  // the frame's own exit check is what a missing pin trips.
  const has=Object.getOwnPropertyDescriptor(ALLOCATION_ORIGINS,'has');let l;
  try{delete ALLOCATION_ORIGINS.has;l=ledger3a();}finally{Object.defineProperty(ALLOCATION_ORIGINS,'has',has);}
  l.withScratchSlots('',Array.from({length:8},()=>bytes(2048,1)),'buffers',()=>{
    const v=l.withStableBacking(()=>l.withScratchSlots('',[bytes(2048,2)],'buffers',([w])=>w.buffer.byteLength));
    assert.equal(v,2048,'a dedicated fallback');assert.equal(l.slabCensus().slabs,1);
  });
  assert.deepEqual(names(l),['slabPool']);
});
test('PIN contrast: a counted slab pool that is not pinned changes the owned set inside the frame: OWNER_LEDGER_STABLE_BACKING_CHANGED',()=>{
  const l=ledger3a(),pool=new SlabPool();l.registerCounted('rawPool',()=>pool.privateMemoryBuffers(),()=>pool.memoryBackingVersion,'buffers');l.sample();
  assert.throws(()=>l.withStableBacking(()=>{pool.allocate(8).release();}),changed);
});
test('PIN pool: a drop while pinned waits for the last unpin; the version and the slab set do not move until then',()=>{
  const pool=new SlabPool(),slots=Array.from({length:9},()=>pool.allocate(2048));
  const reserve=slots.slice(0,8),tail=slots[8];
  for(const s of reserve)s.release();assert.equal(pool.census().slabs,2,'A is the reserve, B holds one slot');
  const v=pool.memoryBackingVersion,stores=[...pool.privateMemoryBuffers()];
  pool.pin();pool.pin();tail.release();
  assert.equal(pool.memoryBackingVersion,v);assert.deepEqual([...pool.privateMemoryBuffers()],stores);assert.equal(pool.census().slabs,2);
  pool.dropEmptySlabs();assert.equal(pool.census().slabs,2,'a trim waits too');
  const again=pool.allocate(2048);assert.ok(stores.some(b=>b.buffer===again.view.buffer),'an empty slab stays usable while pinned');again.release();
  pool.unpin();assert.equal(pool.census().slabs,2,'still pinned once');
  pool.unpin();assert.equal(pool.census().slabs,0,'the deferred drop and the trim ran at the last unpin');assert.ok(pool.memoryBackingVersion>v);
  assert.throws(()=>pool.unpin(),{message:'SLAB_POOL_PIN'});
});
test('PIN pool: at the last unpin a deferred empty slab becomes the reserve when the class has none, as its release would have',()=>{
  const pool=new SlabPool(),a=Array.from({length:8},()=>pool.allocate(2048)),b=pool.allocate(2048);
  pool.pin();for(const s of a)s.release();b.release();
  assert.equal(pool.census().slabs,2);
  pool.unpin();const c=pool.census();assert.equal(c.slabs,1);assert.equal(c.reserveBytes,SLAB);
});
test('PIN stage-3A: a slab drop that would fall inside a frame waits for its end (ledger close inside the frame), and the exit check passes',()=>{
  const l=ledger3a();l.withScratchSlots('',['abc'],'buffers',()=>{});assert.equal(l.slabCensus().slabs,1);
  l.withStableBacking(()=>{l.close();assert.equal(l.slabCensus().slabs,1,'pinned: no drop inside the frame');});
  assert.equal(l.slabCensus().slabs,0,'dropped once the frame ended');assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
});

// ---------- R5 ----------
for(const [label,make] of [['stage-3A',ledger3a],['option-off',ledgerOff]])
test('R5 '+label+': a ledger closed inside a slab scope closes its pool after the scope ends; no SLAB_SLOT_RELEASED; later scopes copy to dedicated stores',()=>{
  const l=make();
  l.withScratchSlots('',['abc',bytes(64,1)],'buffers',()=>{l.close();assert.equal(l.slabCensus().slabs,2,'still open while the scope is active');});
  assert.equal(l.slabCensus().slabs,0);
  assert.equal(l.withScratchSlots('',['after'],'buffers',([v])=>{assert.equal(v.byteOffset,0);assert.equal(v.buffer.byteLength,5);return v.toString();}),'after');
  l.close();
});
