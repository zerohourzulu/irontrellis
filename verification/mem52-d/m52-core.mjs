// Requires package C test observer commit 007542a on this test checkout.
// The selected case runs in its own process. Generation happens in another process.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import v8 from 'node:v8';
import {openHeldHistoryFacts} from '../../packages/core/src/history-facts-held-owner.ts';
import {OwnerMemoryLedger} from '../../packages/core/src/owner-memory-ledger.ts';
import {setCapacityLimitsForTests,setVerifyThreadsForTests} from '../../packages/core/test/support/seams-live.mjs';
import {replayHeldWithCombinedOwner,HELD_EVENT_SOURCE} from '../../packages/core/src/replay-held-combined-owner.ts';
import {speculate,activeSpeculation,speculationStats} from '../../packages/core/src/crypto/parallel-verify.ts';
import {installObserver} from '../../packages/core/test/support/mem52/observer.mjs';

const [name, dir, baseline] = process.argv.slice(2), MiB = 2**20;
assert.ok(['companions-small','companions','roots-base','roots-repeat','roots','roots-smoke','roots-smoke-repeat','line','body','reserve','pool'].includes(name));
const manifest = JSON.parse(fs.readFileSync(path.join(dir,'manifest.json')));
const edge = name === 'reserve' ? manifest.cases.find(c=>c.label === 'at record reserve') : undefined;
const history = path.join(dir,edge?.file??'history.jsonl');
const parents = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'m52-core-'));
const fds = [], profiler = new v8.GCProfiler();
function open(file) { const fd=fs.openSync(file,'r');fds.push(fd);return {fd,size:fs.fstatSync(fd).size}; }
const plain = a=>JSON.parse(JSON.stringify(a));
let poolPeak=0;
const counts = {commits:0,stagingBeforeFinal:null};
const ob = installObserver({dense:true,budgets:{bodyBudgetBytes:64*MiB,entityCacheBudgetBytes:8*MiB,eventCacheEntries:64},
  emit(row){if(row.phase==='commit'){counts.commits++; if(name==='pool') poolPeak=Math.max(poolPeak,activeSpeculation()?.memory().peakBatches??0); if(edge&&row.counts.events===edge.position+1) counts.stagingBeforeFinal={peak:row.interval.staging,current:row.charged.staging};}}});
const ledger = new OwnerMemoryLedger({stage3A:true});
let facts, replay;
try {
  const companions = {};
  for(const [key,suffix] of [['pin','.head'],['anchors','.anchors'],['witness','.witness.json']]) {
    if(!fs.existsSync(history+suffix) || (name==='roots-base' && key==='anchors')) continue;
    companions[key] = {...(key==='anchors'?open(history+suffix):{bytes:fs.readFileSync(history+suffix)}),label:'history.jsonl'+suffix};
  }
  if(edge) setCapacityLimitsForTests(edge.limits);
  if(name==='pool') await setVerifyThreadsForTests(2,{stalled:true,stallMs:2});
  global.gc();profiler.start();
  let memory, identity, root;
  const held = open(history);
  if (name.startsWith('companions') || name.startsWith('roots')) {
    facts=openHeldHistoryFacts({history:held,companions,witness:companions.witness?'OFFLINE':false},{workParent:parents,memoryLedger:ledger});
    memory=facts.memory();identity=facts.identity();
  } else {
    const run=()=>replayHeldWithCombinedOwner(held.fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,storeOptions:{tempParent:parents}});
    if(name==='pool') {
      const result=speculate(run);
      if(result.threw)throw result.error;
      assert.ok(result.speculated&&result.verified);replay=result.value;
    } else replay=run();
    const peaks=ledger.classifiedAllocationSamples().bufferAndTextPeaks;
    memory={...replay.memoryInputs().values,...peaks};
    identity=replay.withRead(()=>({head:replay.state.head,events:replay.scan.lineCount,sha256:replay.scan.digest}));
    root=replay.withRead(()=>replay.state.stateRoots.at(-1));
  }
  const end = ob.finish(ledger,memory,{detail:false}), snapshot=ledger.snapshot();
  const heapEnd = v8.getHeapStatistics().used_heap_size, profile=profiler.stop();
  const gcHeap = (profile.statistics??[]).flatMap(s=>[s.beforeGC.heapStatistics.usedHeapSize,s.afterGC.heapStatistics.usedHeapSize]);
  const observed = {case:name,head:identity.head,historySha256:identity.sha256,events:identity.events,companions:identity.companions,
    reported:memory,observedPeaks:end.peaks,current:end.charged,observerSamples:end.samples,counts,
    fork:{trials:snapshot.trialsCreated,stagedForkTextPeak:snapshot.forkCanonicalBodyBytesPeak,retained:snapshot.forkCanonicalBody},
    root,pool:{...speculationStats(),peakBatches:poolPeak},heapAtGcOrEndMax:gcHeap.reduce((a,b)=>Math.max(a,b),heapEnd),gcEvents:gcHeap.length/2};
  console.log(JSON.stringify(observed));
  assert.equal(counts.commits,memory.events); assert.ok(end.samples>0);
  const prior=baseline?JSON.parse(fs.readFileSync(baseline,'utf8').trim()):undefined;
  if(name.startsWith('companions')) {
    assert.equal(identity.companions.pin.bytes,131072);assert.equal(identity.companions.witness.bytes,1048576);
    assert.equal(identity.companions.anchors.bytes,name==='companions'?64*MiB:65536);
    assert.equal(end.peaks.buffers,memory.buffers);assert.ok(memory.buffers<=30*MiB);
    if(name==='companions')assert.ok(end.peaks.buffers<=prior.observedPeaks.buffers);
  } else if(name.startsWith('roots')) {
    assert.deepEqual(plain(identity.head),manifest.head);assert.equal(identity.sha256,manifest.historySha256);
    const positions=name.includes('smoke')?512:20000;
    const distinct=name==='roots'||name==='roots-smoke';
    assert.equal(memory.events,positions);assert.equal(memory.plannedPositions,distinct?positions:1);
    if(distinct){assert.equal(memory.tables,end.peaks.tables);if(prior)assert.ok(end.peaks.tables-prior.observedPeaks.tables<=88*(positions-1));}
  } else if(name==='line') {
    assert.equal(manifest['history.jsonl'].sha256,identity.sha256);
    assert.equal(end.peaks.buffers,memory.buffers);assert.ok(memory.buffers<=30*MiB);
  } else if(name==='reserve') {
    assert.deepEqual(plain(identity.head),edge.expected.head);assert.ok(snapshot.trialsCreated>0);
    assert.ok(snapshot.forkCanonicalBodyBytesPeak>0);assert.ok(counts.stagingBeforeFinal.peak>0);
    assert.equal(counts.stagingBeforeFinal.current,0);assert.equal(snapshot.forkCanonicalBody,0);
  } else if(name==='body') {
    assert.deepEqual(plain(identity.head),manifest.head);assert.equal(root,manifest.root);
    assert.ok(memory.largestBody>=1.9*MiB && memory.largestBody<=2.1*MiB);
    assert.equal(memory.staging,end.peaks.staging); assert.ok(memory.staging<=3*memory.largestBody);
  } else {
    assert.equal(manifest.signedEvents,50000);assert.deepEqual(plain(identity.head),manifest.head);
    assert.ok(observed.pool.queued>=50000,'delayed signature workers must participate in the measured pass');
    assert.equal(root,manifest.root);assert.ok(poolPeak>0 && poolPeak<=8);
    assert.ok(end.peaks.buffers<=30*MiB);
  }
} finally {
  try{facts?.close();replay?.recordView?.close();ledger.close();}finally{ob.clear();if(edge)setCapacityLimitsForTests(undefined);
    if(name==='pool')await setVerifyThreadsForTests(undefined);for(const fd of fds)fs.closeSync(fd);fs.rmSync(parents,{recursive:true});}
}
