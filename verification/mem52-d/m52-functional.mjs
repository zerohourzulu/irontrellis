// Semantic checks for the shared Linux VM. Run each input in its own process.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createInterface} from 'node:readline';
import {openHeldHistoryFacts} from '../../packages/core/src/history-facts-held-owner.ts';
import {replayHeldWithCombinedOwner, HELD_EVENT_SOURCE} from '../../packages/core/src/replay-held-combined-owner.ts';
import {OwnerMemoryLedger} from '../../packages/core/src/owner-memory-ledger.ts';
import {setCapacityLimitsForTests, setVerifyThreadsForTests} from '../../packages/core/test/support/seams-live.mjs';
import {activeSpeculation, speculate, speculationStats} from '../../packages/core/src/crypto/parallel-verify.ts';

const [kind, source, destination, storage] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(path.join(source,'manifest.json')));
const edge = kind === 'reserve' && manifest.cases.find(c=>c.label==='at record reserve');
const file = path.join(source,edge ? edge.file : 'history.jsonl');
const json = data => console.log(JSON.stringify({kind,...data}));
if (['snapshot','verify','inspect'].includes(kind)) {
  const {snapshotCase, verifySnapshot} = await import('../../packages/mcp-gateway/dist/operations.js');
  const {inspectCaseWithOwnedFacts:inspectCase}=await import('../../packages/mcp-gateway/dist/inspect-owned.js');
  const location = {historyFile:path.resolve(file), storage:path.resolve(storage)};
  const result = kind==='verify' ? verifySnapshot(destination) : kind==='snapshot' ? snapshotCase({...location,directory:destination}) : inspectCase(location);
  const {events, commandListEntries} = result.memory;
  json({status:result.status,events,commandListEntries});
  if (manifest.files===100000) {
    let files=0, directories=0;
    for await (const line of createInterface({input:fs.createReadStream(path.join(destination,'snapshot.jsonl')),crlfDelay:Infinity})) {
      const entry=JSON.parse(line);
      if (typeof entry.path==='string') {if (entry.directory===true) directories++; else files++;}
    }
    json({manifestFiles:files,manifestDirectories:directories,fixtureFiles:manifest.files,fixtureDirectories:manifest.directories});
    assert.equal(files,manifest.files+2);
    assert.equal(directories,manifest.directories);
    assert.equal(commandListEntries,kind==='snapshot'?manifest.recordEntries:files+directories);
  } else assert.equal(events,1417);
} else {
  const parent=fs.mkdtempSync(path.join(os.tmpdir(),'functional-'));
  const ledger=new OwnerMemoryLedger({stage3A:true});
  const descriptors=[];
  function held(p) { const fd=fs.openSync(p,'r');descriptors.push(fd);return {fd,size:fs.fstatSync(fd).size}; }
  const history=held(file);
  let facts, replay;
  try {
    if (kind==='roots' || kind==='roots-repeat' || kind==='companions') {
      const companions={};
      for(const [key,suffix] of [['pin','.head'],['anchors','.anchors'],['witness','.witness.json']]) {
        if (fs.existsSync(file+suffix)) companions[key]={...(key==='anchors'?held(file+suffix):{bytes:fs.readFileSync(file+suffix)}),label:'history.jsonl'+suffix};
      }
      facts=openHeldHistoryFacts({history,companions,witness:companions.witness?'OFFLINE':false},{workParent:parent,memoryLedger:ledger});
      const {events,head,sha256,companions:observed}=facts.identity(), {plannedPositions}=facts.memory();
      json({events,head,sha256,companions:observed,plannedPositions});
      if(kind==='roots' || kind==='roots-repeat') {
        assert.equal(events,20000);assert.equal(plannedPositions,kind==='roots'?20000:1);
        assert.equal(sha256,manifest.historySha256);assert.deepEqual({...head},manifest.head);
      } else {
        assert.equal(events,1417);
        for(const [key,suffix] of [['pin','.head'],['anchors','.anchors'],['witness','.witness.json']])
          assert.equal(observed[key].bytes,manifest['history.jsonl'+suffix].bytes);
      }
    } else {
      if(edge)setCapacityLimitsForTests(edge.limits);
      if(kind==='pool')await setVerifyThreadsForTests(2,{stalled:true,stallMs:2});
      let queuedBatches;
      const run=()=>{
        replay=replayHeldWithCombinedOwner(history.fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,storeOptions:{tempParent:parent}});
        if(kind==='pool')queuedBatches=activeSpeculation().memory().peakBatches;
      };
      if (kind==='pool') {
        const r=speculate(run);
        if(r.threw)throw r.error;
        assert.ok(r.speculated && r.verified);
      } else run();
      const {head,root}=replay.withRead(()=>({head:{...replay.state.head},root:replay.state.stateRoots.at(-1)}));
      const {lineCount:events,digest:sha256}=replay.scan;
      json({head,root,events,sha256,queuedBatches,forks:ledger.snapshot().trialsCreated});
      if (kind==='line') {
        const sizes=fs.readFileSync(file,'utf8').trimEnd().split('\n').map(line=>Buffer.byteLength(line));
        assert.equal(Math.max(...sizes),8388608);assert.equal(sha256,manifest['history.jsonl'].sha256);
      } else if(edge) {
        assert.deepEqual(head,edge.expected.head);assert.ok(ledger.snapshot().trialsCreated>0);
      } else {
        assert.deepEqual(head,manifest.head);assert.equal(root,manifest.root);
        if(kind==='pool'){assert.equal(manifest.signedEvents,50000);assert.ok(speculationStats().queued>=50000);assert.ok(queuedBatches>0 && queuedBatches<=8);}
        else {assert.equal(kind,'body');assert.equal(sha256,manifest.historySha256);}
      }
    }
  } finally {
    facts?.close();replay?.recordView?.close();ledger.close();
    if(edge)setCapacityLimitsForTests(undefined);
    if(kind==='pool')await setVerifyThreadsForTests(undefined);
    for(const fd of descriptors)fs.closeSync(fd);
    fs.rmSync(parent,{recursive:true});
  }
}
