import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { replay } from '../src/replay.ts';
import { stateRecordsOf } from '../src/state-records.ts';
import { rebuildReplayStateForExport } from '../src/state-rebuild.ts';
import { forkReplayStatePrivate } from '../src/state.ts';
import { markExportEvidenceState,createEvidenceContext,tenureLifecycleEvidence } from '../src/authority-evidence.ts';

test('an export-mode private fork does not index role bodies until the evidence is queried',()=>{
 const all=JSON.parse(readFileSync(join(import.meta.dirname,'..','..','..','conformance','v2-g3','histories','budget-v2.json'),'utf8'));
 const source=all.slice(0,31);const live=replay(source);assert.equal(live.status,'ACCEPTED');
 const records=stateRecordsOf(live.state).map(({kind,key,record})=>({kind,key,record}));
 let roleReads=0, armed=false;
 const events=source.map((e,i)=>i===3?new Proxy(e,{get(o,k,r){if(armed&&k==='data')roleReads++;return Reflect.get(o,k,r)}}):e);
 const state=rebuildReplayStateForExport(records,events,{canonicalBytes:0,projectionHead:live.state.projectionHeads[live.state.head.position]});
 markExportEvidenceState(state);
 const fork=forkReplayStatePrivate(state);assert.ok(fork);armed=true;
 const context=createEvidenceContext(fork);
 assert.equal(roleReads,0,'creating an evidence context on a private fork reads the role body');
 tenureLifecycleEvidence(context,'cashier','cashier:1');
 assert.ok(roleReads>0,'a real tenure query must inspect the role body');
});
