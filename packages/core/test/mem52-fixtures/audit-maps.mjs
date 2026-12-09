// fmaps221 consumed fixture05 built by fmaps220. Check the M01 custody copy against the original pin.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { directory, digest, summary, ordinary, bounded, manifest } from './common.mjs';
import { stateRecordsOf } from '../../src/state-records.ts';

const [output,fixture] = process.argv.slice(2), dir=directory(output);
const file=path.join(fixture,'history.jsonl'), pin=path.join(fixture,'history.jsonl.head');
const prior=JSON.parse(fs.readFileSync(path.join(fixture,'RESULT.json')));
const state=ordinary(fs.readFileSync(file)), expected=summary(state);
assert.deepEqual(expected.head,prior.head);
assert.equal(expected.root,prior.stateRoot);
assert.equal(expected.projection,prior.projectionHead);
assert.deepEqual(bounded(file),expected);
const positions=(kind,test=()=>true) => state.events.flatMap((e,i)=>e.type===kind && test(e.data) ? [i] : []);
const byIntent=id=>d=>d.intentId===id;
const declarations=['intent:A','intent:B'].map(id=>positions('TRANSACTION_INTENT_DECLARED',byIntent(id))[0]);
const admissions=['intent:A','intent:B'].map(id=>positions('TRANSACTION_INTENT_ADMITTED',byIntent(id))[0]);
assert.ok(declarations[0]<declarations[1] && declarations[1]<admissions[1] && admissions[1]<admissions[0]);
assert.ok(state.intentDeclarations.has('intent:never-admitted') && !state.intentAdmissions.has('intent:never-admitted'));
const nonceCount=new Set(state.events.filter(e=>e.type==='TRANSACTION_INTENT_DECLARED' && e.data.actorId==='worker').map(e=>e.data.nonce)).size;
assert.equal(nonceCount,43);
const sessions=positions('RUNTIME_SESSION_ADMITTED',d=>d.agentId==='worker');
const tenures=positions('AGENT_APPOINTED',d=>d.agentId==='worker');
assert.equal(sessions.length,3);
assert.equal(tenures.length,3);
const kinds={};
for(const record of stateRecordsOf(state)) kinds[record.kind]=(kinds[record.kind]??0)+1;
assert.equal(kinds.usage,1);
assert.equal(kinds.budgetUsage,1);
const receipts=positions('RECEIPT_RECORDED',byIntent('intent:A'));
const observations=positions('OUTCOME_OBSERVATION_RECORDED',byIntent('intent:A'));
assert.equal(receipts.length,2);
assert.equal(observations.length,3);
assert.equal(state.genesis.projection,'irontrellis-projection/2');
const pinHead=JSON.parse(fs.readFileSync(pin));
assert.equal(pinHead.attestation.stateRoot,expected.root);
assert.equal(pinHead.hash,expected.head.hash);
for(const name of ['history.jsonl','history.jsonl.head']) fs.copyFileSync(path.join(fixture,name),path.join(dir,name));
manifest(dir,'F-maps',import.meta.filename,{},Object.fromEntries(['RESULT.json','history.jsonl','history.jsonl.head'].map(n=>[n,digest(path.join(fixture,n))])),
  {expected,declarationsAB:declarations,admissionsAB:admissions,neverAdmitted:positions('TRANSACTION_INTENT_DECLARED',byIntent('intent:never-admitted')),
  nonceCount,sessions,tenures,kinds,receipts,observations,projection:state.genesis.projection},['history.jsonl','history.jsonl.head']);
