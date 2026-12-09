// MR-148 (f20): the exported query adapter (openHistoryFactsQueryAdapter, the gateway's older library route) on an anchored,
// pinned format-2 history. On a stage-3A ledger that route read its anchors through the gateway's held-file stream, whose
// chunk shared a backing the ledger already showed: the open threw OWNER_LEDGER_SHARED_BACKING (at 21cdd5b3 and 0f227c8c).
// It now reads them through Core's own reader, as the commands do. The adapter must open as at fdcc0597 and give the same
// answers. The expected answers were recorded at fdcc0597 with IRONTRELLIS_TEST_PRINT_ANSWERS=1 (the same fixture, copied).
// Fixture: conformance/history-corpus/corpus/irontrellis-1.0.0-rc.2/native/h.jsonl with its .anchors and .head, copied 0600
// into a private folder.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {openHistoryFactsQueryAdapter} from '../dist/history-facts-queries.js';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url));
const corpus=path.resolve(here,'../../../conformance/history-corpus/corpus/irontrellis-1.0.0-rc.2/native');
const EXPECTED={"kind":"FORMAT2_QUERY_ADAPTER","head":{"canonicalTime":1793741419143,"hash":"0xc166ebca6734bfd48e08910cedbd05f31d4050f51f36f0b80256b00d47548130","position":15},"digest":"efad67d2a5d211d3ec4b082e1c9bf7ba743a77da6eca2c70b591bbee4ab47009"};
const plain=value=>JSON.parse(JSON.stringify(value,(_k,v)=>typeof v==='bigint'?String(v):v));
test('MR-148 query adapter on the anchored rc.2 history: opens (FORMAT2_QUERY_ADAPTER) with the fdcc0597 answers',()=>{
  const dir=tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'qa-rc2-')));fs.chmodSync(dir,0o700);
  for(const leaf of ['h.jsonl','h.jsonl.anchors','h.jsonl.head']){fs.copyFileSync(path.join(corpus,leaf),path.join(dir,leaf));fs.chmodSync(path.join(dir,leaf),0o600);}
  const work=tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'qa-rc2-work-')));
  const adapter=openHistoryFactsQueryAdapter(path.join(dir,'h.jsonl'),{workParent:work});
  let answers;
  try{
    assert.equal(adapter.kind,'FORMAT2_QUERY_ADAPTER');
    const identity=plain(adapter.identity()),head=identity.head.position;
    answers={kind:adapter.kind,identity,positions:plain(adapter.positions([0,1,head,head+1])),capacity:plain(adapter.capacity()),
      dutySummary:plain(adapter.dutySummary()),admittedCalls:plain(adapter.admittedCalls({after:null,limit:64})),storage:plain(adapter.storage())};
  }finally{adapter.close();}
  const digest=createHash('sha256').update(JSON.stringify(answers)).digest('hex');
  if(process.env.IRONTRELLIS_TEST_PRINT_ANSWERS==='1'){console.log('ANSWERS '+JSON.stringify({head:answers.identity.head,digest,answers}));return;}
  assert.deepEqual({kind:answers.kind,head:answers.identity.head,digest},EXPECTED);
});
