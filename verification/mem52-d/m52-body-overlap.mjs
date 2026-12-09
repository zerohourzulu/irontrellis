// Observe the encoding call on the retained oversized input, without sampling VM memory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {CompactRecordStore} from '../../packages/core/src/s1/compact-record-store.ts';
import {OwnerMemoryLedger} from '../../packages/core/src/owner-memory-ledger.ts';
import {makeBody,bodyBytes} from './body-fixture.mjs';

const key='mem52-body', body=makeBody(), canonical=JSON.stringify(body);
const envelopeBytes=4+Buffer.byteLength(key);
let encodings=0,overlap=false;
class InspectEncoding extends OwnerMemoryLedger {
  withScratch(text,views,operation,line) {
    if(line==='staging' && text===canonical){
      encodings++;
      overlap ||= views.some(view=>view.byteLength===bodyBytes+envelopeBytes);
    }
    return super.withScratch(text,views,operation,line);
  }
}
const ledger=new InspectEncoding({stage3A:true});
const parent=fs.mkdtempSync(path.join(os.tmpdir(),'body-shape-'));
const store=new CompactRecordStore({tempParent:parent,memoryLedger:ledger,bodyBudgetBytes:64*2**20});
try {
  store.put('agent',key,body);
  assert.deepEqual(store.get('agent',key),body);
  const m=store.metrics();
  assert.equal(m.slabResidentRecordIds,0);
  assert.ok(m.workFileLiveBytes>=bodyBytes);
  console.log(JSON.stringify({kind:'component',bodyBytes,bodySha256:createHash('sha256').update(canonical).digest('hex'),
    envelopeBytes,encodings,fullTextAndEnvelopedPayload:overlap,diskOnly:true}));
  assert.ok(encodings>0);
  assert.equal(overlap,false,'FIX-MEMCAPS-01: full canonical text and key-enveloped full body share the encoding scope');
} finally {store.close();ledger.close();fs.rmSync(parent,{recursive:true});}
