import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { registerHooks } from 'node:module';
import { createHash } from 'node:crypto';
const [fixtures] = process.argv.slice(2);
const base = new URL('../../packages/core/dist/', import.meta.url);
let fault, hits = 0;
const target = new URL('record-read-facts.js', base).href;
globalThis.mem52Family = family => {
  if (!fault || !family.consumption) return;
  hits++;
  const ack = family.consumption.acknowledgment;
  const bad = fault === 'kind' ? { ...ack.result, kind: 41 } : { ...ack.result, reportDigest: { algorithm: 5, value: [] } };
  family.consumption = { ...family.consumption, acknowledgment: { ...ack, result:bad } };
};
registerHooks({load(url,ctx,next) {
  const result = next(url,ctx);
  if (url!==target) return result;
  const s=String(result.source);
  const mark='return captureData(compact(state, family, selector), 65_536, 4096, 16);';
  assert.equal(s.split(mark).length,2);
  console.log(JSON.stringify({target,sha:createHash('sha256').update(s).digest('hex')}));
  return {...result,source:s.replace(mark,'globalThis.mem52Family(family); '+mark)};
}});
const { openHistoryFacts } = await import(new URL('adapter.js',base));
const { openHistoryStore, encodedHistoryBytes } = await import(new URL('store.js',base));
const history=path.join(fixtures,'fadapters-E5/case/history.jsonl');
const store=openHistoryStore(history,{inspect:true,witness:false});
const id=store.state().intentConsumptions.keys().next().value;
store.close();
function withFacts(file, run) {
  const fd=fs.openSync(file,'r');
  const pin=file+'.head';
  try {
    const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},witness:false,
      companions:fs.existsSync(pin)?{pin:{bytes:fs.readFileSync(pin),label:'pin'}}:{}});
    try {run(facts);} finally {facts.close();}
  } finally {fs.closeSync(fd);}
}
const factsSha=createHash('sha256').update(fs.readFileSync(history)).digest('hex');
for (const kind of ['clean','kind','digest']) {
  withFacts(history, facts=>{
    fault=kind==='clean'?undefined:kind;
    const before=hits, input=[{operationId:id,packedItem:null}];
    if (!fault) assert.equal(typeof facts.recordReads(input).rows[0].operation.consumption.acknowledgment.result.kind,'string');
    else {
      let returned;
      assert.throws(()=>{returned=facts.recordReads(input);},e=>{
        console.log(JSON.stringify({fault,code:e.code,reason:e.detail?.reason,message:e.message,historySha:factsSha}));
        return e.code==='READ_UNAVAILABLE' && e.detail?.reason==='FACTS_UNAVAILABLE';
      });
      assert.equal(returned,undefined);
      assert.equal(hits,before+1);
    }
    fault=undefined;
  });
}

const vectorFile=new URL('../../conformance/v2-human-attestation/vectors.json',import.meta.url);
const vector=JSON.parse(fs.readFileSync(vectorFile)).find(v=>v.id==='replay/v2ha/accepts-session-event-before-expiry');
assert.equal(vector.expect.status,'ACCEPTED');
const idx=vector.events.findIndex(e=>e.type==='TRANSACTION_INTENT_DECLARED' && !Object.hasOwn(e.data,'termsCommitment'));
assert.ok(idx>=0);
const bytes=encodedHistoryBytes('irontrellis-event/2',vector.events.slice(0,idx+1));
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'m65-no-terms-')), file=path.join(dir,'history.jsonl');
try {
  fs.writeFileSync(file,bytes,{mode:0o600});
  // The published vector contains events only. Use its generator's public test seed to attest that prefix.
  const { keyPairFromPrivateKey } = await import(new URL('crypto/suites.js',base));
  const { signerFromKeyPair } = await import(new URL('signer.js',base));
  const pair=keyPairFromPrivateKey('ed25519','owner:1','0x'+(0x7001).toString(16).padStart(64,'0'));
  assert.equal(pair.credential,vector.events[0].data.ownerKeys[0].credential);
  const pinStore=openHistoryStore(file,{allowUnpinned:true,witness:false,signer:signerFromKeyPair(pair)});
  try { pinStore.repin({acceptRollback:true}); } finally { pinStore.close(); }
  withFacts(file,facts=>{
    const ids=[vector.events[idx].data.intentId,'intent:missing'];
    const rows=facts.recordReads(ids.map(operationId=>({operationId,packedItem:null}))).rows;
    assert.deepEqual(Object.keys(rows[0].operation.declaration.data),[]);
    assert.equal(Object.hasOwn(rows[1].operation,'declaration'),false);
    for (const {operation} of rows) for(const k of ['consumption','lapse']) assert.equal(Object.hasOwn(operation,k),false);
    console.log(JSON.stringify({vector:vector.id,prefix:idx+1,identity:facts.identity(),rows}));
  });
} finally {fs.rmSync(dir,{recursive:true});}
