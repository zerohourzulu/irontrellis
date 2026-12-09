// Port of Astra's m64-batches151 and m64-by-position236. Supply the generated gateway case;
// the retained F-packed135 source history can also be used for the Mac preparation run.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { registerHooks } from 'node:module';
import { createHash } from 'node:crypto';
const [dir, mode = 'ownership'] = process.argv.slice(2);
assert.ok(['ownership', 'atomic', 'strong', 'scope'].includes(mode));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const url = name => new URL('../../packages/core/src/' + name + '.ts', import.meta.url).href;
const query = url('history-facts-queries'), reader = url('s1/foundation');
let active = false, started = 0, completed = 0, mutation;
globalThis.mem52Batch = {
  start() { if (active) started++; },
  complete() { if (active) completed++; },
  // H10 has no shared HISTORY_IO.between export. This test-local callback is at its before-reread boundary.
  between(stage,at,position) {
    if (active && stage==='before-reread' && started===40 && !mutation) {
      const one=Buffer.alloc(1),w=fs.openSync(file,'r+');
      try{
        assert.equal(fs.readSync(w,one,0,1,at),1);
        mutation={selector:started,position,offset:at,before:one[0],after:0x21,onDisk:true};
        one[0]=0x21;assert.equal(fs.writeSync(w,one,0,1,at),1);
      }finally{fs.closeSync(w);}
    }
  }
};
function replace(text, needle, replacement) {
  assert.equal(text.split(needle).length, 2, needle);
  return text.replace(needle, replacement);
}
if (mode !== 'ownership') registerHooks({load(u, context, next) {
  const r = next(u, context);
  if (u !== query && u !== reader) return r;
  let text = String(r.source);
  if (u === query) {
    if (mode === 'strong') text = replace(text, 'new WeakSet<object>()', 'new Set<object>()');
    if (mode === 'scope') text = replace(text, 'issued.has(batch)', "batch.scope === 'OFFLINE_COMPLETED_PASS'");
    if (mode === 'atomic') {
      text = replace(text, 'try{operation=projectRecordReadFacts(', 'globalThis.mem52Batch.start();try{operation=projectRecordReadFacts(');
      text = replace(text, 'return detached as', 'globalThis.mem52Batch.complete();return detached as');
    }
  } else if (mode === 'atomic') {
    const site = 'const count = read(this.fd, bytes, got, Math.min(CHUNK_LIMIT, length - got), row.offset + got);';
    text = replace(text, site, "globalThis.mem52Batch.between('before-reread',row.offset+got,position);"+site);
  }
  return {...r, source:text};
}});
const {openHeldHistoryFacts} = await import('../../packages/core/src/history-facts-held-owner.ts');
const {OwnerMemoryLedger} = await import('../../packages/core/src/owner-memory-ledger.ts');
const source=path.join(dir,'history.jsonl'),pin=fs.readFileSync(source+'.head');
const cfg=JSON.parse(fs.readFileSync(path.join(dir,'gateway.json')));
const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'m64-'));
const file=mode==='atomic'?path.join(temp,'history.jsonl'):source;
if(mode==='atomic') fs.copyFileSync(source,file,fs.constants.COPYFILE_EXCL);
const fd=fs.openSync(file,'r');
const input = { history:{fd,size:fs.fstatSync(fd).size}, companions:{pin:{label:'pin',bytes:pin}}, witness:false,
  storageBinding:{slot:cfg.storageSlot,...(cfg.storageId ? {id:cfg.storageId} : {})} };
const ledgers = [], owners = [];
function open() {
  const ledger = new OwnerMemoryLedger({stage3A:true});
  ledgers.push(ledger);
  const owner = openHeldHistoryFacts(input,{workParent:temp,memoryLedger:ledger,
    ...(mode === 'atomic' ? {storeOptions:{bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1}} : {})});
  owners.push(owner); return owner;
}
async function collect() {
  for (let i=0; i<6; i++) { await new Promise(resolve=>setImmediate(resolve)); global.gc(); }
}
function remainder() {
  const classD = ledgers.reduce((total,l)=>total+Object.values(l.classifiedAllocationSamples().current).reduce((s,v)=>s+v,0),0);
  const {heapUsed,external} = process.memoryUsage();
  return {heapUsed,external,classD,bytes:heapUsed+external-classD};
}
try {
  console.log(JSON.stringify({mode,history:sha(fs.readFileSync(file)),pin:sha(pin),config:sha(fs.readFileSync(path.join(dir,'gateway.json')))}));
  const p = open(), id = p.identity();
  const ids = p.admittedCalls({after:null,limit:64}).rows.map(row=>row.operationId);
  assert.ok(ids.length);
  const selector = {operationId:ids[0],packedItem:null};
  if (mode === 'atomic') {
    const selectors = Array.from({length:64},(_,i)=>({operationId:ids[i%ids.length],
      packedItem:i===39 ? {finalPosition:0,permit:{approvedPosition:0,generationId:'0x'+'ab'.repeat(32)}} : null}));
    assert.equal(p.recordReads(selectors).rows.length,64);
    active=true; let answer, error;
    try {answer=p.recordReads(selectors);} catch(e) {error={code:e.code,reason:e.detail?.reason,position:e.detail?.position,message:e.message};}
    active=false;
    console.log(JSON.stringify({started,completed,mutation,after:sha(fs.readFileSync(file)),source:sha(fs.readFileSync(source)),error,rowsReturned:answer?.rows.length??null}));
    assert.equal(mutation?.selector,40); assert.equal(started,40); assert.equal(completed,39);
    assert.equal(answer,undefined); assert.deepEqual([error?.code,error?.reason],['HISTORY_CONFLICT','CHANGED_DURING_RUN']);
  } else {
    const q = open(), held = p.recordReads([selector]), other = q.recordReads([selector]);
    function foreign() {
      return [other,structuredClone(held),{scope:held.scope,pass:{...held.pass},rows:held.rows.map(r=>({...r}))}].map(b=>p.issued(b));
    }
    console.log(JSON.stringify({foreign:foreign(),own:p.issued(held),qIssuedP:q.issued(held)}));
    assert.deepEqual(foreign(),[false,false,false],'foreign, copied and constructed batches must be refused');
    assert.equal(p.issued(held),true); assert.equal(q.issued(held),false);
    let seq = held.pass.batch;
    function check(b) {
      for(const key of ['historyId','head','bytes','sha256']) assert.deepEqual(b.pass[key],id[key]);
      assert.equal(b.rows.length,1); assert.equal(b.rows[0].selector.operationId,selector.operationId);
      assert.ok(Object.hasOwn(b.rows[0], 'operation'));
    }
    check(held); check(other);
    function issue() {const b=p.recordReads([selector]); check(b);assert.equal(b.pass.batch,++seq);return new WeakRef(b);}
    for(const n of [0,65]) assert.throws(()=>p.recordReads(Array(n).fill(selector)),e=>e.code==='INVALID_INPUT');
    const first = Array.from({length:10},issue); await collect(); const before = remainder();
    const firstLive = first.filter(ref=>ref.deref()).length;
    const dropped = Array.from({length:1000},issue); await collect(); const after = remainder();
    const stillLive = dropped.filter(ref=>ref.deref()).length;
    console.log(JSON.stringify({firstLive,stillLive,held:p.issued(held),foreign:foreign(),before,after,delta:after.bytes-before.bytes,lastBatch:seq}));
    assert.equal(stillLive,0,'all 1000 finished batches must clear'); assert.equal(firstLive,0); assert.equal(p.issued(held),true);
    assert.deepEqual(foreign(),[false,false,false],'foreign, copied and constructed batches must be refused'); assert.ok(after.bytes-before.bytes<=1048576);
  }
} finally {
  for(const o of owners.reverse()) o.close();
  for(const l of ledgers) l.close();
  fs.closeSync(fd);fs.rmSync(temp,{recursive:true});
}
