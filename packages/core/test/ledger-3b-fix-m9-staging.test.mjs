// MEM-01 3B slice-A review M9, follow-up (Coordinator, item 10): an independent check of the reported staging figure.
// The facts owner reports memory.staging as the ledger's bufferAndTextPeaks.staging (history-facts-held-owner.ts memory()).
// This oracle recomputes it from other sources and compares: at every ledger sample (every internal sample calls an
// instance's own sample(), owner-memory-ledger.ts #sampleQuiet), it enumerates, outside the ledger, every provider the
// ledger was given (by registration or temporary scope), every active scratch scope and every registered text bound, and
// computes
//   staging = owned stores whose only known line is staging (a store a provider yields on two known lines is unclassified;
//             'unclassified' providers do not count as a line)
//           + scratch stores that no provider owns and whose only known line among the scopes showing them is staging
//             (on an option-off ledger a slot's whole 16 KiB slab; on a stage-3A ledger slot views are subviews of slabs the
//             'slabPool' provider owns on line buffers, so they count there, not here)
//           + 2 bytes per UTF-16 code unit of every active staging scope's text, plus every staging text bound.
// Rows (a whole combined replay of the conformance history budget-v2 with its facts read back, as the three commands run
// it, on a stage-3A and an option-off ledger): the reported peak equals the oracle's maximum, the reported current value at
// the last sample equals the oracle's value there, the oracle saw every sample, and the peak's parts (owned, scratch, text)
// are reported as diagnostics for the D40 row.
// Red on the parent: not applicable (an oracle of the shipped arithmetic); a mutant that counts staging text at one byte
// per code unit fails both rows (commit message).
import { fileURLToPath } from "node:url";
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-m9-staging-')));
const KNOWN=['tables','bodiesInMemory','buffers','staging','commandTables'];

/** Wraps one ledger's public entry points (own properties) to observe its inputs; returns the oracle's record. */
function observe(l){
  const providers=new Map(),scopes=[],texts=[],rec={samples:0,max:-1,last:undefined,atMax:undefined};
  const keep=(name,provider,line)=>{providers.set(name,{provider,line:line??'unclassified'});};
  for(const m of ['register','registerVersioned','registerCounted','registerDynamic']){const f=l[m].bind(l);l[m]=(name,provider,...rest)=>{
    const line=m==='registerVersioned'||m==='registerCounted'?rest[1]:rest[0];keep(name,provider,line);return f(name,provider,...rest);};}
  const temporary=(m,providerAt,opAt,lineAt)=>{const f=l[m].bind(l);l[m]=(...args)=>{const key=Symbol(m);keep(key,args[providerAt],args[lineAt]);
    const before=new Set(providers.keys());
    try{return f(...args);}finally{providers.delete(key);for(const k of [...providers.keys()])if(!before.has(k)&&typeof k==='symbol')providers.delete(k);}};};
  temporary('withProvider',0,1,2);temporary('withCountedProvider',0,2,3);
  {const f=l.registerTextBound.bind(l);l.registerTextBound=(name,read,line)=>{texts.push({read,line});return f(name,read,line);};}
  {const f=l.withScratch.bind(l);l.withScratch=(text,buffers,operation,line='unclassified')=>{const row={text,buffers,line};scopes.push(row);
    try{return f(text,buffers,operation,line);}finally{const i=scopes.lastIndexOf(row);if(i>=0)scopes.splice(i,1);}};}
  const staging=()=>{
    const owners=new Map();
    for(const {provider,line} of providers.values())for(const v of provider()){let s=owners.get(v.buffer);if(!s)owners.set(v.buffer,s=new Set());s.add(line);}
    let owned=0;for(const [store,lines] of owners){const known=[...lines].filter(x=>KNOWN.includes(x));if(known.length===1&&known[0]==='staging')owned+=store.byteLength;}
    const shown=new Map();for(const scope of scopes)for(const v of scope.buffers){if(owners.has(v.buffer))continue;let s=shown.get(v.buffer);if(!s)shown.set(v.buffer,s=new Set());s.add(scope.line);}
    let scratch=0;for(const [store,lines] of shown){const known=[...lines].filter(x=>x!=='unclassified');if(known.length===1&&known[0]==='staging')scratch+=store.byteLength;}
    let text=0;for(const scope of scopes)if(scope.line==='staging')text+=2*scope.text.length;for(const t of texts)if(t.line==='staging')text+=t.read();
    return {owned,scratch,text,total:owned+scratch+text};
  };
  {const f=OwnerMemoryLedger.prototype.sample;l.sample=function(...args){const v=staging();rec.samples++;rec.last=v.total;if(v.total>rec.max){rec.max=v.total;rec.atMax=v;}return f.apply(this,args);};}
  return rec;
}

async function replay(stage3A){
  const {recordHash}=await import('../src/hash.ts');const {STORE_LINE_VERSIONS}=await import('../src/store.ts');const {replayHeldWithCombinedOwner}=await import('../src/replay-held-combined-owner.ts');
  const {readAdmissionBudgetFacts}=await import('../src/state.ts');
  const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../../..'),events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-g3/histories/budget-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  const l=new OwnerMemoryLedger({stage3A}),rec=observe(l),fd=fs.openSync(file,'r');
  try{const r=replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp()}});
    const facts=r.withRead(()=>[...r.state.intentAdmissions.keys()].map(id=>readAdmissionBudgetFacts(r.state,id)));
    assert.ok(facts.length>0,'the history admits intents');
    // 3B commit 5: the report settles deferred counter values first (their writes sample); settled here, the report's own
    // settle writes nothing and the report takes exactly one sample, as before.
    l.settle?.();const samplesBefore=rec.samples,reported=l.classifiedAllocationSamples();
    const out={reportedPeak:reported.bufferAndTextPeaks.staging,reportedCurrent:reported.bufferAndTextBounds.staging,oracleMax:rec.max,oracleLast:rec.last,
      lastSampleObserved:rec.samples===samplesBefore+1,samples:rec.samples,atPeak:rec.atMax,ledgerSamples:reported.samples};
    r.recordView?.close();return out;}
  finally{fs.closeSync(fd);}
}

for(const stage3A of [true,false])
  test('ORACLE '+(stage3A?'stage-3A':'option-off')+': the reported staging peak and current value equal the independent recomputation',async t=>{
    const got=await replay(stage3A);t.diagnostic('M9 staging '+(stage3A?'stage-3A':'option-off')+' '+JSON.stringify(got));
    assert.ok(got.samples>0&&got.reportedPeak>0);
    assert.deepEqual({peak:got.reportedPeak,current:got.reportedCurrent,lastObserved:got.lastSampleObserved,everySample:got.samples>=got.ledgerSamples},
      {peak:got.oracleMax,current:got.oracleLast,lastObserved:true,everySample:true});
  });
