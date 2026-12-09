import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { createRelayFixture, hooksWith } from '../../packages/core/test/support/relay-fixture.mjs';
import { openHistoryFacts } from '../../packages/core/src/adapter.ts';
import { openHistoryStore } from '../../packages/core/src/store.ts';
import { storageCensus, storageCensusFromFacts, countingTree, LEASE_NAMES } from '../../packages/mcp-gateway/dist/storage-census.js';
import { CensusAdmissions } from '../../packages/mcp-gateway/dist/census-admissions.js';
import { OwnerMemoryLedger } from '../../packages/core/src/owner-memory-ledger.ts';

function withCase(history, run) {
  const fd = fs.openSync(history, 'r');
  const store = openHistoryStore(history, { inspect:true, witness:false });
  let facts;
  try {
    facts = openHistoryFacts({ history:{ fd, size:fs.fstatSync(fd).size }, witness:false,
      companions:{ pin:{ bytes:fs.readFileSync(history+'.head'), label:'pin' } } });
    const state = store.state(), ledger = new OwnerMemoryLedger();
    try {
      const methods = { ordinary:tree=>storageCensus(tree,state,LEASE_NAMES,true),
        bounded:tree=>storageCensusFromFacts(tree,facts,ledger,LEASE_NAMES,true) };
      run(methods,state,facts);
    } finally { ledger.close(); }
  } finally { try { facts?.close(); } finally { store.close(); fs.closeSync(fd); } }
}

test('M05 physical packed and orphan censuses agree in enumeration order',t=>{
  for (const name of ['fixture-packed135','fixture-orphan']) {
    const dir=path.resolve(process.env.MEM52_FIXTURES,name,'case');
    withCase(path.join(dir,'history.jsonl'),(methods,state,facts)=>{
      const tree=countingTree(path.join(dir,'records'));
      const ordinary=methods.ordinary(tree), bounded=methods.bounded(tree);
      assert.deepEqual(bounded,ordinary);
      if (name==='fixture-orphan') assert.ok(bounded.orphans>0);
      t.diagnostic(JSON.stringify({name,historySha:facts.identity().sha256,ordinary,bounded}));
    });
  }
});

test('M05 later admission selects the request for a shared stem',async t=>{
  const f=await createRelayFixture(t), shared=await f.openShared(), stem='ab'.repeat(32);
  const inputs=[];
  for (const prefix of ['first','second']) {
    const op={...f.operation(prefix), intentId: prefix+':'+stem};
    const result=await shared.run(op,f.adapter(),hooksWith(async()=>({status:'READY'})));
    assert.equal(result.invocation?.status,'SUBMITTED',JSON.stringify(result));
    inputs.push(op);
  }
  await shared.close();
  const root=path.join(f.directory,'records');
  fs.mkdirSync(root,{mode:0o700});
  const request=op=>stem+'.request-'+op.termsCommitment.slice(2)+'.json';
  for (const op of inputs) fs.writeFileSync(path.join(root,request(op)), 'x',{mode:0o600});
  withCase(f.local.historyFile,(methods,state,facts)=>{
    const pages=facts.admittedCalls({after:null,limit:7}).rows;
    for (const limit of [1,7,4096]) {
      const rows=[];
      let after=null;
      do {
        const page=facts.admittedCalls({after,limit});
        rows.push(...page.rows);
        after=page.next;
      } while (after!=null);
      assert.deepEqual(rows,pages);
      t.diagnostic(JSON.stringify({sharedStem:true,limit,rows}));
    }
    assert.deepEqual(pages.map(v=>v.operationId),inputs.map(v=>v.intentId));
    assert.ok(pages[0].admissionPosition < pages[1].admissionPosition);
    const tree=countingTree(root), ordinary=methods.ordinary(tree), bounded=methods.bounded(tree);
    assert.deepEqual(ordinary,bounded);
    const kind=(c,op)=>c.files.find(f=>f.path===request(op)).kind;
    assert.equal(kind(bounded,inputs[0]),'orphan');
    assert.equal(kind(bounded,inputs[1]),'family');
    const original=CensusAdmissions.prototype.setAtAdmission;
    let mutant;
    try {
      CensusAdmissions.prototype.setAtAdmission=function(stem,terms,pos){
        if (!this.has(stem)) original.call(this,stem,terms,pos);
      };
      mutant=methods.bounded(tree);
    } finally { CensusAdmissions.prototype.setAtAdmission=original; }
    assert.equal(kind(mutant,inputs[1]),'orphan');
    t.diagnostic(JSON.stringify({historySha:facts.identity().sha256,pages,ordinary,bounded,mutant}));
    const orphanDir=path.join(f.directory,'orphans');
    fs.mkdirSync(orphanDir,{mode:0o700});
    for (let i=0;i<4097;i++) fs.writeFileSync(path.join(orphanDir,'stray-'+i),'',{mode:0o600});
    // The grammar has five fixed suffixes plus one request. A seventh physical name is an orphan.
    // Repeat a recognized entry through the CensusTree input to exercise its per-operation count guard.
    const names=['attempt.json','report.json','stopping.json','recovery-permit.json','recovery-used.json'].map(x=>stem+'.'+x);
    for (const name of names) fs.writeFileSync(path.join(root,name),'x',{mode:0o600});
    const physicalOrdinary=methods.ordinary(countingTree(root)), physicalBounded=methods.bounded(countingTree(root));
    assert.deepEqual(physicalOrdinary,physicalBounded);
    assert.equal(physicalBounded.files.filter(file=>file.kind==='family').length,6);
    assert.equal(physicalBounded.files.filter(file=>file.kind==='orphan').length,1);
    t.diagnostic(JSON.stringify({sevenDistinctPhysicalFiles:true,ordinary:physicalOrdinary,bounded:physicalBounded}));
    names.push(request(inputs[1]),stem+'.attempt.json');
    const repeated={*children(){for(const name of names)yield {name,kind:'file'};},other(){assert.fail();}};
    for (const [backing,census] of Object.entries(methods)) {
      for (const [reason,source] of [['LIVE_ORPHANS',countingTree(orphanDir)],['OPERATION_FILES',repeated]]) {
        assert.throws(()=>census(source),error=>{
          t.diagnostic(JSON.stringify({backing,reason,code:error.code,subreason:error.reason,message:error.message,detail:error.detail,
            tree: reason==='LIVE_ORPHANS'?'4097 private files':'seventh yield, repeated name',entryNamesSha:reason==='OPERATION_FILES'?createHash('sha256').update(JSON.stringify(names)).digest('hex'):undefined}));
          return error.code==='RECORD_CAPACITY' && error.reason===reason;
        });
      }
    }
  });
});
