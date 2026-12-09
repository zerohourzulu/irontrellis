// Mac-side revalidation of public, retained gateway output. Generated under the real gateway runs in the supplied receipts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { verifyHeadAttestationFacts } from '../../src/owner-keys.ts';
import { historyVersionSetOf } from '../../src/state.ts';
import { directory, digest, manifest, sha, ordinary, summary } from './common.mjs';

const [output, row, archive, generators] = process.argv.slice(2);
assert.ok(row==='M01' || row==='M46');
const dir=directory(output), inputs={}, results={};
const json=file=>JSON.parse(fs.readFileSync(file));
const input=file=>{ inputs[path.resolve(file)]=digest(file); return file; };
const base=row==='M01' ? path.join(archive,'AT-M01/prep/bundle') : path.join(archive,'AT-M46/vm-b/full');
const checksums=input(path.join(base,row==='M01'?'FIXTURES.sha256':'CASE-FILES.sha256'));
const expectedHashes=new Map(fs.readFileSync(checksums,'utf8').trimEnd().split('\n').map(line=>[line.slice(66),line.slice(0,64)]));
function checked(folder,relative,file) {
  const bytes=fs.readFileSync(path.join(folder,file));
  assert.equal(sha(bytes),expectedHashes.get(relative+'/'+file),relative+'/'+file);
  return bytes;
}
function audit(name,folder,relative,expectedOperations) {
  const bytes=file=>checked(folder,relative,file);
  const raw=bytes('history.jsonl'), state=ordinary(raw), pin=JSON.parse(bytes('history.jsonl.head'));
  assert.equal(state.head.hash,pin.hash);
  const finalState=summary(state);
  assert.equal(state.head.position,pin.position);
  assert.equal(verifyHeadAttestationFacts(pin.attestation,state).valid,true,'carried attestation at its signed position');
  const cfg=JSON.parse(bytes('gateway.json'));
  assert.equal(cfg.historyId,state.eventHistoryHashes[0]);
  assert.equal(historyVersionSetOf(state),'2.4');
  const positions=Object.fromEntries(['TRANSACTION_INTENT_ADMITTED','TRANSACTION_INTENT_CONSUMED','REQUEST_REFUSED','STORAGE_GENERATION_ADVANCED']
    .map(kind=>[kind,state.events.flatMap((e,i)=>e.type===kind?[i]:[])]));
  assert.equal(state.intentAdmissions.size,expectedOperations);
  const report={folder:path.resolve(folder),sha256:sha(raw),expected:finalState,versionSet:historyVersionSetOf(state),mode:cfg.mode,pinPosition:pin.position,attestedPosition:pin.attestation.head.position,positions};
  results[name]=report;
  if(name==='F-per-call') {
    assert.equal(cfg.mode,'per-call');
    assert.equal(cfg.recordCalls,true);
    assert.equal(positions.TRANSACTION_INTENT_CONSUMED.length,200);
    assert.ok(positions.REQUEST_REFUSED.length>0);
    assert.equal(positions.STORAGE_GENERATION_ADVANCED.length,1);
    return;
  }
  assert.equal(cfg.mode,'exactly-once');
  const packed='records/packed/', names=fs.readdirSync(path.join(folder,packed)).sort();
  const indexes=names.filter(n=>/^seg-\d{8}\.index\.json$/.test(n));
  const ids=new Set(), segments=[], finalKinds={};
  const allFiles=new Set();
  let anchored=0, usedPermits=0;
  for(const indexName of indexes) {
    const index=JSON.parse(bytes(packed+indexName));
    const segment=bytes(packed+indexName.replace('.index.json','.jsonl'));
    assert.equal(index.segmentSha256,'0x'+sha(segment));
    let offset=segment.indexOf(10)+1;
    const header=JSON.parse(segment.subarray(0,offset));
    assert.equal(header.storageId,index.storageId);
    assert.equal(header.historyId,state.eventHistoryHashes[0]);
    assert.equal(header.seq,index.seq);
    for(const [i,entry] of index.items.entries()) {
      assert.equal(entry.offset,offset);
      assert.equal(entry.line,i+1);
      const itemBytes=segment.subarray(entry.offset,entry.offset+entry.length);
      assert.equal(entry.itemSha256,'0x'+sha(itemBytes));
      const item=JSON.parse(itemBytes), h=item.history, id=item.operationId;
      assert.equal(id,entry.operationId);
      assert.equal(ids.has(id),false);
      ids.add(id);
      assert.equal(state.intentAdmissions.get(id)?.admissionEventPosition,h.admissionPosition);
      assert.equal(state.events[h.admissionPosition].id,h.admissionEventId);
      assert.equal(state.events[h.final.position].id,h.final.eventId);
      assert.equal(state.events[h.final.position].data.intentId,id);
      finalKinds[h.final.kind]=(finalKinds[h.final.kind]??0)+1;
      const names=item.files.map(f=>f.name);
      if(names.some(n=>n.startsWith('barriers/')) && names.some(n=>n.includes('.request-'))) anchored++;
      if(names.some(n=>n.endsWith('.recovery-used.json'))) usedPermits++;
      for(const f of item.files) {
        assert.match(f.name,/^(?:[0-9a-f]{64}\.(?:attempt|report|recovery-used|request-[0-9a-f]{64})\.json|barriers\/[0-9a-f]{64}\/barrier-[0-9]+\.json)$/);
        const original=bytes('records/'+f.name);
        assert.equal(f.bytes,original.length);
        assert.equal(f.sha256,'0x'+sha(original));
        assert.ok(Buffer.from(f.content.join(''),'base64').equals(original));
        allFiles.add(f.name);
      }
      offset+=entry.length;
      if(segment[offset]===10) offset++;
    }
    assert.equal(offset,segment.length);
    segments.push({seq:index.seq,storageId:index.storageId,indexSha256:digest(path.join(folder,packed,indexName)),segmentSha256:index.segmentSha256,items:index.items.length});
  }
  assert.equal(ids.size,expectedOperations);
  assert.equal(names.length,indexes.length*2,'extra packed namespace members');
  Object.assign(report,{segments,distinctPackedOperations:ids.size,distinctOriginals:allFiles.size,finalKinds,anchored,usedPermits,extraPackedNames:[]});
  if(row==='M01') {
    assert.equal(indexes.length,expectedOperations);
    assert.equal(finalKinds.CONSUMPTION,expectedOperations-1);
    assert.equal(finalKinds.ADMISSION_LAPSE,1);
    assert.ok(anchored>=1 && usedPermits>=1);
  }
  if(name==='F-gen') {
    const [initial,recovery,rebind]=positions.STORAGE_GENERATION_ADVANCED.map(p=>state.events[p].data);
    assert.equal(recovery.storageId,initial.storageId);
    assert.equal(recovery.previousGenerationId,initial.generationId);
    assert.equal(rebind.rebind.previousStorageId,recovery.storageId);
    assert.notEqual(rebind.storageId,initial.storageId);
    assert.deepEqual(segments.map(s=>s.storageId),[...Array(6).fill(initial.storageId),...Array(2).fill(rebind.storageId)]);
    report.generations=[initial,recovery,rebind].map(g=>({storageId:g.storageId,generationId:g.generationId}));
  }
}
if(row==='M01') {
  for(const [name,source,operations] of [['F-per-call','fixture-per-call09',200],['F-packed','fixture-packed135',6],['F-gen','fixture-gen158',8]]) {
    input(path.join(generators,source,'generate.mjs'));
    audit(name,path.join(base,'fixtures',source,'case'),source+'/case',operations);
    const prior=json(input(path.join(generators,source,'RESULT.json')));
    if(name==='F-per-call') {
      for(const file of ['finish.mjs','audit.mjs','PROGRESS.json']) input(path.join(generators,source,file));
      assert.equal(prior.historySha256,results[name].sha256);
      results[name].denialsConfirmedAtLeast=prior.observedDenialsAtLeast;
      assert.ok(prior.observedDenialsAtLeast>=40);
      results[name].generatorFindings=['generate.mjs checks STORAGE_RECOVERED; finish.mjs checks REFUSAL_RECORDED. audit.mjs checks the actual stored event types.'];
    } else {
      assert.ok(prior.rows.every(row=>row.report.committed.length===1 && row.report.originalsDeleted===0));
      assert.deepEqual(prior.rows.map(row=>row.report.committed[0].segmentSha256),results[name].segments.map(s=>s.segmentSha256));
    }
  }
  const prior=json(input(path.join(archive,'AT-M03/vm-full/RESULT.json'))).drivers['gen-agreement162'];
  assert.equal(prior.driverSha256,digest(input(path.join(archive,'AT-M03/prep/bundle/drivers/gen-agreement162/run.mjs'))));
  for(const name of ['current','old-generation','marker','high-water']) {
    assert.ok(prior.result.rows.some(r=>r.name===name && r.slot==='attempts' && r.result===null));
  }
  results['F-gen'].companionFinding='The base case has only segment/index pairs. gen-agreement162 created current and earlier removal intents and a current marker and high-water record in temporary variants. Earlier-generation marker and high-water bytes are absent from this material.';
} else {
  const custody=json(input(path.join(base,'FIXTURE-CUSTODY.json')));
  assert.equal(digest(checksums),custody.caseFilesSha256);
  assert.equal(digest(input(generators)),custody.generator.sha256);
  audit('S8-B',path.join(base,'gen/work/case'),'case',4096);
  const result=results['S8-B'], receipt=json(input(path.join(base,'RESULT.json')));
  const run=fs.readFileSync(input(path.join(base,'gen/run.jsonl')),'utf8').trimEnd().split('\n').map(line=>JSON.parse(line));
  const finish=run.find(r=>r.checkpoint==='packed');
  assert.equal(finish.stopReason,'TARGET');
  assert.equal(finish.cycles,result.segments.length);
  assert.equal(finish.calls,result.distinctPackedOperations);
  assert.equal(finish.deferrals,0);
  assert.deepEqual(finish.packedLeftoverNames,[]);
  assert.equal(result.sha256,custody.case.historySha256);
  assert.equal(receipt.legB.historySha256,result.sha256);
  assert.equal(custody.case.events,result.expected.events);
  result.realGatewayRun={platform:receipt.platform.os,commit:receipt.productCodeBase,generatorSha256:custody.generator.sha256,command:custody.command,
    cycles:finish.cycles,calls:finish.calls,deferrals:finish.deferrals,stopReason:finish.stopReason};
}
fs.writeFileSync(path.join(dir,'inventory.json'),JSON.stringify(results,null,2)+'\n');
manifest(dir,row+' gateway fixture audit',import.meta.filename,{},inputs,{fixtures:Object.keys(results)},['inventory.json']);
