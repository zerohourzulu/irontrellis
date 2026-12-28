// Sec150519 §6 native slice: genuine signed/packed family, owned damage/foreign
// namespace, actual consumer APIs. Not a full matrix or packed compensation positive.
import "../../../scripts/test-runner-only.mjs"; import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
let active;
const signDescriptor=Object.getOwnPropertyDescriptor(crypto,'sign');
Object.defineProperty(crypto,'sign',{...signDescriptor,value(...args){if(active!==undefined)active.signs++;return Reflect.apply(signDescriptor.value,this,args);}});
syncBuiltinESMExports();
after(()=>{Object.defineProperty(crypto,'sign',signDescriptor);syncBuiltinESMExports();});
const {relayReschedule,relayQueue,packCase}=await import('../dist/operations.js');
const {parseIndex,decodeSegment,MAX_INDEX_BYTES}=await import('../dist/pack-format.js');
const {operationIdentity,createGateway}=await import('../dist/gateway.js');
const {loadGatewayConfig}=await import('../dist/config.js');
const {relayStorageFixture,relayTitle}=await import('./support/relay-storage-fixture.mjs');
const {setup}=await import('./fixtures.mjs');
const {tracked}=await import('./support/tmp.mjs');
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
async function observed(work){const o={signs:0};active=o;try{return {answer:await work(),signs:o.signs};}finally{active=undefined;}}
function pair(storage,seq){const stem=`seg-${String(seq).padStart(8,'0')}`;return {index:join(storage,'packed',stem+'.index.json'),segment:join(storage,'packed',stem+'.jsonl')};}
function bytes(p){return {index:fs.readFileSync(p.index),segment:fs.readFileSync(p.segment)};}
function unavailableRun(value){
  assert.ok(['OUTCOME_UNKNOWN','REFUSED','NOT_DISPATCHED'].includes(value.status),JSON.stringify(value));
  if(value.status==='OUTCOME_UNKNOWN')assert.equal(value.externalOutcome,'NOT_PROVEN');
  else assert.ok(['STORAGE_UNAVAILABLE','EVIDENCE_INVALID','MISSING_EVIDENCE'].includes(value.reason),JSON.stringify(value));
  assert.notEqual(value.dispatchPerformed,true);
}

// Two ordinary real calls/pack commits make a valid seq2 belonging to another
// signed history. No index/item/admission is fabricated or rewritten.
async function genuineForeignPair(t,save){
  const root=tracked(fs.mkdtempSync(join(tmpdir(),'packed-foreign-donor-'))),f=await setup(join(root,'case'),{versionSet:'2.4'});
  const gateways=[];
  t.after(async()=>{try{for(const g of gateways)await g.close();await f.owner.close();}finally{fs.rmSync(root,{recursive:true,force:true,maxRetries:5});}});
  const open=async()=>{const g=await createGateway(loadGatewayConfig(f.configFile).options);gateways.push(g);return g;};
  let g=await open();const one=await g.run('create_incident_ticket',{title:'Synthetic foreign pack donor'});assert.equal(one.status,'RESPONSE_RETAINED');await g.close();
  const first=await packCase(f.configFile);assert.equal(first.committed.length,1);assert.equal(first.committed[0].seq,1);
  g=await open();const two=await g.run('read_incident',{document:'incident'});assert.equal(two.status,'RESPONSE_RETAINED');await g.close();
  const second=await packCase(f.configFile);assert.equal(second.committed.length,1);assert.equal(second.committed[0].seq,2);
  const source=bytes(pair(f.config.storage,2)),index=parseIndex(source.index);
  const items=decodeSegment(source.segment,index,{seq:2,historyId:index.historyId,storageBound:id=>id===f.config.storageId});
  assert.equal(items.length,1);assert.equal(items[0].history.final.kind,'CONSUMPTION');
  save('foreign-donor.history.jsonl',fs.readFileSync(f.local.historyFile),true);
  save('foreign-donor-seq2.index.json',source.index,true);save('foreign-donor-seq2.jsonl',source.segment,true);
  save('foreign-donor.json',{first,second,historyId:index.historyId,storageId:f.config.storageId,actualCalls:[one,two],source:{indexSha256:sha(source.index),segmentSha256:sha(source.segment)}});
  return {source,index};
}

test('damaged/foreign PACKED native consumer slice: queues, known repeat, retained/pending run and new pending command fail closed', {timeout:45_000}, async t=>{
  const f=await relayStorageFixture(t,{label:'packed-damage-consumers'}),operator=await f.installOperator();
  const out=process.env.PACKED_DAMAGE_CONSUMER_EVIDENCE===undefined?join(f.directory,'consumer-evidence'):resolve(process.env.PACKED_DAMAGE_CONSUMER_EVIDENCE);
  fs.mkdirSync(out,{recursive:true,mode:0o700});
  const save=(name,value,raw=false)=>fs.writeFileSync(join(out,name),raw?value:JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600});
  const originalConfig=JSON.parse(fs.readFileSync(f.configFile,'utf8'));
  const pendingJob={...originalConfig.operations[1],name:'create_pending_ticket',businessKey:'packed-damage:pending-ticket'};
  const expanded={...originalConfig,operations:[...originalConfig.operations,pendingJob]};
  fs.writeFileSync(f.configFile,JSON.stringify(expanded,null,2)+'\n',{mode:0o600});
  const pendingId=operationIdentity(f.local.domain,pendingJob.businessKey);assert.notEqual(pendingId,f.operationId);
  await f.owner.setRelayPolicy({connectorSession:f.connectorSigner.session,operatorSession:operator.session,reason:'packed-damage-consumers'});
  let gateway=await f.open({relay:{expiresAfterMs:60_000}});
  const primaryPending=await gateway.run('create_incident_ticket',relayTitle);assert.equal(primaryPending.status,'NOT_DISPATCHED');assert.equal(primaryPending.reason,'DELAYED');
  const known={configFile:f.configFile,operationId:f.operationId,commandId:'packed-consumers:known-reschedule',operatorSession:operator.session,operatorKey:operator.keyFile,expiresAt:Date.now()+120_000};
  const initial=await observed(()=>relayReschedule(known));save('known-recorded.json',initial);
  assert.equal(initial.answer.status,'RECORDED');assert.equal(initial.answer.written,true);assert.equal(initial.signs,1,'actual native operator signer is connected');
  const pending=await gateway.run(pendingJob.name,relayTitle);save('second-pending.json',pending);
  assert.equal(pending.status,'NOT_DISPATCHED');assert.equal(pending.reason,'DELAYED');
  assert.equal(f.state().relays.get(pendingId).status,'PENDING');assert.equal(fs.existsSync(f.paths(pendingId).attempt),false);
  f.persist();const complete=await gateway.run('create_incident_ticket',relayTitle);save('completed.json',complete);
  assert.equal(complete.status,'RESPONSE_RETAINED');assert.equal(f.countCalls(),1);
  const completed=f.state(),consumption=completed.intentConsumptions.get(f.operationId);assert.ok(consumption);
  assert.equal(completed.events[consumption.eventPosition].data.status,'SUBMITTED');
  await gateway.close();
  const packed=await packCase(f.configFile);save('pack.json',packed);
  assert.equal(packed.committed.length,1);assert.deepEqual(packed.committed[0].operations,[f.operationId]);
  const ownPair=pair(f.config.storage,1),original=bytes(ownPair),index=parseIndex(original.index);
  const items=decodeSegment(original.segment,index,{seq:1,historyId:completed.eventHistoryHashes[0],storageBound:id=>id===f.config.storageId});
  assert.equal(items.length,1);assert.equal(items[0].operationId,f.operationId);assert.equal(items[0].history.final.position,consumption.eventPosition);
  save('original-seq1.index.json',original.index,true);save('original-seq1.jsonl',original.segment,true);
  const stem=f.operationId.slice(f.operationId.indexOf(':')+1),removed=[];
  for(const name of fs.readdirSync(f.config.storage))if(name.startsWith(stem+'.')){fs.unlinkSync(join(f.config.storage,name));removed.push(name);}
  const barriers=join(f.config.storage,'barriers',stem);if(fs.existsSync(barriers)){fs.rmSync(barriers,{recursive:true});removed.push('barriers/'+stem);}
  save('removed-loose-family.json',removed);
  for(const fragment of ['.attempt.json','.report.json','.request-'])assert.ok(removed.some(x=>x.includes(fragment)),fragment);
  assert.equal(fs.existsSync(f.paths().attempt),false);assert.equal(fs.existsSync(f.requestPath()),false);
  gateway=await f.open({relay:{expiresAfterMs:60_000}});
  const baseline=await relayQueue({configFile:f.configFile},{operation:f.operationId});save('baseline-packed-queue.json',baseline);
  const baselineRow=baseline.rows.find(r=>r.intentId===f.operationId);assert.equal(baselineRow.storageState,'CURRENT');assert.equal(baselineRow.attemptPresent,true);
  save('baseline.history.jsonl',f.historyBytes(),true);
  let failed=false;const summaries=[];
  for(const [number,variant] of ['oversized-index','foreign-pair'].entries()){
    await t.test(variant,async()=>{
      const prefix=variant+'-';
      const record=(name,value,raw=false)=>save(prefix+name,value,raw);
      const before=f.historyBytes();record('before.history.jsonl',before,true);
      const strictMismatches=[];
      const expectDegraded=(row,consumer)=>{
        if(row.storageState!=='UNVERIFIED'||row.attemptPresent!==null||row.remedies.length!==0)strictMismatches.push({consumer,expected:{storageState:'UNVERIFIED',attemptPresent:null,remedies:[]},actual:{storageState:row.storageState,attemptPresent:row.attemptPresent,remedies:row.remedies}});
      };
      const calls=f.countCalls();assert.equal(calls,1);
      const foreignDestination=pair(f.config.storage,2);
      let restore;
      try{
        if(variant==='oversized-index'){
          const damaged=Buffer.alloc(MAX_INDEX_BYTES+1,0x20);fs.writeFileSync(ownPair.index,damaged,{mode:0o600});record('fault.index.bin',damaged,true);
          restore=()=>fs.writeFileSync(ownPair.index,original.index,{mode:0o600});
          record('fault.json',{kind:'Genuine committed index enlarged beyond declared cap',cap:MAX_INDEX_BYTES,actualBytes:damaged.length,sha256:sha(damaged)});
        }else{
          const foreign=await genuineForeignPair(t,record);assert.notEqual(foreign.index.historyId,index.historyId);assert.equal(foreign.index.seq,2);
          assert.equal(fs.existsSync(foreignDestination.index),false);assert.equal(fs.existsSync(foreignDestination.segment),false);
          fs.writeFileSync(foreignDestination.index,foreign.source.index,{flag:'wx',mode:0o600});fs.writeFileSync(foreignDestination.segment,foreign.source.segment,{flag:'wx',mode:0o600});
          restore=()=>{fs.unlinkSync(foreignDestination.index);fs.unlinkSync(foreignDestination.segment);};
          record('fault.json',{kind:'Byte-exact genuine foreign seq2 pair appended to own namespace',recipientHistoryId:index.historyId,foreignHistoryId:foreign.index.historyId,recipientAdmissions:f.state().intentAdmissions.size,highestIndex:2,N7AgreementRecordsAdded:false});
        }
        const embedded=gateway.relayQueue(),metadataFinal=await relayQueue({configFile:f.configFile},{operation:f.operationId}),metadataPending=await relayQueue({configFile:f.configFile},{operation:pendingId});
        record('queues.json',{embedded,metadataFinal,metadataPending});
        for(const [queue,id,consumer] of [[embedded,pendingId,'embedded-pending'],[metadataFinal,f.operationId,'metadata-completed'],[metadataPending,pendingId,'metadata-pending']]){
          assert.equal(queue.health,'OK');const row=queue.rows.find(r=>r.intentId===id);assert.ok(row);
          expectDegraded(row,consumer);
        }
        const repeat=await observed(()=>relayReschedule(known));record('known-repeat.json',repeat);
        assert.equal(repeat.answer.status,'ALREADY_RECORDED');assert.equal(repeat.answer.eventId,initial.answer.eventId);assert.equal(repeat.answer.written,false);assert.equal(repeat.signs,0);
        expectDegraded(repeat.answer.relay,'known-repeat-row');
        const input={...known,operationId:pendingId,commandId:`packed-consumers:${variant}:fresh`,expiresAt:Date.now()+180_000+number*60_000};
        const fresh=await observed(()=>relayReschedule(input));record('new-command.json',fresh);
        assert.equal(fresh.answer.status,'REFUSED');assert.equal(fresh.answer.reason,'STORAGE_UNAVAILABLE');assert.equal(fresh.answer.written,false);assert.equal(fresh.signs,0);
        const finalRun=await observed(()=>gateway.run('create_incident_ticket',relayTitle));record('retained-run.json',finalRun);
        const pendingRun=await observed(()=>gateway.run(pendingJob.name,relayTitle));record('pending-run.json',pendingRun);
        unavailableRun(finalRun.answer);unavailableRun(pendingRun.answer);assert.equal(finalRun.signs,0);assert.equal(pendingRun.signs,0);
        assert.deepEqual(f.historyBytes(),before);assert.equal(f.countCalls(),calls);assert.equal(fs.existsSync(f.paths(pendingId).attempt),false);
        record('after-fault.history.jsonl',f.historyBytes(),true);
        restore();restore=undefined;
        const restored=await relayQueue({configFile:f.configFile},{operation:f.operationId});record('restored-queue.json',restored);
        const row=restored.rows.find(r=>r.intentId===f.operationId);assert.equal(row.storageState,'CURRENT');assert.equal(row.attemptPresent,true);
        const retry=await observed(()=>relayReschedule(input));record('restored-same-command.json',retry);
        assert.equal(retry.answer.status,'RECORDED');assert.equal(retry.answer.written,true);assert.equal(retry.signs,1,'same fault-refused ID is unused and real signer still works');
        assert.equal(f.state().events.filter(e=>e.id===retry.answer.eventId).length,1);assert.equal(f.state().relays.get(pendingId).status,'PENDING');assert.equal(f.countCalls(),calls);
        record('after-restore.history.jsonl',f.historyBytes(),true);
        const summary={variant,strictMismatches,scope:'Actual native APIs, genuine signed known command and Base-final pack/loose removal; owned namespace fault only',knownRepeat:'ALREADY_RECORDED',freshFaultReason:fresh.answer.reason,operatorFaultSigns:0,retainedRun:finalRun.answer.status,pendingRun:pendingRun.answer.status,gatewayFaultSigns:0,HunchangedDuringFault:true,historyBeforeSha256:sha(before),historyFaultSha256:sha(fs.readFileSync(join(out,prefix+'after-fault.history.jsonl'))),providerBefore:calls,providerAfter:f.countCalls(),extraTargetProviderCalls:0,pendingAttemptAbsent:true,restoredSameCommand:'RECORDED',restoredSigns:1,restoredEventId:retry.answer.eventId,positivePackedCompensation:false,N7Qualified:false,lockedHostSpanOrRawReadZeroClaim:false};
        record('summary.json',summary);summaries.push(summary);
        assert.deepEqual(strictMismatches,[],'damaged/foreign packed namespace must degrade every exercised retained row');
      }catch(error){failed=true;record('failure.json',{name:error?.name,code:error?.code,message:String(error?.message)});throw error;}
      finally{if(restore!==undefined){restore();record('fault-restored-on-exit.json',{restored:true});}}
    });
    if(failed&&summaries.length!==number+1)break; // Continue only after the fixture was restored and the full variant completed.
  }
  save('SUMMARY.json',{variants:summaries,completedVariants:summaries.length,anyStrictFailure:failed,instrumentation:'Only native crypto.sign counting, original descriptor restored after test; no loader/product rewrite',scope:'G2 reachable retained/pending APIs,G3 live+completed-owner queues,G4 known repeat,G5 pending precondition. No positive final packed no-start/compensation, native locked G1 or N7 scope.'});
});
