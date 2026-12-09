// rows-m02.mjs TREE FIXTURES OUT LABEL   (AT-M02, new for H9b; writes only under OUT/rows-LABEL)
// The row as ruled (ACCEPTANCE-TESTS ed.03 AT-M02, requirementSha256 1880ce9d...; ruling 20 Nov 22:08Z: "Include F-adapters and
// exact adapter verdicts"). Setup F-packed, F-gen, F-adapters. For every item of every segment, in both budgets (default and
// paged-all): request = requestFor(item); the selector names the item; packedItemFacts of the bounded-pass row equals
// packedItemFacts(state, slot, request); the verdict of verifyItem over factsView(row.operation, request, alg) equals the verdict
// over stateView, and equals the expected verdict exactly ({ok:true} for a packed item; the ordinary refusal
// EVIDENCE_INVALID/NOT_A_REPORTED_CALL for an F-adapters probe item); the echo is the request, exactly. Coverage: both item
// kinds, the barrier chain, the request file and the used permit are among the items; F-adapters covers E5, E6, E8 and E9, each
// with a reported remote call and the four non-reported result kinds.
// The driver never stops at a failed comparison: every item gets a record with each check as a boolean, so the same driver
// serves the plain run, the hook-loaded-unarmed control and the permit-from-head contrast (LABEL plain | unarmed | head).
// assemble.mjs judges the records.
import fs from 'node:fs';import path from 'node:path';import{createHash}from'node:crypto';import{isDeepStrictEqual}from'node:util';import{pathToFileURL}from'node:url';
import assert from 'node:assert/strict';
import { loadFixedKindProjector } from './fixed-kind-projector.mjs';
const [treeArg,fixturesArg,outArg,label='plain']=process.argv.slice(2);if(!treeArg||!fixturesArg||!outArg)throw Error('usage: rows-m02.mjs TREE FIXTURES OUT [LABEL]');
const base=pathToFileURL(path.resolve(treeArg)+'/packages/'),FIX=path.resolve(fixturesArg),OUT=path.join(path.resolve(outArg),'rows-'+label);fs.mkdirSync(OUT,{recursive:true});
const plain=x=>x===undefined?undefined:JSON.parse(JSON.stringify(x));const eq=(a,b)=>isDeepStrictEqual(plain(a),plain(b));const sha=b=>createHash('sha256').update(b).digest('hex');
const {openHistoryStore}=await import(new URL('core/dist/store.js',base)),{openHistoryFacts}=await import(new URL('core/dist/adapter.js',base)),{openHeldHistoryFacts}=await import(new URL('core/dist/history-facts-held-owner.js',base));
const {projectRecordReadFacts}=await import(new URL('core/dist/record-read-facts.js',base)),{packedItemFacts}=await import(new URL('core/dist/packed-item-facts.js',base)),{ADAPTER_POLICY_HASHES}=await import(new URL('core/dist/adapter-editions.js',base));
const {stateView,factsView,verifyItem}=await import(new URL('mcp-gateway/dist/verify-family.js',base)),{openRecordLookup,packedItemRequestFor}=await import(new URL('mcp-gateway/dist/record-lookup.js',base)),{decodeSegment}=await import(new URL('mcp-gateway/dist/pack-format.js',base));
const fixedProjector = await loadFixedKindProjector(base);
const CASES=[['fixture-packed135','F-packed'],['fixture-gen158','F-gen'],['fadapters-E5','F-adapters'],['fadapters-E6','F-adapters'],['fadapters-E8','F-adapters'],['fadapters-E9','F-adapters']];
// MR-2 can run independently using the four public probe histories and a
// fresh accepted packed item. The full matrix still uses the retained corpus.
const contrastOnly = label === 'mr2';
const selectedCases = contrastOnly
  ? [...CASES.filter(([, family]) => family === 'F-adapters'), ['reported-control', 'reported-control']]
  : CASES;
const OK={ok:true},NOT_REPORTED={ok:false,kind:'EVIDENCE_INVALID',reason:'NOT_A_REPORTED_CALL'};
const records=[],cases=[],inputs={};const t0=Date.now();
for(const [name,family] of selectedCases){
 const caseDir=path.join(FIX,name,'case'),config=JSON.parse(fs.readFileSync(path.join(caseDir,'gateway.json'),'utf8'));
 inputs[path.relative(FIX,path.join(caseDir,'gateway.json'))]=sha(fs.readFileSync(path.join(caseDir,'gateway.json')));
 // gateway.json names absolute paths of the machine that wrote the case; read the same files from the copied case (same layout checked).
 if(path.basename(config.historyFile)!=='history.jsonl'||config.storage!==path.join(path.dirname(config.historyFile),'records'))throw Error(name+': unexpected case layout');
 config.historyFile=path.join(caseDir,'history.jsonl');config.storage=path.join(caseDir,'records');
 const history=config.historyFile,pin=history+'.head',raw=fs.readFileSync(history),pinBytes=fs.readFileSync(pin);inputs[path.relative(FIX,history)]=sha(raw);inputs[path.relative(FIX,pin)]=sha(pinBytes);
 const store=openHistoryStore(history,{inspect:true,witness:false}),state=store.state(),historyId=state.eventHistoryHashes[0];
 if(typeof config.storageSlot!=='string'||typeof config.storageId!=='string')throw Error(name+': no storage binding in gateway.json');
 const binding={slot:config.storageSlot,id:config.storageId},ordinary=stateView(state,binding.slot);
 const edition=Object.entries(ADAPTER_POLICY_HASHES).find(([,h])=>h===state.genesis.adapterPolicyHash)?.[0]??null;
 const lookup=openRecordLookup({storage:config.storage,historyId,lease:false,allowance:()=>state.intentAdmissions.size,slot:binding.slot,state:()=>state});
 const entries=[],segments=[];
 try{
  for(const [source,dir] of [['packed',path.join(config.storage,'packed')],['probe',path.join(caseDir,'probes')]]){
   if(!fs.existsSync(dir))continue;
   for(const ixName of fs.readdirSync(dir).filter(x=>x.endsWith('.index.json')).sort()){
    const ip=path.join(dir,ixName),sp=path.join(dir,ixName.replace('.index.json','.jsonl')),ib=fs.readFileSync(ip),sb=fs.readFileSync(sp),index=JSON.parse(ib);inputs[path.relative(FIX,ip)]=sha(ib);inputs[path.relative(FIX,sp)]=sha(sb);
    const items=decodeSegment(sb,index,{seq:index.seq,historyId,storageBound:ordinary.storageBound});segments.push({source,seq:index.seq,storageId:index.storageId,items:items.length});
    for(const item of items)entries.push({source,seq:index.seq,storageId:index.storageId,item});
   }
  }
  const caseRow={case:name,family,edition,versionSetCurrent:null,historyId,head:plain(state.head),events:state.events.length,binding,segments,modes:[]};
  for(const mode of ['default','paged-all']){
   const work=fs.mkdtempSync(path.join(OUT,'work-')),fd=fs.openSync(history,'r'),options={history:{fd,size:raw.length},companions:{pin:{bytes:pinBytes,label:pin}},witness:false,storageBinding:binding};let facts;
   const m={mode,route:null,items:0,passed:0};
   try{
    facts=mode==='default'?openHistoryFacts(options):openHeldHistoryFacts(options,{workParent:work,storeOptions:{bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1}});
    const id=facts.identity();
    // The pass is the bounded format-2 owner (as in the AT-M01 port): openHeldHistoryFacts names its kind; openHistoryFacts's ordinary fallback
    // carries versionSet null and no loadedBy, so a non-null versionSet with loadedBy marks FORMAT2.
    m.route=mode==='paged-all'?facts.kind:(id.versionSet!==null&&Object.hasOwn(id,'loadedBy')?'FORMAT2':'ORDINARY');caseRow.versionSetCurrent=id.versionSet??caseRow.versionSetCurrent;
    m.identityMatches=id.historyId===historyId&&eq(id.head,state.head);
    for(const {source,seq,storageId,item} of entries){
     const op=item.operationId,names=item.files.map(f=>f.name),stem=op.slice(op.indexOf(':')+1);
     const rec={case:name,family,edition,mode,source,seq,segmentStorageId:storageId,segmentStorageIdIsCurrent:storageId===binding.id,operationId:op,finalKind:item.history.final.kind,
      members:{count:names.length,barrierChain:names.filter(n=>n.startsWith('barriers/'+stem+'/')).length,requestFile:names.some(n=>n.startsWith(stem+'.request-')),usedPermit:names.includes(stem+'.recovery-used.json'),attempt:names.includes(stem+'.attempt.json'),report:names.includes(stem+'.report.json'),stoppingMarker:names.includes(stem+'.stopping.json')}};
     const request=packedItemRequestFor(item);rec.request=plain(request);rec.permit=request.permit!==undefined;
     // requestFor through the record directory's lookup (packed items); a probe item sits outside packed/, so the lookup has no entry for it
     let viaLookup;try{viaLookup=lookup.requestFor(op);}catch(error){viaLookup={error:String(error?.reason??error?.code??error)};}
     rec.lookupRequest=source==='packed'?eq(viaLookup,request):viaLookup===undefined;
     const selector={operationId:op,packedItem:request},batch=facts.recordReads([selector]);
     rec.issued=facts.issued(batch)===true&&batch.rows.length===1;rec.passBound=eq({...batch.pass,batch:undefined},{historyId:id.historyId,head:id.head,bytes:id.bytes,sha256:id.sha256});
     const row=batch.rows[0],operation=row.operation;
     rec.selectorNamesItem=eq(row.selector,selector)&&operation.intentId===op;
     rec.echoExact=operation.packedItemFacts!==undefined&&eq(operation.packedItemFacts.request,request);
     const ordinaryFacts=packedItemFacts(state,binding.slot,request);rec.facts=plain(operation.packedItemFacts);rec.factsEqual=eq(operation.packedItemFacts,ordinaryFacts);
     rec.projectorEqual=eq(operation,projectRecordReadFacts(state,historyId,binding,selector));
     // Added: the facts also against the ordinary state's own answers through stateView (retentionAt, permitPoint), which read state.events
     // directly and do not call packedItemFacts, so this comparison does not share the function it checks.
     {const f=operation.packedItemFacts,pp=request.permit===undefined?undefined:ordinary.permitPoint(request.permit.approvedPosition,request.permit.generationId);
      rec.factsMatchStateView=f!==undefined&&f.admissions===state.intentAdmissions.size&&eq(f.retention,ordinary.retentionAt(request.finalPosition))&&(pp===undefined?f.permit===undefined:(f.permit!==undefined&&f.permit.approvedPosition===request.permit.approvedPosition&&eq(f.permit.head,pp.head)&&f.permit.generationRecordedForSlot===pp.generationRecorded));}
     let a;try{a=verifyItem(factsView(operation,request,ordinary.algorithm),historyId,item);}catch(error){a={threw:String(error?.message??error)};}
     const b=verifyItem(ordinary,historyId,item);rec.factsVerdict=plain(a);rec.ordinaryVerdict=plain(b);rec.verdictEqual=eq(a,b);
     rec.expectedVerdict=source==='packed'?OK:NOT_REPORTED;rec.verdictAsExpected=eq(a,rec.expectedVerdict)&&eq(b,rec.expectedVerdict);
     const ordResult=ordinary.consumptionResult(op),compactResult=operation.consumption?.acknowledgment?.result;
     rec.resultKind=ordResult?.kind??null;rec.ordinaryReportDigest=ordResult===undefined?null:Object.hasOwn(ordResult,'reportDigest');rec.ordinaryResultKeys=ordResult===undefined?null:Object.keys(ordResult).sort();rec.compactResult=plain(compactResult??null);
     rec.compactResultReal=ordResult===undefined?compactResult===undefined:(compactResult!==undefined&&compactResult.kind===ordResult.kind&&Object.hasOwn(compactResult,'reportDigest')===Object.hasOwn(ordResult,'reportDigest')&&(!Object.hasOwn(ordResult,'reportDigest')||eq(compactResult.reportDigest,ordResult.reportDigest)));
     // The echo must be the request exactly: the same row read for another final position refuses REQUEST_MISMATCH.
     try{factsView(operation,{...plain(request),finalPosition:request.finalPosition+1},ordinary.algorithm);rec.otherRequestRefused=false;}catch(error){rec.otherRequestRefused=error?.message==='REQUEST_MISMATCH';}
     // Astra's view-level wrong-head permit contrast (small-parity238/permit-contrast.mjs, packed-permit150), kept: the permit item refuses.
     if(rec.permit){const good=factsView(operation,request,ordinary.algorithm),bad={...good,permitPoint:(p,g)=>({...good.permitPoint(p,g),head:{hash:state.head.hash,canonicalTime:state.head.canonicalTime}})};const r=verifyItem(bad,historyId,item);rec.viewPermitContrast={ok:r.ok,reason:r.reason??null};rec.viewPermitContrastDetected=r.ok===false&&r.reason==='PERMIT_BINDING_MISMATCH';}
     // Added (view level, like Astra's permit contrast): the verdict comparison is not blind to an invented result. The same row with its
     // non-reported result replaced by a reported kind and the item's digest must give another verdict than stateView's.
     if(source==='probe'){const forged=plain(operation);forged.consumption.acknowledgment.result={kind:'REMOTE_SERVICE_REPORTED',reportDigest:{algorithm:'sha256',value:item.history.reportDigest}};let v;try{v=verifyItem(factsView(forged,request,ordinary.algorithm),historyId,item);}catch(error){v={threw:String(error?.message??error)};}rec.inventedKindContrast=plain(v);rec.inventedKindContrastDetected=v.ok===false&&v.reason!==undefined&&v.reason!=='NOT_A_REPORTED_CALL'&&!eq(v,b);}
     if (source === 'probe') {
       const mutant = fixedProjector.projectRecordReadFacts(state, historyId, binding, selector);
       const actual = mutant.consumption.acknowledgment.result;
       assert.deepEqual(Object.keys(actual), ['kind']);
       assert.equal(actual.kind, 'REMOTE_SERVICE_REPORTED');
       const matchesAdapter = result => result.kind === ordResult.kind;
       assert.equal(matchesAdapter(compactResult), true);
       assert.equal(matchesAdapter(actual), false);
       rec.fixedProjector = { adapterKind: ordResult.kind, real: plain(compactResult), mutant: plain(actual),
         realMatchesAdapter: matchesAdapter(compactResult), mutantMatchesAdapter: matchesAdapter(actual) };
     } else if (ordResult?.kind === 'REMOTE_SERVICE_REPORTED') {
       assert.deepEqual(a, OK);
       const changed = plain(operation);
       const result = changed.consumption.acknowledgment.result;
       assert.equal(result.reportDigest.algorithm, 'sha256');
       assert.equal(result.reportDigest.value, item.history.reportDigest);
       result.kind = 'SIMULATED_SUBMISSION';
       const after = verifyItem(factsView(changed, request, ordinary.algorithm), historyId, item);
       assert.deepEqual(plain(after), NOT_REPORTED);
       rec.reportedKindFlip = { before: plain(compactResult), after: plain(result), accepted: plain(a), refused: plain(after) };
       result.kind = compactResult.kind;
       assert.deepEqual(changed, plain(operation));
     }
     rec.pass=rec.lookupRequest&&rec.issued&&rec.passBound&&rec.selectorNamesItem&&rec.echoExact&&rec.factsEqual&&rec.factsMatchStateView&&rec.projectorEqual&&rec.verdictEqual&&rec.verdictAsExpected&&rec.compactResultReal&&rec.otherRequestRefused&&(!rec.permit||rec.viewPermitContrastDetected)&&(source!=='probe'||rec.inventedKindContrastDetected)&&m.route==='FORMAT2'&&m.identityMatches;
     m.items++;if(rec.pass)m.passed++;records.push(rec);
    }
   }catch(error){m.error=String(error?.stack??error).slice(0,4000);}
   finally{try{facts?.close();}catch{}fs.closeSync(fd);fs.rmSync(work,{recursive:true,force:true});}
   caseRow.modes.push(m);
  }
  cases.push(caseRow);
 }finally{lookup.release();store.close();}
}
let inputsUnchanged=true;for(const[p,h]of Object.entries(inputs))if(sha(fs.readFileSync(path.join(FIX,p)))!==h)inputsUnchanged=false;
const hook=globalThis.__AT_M02_HOOK===undefined?null:{...globalThis.__AT_M02_HOOK,hits:globalThis.__AT_M02_HOOK_HITS??0};
const summary={label,hook,cases,records:records.length,passed:records.filter(r=>r.pass).length,inputsUnchanged,inputs,seconds:(Date.now()-t0)/1000,node:process.version,platform:process.platform};
fs.writeFileSync(path.join(OUT,'ITEMS.json'),JSON.stringify(records,null,1)+'\n');fs.writeFileSync(path.join(OUT,'SUMMARY.json'),JSON.stringify(summary,null,2)+'\n');
console.log(JSON.stringify({label,records:summary.records,passed:summary.passed,errors:cases.flatMap(c=>c.modes.filter(m=>m.error).map(m=>c.case+'/'+m.mode)),hook,inputsUnchanged}));
const probes=records.filter(r=>r.source==='probe');
const flips = records.filter(r => r.reportedKindFlip);
const editions = ['E5', 'E6', 'E8', 'E9'];
const kinds = ['LOCAL_DOCUMENT_RELEASED', 'LOCAL_ENDPOINT_STATE_CHANGED', 'LOCAL_PACKET_CREATED', 'SIMULATED_SUBMISSION'];
for (const edition of editions) {
  for (const mode of ['default', 'paged-all']) {
    const seen = probes.filter(r => r.edition === edition && r.mode === mode);
    assert.deepEqual(seen.map(r => r.fixedProjector.adapterKind).sort(), kinds);
  }
}
console.log(JSON.stringify({ projector: fixedProjector.binding, fixedKindMismatches: probes.length,
  digestPreservingRefusals: flips.length, modes: [...new Set(flips.map(r => r.mode))] }));
assert.equal(records.length, contrastOnly ? 34 : 68);
assert.equal(summary.passed, records.length);
assert.equal(flips.length, contrastOnly ? 2 : 32);
assert.deepEqual([...new Set(flips.map(r => r.mode))].sort(), ['default', 'paged-all']);
assert.ok(inputsUnchanged);
