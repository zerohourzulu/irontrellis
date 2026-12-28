// Helper-only controls on the accepted replay-shaped B3 file fixture. No signed
// Core state, authenticated current producer or LOCKED_RELAY_CURRENT is fabricated.
import "../../../scripts/test-runner-only.mjs"; import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import {cpSync,existsSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,realpathSync,rmSync,statSync,unlinkSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {RECORD_LOOKUP} from '#test-seams';
const {openRetainedRequestReader,beginRecordReadOperation}=await import(new URL('../dist/retained-request.js',import.meta.url));
import {GatewayError,hash} from '../dist/data.js';
import {packStorage} from '../dist/pack.js';
import {indexName,segmentName} from '../dist/pack-format.js';
import {encodeRecord} from '../dist/pack-records.js';
import {recordLookupHolds} from '../dist/record-lookup.js';
import {packedItemFacts} from '../../core/dist/packed-item-facts.js';
import {H,HISTORY,STORAGE_ID,GENERATION,OP,LAPSED,SLOT,TERMS,contextFor,stateFor,stemOf,storageWithFamilies} from './support/pack-fixture.mjs';

const explicit=process.env.RETAINED_READER_EVIDENCE;
const base=explicit?resolve(explicit):tmpdir();mkdirSync(base,{recursive:true});
const OUT=realpathSync(mkdtempSync(join(base,'central-reader-helper-')));
after(()=>{if(!explicit)rmSync(OUT,{recursive:true,force:true});});
let seq=0;
const clone=x=>structuredClone(x);
const unavailable=fn=>assert.throws(fn,e=>e.code==='STORAGE_UNAVAILABLE');
function setup(t,{pack=false}={}){
  const root=realpathSync(mkdtempSync(join(OUT,'fixture-'))),id=String(++seq).padStart(2,'0');
  const {storage,digest}=storageWithFamilies(root),state=stateFor(digest);
  const historyFile=join(root,'NO-HISTORY-IS-OPENED.jsonl');
  const s=statSync(storage,{bigint:true});
  const pair={version:'irontrellis-storage-generation/2',historyId:HISTORY,slot:SLOT,storageId:STORAGE_ID,storage,directoryDevice:String(s.dev),directoryInode:String(s.ino),generationId:GENERATION,eventPosition:1};
  for(const p of [join(storage,'irontrellis-storage-generation.json'),`${historyFile}.attempt-storage-${hash({storage}).slice(2)}.json`])writeFileSync(p,JSON.stringify(pair),{mode:0o600});
  const generation={historyId:HISTORY,atVersionSet24:true,slot:SLOT,record:{storageId:STORAGE_ID,slot:SLOT,generationId:GENERATION,previousGenerationId:null,eventPosition:1,recoveryHeadPosition:0,retired:false},slotStorageId:STORAGE_ID,retiredInSlot:[]};
  if(pack)packStorage(contextFor(storage,state));
  const baseline=recordLookupHolds(),reader=openRetainedRequestReader({historyFile,historyId:HISTORY,storage,binding:{id:STORAGE_ID,slot:SLOT},algorithm:'sha256'});
  function facts(op,selector,{pending=false}={}){
    const f={intentId:op,historyId:HISTORY,head:clone(state.head),admission:clone(state.intentAdmissions.get(op)),declaration:clone(state.intentDeclarations.get(op)),storageGeneration:clone(generation),storageAdmissions:state.intentAdmissions.size};
    if(!pending&&state.intentConsumptions.has(op))f.consumption=clone(state.intentConsumptions.get(op));
    if(!pending&&state.admissionLapses.has(op))f.lapse=clone(state.admissionLapses.get(op));
    if(selector?.packedItem!==null&&selector?.packedItem!==undefined)f.packedItemFacts=packedItemFacts(state,SLOT,selector.packedItem);
    return f;
  }
  const remove=op=>{for(const n of readdirSync(storage))if(n.startsWith(stemOf(op)+'.'))unlinkSync(join(storage,n));};
  t.after(()=>{delete RECORD_LOOKUP.between;reader.close();assert.equal(recordLookupHolds(),baseline);assert.equal(existsSync(historyFile),false,'no raw history was needed');cpSync(root,join(OUT,'retained-tree-'+id),{recursive:true});rmSync(root,{recursive:true,force:true});});
  return {root,storage,state,historyFile,generation,reader,facts,remove,baseline,packed:join(storage,'packed')};
}

test('LIVE pending request answers CURRENT/absent without requiring a final; OTHER never means attemptAbsent',t=>{
  const c=setup(t),sel=c.reader.prepare(LAPSED,c.facts(LAPSED,null,{pending:true}));
  assert.equal(sel.packedItem,null);
  assert.deepEqual(c.reader.readCurrent(sel,c.facts(LAPSED,sel,{pending:true})),{request:'CURRENT',attemptPresent:false,source:'LIVE'});
  const noDeclaration=c.facts(LAPSED,sel,{pending:true});delete noDeclaration.declaration;
  assert.deepEqual(c.reader.readCurrent(sel,noDeclaration),{request:'OTHER',attemptPresent:null,source:'LIVE'},'no declaration is not attempt absence');
  const noTerms=c.facts(LAPSED,sel,{pending:true});noTerms.declaration={data:{}};
  assert.deepEqual(c.reader.readCurrent(sel,noTerms),{request:'OTHER',attemptPresent:null,source:'LIVE'},'declaration with no own terms is not attempt absence');
  const request=join(c.storage,`${stemOf(LAPSED)}.request-${TERMS[LAPSED].slice(2)}.json`),original=readFileSync(request);
  unlinkSync(request);
  assert.deepEqual(c.reader.readCurrent(sel,c.facts(LAPSED,sel,{pending:true})),{request:'OTHER',attemptPresent:null,source:'LIVE'});
  writeFileSync(request,original,{mode:0o600});
  const opSel=c.reader.prepare(OP,c.facts(OP,null,{pending:true}));
  assert.deepEqual(c.reader.readCurrent(opSel,c.facts(OP,opSel,{pending:true})),{request:'CURRENT',attemptPresent:true,source:'LIVE'});
  unlinkSync(request);mkdirSync(request,{mode:0o700});
  unavailable(()=>c.reader.readCurrent(sel,c.facts(LAPSED,sel,{pending:true})));
});

test('PACKED remains present after loose removal and rejects final/permit echo or ahead facts',t=>{
  const c=setup(t,{pack:true}),sel=c.reader.prepare(OP,c.facts(OP,null));
  assert.equal(sel.packedItem.finalPosition,5);c.remove(OP);
  assert.deepEqual(c.reader.readCurrent(sel,c.facts(OP,sel)),{request:'CURRENT',attemptPresent:true,source:'PACKED'});
  const wrongEcho=c.facts(OP,sel);wrongEcho.packedItemFacts={...wrongEcho.packedItemFacts,request:{finalPosition:6}};
  assert.throws(()=>c.reader.readCurrent(sel,wrongEcho),e=>e.code==='STORAGE_UNAVAILABLE');
  const extraPermit=c.facts(OP,sel);extraPermit.packedItemFacts={...extraPermit.packedItemFacts,request:{...sel.packedItem,permit:{approvedPosition:1,generationId:GENERATION}}};
  assert.throws(()=>c.reader.readCurrent(sel,extraPermit),e=>e.code==='STORAGE_UNAVAILABLE');
  unavailable(()=>c.reader.readCurrent(sel,c.facts(OP,sel,{pending:true})));
  unavailable(()=>c.reader.readCurrent({operationId:OP,packedItem:null},c.facts(OP,null)));
});

test('look then list selects a concurrently packed lapse even when its loose request disappears',t=>{
  const c=setup(t);let hit=0;
  RECORD_LOOKUP.between=(stage,op)=>{if(stage==='looked'&&op===LAPSED){delete RECORD_LOOKUP.between;hit++;packStorage(contextFor(c.storage,c.state));c.remove(LAPSED);}};
  const sel=c.reader.prepare(LAPSED,c.facts(LAPSED,null,{pending:true}));assert.equal(hit,1);assert.equal(sel.packedItem.finalPosition,6);
  assert.deepEqual(c.reader.readCurrent(sel,c.facts(LAPSED,sel)),{request:'CURRENT',attemptPresent:true,source:'PACKED'});
});

for(const damage of ['damaged','missing'])test(`${damage} packed segment with loose originals retained never falls back to absence`,t=>{
  const c=setup(t,{pack:true}),sel=c.reader.prepare(OP,c.facts(OP,null)),p=join(c.packed,segmentName(1));
  if(damage==='missing')unlinkSync(p);else{const b=readFileSync(p);b[b.length-5]^=1;writeFileSync(p,b,{mode:0o600});}
  unavailable(()=>c.reader.readCurrent(sel,c.facts(OP,sel)));
  unavailable(()=>c.reader.prepare(OP,c.facts(OP,null)));
});

test('N7 after a registry entry was held preserves RECORDS_UNVERIFIABLE; caller-supplied count is the only allowance',t=>{
  const c=setup(t,{pack:true}),sel=c.reader.prepare(OP,c.facts(OP,null));
  assert.equal(c.reader.readCurrent(sel,c.facts(OP,sel)).attemptPresent,true);
  const hw=encodeRecord('high-water',{version:'irontrellis-mcp-high-water/1',historyId:HISTORY,slot:SLOT,segments:1,head:{position:6,hash:H('6')},generationId:GENERATION});
  writeFileSync(join(c.packed,'high-water.json'),hw,{mode:0o600});
  assert.throws(()=>c.reader.readCurrent(sel,c.facts(OP,sel)),e=>e.code==='STORAGE_UNAVAILABLE'&&e.reason==='RECORDS_UNVERIFIABLE');
  assert.throws(()=>c.reader.prepare(OP,c.facts(OP,null)),e=>e.code==='STORAGE_UNAVAILABLE'&&e.reason==='RECORDS_UNVERIFIABLE');
  unlinkSync(join(c.packed,'high-water.json'));
  const low=c.facts(OP,null);low.storageAdmissions=0;unavailable(()=>c.reader.prepare(OP,low));
  assert.equal(c.reader.prepare(OP,c.facts(OP,null)).packedItem.finalPosition,5);
});

test('foreign generation is unavailable; one reader hold closes once and cannot be reused',t=>{
  const c=setup(t);assert.equal(recordLookupHolds(),c.baseline+1);
  const foreign=c.facts(LAPSED,null);foreign.storageGeneration={...foreign.storageGeneration,historyId:H('b')};
  unavailable(()=>c.reader.prepare(LAPSED,foreign));
  c.reader.close();c.reader.close();assert.equal(recordLookupHolds(),c.baseline);
  unavailable(()=>c.reader.prepare(LAPSED,c.facts(LAPSED,null)));
});

test('one operation budget survives repeated reads and refuses a second tuple before another acquisition',()=>{
  const s0={operationId:OP,packedItem:null},s1={operationId:OP,packedItem:{finalPosition:5}},s2={operationId:OP,packedItem:{finalPosition:6}};
  let now=s1;const acquired=[];
  const reader={prepare:()=>now,readCurrent:()=>({request:'CURRENT',attemptPresent:true,source:'PACKED'})};
  const operation=beginRecordReadOperation(reader,OP,selector=>{acquired.push(clone(selector));return {fixtureOnly:true};});
  assert.deepEqual(operation.read().selector,s1);assert.deepEqual(acquired,[s0,s1]);
  now=s2;unavailable(()=>operation.read());assert.deepEqual(acquired,[s0,s1,s1],'second discovery consumes no third-tuple query');
});

test('two tuple changes within one read consume the same budget; unchanged storage failure is not a retry',()=>{
  const s1={operationId:OP,packedItem:{finalPosition:5}},s2={operationId:OP,packedItem:{finalPosition:6}};
  const original=new GatewayError('STORAGE_UNAVAILABLE',false,'fixture','RECORDS_UNVERIFIABLE');
  let calls=0,queries=0;
  const changed=beginRecordReadOperation({prepare:()=>++calls===1?s1:s2,readCurrent:()=>{throw original;}},OP,()=>{queries++;return {fixtureOnly:true};});
  unavailable(()=>changed.read());assert.equal(queries,2,'no acquisition for a second changed tuple');
  queries=0;
  const unchanged=beginRecordReadOperation({prepare:()=>s1,readCurrent:()=>{throw original;}},OP,()=>{queries++;return {fixtureOnly:true};});
  assert.throws(()=>unchanged.read(),e=>e===original);assert.equal(queries,2);
});
