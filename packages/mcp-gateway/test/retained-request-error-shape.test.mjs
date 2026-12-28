// Real helper error projection over the accepted replay-shaped B3 fixture.
// No authenticated Core producer or LOCKED_RELAY_CURRENT facts are fabricated.
import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {cpSync,existsSync,mkdirSync,mkdtempSync,realpathSync,rmSync,statSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {hash} from '../dist/data.js';
import {packStorage} from '../dist/pack.js';
import {packedItemFacts} from '../../core/dist/packed-item-facts.js';
import {HISTORY,STORAGE_ID,GENERATION,OP,SLOT,contextFor,stateFor,storageWithFamilies} from './support/pack-fixture.mjs';
const {openRetainedRequestReader}=await import(new URL('../dist/retained-request.js',import.meta.url));

test('packed echo mismatch is projected as STORAGE_UNAVAILABLE by the unlocked current reader',t=>{
  const explicit=process.env.RETAINED_READER_EVIDENCE;
  const base=explicit?resolve(explicit):tmpdir();mkdirSync(base,{recursive:true});
  const root=realpathSync(mkdtempSync(join(base,'central-reader-echo-'))),{storage,digest}=storageWithFamilies(root),state=stateFor(digest);
  const historyFile=join(root,'NO-HISTORY-IS-OPENED.jsonl'),s=statSync(storage,{bigint:true});
  const pair={version:'irontrellis-storage-generation/2',historyId:HISTORY,slot:SLOT,storageId:STORAGE_ID,storage,directoryDevice:String(s.dev),directoryInode:String(s.ino),generationId:GENERATION,eventPosition:1};
  for(const p of [join(storage,'irontrellis-storage-generation.json'),`${historyFile}.attempt-storage-${hash({storage}).slice(2)}.json`])writeFileSync(p,JSON.stringify(pair),{mode:0o600});
  const generation={historyId:HISTORY,atVersionSet24:true,slot:SLOT,record:{storageId:STORAGE_ID,slot:SLOT,generationId:GENERATION,previousGenerationId:null,eventPosition:1,recoveryHeadPosition:0,retired:false},slotStorageId:STORAGE_ID,retiredInSlot:[]};
  packStorage(contextFor(storage,state));
  const reader=openRetainedRequestReader({historyFile,historyId:HISTORY,storage,binding:{id:STORAGE_ID,slot:SLOT},algorithm:'sha256'});
  t.after(()=>{reader.close();assert.equal(existsSync(historyFile),false);if(!explicit)rmSync(root,{recursive:true,force:true});});
  const initial={intentId:OP,historyId:HISTORY,head:state.head,admission:state.intentAdmissions.get(OP),declaration:state.intentDeclarations.get(OP),consumption:state.intentConsumptions.get(OP),storageGeneration:generation,storageAdmissions:2};
  const selector=reader.prepare(OP,initial),good={...initial,packedItemFacts:packedItemFacts(state,SLOT,selector.packedItem)};
  assert.deepEqual(reader.readCurrent(selector,good),{request:'CURRENT',attemptPresent:true,source:'PACKED'},'connected healthy control');
  const bad={...good,packedItemFacts:{...good.packedItemFacts,request:{finalPosition:6}}};
  let caught;try{reader.readCurrent(selector,bad);}catch(error){caught=error;}
  const observed={selector,healthy:'PACKED_CURRENT_PRESENT',errorPresent:caught!==undefined,
    ...(caught?{name:caught.name,constructorName:caught.constructor.name,message:caught.message,codePresent:Object.hasOwn(caught,'code'),...(Object.hasOwn(caught,'code')?{code:caught.code}:{}),reasonPresent:Object.hasOwn(caught,'reason'),...(Object.hasOwn(caught,'reason')?{reason:caught.reason}:{})}:{}),
    qualification:'One unlocked helper error projection,synthetic B3 files/facts,no Coreproducer or LOCKED provenance'};
  writeFileSync(join(root,'ERROR-SHAPE-OBSERVATION.json'),JSON.stringify(observed,null,2)+'\n',{mode:0o600});
  assert.ok(caught,'mismatched echo refuses');
  assert.equal(caught.code,'STORAGE_UNAVAILABLE','the common reader must expose the fixed unavailable code');
});
