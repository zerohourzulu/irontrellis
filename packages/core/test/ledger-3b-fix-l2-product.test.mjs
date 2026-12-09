// MEM-01 3B slice-A review L2, follow-up (Coordinator, item 6): OWNER_LEDGER_STALE_SLOT cannot arise in the product build.
// The refusal exists only behind the test seams: its one throw site checks the ledger's slot-view map, which a ledger
// creates only when the allocation-origin seam answers (test build, stage-3A); the published seams are inert.
// Rows:
//  PRODUCT  a child process without --conditions=irontrellis-test (NODE_OPTIONS cleared; #test-seams resolved to
//           src/seams-inert.ts as the published package resolves it to dist/seams-inert.js) runs the L2 scenario on a
//           stage-3A and an option-off ledger (a slot view kept from an earlier scope, its slot reused, shown again by a nested
//           scope) plus samples, an audit and the classified reports inside it: nothing is refused, so no
//           OWNER_LEDGER_STALE_SLOT; the inert ALLOCATION_ORIGINS is frozen and empty, so no ledger gets the map.
//  SOURCE   the code appears once in Core and Gateway source, in the statement that reads the slot binding (#slotOf, which
//           returns nothing without the slot-view map), and the map and the store-and-offset table behind it are each
//           assigned once, from the origin seam (undefined without it). (Edited by the L2 residual commit: the check is
//           keyed by store and offset now; ledger-3b-fix-l2-alias.test.mjs carries its own product row.)
//  CHECKED  contrast, this process (test build): the same scenario on a stage-3A ledger is refused with OWNER_LEDGER_STALE_SLOT,
//           so the product row is not passing for want of reaching the check.
// Red on the parent: not applicable (it pins the behavior L2 introduced); the CHECKED row is the discriminating control.
import { fileURLToPath } from "node:url";
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
/** The L2 scenario; returns the refusal (or null) and what the nested scope saw. */
const SCENARIO=`(L)=>{const out={};for(const stage3A of [true,false]){const l=new L({stage3A});let old;
  l.withScratchSlots('',['one'],'buffers',([v])=>{old=v;});let refused=null,saw=null,reports=null;
  l.withScratchSlots('',['two'],'buffers',([v])=>{
    try{l.withScratch('',[old],()=>{saw=old.toString();l.sample();l.audit();reports=[l.classifiedBacking().scope,l.classifiedAllocationSamples().scope];},'buffers');}
    catch(e){refused=e.message;}});
  l.close();out[stage3A?'stage3A':'optionOff']={refused,saw,reports};}return out;}`;

test('PRODUCT: without the test condition, the stale-view scenario is never refused (no OWNER_LEDGER_STALE_SLOT)',()=>{
  const inert=new URL('../src/seams-inert.ts',import.meta.url).href,ledger=new URL('../src/owner-memory-ledger.ts',import.meta.url).href;
  const code=`import {registerHooks} from 'node:module';
let served=0;
registerHooks({resolve(specifier,context,next){if(specifier==='#test-seams'){served++;return {url:${JSON.stringify(inert)},shortCircuit:true};}return next(specifier,context);}});
const seams=await import(${JSON.stringify(inert)});const {OwnerMemoryLedger}=await import(${JSON.stringify(ledger)});
const run=${SCENARIO};
console.log(JSON.stringify({served:served>0,condition:process.execArgv.some(a=>a.startsWith('--conditions')||a==='-C')||(process.env.NODE_OPTIONS??'')!=='',
  seamsLive:seams.SEAMS_LIVE,originsFrozenEmpty:Object.isFrozen(seams.ALLOCATION_ORIGINS)&&Reflect.ownKeys(seams.ALLOCATION_ORIGINS).length===0,result:run(OwnerMemoryLedger)}));`;
  const child=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',code],{encoding:'utf8',timeout:60_000,env:{...process.env,NODE_OPTIONS:''}});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const got=JSON.parse(child.stdout.trim().split('\n').pop());
  const plain={refused:null,saw:'two',reports:['CURRENT_OWNED_BACKING_ONLY','OWNED_AND_SCOPED_BUFFER_SAMPLES']};
  assert.deepEqual(got,{served:true,condition:false,seamsLive:false,originsFrozenEmpty:true,result:{stage3A:plain,optionOff:plain}});
});

test('SOURCE: the refusal is thrown at one place, behind the slot-view map, which only the origin seam creates',()=>{
  const files=[];const walk=d=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p);else if(/\.(ts|mts|mjs|js)$/.test(e.name))files.push(p);}};
  for(const pkg of ['core','mcp-gateway'])walk(path.join(root,'packages',pkg,'src'));
  const hits=files.flatMap(f=>fs.readFileSync(f,'utf8').split('\n').filter(l=>l.includes('OWNER_LEDGER_STALE_SLOT')).map(l=>[path.relative(root,f).split(path.sep).join('/'),l.trim()]));
  assert.equal(hits.length,1,JSON.stringify(hits));
  assert.equal(hits[0][0],'packages/core/src/owner-memory-ledger.ts');
  assert.match(hits[0][1],/^const slot=ArrayBuffer\.isView\(v\)\?this\.#slotOf\(v\):undefined;if\(slot!==undefined\)/);
  const src=fs.readFileSync(path.join(root,'packages/core/src/owner-memory-ledger.ts'),'utf8');
  const assigns=src.match(/this\.#slot(Views|sByStore)=[^;]*;/g)??[];
  assert.deepEqual(assigns,['this.#slotViews=this.#originOf===undefined?undefined:new WeakMap();','this.#slotsByStore=this.#originOf===undefined?undefined:new WeakMap();']);
  assert.match(src,/#slotOf\(v:ArrayBufferView\):SlabSlot\|undefined\{\s*const views=this\.#slotViews;if\(views===undefined\)return undefined;/);
  assert.match(src,/const originOf=ownSeam\(ALLOCATION_ORIGINS,'has'\);this\.#originOf=this\.#stage3A&&typeof originOf==='function'\?originOf:undefined;/);
});

test('CHECKED (contrast, test build): the same scenario on a stage-3A ledger is refused with OWNER_LEDGER_STALE_SLOT',()=>{
  const run=(0,eval)(SCENARIO);const got=run(OwnerMemoryLedger);
  assert.equal(got.stage3A.refused,'OWNER_LEDGER_STALE_SLOT');assert.equal(got.stage3A.saw,null);
  assert.equal(got.optionOff.refused,null,'option-off ledgers check nothing (D7)');
});
