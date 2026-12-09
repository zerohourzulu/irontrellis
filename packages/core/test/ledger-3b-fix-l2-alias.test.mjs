// MEM-01 3B slice-A focused re-check (VERIFY-3B-SLICE-A-01), finding Low 2 residual: in the checked build the slot
// generation check was keyed by the identity of the issued view, so a derived subview the ledger saw while its slot was
// live, shown again after the same store and offset were reissued, still entered the checked operation. The check is now
// keyed by store and offset plus the slot's generation.
// Rows:
//  ALIAS    the reviewer's probe: a two-byte subview (subarray(0, 2)) of an issued slot view, shown while live, and an
//           inner subview (subarray(1, 3)) likewise; after a later scope reissues the same store and offset, each is
//           refused with OWNER_LEDGER_STALE_SLOT before its operation runs, as the original issued view is.
//  CURRENT  control: the current issued view, a subview of it and a subview of the old view never shown while live (no
//           memory can tell it from a current alias) are accepted; the operation runs and reads the current bytes.
//  PRODUCT  a child process without the test condition (#test-seams resolved to the inert seams, as the published package
//           resolves it) runs the ALIAS scenario on a stage-3A and an option-off ledger: nothing is refused and every
//           operation runs, as before.
// Red on the parent (the M5 residual commit; the behavior is unchanged since c90b4762): ALIAS shows the previously shown
// subviews accepted (their operations ran) after the reissue.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';

/** The scenario; returns, for each view shown, whether its operation ran (and what it read) or the refusal. */
const SCENARIO=`(L,stage3A)=>{const l=new L({stage3A});const out={};
  const show=(name,view)=>{let ran=false,read=null;try{l.withScratch('',[view],()=>{ran=true;read=view.toString();},'buffers');out[name]={ran,read};}catch(e){out[name]={ran,refused:e.message};}};
  let issued,head,inner;
  l.withScratchSlots('',['one'],'buffers',([v])=>{issued=v;head=v.subarray(0,2);inner=v.subarray(1,3);show('headWhileLive',head);show('innerWhileLive',inner);});
  l.withScratchSlots('',['two'],'buffers',([v])=>{
    out.sameStoreAndOffset=issued.buffer===v.buffer&&issued.byteOffset===v.byteOffset;
    show('current',v);show('currentSubview',v.subarray(0,2));show('unseenOldSubview',issued.subarray(0,1));
    show('previous',issued);show('previouslyShownSubview',head);show('previouslyShownInner',inner);});
  l.close();return out;}`;

test('ALIAS: a subview shown while its slot was live is refused OWNER_LEDGER_STALE_SLOT after the store and offset are reissued',()=>{
  const got=(0,eval)(SCENARIO)(OwnerMemoryLedger,true);
  const stale={ran:false,refused:'OWNER_LEDGER_STALE_SLOT'};
  assert.deepEqual({sameStoreAndOffset:got.sameStoreAndOffset,headWhileLive:got.headWhileLive,innerWhileLive:got.innerWhileLive,
    previous:got.previous,previouslyShownSubview:got.previouslyShownSubview,previouslyShownInner:got.previouslyShownInner},
    {sameStoreAndOffset:true,headWhileLive:{ran:true,read:'on'},innerWhileLive:{ran:true,read:'ne'},
     previous:stale,previouslyShownSubview:stale,previouslyShownInner:stale});
});

test('CURRENT: the current view, its subviews and an old-view subview never shown while live are accepted',()=>{
  const got=(0,eval)(SCENARIO)(OwnerMemoryLedger,true);
  assert.deepEqual({current:got.current,currentSubview:got.currentSubview,unseenOldSubview:got.unseenOldSubview},
    {current:{ran:true,read:'two'},currentSubview:{ran:true,read:'tw'},unseenOldSubview:{ran:true,read:'t'}});
});

test('PRODUCT: without the test condition the alias scenario is never refused (behavior unchanged)',()=>{
  const inert=new URL('../src/seams-inert.ts',import.meta.url).href,ledger=new URL('../src/owner-memory-ledger.ts',import.meta.url).href;
  const code=`import {registerHooks} from 'node:module';
let served=0;
registerHooks({resolve(specifier,context,next){if(specifier==='#test-seams'){served++;return {url:${JSON.stringify(inert)},shortCircuit:true};}return next(specifier,context);}});
const seams=await import(${JSON.stringify(inert)});const {OwnerMemoryLedger}=await import(${JSON.stringify(ledger)});
const run=${SCENARIO};
console.log(JSON.stringify({served:served>0,condition:process.execArgv.some(a=>a.startsWith('--conditions')||a==='-C')||(process.env.NODE_OPTIONS??'')!=='',
  seamsLive:seams.SEAMS_LIVE,result:{stage3A:run(OwnerMemoryLedger,true),optionOff:run(OwnerMemoryLedger,false)}}));`;
  const child=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',code],{encoding:'utf8',timeout:60_000,env:{...process.env,NODE_OPTIONS:''}});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const got=JSON.parse(child.stdout.trim().split('\n').pop());
  const plain={headWhileLive:{ran:true,read:'on'},innerWhileLive:{ran:true,read:'ne'},sameStoreAndOffset:true,current:{ran:true,read:'two'},
    currentSubview:{ran:true,read:'tw'},unseenOldSubview:{ran:true,read:'t'},previous:{ran:true,read:'two'},previouslyShownSubview:{ran:true,read:'tw'},
    previouslyShownInner:{ran:true,read:'wo'}};
  assert.deepEqual(got,{served:true,condition:false,seamsLive:false,result:{stage3A:plain,optionOff:plain}});
});
