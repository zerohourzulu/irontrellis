// MEM-01 Stage 2 controls (DESIGN-02 section 3, DESIGN-03 section 2): T-LED-03/04 whole-run differential, T-LED-05 frame
// controls, T-LED-08 samples and the pinned sample() call sites, T-LED-09 re-entry, T-LED-10 counter limits, T-LED-00
// the C11 source scan. Every control runs the same script on the baseline ledger class (012699c) and on the candidate;
// outcomes (values, or errors by constructor, message and aggregate members) must be identical.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {BackingVersion,backingEpoch} from '../src/backing-version.ts';
import {Baseline,outcome,observe,runSequence} from './support/ledger-differential.mjs';
import {setLedgerSeamsForTests,setBackingEpochForTests} from '#test-seams';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-s2-')));
const pair=(script)=>{const a=outcome(()=>script(new Baseline())),b=outcome(()=>script(new OwnerMemoryLedger()));assert.deepEqual(b,a);return a;};

// ---------- T-LED-03 (dense) and T-LED-04 (sparse): whole-run differential through the combined replay ----------
function history(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
const childScript=path.join(here,'support/ledger-wholerun-child.mjs');
function wholeRun(which,dense,budget){const h=history(),r=spawnSyncBounded(process.execPath,['--experimental-strip-types',childScript,which,dense?'dense':'sparse',budget,h,temp()],{encoding:'utf8',maxBuffer:1<<30}, 120_000);
  assert.equal(r.status,0,r.stderr);return r.stdout;}
for(const dense of [true,false])for(const [label,budget] of [['default bodies',''],['bodies on disk','0']])
  test('T-LED-0'+(dense?3:4)+' whole-run differential, fresh process per build ('+(dense?'dense':'sparse')+', '+label+')',()=>{
    const c=wholeRun('candidate',dense,budget),b=wholeRun('baseline',dense,budget);
    assert.ok(c===b,'candidate and baseline observation logs differ ('+c.length+' vs '+b.length+' bytes)');
    assert.equal(wholeRun('baseline',dense,budget),b,'the baseline must be repeatable in a fresh process');
  });

// ---------- T-LED-05: the stable-backing frame ----------
const prov=()=>{const p={bufs:[new Uint8Array(8)],v:0};return p;};
const frameControls={
  add:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{p.bufs.push(new Uint8Array(8));return 1;});},
  remove:l=>{const p=prov();p.bufs.push(new Uint8Array(4));l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{p.bufs.pop();return 1;});},
  replaceEqual:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{p.bufs[0]=new Uint8Array(8);return 1;});},
  resize:l=>{const ab=new ArrayBuffer(8,{maxByteLength:64});const p={bufs:[new Uint8Array(ab)]};l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{ab.resize(32);return 1;});},
  addThenRemove:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{const b=new Uint8Array(8);p.bufs.push(b);const x=l.classifiedBacking();p.bufs.pop();return x;});},
  temporaryProvider:l=>{l.sample();const r=outcome(()=>l.withStableBacking(()=>l.withProvider(()=>[],()=>'ran')));return [r,l.snapshot().temporaryProvidersPeak];},
  persistentRegistration:l=>[outcome(()=>l.withStableBacking(()=>l.register('q',()=>[]))),outcome(()=>l.withStableBacking(()=>l.registerVersioned('q2',()=>[],()=>0,'tables'))),outcome(()=>l.withStableBacking(()=>l.registerDynamic('q3',()=>[],'tables'))),l.classifiedBacking()],
  nested:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>l.withStableBacking(()=>{p.bufs.push(new Uint8Array(2));return 'inner';}));},
  operationErrorAndExit:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();return l.withStableBacking(()=>{p.bufs.push(new Uint8Array(2));throw new Error('E');});},
  exitCaptureThrows:l=>{let v=0,arm=false;const p=prov();l.registerVersioned('p',function*(){yield*p.bufs;if(arm)v++;},()=>v,'tables');l.sample();return l.withStableBacking(()=>{arm=true;p.bufs.push(new Uint8Array(1));v++;throw new Error('E');});},
  samplesInside:l=>{const p=prov();l.register('p',()=>p.bufs);l.sample();const owned=p.bufs[0],free=new Uint8Array(16);return l.withStableBacking(()=>l.withScratch('ab',[owned,free],()=>[l.sample(),l.classifiedAllocationSamples()],'buffers'));},
  dynamic:l=>{const p=prov();l.registerDynamic('d',()=>p.bufs,'tables');l.sample();return l.withStableBacking(()=>{p.bufs.push(new Uint8Array(8));return l.classifiedBacking();});},
};
for(const [name,script] of Object.entries(frameControls))test('T-LED-05 frame control: '+name,()=>{pair(script);});

// ---------- T-LED-08: samples, and the pinned list of sample() call sites ----------
test('T-LED-08: samples equals the baseline after a mixed script',()=>{pair(l=>{const p=prov();l.register('p',()=>p.bufs);l.withScratch('x',[],()=>l.withScratch('y',[],()=>1));l.begin();l.trackText('facts','k','abc');l.commit();l.refuse();return l.classifiedAllocationSamples().samples;});});
test('T-LED-08: the sample() call sites are the pinned list',()=>{
  const found={};
  for(const dir of ['packages/core/src','packages/mcp-gateway/src'])for(const f of fs.readdirSync(path.join(root,dir),{recursive:true})){if(!/\.(ts|mts|js)$/.test(f))continue;const t=fs.readFileSync(path.join(root,dir,f),'utf8');const n=(t.match(/\.sample\(\)/g)||[]).length;if(n)found[dir+'/'+f.split(path.sep).join('/')]=n;} // f21 round 3: '/' keys on Windows too
  assert.deepEqual(found,JSON.parse(fs.readFileSync(path.join(here,'support/ledger-sample-sites.json'),'utf8')));
});

// ---------- T-LED-09: re-entry ----------
const reentry={
  a_retainedSample:l=>{let fire=true;l.registerRetainedRepresentation('r',()=>{if(fire){fire=false;l.sample();}return {x:1};});return [l.sample(),observe(l)];},
  a_retainedSnapshot:l=>{let fire=true;l.registerRetainedRepresentation('r',()=>{if(fire){fire=false;l.snapshot();}return {x:1};});return [l.sample(),observe(l)];},
  b_versionedEnumeratorSample:l=>{const b=[new Uint8Array(4)];let v=0,fire=false;l.registerVersioned('p',function*(){if(fire){fire=false;l.sample();}yield*b;},()=>v,'tables');l.sample();b.push(new Uint8Array(3));v++;fire=true;return [l.sample(),observe(l)];},
  b_foreignReaderBacking:l=>{const b=[new Uint8Array(4)];let v=0,fire=false;l.registerVersioned('p',()=>b,()=>{if(fire){fire=false;l.classifiedBacking();}return v;},'tables');l.sample();fire=true;return [l.sample(),observe(l)];},
  c_unchanged:l=>{const b=[new Uint8Array(4)];let fire=false;l.register('p',function*(){if(fire){fire=false;l.sample();}yield*b;});l.sample();fire=true;return [l.sample(),observe(l)];},
  c_added:l=>{const b=[new Uint8Array(4)];let fire=false;l.register('p',function*(){if(fire){fire=false;l.sample();}yield*b;});l.sample();b.push(new Uint8Array(5));fire=true;const r=l.sample();b.pop();return [r,observe(l)];},
  c_removed:l=>{const b=[new Uint8Array(4),new Uint8Array(6)];let fire=false;l.register('p',function*(){if(fire){fire=false;l.sample();}yield*b;});l.sample();b.pop();fire=true;return [outcome(()=>l.sample()),observe(l)];},
  c_removedReordered:l=>{const x=new Uint8Array(4),y=new Uint8Array(6),z=new Uint8Array(7);const b=[x,y,z];let fire=false;l.register('p',function*(){if(fire){fire=false;l.sample();}yield*b;});l.sample();b.reverse();l.sample();b.splice(1,1);fire=true;return [outcome(()=>l.sample()),observe(l)];},
  d_textReader:l=>{let fire=true;l.registerTextBound('t',()=>{if(fire){fire=false;l.classifiedAllocationSamples();}return 10;},'tables');return [l.sample(),observe(l)];},
  e_nestedThrowOutside:l=>{let fire=true;l.registerTextBound('t',()=>{if(fire){fire=false;throw new Error('T');}return 1;},'tables');let outer=true;l.registerRetainedRepresentation('r',()=>{if(outer){outer=false;l.sample();}return {};});return [outcome(()=>l.sample()),observe(l)];},
  e_nestedThrowAtScopeExit:l=>{let n=0;l.registerTextBound('t',()=>{n++;if(n===2)throw new Error('T');return 1;},'tables');return [outcome(()=>l.withScratch('s',[],()=>{throw new Error('OP');})),observe(l)];},
  f_threeLevels:l=>{const owned=new Uint8Array(8),free=new Uint8Array(9);l.register('p',()=>[owned]);let depth=0;l.registerTextBound('t',()=>{if(depth<2){depth++;l.sample();}return 1;},'tables');return [l.withScratch('ab',[owned,free],()=>l.sample(),'buffers'),observe(l)];},
  f_bufferGetter:l=>{const owned=new Uint8Array(8);l.register('p',()=>[owned]);let fire=true;const row={get buffer(){if(fire){fire=false;l.sample();}return new ArrayBuffer(4);}};const keep=row.buffer;fire=true;return [outcome(()=>l.withScratch('g',[row],()=>l.sample(),'staging')),observe(l)];},
};
for(const [name,script] of Object.entries(reentry))test('T-LED-09 re-entry '+name,()=>{pair(script);});
test('T-LED-02 with generated re-entry: 300 sequences under the dense audit',()=>{setLedgerSeamsForTests({denseAudit:true});try{for(let s=1;s<=300;s++)runSequence(300000+s,150);}finally{setLedgerSeamsForTests(undefined);}});

// ---------- T-LED-10: counters at their limits ----------
test('T-LED-10a: a provider counter at its limit (plain and issued) is never skipped and refuses',()=>{
  pair(l=>{let v=Number.MAX_SAFE_INTEGER;l.registerVersioned('p',()=>[],()=>v,'tables');l.sample();v=Number.MAX_SAFE_INTEGER+1;return [outcome(()=>l.sample()),outcome(()=>l.sample())];});
  const c=new BackingVersion(Number.MAX_SAFE_INTEGER);assert.throws(()=>c.bump(),/OWNER_LEDGER_VERSION/);
});
test('T-LED-10b: stamps across their reset give the baseline result',()=>{setLedgerSeamsForTests({stampStart:Number.MAX_SAFE_INTEGER-3});try{for(let s=1;s<=200;s++)runSequence(400000+s,120);}finally{setLedgerSeamsForTests(undefined);}});
test('T-LED-10c: the change epoch across its reset gives the baseline result and forces a read',()=>{
  const start=backingEpoch();try{setBackingEpochForTests(Number.MAX_SAFE_INTEGER-1);for(let s=1;s<=200;s++)runSequence(500000+s,120);
  setBackingEpochForTests(Number.MAX_SAFE_INTEGER);pair(l=>{const c=new BackingVersion();const b=[new Uint8Array(2)];l.registerCounted('p',()=>b,()=>c.value,'tables');l.sample();b.push(new Uint8Array(3));c.bump();return [l.sample(),observe(l)];});}
  finally{setBackingEpochForTests(start);}
});
test('T-LED-10e: the dense audit raises no mismatch on honest sequences (500)',()=>{setLedgerSeamsForTests({denseAudit:true});try{for(let s=1;s<=500;s++)runSequence(600000+s,100);}finally{setLedgerSeamsForTests(undefined);}});

