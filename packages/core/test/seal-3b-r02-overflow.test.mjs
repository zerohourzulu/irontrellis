// The seal counters' overflow guards (QUESTIONS.md item 7 of commits 3-4; the Coordinator's ruling: the counter-overflow
// row, with a new LEDGER test seam). A stage-3A ledger's seal phase token and each seal entry's write counter are checked
// before they can pass Number.MAX_SAFE_INTEGER; both refuse WORK_FILE_MISMATCH (WF) and poison. LEDGER.sealCounterStart
// (test seam, inert when published) starts both counters near the limit. Builder (Claude), 20 Nov 2026. Rows:
//  PHASE    start MAX-1: the first phase takes the token MAX and passes; the next refuses WF before sweeping anything (the
//           bytes read stay those of the first phase), the ledger is poisoned, no later seal point runs, and it closes
//           FAILED, NOT_SEALED. Contrast: start MAX-2 runs both phases.
//  WRITE    start MAX-1: an APPEND file takes one write (counter MAX); the next append refuses WF before the write
//           syscall (no write reaches the descriptor, the file length and its on-disk size are unchanged, the hashed
//           bytes stay those of the first write), the entry and the ledger are poisoned, a later write is refused too,
//           and the ledger closes FAILED, NOT_SEALED. The same for a PAGED file's page overwrite (the page on disk is
//           unchanged). Contrast: start MAX-2 takes both writes.
//  PRODUCT  without the test condition (#test-seams resolved to src/seams-inert.ts, as the published package resolves it
//           to dist/seams-inert.js) and with Object.prototype.sealCounterStart set to MAX-1: the inert LEDGER is frozen
//           and empty with no prototype (so it inherits nothing), nothing can be added to it, and a stage-3A ledger runs
//           two phases and two writes per file with no refusal.
// Mutants (scratch copies, receipts): the phase-token guard removed makes PHASE red; the write-counter guard removed
// makes WRITE red. (A plain property read in place of ownSeam stays green on PRODUCT: the inert object's null prototype
// is what keeps the inherited value out; receipt c4d-probe-M3.)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const MAX=Number.MAX_SAFE_INTEGER;
const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-overflow-'))));fs.chmodSync(d,0o700);return d;};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
/** A stage-3A ledger made while LEDGER.sealCounterStart is start (the seam is read at construction). */
const ledgerAt=start=>{setLedgerSeamsForTests({sealCounterStart:start});try{const l=new OwnerMemoryLedger({stage3A:true});l.latchSealEligibility();return l;}finally{setLedgerSeamsForTests(undefined);}};
/** A file on the ledger that records every write reaching its descriptor (offset, length) and its descriptor. */
function file(l,paged){const writes=[];let fd;const f=new WorkFile({tempParent:temp(),memoryLedger:l,wrote:(d,offset,length)=>{fd=d;writes.push([offset,length]);},...(paged===undefined?{}:{paged})});return {f,writes,size:()=>fs.fstatSync(fd).size,fd:()=>fd};}
const outcome=l=>({disposition:l.closeOutcome().disposition,...l.sealOutcome()});

test('PHASE: the seal phase token at MAX refuses the next phase (WF) before any sweep; the ledger is poisoned and closes FAILED, NOT_SEALED',()=>{
  const l=ledgerAt(MAX-1),a=file(l),b=file(l);a.f.append(Buffer.alloc(100,1));b.f.append(Buffer.alloc(200,2));
  a.f.retire();
  const first=l.sealCensus();
  assert.deepEqual({phases:{...first.phases},sweepReadBytes:first.sweepReadBytes},{phases:{OPEN:0,CLOSE:0,RETIRE:1,QUERY:0},sweepReadBytes:100},'token MAX: the first phase passes');
  assert.deepEqual(code(thrown(()=>b.f.retire())),WF,'the next phase refuses before its token can pass MAX');
  const after=l.sealCensus();
  assert.deepEqual({phases:{...after.phases},sweepReadBytes:after.sweepReadBytes},{phases:{OPEN:0,CLOSE:0,RETIRE:1,QUERY:0},sweepReadBytes:100},'nothing of b was swept');
  l.sealPoint('CLOSE',()=>[a.f,b.f]);
  assert.equal(l.sealCensus().phases.CLOSE,0,'the poisoned ledger runs no later seal point');
  a.f.close();b.f.close();l.close();
  assert.deepEqual(outcome(l),{disposition:'FAILED',eligible:true,seal:'NOT_SEALED'});
  // contrast: one step lower, both phases pass.
  const k=ledgerAt(MAX-2),c=file(k),d=file(k);c.f.append(Buffer.alloc(100,1));d.f.append(Buffer.alloc(200,2));
  c.f.retire();d.f.retire();assert.equal(k.sealCensus().phases.RETIRE,2);c.f.close();d.f.close();k.close();
  assert.equal(k.closeOutcome().disposition,'ELIGIBLE');
});

test('WRITE: an entry\'s write counter at MAX refuses the next write (WF) before the write syscall; entry and ledger poisoned, FAILED, NOT_SEALED',()=>{
  const l=ledgerAt(MAX-1),a=file(l);
  a.f.append(Buffer.alloc(300,1));
  assert.deepEqual({writes:a.writes,length:a.f.length,hashed:l.sealCensus().writeHashedBytes},{writes:[[0,300]],length:300,hashed:300},'one write: counter MAX');
  assert.deepEqual(code(thrown(()=>a.f.append(Buffer.alloc(50,2)))),WF,'the counter is checked before it can pass MAX');
  assert.deepEqual({writes:a.writes,length:a.f.length,onDisk:a.size(),hashed:l.sealCensus().writeHashedBytes},{writes:[[0,300]],length:300,onDisk:300,hashed:300},'no byte reached the descriptor');
  const c=l.sealCensus();assert.deepEqual({activePoisoned:c.activePoisoned,poisoned:c.poisoned},{activePoisoned:1,poisoned:1});
  assert.deepEqual(code(thrown(()=>a.f.append(Buffer.alloc(1,3)))),WF,'a poisoned entry takes no more bytes');
  assert.deepEqual(a.writes,[[0,300]]);
  a.f.close();l.close();
  assert.deepEqual(outcome(l),{disposition:'FAILED',eligible:true,seal:'NOT_SEALED'});
  // the PAGED overwrite path: one page written (counter MAX), then its overwrite is refused before the syscall.
  const m=ledgerAt(MAX-1),anchors=[],p=file(m,{pageBytes:4096,anchor:i=>anchors[i]}),page=Buffer.alloc(4096,7);
  p.f.append(page);anchors[0]=createHash('sha256').update(page).digest();
  assert.deepEqual(code(thrown(()=>p.f.overwrite(0,Buffer.alloc(4096,8)))),WF);
  const disk=Buffer.alloc(4096);fs.readSync(p.fd(),disk,0,4096,0);
  assert.deepEqual({writes:p.writes,unchanged:disk.equals(page),poisoned:m.sealCensus().poisoned},{writes:[[0,4096]],unchanged:true,poisoned:1});
  p.f.close();m.close();assert.equal(m.closeOutcome().disposition,'FAILED');
  // contrast: one step lower, the second write goes through.
  const k=ledgerAt(MAX-2),b=file(k);b.f.append(Buffer.alloc(300,1));b.f.append(Buffer.alloc(50,2));
  assert.deepEqual({writes:b.writes,length:b.f.length},{writes:[[0,300],[300,50]],length:350});b.f.close();k.close();
});

test('PRODUCT: without the test condition the seam is inert: a frozen, empty, prototype-less LEDGER, so an Object.prototype sealCounterStart changes nothing; two phases and two writes per file pass',()=>{
  const inert=new URL('../src/seams-inert.ts',import.meta.url).href,ledger=new URL('../src/owner-memory-ledger.ts',import.meta.url).href,work=new URL('../src/s1/work-file.ts',import.meta.url).href;
  const code=`import {registerHooks} from 'node:module';
let served=0;
registerHooks({resolve(specifier,context,next){if(specifier==='#test-seams'){served++;return {url:${JSON.stringify(inert)},shortCircuit:true};}return next(specifier,context);}});
Object.defineProperty(Object.prototype,'sealCounterStart',{value:Number.MAX_SAFE_INTEGER-1,configurable:true,writable:true});
const seams=await import(${JSON.stringify(inert)});const {OwnerMemoryLedger}=await import(${JSON.stringify(ledger)});const {WorkFile}=await import(${JSON.stringify(work)});
let added;try{Object.defineProperty(seams.LEDGER,'sealCounterStart',{value:1});added='ADDED';}catch(e){added=e.name;}
const l=new OwnerMemoryLedger({stage3A:true});l.latchSealEligibility();const errors=[];
const f=[0,1].map(()=>new WorkFile({tempParent:process.argv[1],memoryLedger:l}));
for(const x of f)for(let i=0;i<2;i++)try{x.append(Buffer.alloc(10,i+1));}catch(e){errors.push(e.detail?.reason??e.message);}
for(const x of f)try{x.retire();}catch(e){errors.push(e.detail?.reason??e.message);}
const c=l.sealCensus();for(const x of f)x.close();l.close();
console.log(JSON.stringify({served:served>0,condition:process.execArgv.some(a=>a.startsWith('--conditions')||a==='-C')||(process.env.NODE_OPTIONS??'')!=='',seamsLive:seams.SEAMS_LIVE,
  ledgerFrozenEmpty:Object.isFrozen(seams.LEDGER)&&Reflect.ownKeys(seams.LEDGER).length===0&&Object.getPrototypeOf(seams.LEDGER)===null,added,errors,retire:c.phases.RETIRE,writeHashedBytes:c.writeHashedBytes,disposition:l.closeOutcome().disposition}));`;
  const child=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',code,temp()],{encoding:'utf8',timeout:60_000,env:{...process.env,NODE_OPTIONS:''}});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const got=JSON.parse(child.stdout.trim().split('\n').pop());
  assert.deepEqual(got,{served:true,condition:false,seamsLive:false,ledgerFrozenEmpty:true,added:'TypeError',errors:[],retire:2,writeHashedBytes:40,disposition:'ELIGIBLE'});
});
