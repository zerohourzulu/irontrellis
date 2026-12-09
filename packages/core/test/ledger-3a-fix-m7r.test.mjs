// MEM-01 Stage 3A, fix M7 residual (Coordinator ruling, 18 Nov 2026: decide by observation against aa004ae). Builder's coding
// agent. A residual probe (outputs at aa004ae, at fcab393 and after the fix): with the option off, (a) EvidencePositionBacking.index() with a construction error and (b) reset() with a
// successor-build fault showed visible differences at fcab393 (the owner stopped by failed(), a cleaned or a stranded work
// file, the old store closed or kept, provider walks), so both were restored to aa004ae for option-off callers. These rows
// pin the aa004ae observations (they use only APIs present at aa004ae and pass there unchanged); the stage-3A twins keep
// the R03 custody.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {EvidencePositionBacking} from '../src/evidence-position-backing.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-m7r-')));
class Fault extends OwnerMemoryLedger{arm=0;fault;registerWorkFile(...a){if(this.arm>0&&--this.arm===0)throw this.fault;return super.registerWorkFile(...a);}}
const files=l=>{const w=l.workFileInputs();return {active:w.activeFileInstances,registered:w.registeredFiles,retired:w.retiredFiles};};
function runtime(options){const l=new Fault(options),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp()});return {l,rt:entityRuntime(s)};}

for(const n of [1,2])
test(`M7 residual (a), option off, child build fault at its work file ${n}: the same error alone, the owner not stopped, ${n===2?'the first file stranded (as at aa004ae)':'no file'}`,()=>{
  const {l,rt}=runtime(),e=rt.createEvidencePositionBacking();e.index('ns').set('k',[1,2]);
  const before=files(l),F=new Error('FAULT');l.fault=F;l.arm=n;
  assert.throws(()=>e.index('ns2'),x=>x===F&&!Object.hasOwn(x,'cleanupErrors'));
  assert.equal(rt.stopped,false,'failed() is not called');assert.doesNotThrow(()=>rt.assertReadableMetadata());assert.equal(e.children.length,1);
  assert.deepEqual(files(l),{active:before.active+(n-1),registered:before.registered+(n-1),retired:before.retired});
  rt.close();
  let failed=0;const s=new Fault(),b=new EvidencePositionBacking(temp(),s,()=>{},()=>{failed++;});s.fault=F;s.arm=n;
  assert.throws(()=>b.index('x'),x=>x===F);assert.equal(failed,0,'standalone: failed() not called');b.close();
});
for(const n of [1,2])
test(`M7 residual (b), option off, reset with a successor build fault at its work file ${n}: the same error, failed() once, the old store closed first (as at aa004ae)`,()=>{
  const {l,rt}=runtime(),e=rt.createEvidencePositionBacking(),top=e.list('top');for(let i=0;i<20;i++)top.push(i);
  const old=e.store,before=files(l),F=new Error('FAULT');l.fault=F;l.arm=n;
  assert.throws(()=>e.reset(),x=>x===F&&!Object.hasOwn(x,'cleanupErrors'));
  assert.equal(rt.stopped,true);assert.equal(e.store,old);
  assert.deepEqual(files(l),{active:before.active-2+(n-1),registered:before.registered+(n-1),retired:before.retired+2},'the old store\'s two files were closed before the build');
  rt.close();
  let failed=0;const s=new Fault(),b=new EvidencePositionBacking(temp(),s,()=>{},()=>{failed++;});s.fault=F;s.arm=n;
  assert.throws(()=>b.reset(),x=>x===F);assert.equal(failed,1);assert.deepEqual(files(s),{active:n-1,registered:2+(n-1),retired:2});b.close();
});
test('M7 residual, stage-3A twins: a child build fault stops the owner and strands nothing; a reset fault keeps the old store live',()=>{
  const F=new Error('FAULT');
  {let failed=0;const s=new Fault({stage3A:true}),b=new EvidencePositionBacking(temp(),s,()=>{},()=>{failed++;});s.fault=F;s.arm=2;
   assert.throws(()=>b.index('x'),x=>x===F);assert.equal(failed,1);assert.deepEqual(files(s),{active:2,registered:3,retired:1});b.close();}
  {let failed=0;const s=new Fault({stage3A:true}),b=new EvidencePositionBacking(temp(),s,()=>{},()=>{failed++;});const old=b.store;s.fault=F;s.arm=1;
   assert.throws(()=>b.reset(),x=>x===F);assert.equal(failed,1);assert.equal(b.store,old);assert.deepEqual(files(s),{active:2,registered:2,retired:0},'the old store stays open');b.close();}
});
