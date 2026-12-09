// MEM-01 Stage 3A, blind delta review 3A-02 finding 6 (Medium; Coordinator RULINGS-10; ruling D7), Builder's coding agent.
// EntityRuntime.createEvidencePositionBacking built the successor before closing the old backing on every ledger. On an
// option-off ledger it now behaves as at aa004ae: the old backing closes first, then the successor is built, and a failure
// stops nothing. These rows use only APIs present at aa004ae and pass there unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-delta-evidence-')));
class Fault extends OwnerMemoryLedger{arm=0;fault;registrations=0;registerWorkFile(...a){this.registrations++;if(this.arm>0&&--this.arm===0)throw this.fault;return super.registerWorkFile(...a);}}
const attempts=new Map(),closeFaults=new Map(),originalClose=SourceIntentIndex.prototype.close;
SourceIntentIndex.prototype.close=function(){attempts.set(this,(attempts.get(this)??0)+1);originalClose.call(this);const f=closeFaults.get(this);if(f!==undefined){closeFaults.delete(this);throw f;}};
test.after(()=>{SourceIntentIndex.prototype.close=originalClose;});
const active=l=>l.workFileInputs().activeFileInstances;
function runtime(){const l=new Fault(),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp()});const rt=entityRuntime(s);const old=rt.createEvidencePositionBacking();const top=old.list('top');for(let i=0;i<20;i++)top.push(i);return {l,rt,old};}
test('delta finding 6, option off: the first successor registration fails: the old backing was closed once first, no file of it stays open, the runtime keeps running',()=>{
  const {l,rt,old}=runtime(),oldStore=old.store,before=active(l),F=new Error('SUCCESSOR');l.fault=F;l.arm=1;
  assert.throws(()=>rt.createEvidencePositionBacking(),e=>e===F);
  assert.equal(attempts.get(oldStore),1,'the old store close was attempted once, before the build');
  assert.equal(active(l),before-2,'the old store\'s two files closed, no successor file');
  assert.equal(rt.stopped,false);assert.doesNotThrow(()=>rt.assertReadableMetadata());rt.close();
});
test('delta finding 6, option off: the old backing\'s close fails: no successor registration, the old backing stays installed, the runtime keeps running',()=>{
  const {l,rt,old}=runtime(),F=new Error('OLD_CLOSE');closeFaults.set(old.store,F);const registered=l.registrations;
  assert.throws(()=>rt.createEvidencePositionBacking(),e=>e instanceof AggregateError&&e.message==='EVIDENCE_POSITION_CLOSE'&&e.errors[0]===F);
  assert.equal(l.registrations,registered,'no successor registration');assert.equal(rt.evidencePositions,old);assert.equal(rt.stopped,false);rt.close();
});
