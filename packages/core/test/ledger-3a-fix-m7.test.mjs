// MEM-01 Stage 3A, fix M7 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). Ruling D7: every Stage 3
// behavior only for the three commands; option-off callers see the error shapes they saw before 3A (aa004ae). An enclosing
// session close (an option-off EntityRuntime) whose evidence backing's child stores fail to close: single, multiple and
// nested faults give the pre-3A nesting, an AggregateError('EVIDENCE_POSITION_CLOSE') at every level, inside
// ENTITY_CLOSE_FAILED. These rows use only APIs present at aa004ae and pass there unchanged.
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

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-m7-')));
const faults=new Map(),originalClose=SourceIntentIndex.prototype.close;
SourceIntentIndex.prototype.close=function(){originalClose.call(this);const f=faults.get(this);if(f!==undefined){faults.delete(this);throw f;}};
test.after(()=>{SourceIntentIndex.prototype.close=originalClose;});
const IO=label=>Object.assign(new Error('EIO: injected '+label),{code:'EIO'});
function session(){const state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:new OwnerMemoryLedger(),tempParent:temp()});const rt=entityRuntime(state);return {rt,e:rt.createEvidencePositionBacking()};}
const agg=(x,n)=>x instanceof AggregateError&&x.message==='EVIDENCE_POSITION_CLOSE'&&x.errors.length===n;
const closeFailed=(rt)=>{let thrown;assert.throws(()=>rt.close(),x=>{thrown=x;return x instanceof AggregateError&&x.message==='ENTITY_CLOSE_FAILED'&&x.errors.length===1;});return thrown.errors[0];};

test('M7 option-off session close, single child fault: ENTITY_CLOSE_FAILED [EVIDENCE_POSITION_CLOSE [EVIDENCE_POSITION_CLOSE [fault]]]',()=>{
  const {rt,e}=session();e.index('a').set('k',[1]);const f=IO('a');faults.set(e.children[0].store,f);
  const x=closeFailed(rt);assert.ok(agg(x,1)&&agg(x.errors[0],1)&&x.errors[0].errors[0]===f&&!Object.hasOwn(f,'cleanupErrors'));
});
test('M7 option-off session close, multiple faults (two children and the top store): one child aggregate each, then the store error, in order',()=>{
  const {rt,e}=session();e.index('a').set('k',[1]);e.index('b').set('k',[2]);const fa=IO('a'),fb=IO('b'),ft=IO('top');
  faults.set(e.children[0].store,fa);faults.set(e.children[1].store,fb);faults.set(e.store,ft);
  const x=closeFailed(rt);assert.ok(agg(x,3)&&agg(x.errors[0],1)&&x.errors[0].errors[0]===fa&&agg(x.errors[1],1)&&x.errors[1].errors[0]===fb&&x.errors[2]===ft);
  for(const f of [fa,fb,ft])assert.equal(Object.hasOwn(f,'cleanupErrors'),false);
});
test('M7 option-off session close, nested fault (a grandchild): three levels of EVIDENCE_POSITION_CLOSE',()=>{
  const {rt,e}=session();const child=e.index('a');child.set('k',[1]);const inner=e.children[0];inner.index('g').set('k',[2]);const f=IO('grandchild');
  faults.set(inner.children[0].store,f);
  const x=closeFailed(rt);assert.ok(agg(x,1)&&agg(x.errors[0],1)&&agg(x.errors[0].errors[0],1)&&x.errors[0].errors[0].errors[0]===f);
});
