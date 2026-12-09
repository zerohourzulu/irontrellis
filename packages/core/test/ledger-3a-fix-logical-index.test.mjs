// MEM-01 Stage 3A, Coordinator ruling 3 (18 Nov 2026), same pattern as fix H5 (Builder's coding agent). A LogicalIndex whose
// construction failed part-way (its rows file, its counts index's files) stranded the files it had already created: the
// runtime's own cleanup never received the half-built index. Now, on a stage-3A ledger, the partly built index closes what
// it acquired and the construction error stays primary. Rows: the fault at each of the index's work files (3rd to 6th
// registration of a runtime: the foreign index takes the first two), with zero active files after; option off unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-logical-index-')));
class Fault extends OwnerMemoryLedger{n=0;at=0;fault=new Error('REGISTRATION');stacks=[];registerWorkFile(...a){if(++this.n===this.at){this.stacks.push(new Error().stack??'');throw this.fault;}return super.registerWorkFile(...a);}}
for(const at of [3,4,5,6])
test(`partial LogicalIndex construction, fault at work file ${at}: the construction error is primary and no work file stays active`,()=>{
  const l=new Fault({stage3A:true});l.at=at;
  assert.throws(()=>installEntityRuntime(createOrdinaryReplayState(FORMAT2),{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true}),e=>e===l.fault&&!Object.hasOwn(e,'cleanupErrors'));
  assert.match(l.stacks[0],/at new LogicalIndex /,'the fault is inside the LogicalIndex constructor');
  assert.equal(l.workFileInputs().activeFileInstances,0);
  l.close();
});
test('partial LogicalIndex construction, option off (D7): unchanged (the half-built index\'s files are not closed, as before)',()=>{
  const l=new Fault();l.at=5;
  assert.throws(()=>installEntityRuntime(createOrdinaryReplayState(FORMAT2),{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true}),e=>e===l.fault);
  assert.equal(l.workFileInputs().activeFileInstances,2,'the key file and the rows file of the half-built index');
});
