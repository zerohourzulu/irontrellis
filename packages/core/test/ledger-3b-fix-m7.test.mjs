// MEM-01 3B slice-A review, finding Medium 7 (REVIEW-3B-SLICE-A-01): a known-root lookup nested inside another (a work-file
// read hook that looks up a root during the outer comparator's read) must not change the outer lookup's key.
// Rows: a nested get (of a present and of an absent key) during a get and during a set. The read hook fires only when the
// outer lookup reads a stored row (a full-key comparison), so every outer key here is present; an absent outer key's
// lookup reads nothing and cannot nest. Each outer and nested answer is checked against the reference (and that the nested
// lookup ran), and the memo is reread whole afterwards, absent positions included.
// Red on the parent (M5 commit): the outer get of a present key returns undefined (or refuses), and an outer set writes
// under the wrong row, because the nested lookup rewrote the instance-wide probe.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {KnownRootMemo} from '../src/known-root-memo.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-m7-')));
const root=c=>'0x'+c.repeat(64);
const result=run=>{try{return {value:run()};}catch(e){return {error:e.message};}};

for(const ledger of [false,true]){
  const name=ledger?'stage-3A ledger':'no ledger';
  test('nested get during get and set, present and absent keys ('+name+')',()=>{
    let armed=null;const l=ledger?new OwnerMemoryLedger({stage3A:true}):undefined;
    const m=new KnownRootMemo(temp(),l,{fault(op){if(op==='read'&&armed!==null){const nested=armed;armed=null;nested.got=result(()=>m.get(nested.position));}}});
    const ref=new Map([[1,root('a')],[2,root('b')],[4,root('d')],[9,root('e')]]);
    for(const [p,r] of ref)m.set(p,r);
    const cases=[];
    const run=(label,outer,nestedPosition)=>{const nested={position:nestedPosition};armed=nested;const got=result(outer);armed=null;cases.push({label,got,nested:nested.got,expectNested:{value:ref.get(nestedPosition)}});return got;};
    run('get / nested present',()=>m.get(1),2);
    run('get / nested absent',()=>m.get(4),7);
    run('set unchanged / nested present',()=>m.set(9,root('e')),2);
    run('set replacing / nested present',()=>m.set(1,root('f')),4);ref.set(1,root('f'));
    run('set replacing / nested absent',()=>m.set(2,root('c')),8);ref.set(2,root('c'));
    const expected=[{value:root('a')},{value:root('d')},{value:undefined},{value:undefined},{value:undefined}];
    assert.deepEqual(cases.map(c=>({label:c.label,got:c.got,nested:c.nested})),cases.map((c,i)=>({label:c.label,got:expected[i],nested:c.expectNested})));
    const reread={};for(let p=0;p<12;p++)reread[p]=m.get(p);
    const want={};for(let p=0;p<12;p++)want[p]=ref.get(p);
    assert.deepEqual(reread,want,'the memo holds exactly the reference after the nested lookups');
    assert.equal(m.metrics().knownPositions,ref.size);
    m.close();l?.close();
  });
}
