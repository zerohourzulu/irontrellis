// MEM-01 3C-2, feature parity (RULINGS-07 Blind-8; the method of C2's N3 file, held-3c-c2-ineligible.test.mjs): the memo is
// on the eligible route only, but EventRecordTable.record and the store's event branch are shared code, so this differential
// shows every other route unchanged and the eligible route's values unchanged. Routes: the held driver without the private
// bit (the spool backing) and the private bit on an option-off ledger (the spool backing). For each: every event record read
// through the table and through the store, both equal to the head class's (test/support/3c2-parent, 873f1319); the store
// root; the backing's metrics; the memory inputs. The eligible route: the same values, its metrics without the memo's seven
// keys, and (on its own line, the one expected difference, a D40 row) memory inputs' eventCacheLineBytes, which now adds the
// memo's charged bytes. Each route is printed as one diagnostic line ("3C2-N3 <route> <json>"); this file runs on the parent
// tree (873f1319) too and the two runs' lines are compared byte for byte in the receipts. Parity rows: they pass on both.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {wireAmounts} from '../src/canonical.ts';
import {eventHash} from '../src/hash.ts';
import {eventRecord,leafOf} from '../src/state-records.ts';
import {EventRecordTable as HeadEventRecordTable} from './support/3c2-parent/event-record-table.ts';
import {fixture,historyFile,open,outcome,positionKey} from './support/held-3c-2.mjs';

const MEMO_KEYS=['recordMemoHits','recordMemoFirstUses','recordMemoStoreHits','recordMemoStoreFirstUses','recordMemoEntries','recordMemoBytes','recordMemoBytesPeak'];
const keep=value=>JSON.stringify(value,(k,v)=>v===undefined?'<undefined>':typeof v==='bigint'?'<bigint '+v+'>':v);
const sha=text=>createHash('sha256').update(text).digest('hex');
const sorted=o=>Object.fromEntries(Object.keys(o).sort().map(k=>[k,o[k]]));
/** Every record through both entry points, inside one owner read, against the head class over the same state. */
function route(file,options){
  const o=open(file,options);
  try{
    const out=o.read(()=>{
      const n=o.table.length,state=o.runtime.state;
      const head=new HeadEventRecordTable(state,{stage(){},leaf:p=>o.table.leaf(p)});
      for(let p=0;p<n;p++){const event=state.events[p],record=wireAmounts(eventRecord(event,p,eventHash(event),state.eventHistoryHashes[p]));head.append({kind:'event',key:positionKey(p),record,leaf:leafOf('event',positionKey(p),record)});}
      const tableText=[],storeText=[];
      for(let p=0;p<n;p++){
        const a=o.record(p),s=o.storeGet(p),h=head.record(p);
        assert.deepStrictEqual(a,h,'position '+p+': the table output is the head class\'s');assert.ok(Object.isFrozen(a));
        tableText.push(keep(a));storeText.push(keep(s));
      }
      return {n,table:sha(tableText.join('\n')),store:sha(storeText.join('\n')),root:o.store.root()};
    });
    const metrics=o.backing.metrics(),inputs=outcome(()=>o.r.memoryInputs().values);
    return {out,metrics,inputs,memoized:o.table.memoized===true};
  }finally{o.close();}
}
const without=(o,keys)=>Object.fromEntries(Object.entries(o).filter(([k])=>!keys.includes(k)));
for(const name of ['budget-set-v2','effects-v2','rich-v2']){
  test('3C2-N3 '+name+': the spool routes have no memo and are unchanged; the eligible route\'s values are unchanged',t=>{
    const file=historyFile(fixture(name));
    for(const [label,options] of [['spool (no private bit)',{eligible:false}],['spool (option-off ledger)',{ledger:()=>new OwnerMemoryLedger()}]]){
      const r=route(file,options);
      assert.equal(r.memoized,false,label+': no memo');
      assert.deepEqual(MEMO_KEYS.filter(k=>Object.hasOwn(r.metrics,k)),[],label+': no memo counters');
      t.diagnostic('3C2-N3 '+name+' '+label+' '+keep({out:r.out,metrics:sorted(r.metrics),inputs:r.inputs}));
    }
    const e=route(file,{});
    const inputs=e.inputs.ok===undefined?e.inputs:{ok:without(e.inputs.ok,['eventCacheLineBytes'])};
    t.diagnostic('3C2-N3 '+name+' eligible '+keep({out:e.out,metrics:sorted(without(e.metrics,MEMO_KEYS)),inputs}));
    t.diagnostic('3C2-N3 '+name+' eligible eventCacheLineBytes (D40: plus the memo\'s charged bytes) '+keep({eventCacheLineBytes:e.inputs.ok?.eventCacheLineBytes,cachedLineBytesPeak:e.metrics.cachedLineBytesPeak,recordMemoBytesPeak:e.metrics.recordMemoBytesPeak}));
  });
}
