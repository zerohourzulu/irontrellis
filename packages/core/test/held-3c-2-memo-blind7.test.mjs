// MEM-01 3C-2, RULINGS-07 Blind-7 ("record-memo hits go through the checked hot event access (type check, LRU touch)"):
// after each path is warm (the table path, EventRecordTable.record, and the store path, the store's event branch, each
// answering from the memo), only the committed row's type code is varied (its hash, offset, timestamp, leaf, id fingerprint
// and coverage marks unchanged). The next lookup on either path goes through the reader's checked hot access first and is
// refused there, as the head refuses: HISTORY_CONFLICT "history changed during run" with the position, kept as the saved
// source failure that ends the read; the refused lookup is not a memo hit, and the reader counts no cache hit for it. The
// same variation refuses identically before any warm-up (a cold load) and on the spool route (no memo: the head's code).
// Contrast (the parent 873f1319, this file copied into a parent copy): the refusal rows hold there too (parity); each warm
// row fails at its first assertion on the memo's counters (undefined: no memo).
import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture,historyFile,open,memo,outcome,varyTypeCode} from './support/held-3c-2.mjs';

const budget=()=>historyFile(fixture('budget-set-v2'));
const HC=p=>({name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',reason:'CHANGED_DURING_RUN',position:p});
/** One read: warm(o) inside it, then vary p's type code, then lookup(o) twice; the read's end, the two lookups' outcomes, and
 * the counters around the refused lookups. */
function scenario({eligible=true,p,warm,lookup}){
  const o=open(budget(),{eligible});let inside;
  try{
    const end=outcome(()=>o.read(()=>{
      warm(o);const before={memo:eligible?memo(o.backing):undefined,cache:o.backing.metrics().eventCacheHits};
      varyTypeCode(o.backing.table,p);
      const first=outcome(()=>lookup(o)),again=outcome(()=>lookup(o));
      inside={first,again,before,after:{memo:eligible?memo(o.backing):undefined,cache:o.backing.metrics().eventCacheHits}};
    }));
    return {end,...inside};
  }finally{o.close();}
}
const warmMemo=(m,label)=>{assert.equal(typeof m?.hits,'number',label+': the memo\'s counters exist');};

test('Blind-7 the table path: warm (a first use, then a memo hit), then only the type code varies: the next record() is refused at the checked hot access, HISTORY_CONFLICT at the position, the saved failure ends the read; no memo hit and no cache hit is counted for it',()=>{
  const p=33,s=scenario({p,warm:o=>{o.record(p);o.record(p);},lookup:o=>o.record(p)});
  assert.deepEqual(s.first,{error:HC(p)},'refused as the head refuses');
  assert.deepEqual(s.again,{error:HC(p)},'again: the saved failure');
  assert.deepEqual(s.end,{error:HC(p)},'the read ends with it');
  warmMemo(s.before.memo,'table');
  assert.deepEqual([s.before.memo.hits,s.before.memo.firstUses],[1,1],'the table path was warm: its second call was a memo hit');
  assert.deepEqual(s.after.memo,s.before.memo,'the refused lookups are neither hits nor first uses');
  assert.equal(s.after.cache,s.before.cache,'the reader counts no cache hit for the refused access');
});

test('Blind-7 the store path: warm (its first use, then a store hit), then only the type code varies: the next store read is refused at the same checked hot access with the same error',()=>{
  const p=34,s=scenario({p,warm:o=>{o.storeGet(p);o.storeGet(p);},lookup:o=>o.storeGet(p)});
  assert.deepEqual(s.first,{error:HC(p)});assert.deepEqual(s.again,{error:HC(p)});assert.deepEqual(s.end,{error:HC(p)});
  warmMemo(s.before.memo,'store');
  assert.deepEqual([s.before.memo.hits,s.before.memo.firstUses,s.before.memo.storeHits,s.before.memo.storeFirstUses],[1,1,1,1],'the store path was warm: its second read was a store hit');
  assert.deepEqual(s.after.memo,s.before.memo);assert.equal(s.after.cache,s.before.cache);
});

test('Blind-7 both paths warm, the table path first after the change: refused the same way (the store binding on the same entry is not consulted)',()=>{
  const p=35,s=scenario({p,warm:o=>{o.record(p);o.storeGet(p);o.storeGet(p);o.record(p);},lookup:o=>o.record(p)});
  assert.deepEqual(s.first,{error:HC(p)});assert.deepEqual(s.end,{error:HC(p)});
  warmMemo(s.before.memo,'both');assert.deepEqual(s.after.memo,s.before.memo);
});

test('Blind-7 parity: the same variation before any warm-up (a cold load of the row) and on the spool route (no memo: the head\'s code) is refused with the same error',()=>{
  const p=36;
  const cold=scenario({p,warm:()=>{},lookup:o=>o.record(p)});
  assert.deepEqual([cold.first,cold.end],[{error:HC(p)},{error:HC(p)}],'eligible route, cold');
  for(const [label,warm] of [['cold',()=>{}],['warm',o=>{o.record(p);o.record(p);}]]){
    const spool=scenario({eligible:false,p,warm,lookup:o=>o.record(p)});
    assert.deepEqual([spool.first,spool.end],[{error:HC(p)},{error:HC(p)}],'spool route, '+label);
    const store=scenario({eligible:false,p,warm,lookup:o=>o.storeGet(p)});
    assert.deepEqual([store.first,store.end],[{error:HC(p)},{error:HC(p)}],'spool route store path, '+label);
  }
});
