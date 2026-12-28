// MEM-01 3B slice-A review M2, follow-up (Coordinator, item 3): after a change observer throws past the split's commit point,
// the SelectorIndex is consistent and stays usable, also as a counted provider on a stage-3A ledger.
// Row: 204 rows fill one page; the first notification after the replacement pages are installed throws. Then, against a
// reference map: the 205th row is counted and findable; 400 more inserts and 300 deletes (splits and merges) behave; after
// every step group, size, every present and absent key, live leases = visible pages, allocatedBytes = the pool census, and
// the ledger's audit of the index's provider agree; clear() leaves nothing allocated.
// Red on the parent of the M2 fix (ab87700): after the throw, size is 204 while the new row is findable and 3 leases hold 2
// pages, so the reference comparison fails at the first check.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {SelectorIndex} from '../src/selector-index.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';

const key=i=>Buffer.from('k'+i),full=(r,q)=>Buffer.compare(key(r),q);
function state(s,ref,upTo){
  let found=0,wrong=0,ghosts=0;for(let i=0;i<upTo;i++){const got=s.find(key(i),full);if(ref.has(i)){if(got===i)found++;else wrong++;}else if(got!==undefined)ghosts++;}
  const c=s.pageCensus();
  return {size:s.size,refSize:ref.size,found,wrong,ghosts,leasesMatchPages:c.liveSlots===s.pageCount,bytesMatchCensus:s.allocatedBytes===c.allocatedBytes};
}
const ok=n=>({size:n,refSize:n,found:n,wrong:0,ghosts:0,leasesMatchPages:true,bytesMatchCensus:true});

test('after an observer throws past the commit point, the index is consistent and usable (and audits clean on a stage-3A ledger)',()=>{
  let s,thrown=false;const shared={bump(){if(!thrown&&s.pageCount===2){thrown=true;throw Error('INSTALL_VERSION');}}};
  // 3B commit 13: a stage-3A default-hash selector keeps 8-byte hashes (341 per page); this row keeps the 16-byte geometry
  // (204 per page) it was written for.
  const l=new OwnerMemoryLedger({stage3A:true});s=new SelectorIndex(undefined,l,shared,16);
  l.registerCounted('selector',()=>s.privateMemoryBuffers(),()=>s.memoryBackingVersion,'tables');
  const ref=new Set();for(let i=0;i<204;i++){s.insert(key(i),i,full);ref.add(i);}
  let error=null;try{s.insert(key(204),204,full);}catch(e){error=e.message;}
  ref.add(204);
  const steps={afterThrow:state(s,ref,700)};
  let audit=null;try{l.audit();}catch(e){audit=e.message;}
  for(let i=205;i<605;i++){s.insert(key(i),i,full);ref.add(i);}
  steps.afterInserts=state(s,ref,700);
  for(let i=0;i<605;i+=2){if(i%3!==0)continue;s.delete(key(i),full);ref.delete(i);}
  for(let i=1;i<605;i+=2){if(i%5===0){assert.equal(s.delete(key(i),full),i);ref.delete(i);}}
  steps.afterDeletes=state(s,ref,700);
  let auditAfter=null;try{l.audit();}catch(e){auditAfter=e.message;}
  const sample=l.classifiedBacking().totals.tables;
  s.clear();const cleared={size:s.size,pages:s.pageCount,allocatedBytes:s.allocatedBytes};
  l.close();
  assert.deepEqual({error,thrown,steps,audit,auditAfter,ownedTablesPositive:sample>0,cleared},
    {error:'INSTALL_VERSION',thrown:true,steps:{afterThrow:ok(205),afterInserts:ok(605),afterDeletes:ok(ref.size)},audit:null,auditAfter:null,ownedTablesPositive:true,cleared:{size:0,pages:0,allocatedBytes:0}});
});
