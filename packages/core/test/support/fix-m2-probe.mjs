// MEM-01 3B slice-A review M2: the observations of ledger-3b-fix-m2.test.mjs, made the same way in the checked build (the
// test process, irontrellis-test condition) and in the production build (a child with #test-seams resolved to the inert
// seams). Returns plain data only.
import {PageChunkPool} from '../../src/slab-pool.ts';
import {SelectorIndex} from '../../src/selector-index.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';

const message=run=>{try{run();return null;}catch(e){return e.message;}};
const cleanup=run=>{try{run();return null;}catch(e){return {message:e.message,cleanup:(e.cleanupErrors??[]).map(x=>x.message)};}};
const key=i=>Buffer.from(String(i)),full=(r,q)=>Buffer.compare(key(r),q);
function selectorState(s,n){let found=0;for(let i=0;i<n;i++)if(s.find(key(i),full)===i)found++;const c=s.pageCensus();
  return {size:s.size,pages:s.pageCount,liveSlots:c.liveSlots,chunks:c.chunks,allocatedBytes:s.allocatedBytes,findable:found};}

export function observe(){
  const out={};
  // LEASE: what a change observer sees, and a release whose observer throws.
  {const seen=[],p=new PageChunkPool(()=>seen.push(p.allocatedBytes));const q=p.allocate();q.release();out.seenOnAddAndDrop=seen;}
  {let fail=false;const pool=new PageChunkPool(()=>{if(fail){fail=false;throw Error('VERSION_NOTIFICATION');}});
   const first=pool.allocate(),other=pool.allocate();
   fail=true;out.releaseError=message(()=>other.release());
   out.staleHandleRefused=message(()=>other.assertLive());
   const fresh=pool.allocate();
   out.staleViewRefused=message(()=>other.view);
   out.secondReleaseRefused=message(()=>other.release());
   out.freshLive=message(()=>fresh.assertLive())===null;
   out.liveAfter=pool.census().liveSlots;
   // Teardown (on the parent a second release could retire the store under the slot's next owner).
   for(const lease of [first,fresh])try{lease.release();}catch{}pool.close();}
  // GROW: an observer that throws on a chunk add: the caller gets the error and no page is left behind.
  {let fail=true;const pool=new PageChunkPool(()=>{if(fail)throw Error('ADD_NOTIFICATION');});
   out.growError=cleanup(()=>pool.allocate());fail=false;
   out.afterGrowError={allocatedBytes:pool.allocatedBytes,liveSlots:pool.census().liveSlots};
   const ok=pool.allocate();out.afterGrowError.nextAllocates=ok.view.length;ok.release();pool.close();}
  // SPLIT, before the commit point: every notification fails, so the replacement chunk cannot be added.
  {let arm=false;const shared={bump(){if(arm)throw Error('PREPARE_NOTIFICATION');}};const s=new SelectorIndex(undefined,undefined,shared);
   for(let i=0;i<204;i++)s.insert(key(i),i,full);arm=true;out.splitPrepare={error:message(()=>s.insert(key(204),204,full))};arm=false;
   Object.assign(out.splitPrepare,selectorState(s,205));s.clear();}
  // SPLIT, before the commit point: the ledger's preparation sample fails once the replacement pages exist.
  // 3B commit 13: the 16-byte geometry (204 per page) this row was written for; stage-3A default instances keep 8 bytes.
  {const l=new OwnerMemoryLedger({stage3A:true}),s=new SelectorIndex(undefined,l,undefined,16);for(let i=0;i<204;i++)s.insert(key(i),i,full);
   const sample=l.sample.bind(l);let thrown=false;l.sample=()=>{if(!thrown&&s.pageCensus().liveSlots===3){thrown=true;throw Error('BEFORE_INSTALL_SAMPLE');}return sample();};
   out.splitSample={error:message(()=>s.insert(key(204),204,full))};delete l.sample;Object.assign(out.splitSample,selectorState(s,205));s.clear();l.close();}
  // SPLIT, after the commit point: the first notification once the new pages are installed throws.
  {let s,thrown=false;const shared={bump(){if(!thrown&&s.pageCount===2){thrown=true;throw Error('INSTALL_VERSION');}}};s=new SelectorIndex(undefined,undefined,shared);
   for(let i=0;i<204;i++)s.insert(key(i),i,full);const before=s.memoryBackingVersion;
   out.splitInstall={error:message(()=>s.insert(key(204),204,full))};Object.assign(out.splitInstall,selectorState(s,205),{versionMoved:s.memoryBackingVersion>before});
   // The next insert works on the consistent map.
   s.insert(key(205),205,full);out.splitInstall.afterNextInsert=selectorState(s,206);s.clear();}
  return out;
}
