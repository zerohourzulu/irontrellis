import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {defaultReplayHooks} from '../../../packages/core/src/replay.ts';
import {loadBytes} from '../../../packages/core/src/store.ts';
import {OwnerMemoryLedger} from '../../../packages/core/src/owner-memory-ledger.ts';
import {HELD_EVENT_SOURCE,replayHeldWithCombinedOwner} from '../../../packages/core/src/replay-held-combined-owner.ts';
const [mode,file,work] = process.argv.slice(2);
const bytes = fs.readFileSync(file);
const ordinary=loadBytes(bytes, defaultReplayHooks);
assert.equal(ordinary.error,undefined);
const head=ordinary.state.head,root=ordinary.state.stateRoots[head.position];
const tempParent=fs.realpathSync(fs.mkdtempSync(path.join(work,'store-')));
let physicalCreates=0, compactCreates=0, probe;
const sites=[];
const fd=fs.openSync(file,'r'), open=fs.openSync;
fs.openSync=function(name,flags,...rest) {
  const held=open(name,flags,...rest);
  if (typeof name==='string' && name.startsWith(tempParent+'/') && name.endsWith('/body') && (flags & fs.constants.O_CREAT)) {
    physicalCreates++;
    sites.push(new Error().stack.split('\n').filter(line=>line.includes('/packages/core/src/')).map(line=>line.trim().split(' (')[0]));
  }
  return held;
};
syncBuiltinESMExports();
const ledger=new OwnerMemoryLedger({stage3A:true});
try {
  probe=replayHeldWithCombinedOwner(fd,{[HELD_EVENT_SOURCE]:true,memoryLedger:ledger,storeOptions:{
    tempParent,...(mode==='zero'?{bodyBudgetBytes:0}:{}),fault(op){if(op==='create') compactCreates++;}
  }});
  const observed=probe.withRead(()=>({head:probe.state.head,root:probe.state.stateRoots[head.position]}));
  const {workFileReads,workFileLiveBytes,workFileLength,bodyBudgetBytes}=probe.store.metrics();
  console.log(JSON.stringify({mode,fileSha256:createHash('sha256').update(bytes).digest('hex'),head,root,observed,
    workFileReads,workFileLiveBytes,workFileLength,physicalCreates,compactCreates,bodyBudgetBytes,sites}));
  assert.deepEqual(observed,{head,root});
  if(mode==='zero'){assert.equal(bodyBudgetBytes,0);assert.ok(workFileReads>0 && compactCreates>0);}
  else {assert.equal(compactCreates,0);assert.equal(physicalCreates,0);}
} finally {
  try {probe?.recordView?.close();} finally {ledger.close();fs.openSync=open;syncBuiltinESMExports();fs.closeSync(fd);fs.rmdirSync(tempParent);}
}
