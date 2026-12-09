// H10 numeric report on the same held case without either observer callback.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import {openHeldHistoryFacts} from '../../../src/history-facts-held-owner.ts';
import {LEDGER} from '../seams-live.mjs';
import {paged,caps,lines} from './observer.mjs';
import assert from 'node:assert/strict';
assert.equal(LEDGER.buffers,undefined);assert.equal(LEDGER.commit,undefined);
const history=process.argv[2], workParent=fs.mkdtempSync(path.join(os.tmpdir(),'unarmed-'));
const fd=fs.openSync(history,'r'),ledger=new OwnerMemoryLedger({stage3A:true});
let facts,anchor;
try{
  const companions={pin:{bytes:fs.readFileSync(history+'.head'),label:'pin'}};
  if(fs.existsSync(history+'.anchors')){anchor=fs.openSync(history+'.anchors','r');companions.anchors={fd:anchor,size:fs.fstatSync(anchor).size,label:'anchors'};}
  facts=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions,witness:false},
    {workParent,memoryLedger:ledger,storeOptions:{...paged,tempParent:workParent}});
  const memory=facts.memory(),limits=caps('pass',memory);
  console.log(JSON.stringify({memory,limits,excess:lines.filter(k=>memory[k]>limits[k]).map(k=>[k,memory[k]-limits[k]])}));
  if(lines.some(k=>memory[k]>limits[k]))process.exitCode=1;
}finally{facts?.close();ledger.close();fs.closeSync(fd);if(anchor!==undefined)fs.closeSync(anchor);fs.rmSync(workParent,{recursive:true,force:true});}
