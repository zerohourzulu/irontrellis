// The six byte recipes from Task 7 m15-readers55, plus the migration and identity pairs.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {loadBytes,encodedHistoryBytes,openHistoryStore} from '../../../src/store.ts';
import {defaultReplayHooks} from '../../../src/replay.ts';
import {openHeldHistoryFacts} from '../../../src/history-facts-held-owner.ts';
import {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import {installObserver,paged} from './observer.mjs';
import {directCase} from './direct-case.mjs';

const [perCall,migrated]=process.argv.slice(2);
const root=fs.mkdtempSync(path.join(os.tmpdir(),'precedence-'));
const filename=path.join(root,'history.jsonl'),rows=[];
const serial=e=>JSON.parse(JSON.stringify({code:e.code,detail:e.detail,message:e.message}));
const digest=b=>createHash('sha256').update(b).digest('hex');
const bytes=fs.readFileSync(perCall),lines=bytes.toString().trimEnd().split('\n');
const huge=Buffer.alloc(8388609,65),utf8=Buffer.from(huge);utf8[100]=255;
const changed=Buffer.from(lines[3]);changed[2]^=1;
const assemble=(replacement,lastIncomplete=false)=>Buffer.concat(lines.map((line,i)=>
  Buffer.concat([replacement.get(i)??Buffer.from(line),Buffer.from(i===lines.length-1&&lastIncomplete?'':'\n')])));
const events=lines.map(s=>JSON.parse(s).event);
events[3]={...events[3],timestamp:-1};
const semantic=encodedHistoryBytes('irontrellis-event/2',events);
try{
  for(const [id,data,position] of [
    ['early-byte-and-truncated-last',assemble(new Map([[3,changed]]),true),undefined],
    ['early-rule-and-truncated-last',semantic.subarray(0,-1),undefined],
    ['overlong-first-and-truncated-last',assemble(new Map([[0,huge]]),true),undefined],
    ['overlong-first-and-later-bad',assemble(new Map([[0,huge],[3,changed]])),0],
    ['bad-third-and-overlong-fifth',assemble(new Map([[3,changed],[5,huge]])),3],
    ['overlong-and-bad-utf8',assemble(new Map([[3,utf8]])),3],
  ]){
    fs.writeFileSync(filename,data);
    const ordinary=loadBytes(data,defaultReplayHooks),r=directCase(filename,{id});
    assert.deepEqual(serial(r.error),serial(ordinary.error));assert.equal(r.error.detail?.position,position);
    if(position===undefined)assert.match(r.error.message,/incomplete record/);
    rows.push({id,sha256:digest(data),commits:r.commits,error:r.error,violations:r.violations});
  }
  const migration=fs.readFileSync(migrated);
  const badId='0x'+'f'.repeat(64);
  for(const [id,data,historyId] of [
    ['incomplete-migration-bad-pin',migration.subarray(0,migration.indexOf(10)+1),undefined],
    ['wrong-identity-bad-pin',bytes,badId],
  ]){
    const badPin=Buffer.from('{');
    fs.writeFileSync(filename,data);fs.writeFileSync(filename+'.head',badPin);
    let ordinary,store;
    try{store=openHistoryStore(filename,{...(historyId?{historyId}:{}),witness:false});store.state();}catch(e){ordinary=e;}finally{store?.close();}
    const ob=installObserver({emit:r=>fs.writeSync(1,JSON.stringify({id,...r})+'\n')});
    const ledger=new OwnerMemoryLedger({stage3A:true}),fd=fs.openSync(filename,'r');
    let bounded,facts;
    try{
      try{facts=openHeldHistoryFacts({history:{fd,size:data.length},...(historyId?{historyId}:{}),companions:{pin:{bytes:badPin,label:filename+'.head'}},witness:false},
        {memoryLedger:ledger,workParent:root,storeOptions:{...paged,tempParent:root}});}catch(e){bounded=e;}
      console.log(JSON.stringify({id,bounded:bounded&&serial(bounded),ordinary:ordinary&&serial(ordinary)}));
      assert.equal(bounded?.code,ordinary?.code);
      if(historyId)assert.equal(bounded?.code,'HISTORY_IDENTITY_MISMATCH');
      else {assert.match(bounded?.message,/incomplete/i);assert.equal(bounded?.message,ordinary?.message);}
      rows.push({id,sha256:digest(data),commits:ob.commits(ledger),error:serial(bounded),ordinary:serial(ordinary),violations:ob.failures()});
    }finally{try{facts?.close();ledger.close();}finally{ob.clear();fs.closeSync(fd);}}
  }
}finally{fs.rmSync(root,{recursive:true,force:true});}
console.log(JSON.stringify({group:'M15',rows}));
if(rows.some(r=>Object.keys(r.violations).some(k=>k!=='arrayBuffers')))process.exitCode=1;
