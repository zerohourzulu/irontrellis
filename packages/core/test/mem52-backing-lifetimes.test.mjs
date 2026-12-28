import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {LEDGER} from './support/seams-live.mjs';
import {paged} from './support/mem52/observer.mjs';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {AuthenticatedEventReader} from '../src/s1/foundation.ts';

for (const disk of [true,false]) test('native operands have live backing at consumption, '+(disk?'disk':'resident'), t=>{
  let read, runtime, cold=0, writing=0, decoded, decodedUnits;
  const counts={coldRead:0,coldText:0,previous:0,body:0,leaf:0,fingerprint:0,comparison:0};
  LEDGER.buffers=(_owner,enumerate)=>{read=enumerate;};
  LEDGER.commit=(_ledger,rt)=>{runtime=rt;};
  t.after(()=>{delete LEDGER.buffers;delete LEDGER.commit;});
  const ledger=new OwnerMemoryLedger({stage3A:true});
  const scopes=[];
  function covers(view,line) {
    let found=false;
    const check=(category,views)=>{if(!line||category===line)for(const v of views)if(v.buffer===view.buffer)found=true;};
    read({provider:(_name,category,views)=>check(category,views),scope:check,text(){}});
    assert.ok(found,'missing '+view.length+' byte operand on '+(line??'any line'));
  }
  const hook=(obj,name,fn)=>{const original=obj[name];t.mock.method(obj,name,function(...args){return fn.call(this,original,args);});};
  hook(AuthenticatedEventReader.prototype,'get',function(orig,args){cold++;try{return orig.apply(this,args);}finally{cold--;decoded=undefined;}});
  hook(CompactRecordStore.prototype,'put',function(orig,args){writing++;try{return orig.apply(this,args);}finally{writing--;}});
  hook(ledger,'withScratch',function(orig,args){
    const [text,views,use,line]=args;
    return orig.call(this,text,views,()=>{
      scopes.push({text,line});
      try{return use();}finally{scopes.pop();}
    },line);
  });
  hook(fs,'readSync',function(orig,args){
    if(cold){covers(args[1],'buffers');assert.equal(args[1].buffer.byteLength,args[1].length);counts.coldRead++;}
    return orig.apply(this,args);
  });
  hook(TextDecoder.prototype,'decode',function(orig,args){
    const value=orig.apply(this,args);
    if(cold&&args[0]&&value.startsWith('{')){covers(args[0],'buffers');decoded=value;decodedUnits=value.length;}
    return value;
  });
  // Only native digest results that enter the record writer are tracked.
  const digests=new WeakSet();
  hook(crypto.Hash.prototype,'digest',function(orig,args){
    const result=orig.apply(this,args);
    if(writing&&Buffer.isBuffer(result))digests.add(result);
    return result;
  });
  hook(crypto.Hash.prototype,'update',function(orig,args){
    const data=args[0];
    if(writing&&digests.has(data)){covers(data);counts.body++;}
    if(data?.byteLength===32&&data.buffer?.byteLength===40){
      covers(data);
      counts.previous++;
    }
    if(cold&&decoded!==undefined&&Buffer.isBuffer(data)){
      assert.ok(scopes.some(s=>s.line==='buffers'&&s.text===decoded),'decoded line left scope before held parsing completed');
      assert.ok(decodedUnits>0);counts.coldText++;decoded=undefined;
    }
    return orig.apply(this,args);
  });
  hook(Buffer.prototype,'copy',function(orig,args){
    if(writing&&digests.has(this)&&args[0]?.length===72){
      covers(this,'staging');
      if(args[1]===0)counts.leaf++;else if(args[1]===42)counts.fingerprint++;
    }
    return orig.apply(this,args);
  });
  hook(crypto,'timingSafeEqual',function(orig,args){
    // Held record authentication has the recomputed leaf in staging and the
    // independently loaded expected leaf on the input line.
    if(scopes.some(s=>s.line==='buffers')&&new Error().stack.includes('canonical-record-backing.ts')){
      covers(args[0]);covers(args[1]);counts.comparison++;
    }
    return orig.apply(this,args);
  });
  syncBuiltinESMExports();
  t.after(()=>{t.mock.restoreAll();syncBuiltinESMExports();});
  const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'backing-lifetime-'));
  const file=new URL('./fixtures/mem52/recheck/appointment-2.4-256/history.jsonl',import.meta.url);
  const fd=fs.openSync(file,'r');let facts;
  try {
    facts=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{pin:{bytes:fs.readFileSync(new URL(file.href+'.head')),label:'pin'}},witness:false},
      {workParent:parent,memoryLedger:ledger,storeOptions:{...(disk?paged:{}),tempParent:parent}});
    assert.equal(facts.identity().pinnedHeadStatus,'MATCHES');
    runtime.read(()=>{runtime.store.get('event','0000000000000000');});
    for(const [name,n] of Object.entries(counts))assert.ok(n>0,'no witness for '+name);
    t.diagnostic(JSON.stringify(counts));
  }finally{facts?.close();ledger.close();fs.closeSync(fd);fs.rmSync(parent,{recursive:true,force:true});}
});
