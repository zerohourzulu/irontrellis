// Port of Astra's m64-relay190. Substitute only at the locked host callback entry.
import test from 'node:test';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const target=new URL('../../packages/mcp-gateway/dist/operations.js',import.meta.url).href;
let mode,batch,hits=0;
globalThis.mem52Relay=original=>{hits++;return mode==='batch'?batch:mode==='row'?batch.rows[0]:original;};
registerHooks({load(url,context,next){
  const r=next(url,context);if(url!==target)return r;
  const n='function relayHostCheck(context, intentId, facts) {',s=String(r.source);
  assert.equal(s.split(n).length,2,n);return {...r,source:s.replace(n,n+'facts=globalThis.mem52Relay(facts);')};
}});
const {relayStorageFixture,relayTitle}=await import('../../packages/mcp-gateway/test/support/relay-storage-fixture.mjs');
const {openHistoryFacts}=await import('../../packages/core/dist/adapter.js');
const {relayHold}=await import(target);
test('locked relay rejects both offline shapes without appending, then records with live evidence',async t=>{
  const f=await relayStorageFixture(t,{label:'mem52-m64'}), operator=await f.installOperator();
  await f.owner.setRelayPolicy({connectorSession:f.connectorSigner.session,operatorSession:operator.session,reason:'M64'});
  const gateway=await f.open({relay:{expiresAfterMs:60000}});
  assert.equal((await gateway.run('create_incident_ticket',relayTitle)).reason,'DELAYED');
  const file=f.local.historyFile, fd=fs.openSync(file,'r');
  try{
    const owner=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{pin:{label:'pin',bytes:fs.readFileSync(file+'.head')}},witness:false,storageBinding:f.binding()});
    try{batch=owner.recordReads([{operationId:f.operationId,packedItem:null}]);assert.equal(owner.issued(batch),true);}finally{owner.close();}
    for(mode of ['batch','row','live']){
      const before=f.historyBytes();hits=0;
      const result=await relayHold({configFile:f.configFile,operationId:f.operationId,commandId:'M64:'+mode,operatorSession:operator.session,operatorKey:operator.keyFile,reason:'M64'});
      const after=f.historyBytes();
      t.diagnostic(JSON.stringify({mode,hits,status:result.status,reason:result.reason,before:sha(before),after:sha(after)}));
      assert.equal(hits,1);
      if(mode==='live'){assert.equal(result.status,'RECORDED');assert.ok(after.length>before.length);}
      else{assert.equal(result.status,'REFUSED');assert.equal(result.reason,'STORAGE_UNAVAILABLE');assert.ok(before.equals(after));}
    }
  }finally{fs.closeSync(fd);}
});
