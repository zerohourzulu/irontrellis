import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setup } from './fixtures.mjs';
import { createGateway } from '../dist/gateway.js';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { setH2AwaitHook, h2Trace, H2_TRACE } from '../../core/test/support/seams-live.mjs';
import { tracked } from './support/tmp.mjs';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function fixture(t, mode, withReport = false) {
  const root = tracked(mkdtempSync(join(tmpdir(), 'witness-renewal-')));
  const witness = await startFakeWitness({name:'renewal-test'});
  let gateway; const cleanup={expectedCloseError:undefined};
  t.after(async()=>{
    setH2AwaitHook(undefined);
    try { if(gateway)await gateway.close(); }
    catch(error) { if(error.code!==cleanup.expectedCloseError)throw error; }
    finally { await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10}); }
  });
  const f = await setup(join(root,'case'), {mode,recordCalls:true});
  await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  if(withReport)writeFileSync(join(f.directory,'tickets.control.json'),JSON.stringify({report:{irontrellis:{effect:{metric:'tickets',unit:'ticket',amount:'1'}}}}));
  gateway = await createGateway({...f.config,local:f.local,...(withReport?{tools:f.config.tools.map(tool=>({...tool,records:['effect']})),connectorSigner:f.connectorSigner}:{})});
  return {f,witness,gateway,expectCloseError:code=>{cleanup.expectedCloseError=code;},tickets:()=>readdirSync(f.directory).filter(n=>/^ticket-\d+\.json$/.test(n)),history:()=>readFileSync(f.local.historyFile,'utf8')};
}
for(const phase of ['upstream','settlement-sign','gateway/witness-final-query']) {
  for(const mode of ['per-call','exactly-once']) {
    test(`witness renewal after ${phase} expiry in ${mode}`,{timeout:30000},async t=>{
      const x=await fixture(t,mode);let delayed=false;
      setH2AwaitHook(name=>{if(name===phase&&!delayed){delayed=true;return sleep(1500);}});
      const result=await x.gateway.run('create_incident_ticket',{title:'renew healthy witness'});
      assert.equal(delayed,true,JSON.stringify({result,trace:h2Trace.slice(-24)}));
      assert.equal(result.status,mode==='per-call'?'FORWARDED':'RESPONSE_RETAINED',JSON.stringify(result));
      assert.equal(x.tickets().length,1);
      assert.ok(h2Trace.some(e=>e.kind==='AWAIT'&&e.name==='witness/renew-read'));
      if(mode==='exactly-once') {
        setH2AwaitHook(undefined);
        const again=await x.gateway.run('create_incident_ticket',{title:'renew healthy witness'});
        assert.equal(again.status,'RECONCILIATION_ONLY',JSON.stringify(again));
        assert.equal(x.tickets().length,1);
      }
    });
  }
}
for(const phase of ['upstream','gateway/witness-final-query']) {
  test(`unavailable witness after ${phase} stays precise and never redispatches`,{timeout:30000},async t=>{
    const x=await fixture(t,'exactly-once');let delayed=false;
    setH2AwaitHook(name=>{if(name===phase&&!delayed){delayed=true;return sleep(1500).then(()=>{x.witness.down=true;});}});
    const result=await x.gateway.run('create_incident_ticket',{title:'unavailable renewal'});
    assert.equal(delayed,true,JSON.stringify({result,trace:h2Trace.slice(-24)}));assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));
    assert.equal(result.reason,'WITNESS_UNAVAILABLE',JSON.stringify(result));
    assert.equal(result.detail.reason,'UNREACHABLE',JSON.stringify(result));
    assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(x.tickets().length,1);
    if(phase==='gateway/witness-final-query') assert.equal(result.durablyRecordedBefore.operationId,result.operationId,JSON.stringify(result));
    else assert.equal(result.durablyRecordedBefore,undefined);
    setH2AwaitHook(undefined);x.witness.down=false;
    const again=await x.gateway.run('create_incident_ticket',{title:'unavailable renewal'});
    assert.equal(again.status,'RECONCILIATION_ONLY',JSON.stringify(again));assert.equal(x.tickets().length,1);
  });
}
test('renewal restarts once after a real signed witness binding changes',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');const other=await startFakeWitness({name:'renewal-other',seed:91});t.after(()=>other.close());let delayed=false,changed=false,renewals=0;
 setH2AwaitHook(name=>{
  if(name==='upstream'&&!delayed){delayed=true;return sleep(1500);}
  if(name==='witness/renew-read'){
   renewals++;
   if(!changed){changed=true;return x.f.owner.addWitness({url:other.url,verifierKey:other.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});}
  }
 });
 const result=await x.gateway.run('create_incident_ticket',{title:'binding change'});
 assert.equal(changed,true);assert.equal(renewals,2);assert.equal(result.status,'RESPONSE_RETAINED',JSON.stringify(result));assert.equal(x.tickets().length,1);
});
test('invalid witness answer after expiry never becomes a trusted settlement',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');let delayed=false;
 setH2AwaitHook(name=>{if(name==='upstream'&&!delayed){delayed=true;return sleep(1500).then(()=>{x.witness.tamper='proof';});}});
 const result=await x.gateway.run('create_incident_ticket',{title:'invalid answer'});
 assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE',JSON.stringify(result));assert.equal(result.detail.reason,'INVALID_ANSWER',JSON.stringify(result));assert.equal(x.tickets().length,1);
 setH2AwaitHook(undefined);x.witness.tamper=undefined;
 const again=await x.gateway.run('create_incident_ticket',{title:'invalid answer'});assert.equal(again.status,'RECONCILIATION_ONLY',JSON.stringify(again));assert.equal(x.tickets().length,1);
});
test('tampered head side file during renewal cannot acquire an outcome append',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');let delayed=false,historyAtTamper,pin;
 setH2AwaitHook(name=>{if(name==='settlement-sign'&&!delayed){delayed=true;return sleep(1500).then(()=>{historyAtTamper=x.history();pin=readFileSync(x.f.local.historyFile+'.head');writeFileSync(x.f.local.historyFile+'.head','malformed\n');});}});
 const result=await x.gateway.run('create_incident_ticket',{title:'side tamper'});
 assert.equal(delayed,true);assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(x.history(),historyAtTamper);assert.equal(x.tickets().length,1);
 setH2AwaitHook(undefined);writeFileSync(x.f.local.historyFile+'.head',pin);
});
test('rollback learned during renewal cannot re-dispatch or record a trusted outcome',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');let delayed=false,rolledBack;x.expectCloseError('ROLLBACK_DETECTED');
 setH2AwaitHook(name=>{if(name==='upstream'&&!delayed){delayed=true;return sleep(1500).then(async()=>{
  const old=x.history(),pin=readFileSync(x.f.local.historyFile+'.head');
  await x.f.owner.revoke('write');
  writeFileSync(x.f.local.historyFile,old);writeFileSync(x.f.local.historyFile+'.head',pin);rolledBack=old;
 });}});
 const result=await x.gateway.run('create_incident_ticket',{title:'rollback renewal'});
 assert.equal(delayed,true);assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'ROLLBACK_DETECTED',JSON.stringify(result));assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(x.history(),rolledBack);assert.equal(x.tickets().length,1);
 setH2AwaitHook(undefined);
});
test('unavailable renewal in the core continuation retains prior durable-outcome metadata',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');const record=H2_TRACE.record;let paused=false;
 H2_TRACE.record=entry=>{record(entry);if(entry.kind==='OUTCOME_APPEND'&&!paused){paused=true;queueMicrotask(()=>{Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,1500);x.witness.down=true;});}};
 t.after(()=>{H2_TRACE.record=record;});
 const result=await x.gateway.run('create_incident_ticket',{title:'prior durable outcome'});
 assert.equal(paused,true);assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE',JSON.stringify(result));assert.equal(result.durablyRecordedBefore.operationId,result.operationId,JSON.stringify(result));assert.equal(x.tickets().length,1);
});

for(const down of [false,true])test(`witness renewal for configured reports, unavailable=${down}`,{timeout:30000},async t=>{
 const x=await fixture(t,'per-call',true);let delayed=false;
 setH2AwaitHook(name=>{if(name==='gateway/await-020'&&!delayed){delayed=true;return sleep(1500).then(()=>{x.witness.down=down;});}});
 const result=await x.gateway.run('create_incident_ticket',{title:'witnessed optional report'});
 assert.equal(delayed,true);assert.equal(x.tickets().length,1);
 if(down){assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE',JSON.stringify(result));assert.equal(result.durablyRecordedBefore.operationId,result.operationId);}
 else{assert.equal(result.status,'FORWARDED',JSON.stringify(result));assert.equal(result.effect.recorded,true,JSON.stringify(result));}
});

for(const repeat of [false,true])test(`query expiry spends at most one renewal, repeated=${repeat}`,{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');const record=H2_TRACE.record,start=h2Trace.length;let delayed=0,finalQuery=false;
 setH2AwaitHook(name=>{if(name==='gateway/witness-final-query')finalQuery=true;});
 H2_TRACE.record=entry=>{record(entry);if(entry.kind==='LOCK'&&finalQuery&&h2Trace.slice(start).some(e=>e.kind==='OUTCOME_APPEND')&&(repeat||delayed===0)){delayed++;Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,1500);}};
 t.after(()=>{H2_TRACE.record=record;});x.expectCloseError('WITNESS_UNAVAILABLE');
 const result=await x.gateway.run('create_incident_ticket',{title:'expiry in query'});
 assert.equal(x.tickets().length,1);assert.equal(delayed,repeat?2:1,JSON.stringify(result));
 assert.equal(h2Trace.slice(start).filter(e=>e.kind==='AWAIT'&&e.name==='witness/renew-read').length,1);
 if(repeat){assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.detail.reason,'NOT_CHECKED');assert.equal(result.durablyRecordedBefore.operationId,result.operationId);}
 else assert.equal(result.status,'RESPONSE_RETAINED',JSON.stringify(result));
});
test('prefix mutation at final witnessed answer cannot be hidden by renewal',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');let changed=false,after;x.expectCloseError('INVALID_HISTORY');
 setH2AwaitHook(name=>{if(name==='gateway/witness-final-query'&&!changed){changed=true;return sleep(1500).then(()=>{const lines=x.history().split('\n');const i=lines.findIndex(line=>line.includes('AUTHORITY_GRANTED')&&line.includes('create_ticket'));assert.ok(i>=0);const original=lines[i];lines[i]=lines[i].replace('create_ticket','zreate_ticket');assert.notEqual(lines[i],original);assert.equal(lines[i].length,original.length);after=lines.join('\n');writeFileSync(x.f.local.historyFile,after);});}});
 const result=await x.gateway.run('create_incident_ticket',{title:'late prefix mutation'});
 assert.equal(changed,true);assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(x.history(),after);assert.equal(x.tickets().length,1);
});

test('repeated job witness-down at final Q preserves diagnostic and prior durable result without redispatch',{timeout:30000},async t=>{
 const x=await fixture(t,'exactly-once');const args={title:'repeated final witness failure'};
 const first=await x.gateway.run('create_incident_ticket',args);assert.equal(first.status,'RESPONSE_RETAINED',JSON.stringify(first));assert.equal(x.tickets().length,1);
 const before=x.history(),start=h2Trace.length;let delayed=false;
 setH2AwaitHook(name=>{if(name==='gateway/witness-final-query'&&!delayed){delayed=true;return sleep(1500).then(()=>{x.witness.down=true;});}});
 const again=await x.gateway.run('create_incident_ticket',args);
 assert.equal(x.tickets().length,1);assert.equal(x.history(),before);assert.equal(h2Trace.slice(start).filter(e=>e.kind==='DISPATCH_START').length,0);assert.equal(h2Trace.slice(start).filter(e=>e.kind==='OUTCOME_APPEND').length,0);
 assert.equal(delayed,true);assert.equal(again.status,'OUTCOME_UNKNOWN',JSON.stringify(again));assert.equal(again.reason,'WITNESS_UNAVAILABLE',JSON.stringify(again));assert.equal(again.detail.reason,'UNREACHABLE',JSON.stringify(again));assert.equal(again.externalOutcome,'NOT_PROVEN');assert.equal(again.durablyRecordedBefore.operationId,again.operationId,JSON.stringify(again));
 assert.equal(x.tickets().length,1);assert.equal(x.history(),before);assert.equal(h2Trace.slice(start).filter(e=>e.kind==='DISPATCH_START').length,0);assert.equal(h2Trace.slice(start).filter(e=>e.kind==='OUTCOME_APPEND').length,0);
 setH2AwaitHook(undefined);x.witness.down=false;const recovered=await x.gateway.run('create_incident_ticket',args);assert.equal(recovered.status,'RECONCILIATION_ONLY',JSON.stringify(recovered));assert.equal(x.tickets().length,1);assert.equal(x.history(),before);
});
