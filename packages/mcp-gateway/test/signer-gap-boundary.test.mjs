import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { storeCounters } from '@ramex-labs/irontrellis/test-seams';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { tracked } from "./support/tmp.mjs";

for (const boundary of [0,1,2,3]) test(`signer boundary ${boundary}: ${boundary===0?'untampered control':boundary===3?'no post-dispatch history write':'no pre-dispatch effect'}`, {timeout:120000}, async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'signer-gap-boundary-')));let gateway,phase=0,signs=0,edited=false,tampered;
  t.after(async()=>{if(gateway)await gateway.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
  const tickets=()=>readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)).sort();
  const local={...f.local,async signHash(hash){
    if(phase===2 && ++signs===boundary){
      const path=f.local.historyFile, old=statSync(path), second=Math.floor(old.mtimeMs/1000);
      // Choose an exact integral-second timestamp so Node can restore it exactly, even on filesystems with nanosecond clocks.
      utimesSync(path,second,second);const before=statSync(path,{bigint:true}),raw=readFileSync(path),at=raw.indexOf(Buffer.from('"worker"'));
      assert.ok(at>=0 && at<raw.lastIndexOf(10,raw.length-2));raw[at+1]^=1;writeFileSync(path,raw);utimesSync(path,second,second);
      const after=statSync(path,{bigint:true});assert.equal(after.size,before.size);assert.equal(after.mtimeNs,before.mtimeNs);
      tampered=readFileSync(path);edited=true;
    }
    return f.local.signHash(hash);
  }};
  gateway=await createGateway({...f.config,local});assert.equal((await gateway.run('create_incident_ticket',{title:'first'})).status,'FORWARDED');
  const before=tickets(),resumes=storeCounters.resumes,hashes=storeCounters.poolPrefixHashes;phase=2;
  const result=await gateway.run('create_incident_ticket',{title:'second'});const after=tickets();
  if(process.env.SIGNER_BOUNDARY_REQUIRE_RESUME==='1') assert.ok(storeCounters.resumes>resumes,'the second call must exercise CHECKPOINT_RESUME');
  if(boundary===0){assert.equal(result.status,'FORWARDED',JSON.stringify(result));assert.equal(after.length,before.length+1);assert.equal(signs,3);}
  else {assert.equal(edited,true);assert.deepEqual(readFileSync(f.local.historyFile),tampered,'no history write after tampering');
    if(boundary<3){assert.notEqual(result.status,'FORWARDED',JSON.stringify(result));assert.deepEqual(after,before,'no dispatch after the tamper');}
    else {assert.equal(after.length,before.length+1,'the dispatch preceded the third signature');assert.equal(result.canonicalDisposition,'OUTCOME_UNKNOWN');assert.equal(result.externalOutcome,'NOT_PROVEN');}}
  console.log(JSON.stringify({boundary,signs,resumedLoads:storeCounters.resumes-resumes,prefixHashes:storeCounters.poolPrefixHashes-hashes,status:result.status,canonicalDisposition:result.canonicalDisposition??null}));
});
