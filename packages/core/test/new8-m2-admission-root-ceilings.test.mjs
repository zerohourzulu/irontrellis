import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
const core=await import('../src/index.ts');
const {generateKeyPair,signHashWith}=await import('../src/crypto/suites.ts');
const {RecordTree}=await import('../src/state-roots.ts');
async function fixture(t, grantExpiresAt, versionSet, maxEvents) {
  const directory = mkdtempSync(join(tmpdir(), "irontrellis-dispatch-boundary-"));
  // Retain the synthetic fixture for later inspection.
  let now = 100;
  const config = {
    historyFile: join(directory, "history.jsonl"),
    domain: core.createLocalDomain(),
    owner: "operations",
    controller: "operator",
    now: () => now,
    ...(versionSet === undefined ? {} : { versionSet }),
    ...(maxEvents === undefined ? {} : { maxEvents }),
  };
  const owner = await core.createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "dispatch-test-session");
  await owner.admitRuntime({
    session: "session:1",
    agent: "bea",
    epoch: 1,
    key: "key:1",
    credential: pair.credential,
    expiresAt: 200,
  });
  await owner.grant({
    id: "read",
    to: "bea",
    actions: ["read"],
    resources: ["incident:42"],
    expiresAt: grantExpiresAt,
  });
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  const operation = {
    id: "operation:42",
    intentId: "intent:42",
    action: "read",
    resource: "incident:42",
    role: "reviewer",
    tenure: "shift:1",
    termsCommitment: core.commitTerms({ subject: "dispatch boundary regression" }),
  };
  return { owner, local, operation, setNow(value) { now = value; } };
}

test('NEW8 M2 admission and root reads: count at 40, 80 and 160 operations', {timeout:300000}, async t=>{
 const f=await fixture(t,180,'2.3');
 t.after(()=>{f.owner.close();rmSync(dirname(f.local.historyFile),{recursive:true,force:true});});
 const options={...f.local,signer:core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile))};
 const adapter=core.createSimulatedAdapter(),execution=core.openLocalExecution(options,adapter,'SIMULATION');
 const slice=Array.prototype.slice,root=RecordTree.prototype.root;
 let copied=0,slices=0,pinCalls=0,pinHashes=0;
 Array.prototype.slice=function(...args){
  const result=Reflect.apply(slice,this,args);
  if(this.length>10&&this[0]?.type==='DEPLOYMENT_INITIALIZED'&&(new Error().stack??'').includes('submissionFor')){slices++;copied+=result.length;}
  return result;
 };
 RecordTree.prototype.root=function(...args){
  const inPin=(new Error().stack??'').includes('attestationCommitment'),before=this.hashes,result=Reflect.apply(root,this,args);
  if(inPin){pinCalls++;pinHashes+=this.hashes-before;}return result;
 };
 try {
  for(let i=1;i<=160;i++){
   const r=await execution.run({...f.operation,id:`m2-op:${i}`,intentId:`m2-intent:${i}`});
   assert.equal(r.admission.status,'ADMITTED',JSON.stringify(r));assert.equal(r.invocation.status,'SUBMITTED',JSON.stringify(r));
   if([40,80,160].includes(i)){
    const replayed=core.replay(f.owner.exportHistory());assert.equal(replayed.status,'ACCEPTED');
    const state=replayed.state,position=Math.max(0,state.events.length-3);let calls=0,hashes=0;
    RecordTree.prototype.root=function(...args){const before=this.hashes,result=Reflect.apply(root,this,args);calls++;hashes+=this.hashes-before;return result;};
    const expected=core.replay(state.events.slice(0,position+1));assert.equal(expected.status,'ACCEPTED');
    calls=0;hashes=0;const got=core.rootAt(state,position);const firstCalls=calls,firstHashes=hashes;
    const again=core.rootAt(state,position);assert.equal(got,expected.stateRoot);assert.equal(again,got);
    assert.equal(calls,firstCalls,'cached repeat does no further root work');
    assert.ok(firstCalls>0 && firstHashes>0 && firstHashes<=3*state.stateRecords.size+100,`historical root work ${firstCalls}/${firstHashes}`);
    const sliceCeilings=new Map([[40,42],[80,82],[160,162]]),copyCeilings=new Map([[40,3000],[80,11000],[160,41000]]);
    assert.ok(slices>0 && slices<=sliceCeilings.get(i),`admission slices ${slices} at ${i}`);
    assert.ok(copied>0 && copied<=copyCeilings.get(i),`admission history elements ${copied} at ${i}`);
    const pinHashCeilings=new Map([[40,7000],[80,25000],[160,90000]]);
    assert.ok(pinCalls>0 && pinCalls<=3*i,`signed session pin calls ${pinCalls} at ${i}`);
    assert.ok(pinHashes>0 && pinHashes<=pinHashCeilings.get(i),`signed session pin hashes ${pinHashes} at ${i}`);
    RecordTree.prototype.root=function(...args){const inPin=(new Error().stack??'').includes('attestationCommitment'),before=this.hashes,result=Reflect.apply(root,this,args);if(inPin){pinCalls++;pinHashes+=this.hashes-before;}return result;};
    t.diagnostic(JSON.stringify({operations:i,admissionSlices:slices,admissionElementsCopied:copied,pinCalls,pinHashes,rootReadCalls:firstCalls,rootReadHashes:firstHashes,records:state.stateRecords.size}));
   }
  }
 } finally {Array.prototype.slice=slice;RecordTree.prototype.root=root;}
 assert.equal(adapter.attempts.length,160);
});
