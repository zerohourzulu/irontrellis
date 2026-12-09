import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [entry, file, versionSet] = process.argv.slice(2);
assert.equal(existsSync(file), false);
const core = await import(pathToFileURL(entry));
const config = { historyFile: file, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: Date.now, witness: false };
const owner = await core.createLocalOwner({ ...config, versionSet });
try {
  await owner.createAgent({id:"bea"});
  if (versionSet === "2.2") {
    const key = core.generateKeyPair("ed25519","key:bea");
    await owner.admitRuntime({session:"session:bea",agent:"bea",epoch:1,key:key.keyId,credential:key.credential,expiresAt:Date.now()+3600000});
    const rt = core.openLocalRuntime({...config,session:"session:bea",signHash:core.signHashWith(key)});
    try {
      for(let i=0;i<10;i++) await rt.recordRefusal({request:{actorId:"bea",action:"read",resource:"uncatalogued:"+i,claimedAt:Date.now()}});
      const flushed = await rt.flushRateCounts("bea");
      assert.ok(flushed.written.length);
    } finally { if (rt.close) await rt.close(); }
  } else if (versionSet === "2.3") {
    const path="counterparty register --allow-key-rebind", notice=core.noticeForPath(path);
    const disposition={intentId:"1".repeat(32),path,noticeId:notice.noticeId,noticeSha256:core.noticeSha256(notice.text),reason:"release-history corpus",intentAt:Date.now(),operator:{osUser:"fixture",uid:1000,host:"fixture"}};
    const key=core.generateKeyPair("ed25519","key:counterparty");
    await owner.withDisposition(disposition,()=>owner.registerCounterparty({counterpartyId:"example",keys:[{keyId:key.keyId,scheme:key.scheme,credential:key.credential}]}));
  } else if (versionSet === "2.4") {
    await owner.advanceStorageGeneration({slot:"attempts",storageId:"0x"+"a".repeat(64),reason:"initial storage generation"});
  }
  await owner.checkpoint();
} finally { await owner.close(); }
const store = core.openHistoryStore(file,{inspect:true,witness:false});
try {
  const report=store.verify(), state=store.state(), pin=JSON.parse(readFileSync(file+".head"));
  const types=state.events.map(e=>e.type);
  const feature={"2.2":"REFUSALS_RATE_LIMITED","2.3":"OVERRIDE_DISPOSITION_RECORDED","2.4":"STORAGE_GENERATION_ADVANCED"}[versionSet];
  if(feature)assert.ok(types.includes(feature),feature);
  assert.deepEqual(report.head,store.head());
  assert.equal(report.ok,true);
  assert.equal(report.head.hash,pin.hash);
  assert.equal(report.stateRoot,pin.attestation.stateRoot);
  console.log(JSON.stringify({head:report.head.hash,position:report.head.position,stateRoot:report.stateRoot,ok:report.ok,types,versions:state.events[0].data.versions,historySha256:createHash("sha256").update(readFileSync(file)).digest("hex"),pinSha256:createHash("sha256").update(readFileSync(file+".head")).digest("hex")}));
} finally { await store.close(); }
