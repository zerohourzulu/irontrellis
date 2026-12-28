import test from 'node:test';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, renameSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { canonicalEncode, eventHash, historyIdOfGenesis, openHistoryStore, hashCanonical, PRODUCTION_ANCHORING_PROFILE, TEST_ANCHORING_PROFILE, TEST_PROFILE_LABEL, TEST_TRUSTED_NODE_BARRIER_LABEL } from '@ramex-labs/irontrellis';
import { setup } from './fixtures.mjs';
import { createGateway, operationIdentity } from '../dist/gateway.js';
import { deriveNamespace, encodeTrustRoot, encodeAnchorVerifyReport, decodeCanonicalAnchorVerifyReport, ReportCodecError } from '../dist/anchor-profile/index.js';
import { dispatchPaths, appendBarrier, readBarrierChain, liveAttempt } from '../dist/dispatch-files.js';
import { createStopping, stoppingPath } from '../dist/stopping-files.js';
import { openAnchorBarrier, openAnchorBarrierFromIdentity } from '../dist/anchor-barrier.js';
import * as gatewayPackage from '../dist/index.js';
import { acquireHostLease, reconcileFencedAdmission, recoverAttemptStorage } from '../dist/operations.js';
import { readGatewayConfig } from '../dist/config.js';
import { tracked } from "./support/tmp.mjs";
import { onlyRecoveryAppended } from "./support/storage.mjs";
import { leavingUpstream } from "./support/leaving.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";
const WIN_SKIP_DIRSYNC = process.platform === "win32" && "injects a failing directory fsync; Windows has none (the product skips it there)";
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

// Synthetic privileged producer fixtures exercise the gateway contract only. They are not chain evidence or connector qualification.
const title = {title:'Synthetic barrier ticket'};
const h = (v) => '0x'+v.repeat(64);
const block = 'BKiHLREqU3JkXfzEDYAkmmfX48gBDtYhMrpA98s7Aq4SzbUAB6M';
const operation = 'oneev3QMfQJd2fEM3zQPdFwwPY1aohkxffttrK8Qrswemnh2nML';
async function fixture(t, extra={}) {
  const {versionSet,...anchoringExtra}=extra;
  const dir=realpathSync(tracked(mkdtempSync(join(tmpdir(),'irontrellis-barrier-')))), f=await setup(join(dir,'case'),versionSet===undefined?{}:{versionSet}), reportDirectory=join(dir,'reports');
  mkdirSync(reportDirectory,{mode:0o700});
  const state=()=>openHistoryStore(f.local.historyFile).state(), initial=state(), gateways=[];
  // A-183.1 / A-195.2 (T6): the pair must be in the class table, so the synthetic fixture uses the production literals.
  const manifest={version:'irontrellis-profile-manifest/1',id:PRODUCTION_ANCHORING_PROFILE.profileId,domain:initial.genesis.domain,
    historyId:historyIdOfGenesis(initial.events[0]),genesisEventHash:eventHash(initial.events[0]),chain:{id:'eip155:42793'},publisher:'0x'+'44'.repeat(20),
    operatorKeys:[{keyId:'public-test-base-point',scheme:'ed25519',credential:'0x58'+'66'.repeat(31)}],
    nodes:{evm:{chainId:'eip155:42793',operator:'synthetic-evm'},l1:{chainId:'synthetic-tezos',operator:'synthetic-l1'},ownRollup:null},bodyStore:null,maxL1HeadLag:null,supersedes:null};
  const namespace=deriveNamespace(canonicalEncode(manifest));
  const root={version:'irontrellis-profile-trust-root/1',manifest,manifestHash:namespace.manifestHash,namespaceId:namespace.namespaceId,destination:'0x'+'55'.repeat(20)};
  const trustRootBytes=encodeTrustRoot(canonicalEncode(root)).canonicalText;
  let reads=0;
  const anchoring={trustRootBytes,reportDirectory,stopFile:join(dir,'stop.json'),waitMs:0,pollMs:5,
    async readInstanceImmutables(){reads++;return {destination:root.destination,namespaceId:root.namespaceId,publisher:manifest.publisher,chainId:manifest.chain.id,mode:'CONSENSUS_VERIFIED'};},...anchoringExtra};
  const operationId=operationIdentity(f.local.domain,f.config.operations[1].businessKey), paths=dispatchPaths(f.config.storage,operationId);
  t.after(async()=>{for(const g of gateways)await g.close();rmSync(dir,{recursive:true,force:true,maxRetries:5});});
  const open=async (overrides={})=>{const g=await createGateway({...f.config,local:f.local,anchoring,...overrides});gateways.push(g);return g;};
  const context=()=>{const admission=state().intentAdmissions.get(operationId);return {operationId,intentId:operationId,admissionEventId:admission.admissionEventId,admissionHead:admission.admissionHead,submissionIdentity:admission.adapterIdentity,resumed:true};};
  function report(patch={}) {
    const current=state();
    const value={version:'irontrellis-anchor-verify-report/1',profileId:manifest.id,chainId:manifest.chain.id,
      statement:{digest:h('1'),historyId:manifest.historyId,head:{hash:current.head.hash,position:current.head.position}},
      tx:{hash:h('2'),l2Block:0,l2BlockHash:'SYNTHETIC'},nodes:{evm:{...manifest.nodes.evm,protocol:'synthetic',softwareCommit:'fixture',headLevel:0},l1:{...manifest.nodes.l1,protocol:'synthetic',softwareCommit:'fixture',headLevel:102},ownRollup:null},
      finality:{label:'L1_FINAL',mode:'CONSENSUS_VERIFIED',l1Level:100,l1BlockHash:block,l1BlockTime:1_760_000_000_000,operationHash:operation,refutationResidual:'OPEN',cementedAt:null},
      sentence:'Synthetic offline fixture; not a statement of actual chain finality.',observedAt:0,continuity:{previousReportDigest:null,contradiction:false}};
    return {...value,...patch};
  }
  function persist(value=report()){const encoded=encodeAnchorVerifyReport(canonicalEncode(value));writeFileSync(join(reportDirectory,encoded.reportDigest.slice(2)+'.json'),encoded.canonicalText,{mode:0o600,flag:'wx'});return encoded;}
  return {...f,dir,state,manifest,root,anchoring,operationId,paths,context,open,report,persist,reads:()=>reads,
    count:()=>existsSync(join(f.directory,'tickets.calls.jsonl'))?readFileSync(join(f.directory,'tickets.calls.jsonl'),'utf8').trim().split('\n').length:0,
    stop:()=>writeFileSync(anchoring.stopFile,'{}',{mode:0o600,flag:'wx'})};
}
// f21 round 3: Windows timers tick at about 15 ms and its work files start icacls.exe, so the same polls get more rounds there.
const WAIT_ROUNDS=process.platform==='win32'?3000:500;
async function waitFor(p){for(let i=0;i<WAIT_ROUNDS;i++){if(p())return;await new Promise(r=>setTimeout(r,5));}throw Error('deadline');}

// This is a synthetic local claim for the exclusion test, not provider evidence.
function testStopRecord(f) {
  const state=f.state(), admission=state.intentAdmissions.get(f.operationId);
  const proof=state.events[admission.admissionEventPosition].data.authorizationProof;
  return {version:'irontrellis-mcp-stopping/2',operationId:f.operationId,historyId:historyIdOfGenesis(state.events[0]),
    admissionEventId:admission.admissionEventId,admissionHead:admission.admissionHead,
    lapses:[{cause:'REVOKED',authorityId:proof.controllingAuthorityIds[0]}]};
}
function createTestStop(f) {
  const store=openHistoryStore(f.local.historyFile);
  try { store.withExclusiveWriter(()=>createStopping(f.config.storage,testStopRecord(f), liveAttempt(f.config.storage))); } finally {store.close();}
}

test('a local STOPPING marker excludes resumed dispatch after a gateway restart',async t=>{
  const f=await fixture(t),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  createTestStop(f);const marker=stoppingPath(f.config.storage,f.operationId),bytes=readFileSync(marker);
  assert.equal(g.status('create_incident_ticket').status,'STOPPED');
  f.persist();await g.close();const restarted=await f.open();
  const result=await restarted.run('create_incident_ticket',title);
  assert.equal(result.status,'STOPPED',JSON.stringify(result));
  assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.deepEqual(readFileSync(marker),bytes);
});

test('process death after STOPPING fsync retains exclusion on restart',async t=>{
  const f=await fixture(t),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  const worker=fileURLToPath(new URL('./stopping-crash-worker.mjs',import.meta.url));
  const child=spawnSync(process.execPath,[worker],{input:JSON.stringify({historyFile:f.local.historyFile,storage:f.config.storage,record:testStopRecord(f)}),encoding:'utf8'});
  killedBySignal(child, child.stderr);
  const marker=stoppingPath(f.config.storage,f.operationId),bytes=readFileSync(marker);
  f.persist();await g.close();const restarted=await f.open();
  const result=await restarted.run('create_incident_ticket',title);
  assert.equal(result.status,'STOPPED',JSON.stringify(result));
  assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.deepEqual(readFileSync(marker),bytes);
});

test('durable admission waits without refusal, then a fresh run dispatches once using retained request',async t=>{
  const f=await fixture(t),g=await f.open();
  const first=await g.run('create_incident_ticket',title);
  assert.equal(first.status,'DELAYED');assert.equal(first.dispatchPerformed,false);assert.equal(f.count(),0);
  assert.equal(f.state().intentAdmissions.size,1);assert.equal(f.state().refusals.size,0);assert.equal(existsSync(f.paths.attempt),false);
  assert.equal(g.status('create_incident_ticket').status,'NOT_DISPATCHED');
  f.persist();await g.close();const resumed=await f.open();
  const delivered=await resumed.run('create_incident_ticket',title);assert.equal(delivered.status,'RESPONSE_RETAINED');assert.equal(delivered.resumed,true);
  assert.equal(f.count(),1);assert.equal(f.reads(),2);
  const barrier=JSON.parse(readFileSync(f.paths.barrier));assert.equal(barrier.resumed,true);assert.equal(barrier.barrierSeq,0);
  assert.equal((await resumed.run('create_incident_ticket',title)).status,'RECONCILIATION_ONLY');assert.equal(f.count(),1);
});

// MR-305 (Windows re-run at 519efd09: 'deadline' after 90 s, DELAYED never seen): the call's wait deadline is taken when the
// call starts (gateway.ts, barrier.deadline()), before the admission and the upstream connection; when those take longer than
// waitMs, the wait finds its time spent, returns in the same turn, and DELAYED is never observable. The wait is therefore long
// (the planted report ends it at once); the slowed-setup case below (the admission's signing held 2.5 s) holds that open: with
// waitMs 2000 it is red, a waitFor deadline, as on Windows.
// The STOPPED test below has the same window; the stop file ends its wait at the next poll.
const B2_WAIT_MS=60000;
test('STOPPED during the unlocked wait writes no attempt, effect, refusal or spool',async t=>{
  const f=await fixture(t,{waitMs:B2_WAIT_MS}),g=await f.open(),pending=g.run('create_incident_ticket',title);
  await waitFor(()=>f.state().intentAdmissions.size===1);
  await waitFor(()=>g.status('create_incident_ticket').status==='DELAYED');f.stop();
  const answer=await pending;assert.equal(answer.status,'STOPPED');assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
  assert.equal(f.state().refusals.size,0);assert.equal(f.state().effects.size,0);
});

// B2-PACKING-05 §7.1 contrast (Astra-Sec 20261110T072757Z): a malformed or higher-numbered barrier name that appears in
// the operation's folder while the call waits is seen when the report arrives, by that same call; nothing is dispatched.
for (const [label, planted, slowSetupMs] of [['malformed', 'barrier-x.json', 0], ['higher-numbered', 'barrier-2.json', 0], ['higher-numbered (setup slowed 2.5 s)', 'barrier-2.json', 2500]]) {
  test(`B2 contrast: a ${label} barrier name planted during the wait gives zero upstream calls`,async t=>{
    if (slowSetupMs>0) { const {setH2AwaitHook}=await import('../../core/test/support/seams-live.mjs');t.after(()=>setH2AwaitHook(undefined));
      setH2AwaitHook(n=>n==='sign-admission'?new Promise(r=>setTimeout(r,slowSetupMs)):undefined); }
    const f=await fixture(t,{waitMs:B2_WAIT_MS}),g=await f.open(),pending=g.run('create_incident_ticket',title);
    await waitFor(()=>g.status('create_incident_ticket').status==='DELAYED');
    const folder=dirname(f.paths.barrier);mkdirSync(folder,{recursive:true,mode:0o700});writeFileSync(join(folder,planted),'{}',{mode:0o600});
    // The qualifying report arrives while the same call is still waiting: its next barrier decision lists the folder.
    f.persist();
    const answer=await pending;
    assert.equal(answer.status,'NOT_DISPATCHED',JSON.stringify(answer));assert.equal(answer.reason,'ADMISSION_MISMATCH');
    assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
  });
}

// Astra-Sec 20261110T162430Z: a second gateway opened on the same storage after the conflicting root name was removed must
// not clear the refusal the first gateway's open found. The first gateway, with a qualifying report present, makes zero
// upstream calls and writes no attempt; once both are closed, a fresh open (a clean listing) dispatches once.
test('B2 shared index: a later open does not clear an earlier active open\'s refusal; zero upstream calls, no attempt',async t=>{
  const f=await fixture(t),stem=f.operationId.slice(f.operationId.indexOf(':')+1);
  const planted=join(f.config.storage,`${stem}.barrier-odd`);
  writeFileSync(planted,'x',{mode:0o600}); // a malformed legacy root name: the open refuses this operation and leaves it in place
  const first=await f.open();
  rmSync(planted);
  const second=await f.open(); // its listing is clean
  const before=await first.run('create_incident_ticket',title); // admits; no report yet, so nothing can dispatch either way
  assert.notEqual(before.status,'RESPONSE_RETAINED',JSON.stringify(before));assert.equal(f.count(),0);
  f.persist(); // a qualifying report: without the refusal the next run would dispatch
  const answer=await first.run('create_incident_ticket',title);
  assert.equal(answer.status,'OUTCOME_UNKNOWN',JSON.stringify(answer));assert.equal(answer.reason,'ADMISSION_MISMATCH');
  assert.equal(f.count(),0,'zero upstream calls');assert.equal(existsSync(f.paths.attempt),false,'no attempt file');
  await first.close();await second.close();
  const fresh=await f.open(); // the refused open admitted nothing, so the job is admitted here and waits for its own report
  assert.equal((await fresh.run('create_incident_ticket',title)).status,'DELAYED');f.persist();const delivered=await fresh.run('create_incident_ticket',title);
  assert.equal(delivered.status,'RESPONSE_RETAINED',JSON.stringify(delivered));assert.equal(f.count(),1,'the refusal ended with the last open');
});

// B2-PACKING-06 §7.1, the downgrade fence (Astra-Sec 20261110T074224Z): a barrier-only chain is migrated into its folder by
// a 2.4 open; the released prior reader (1.0.0-rc.2.3, cd34ad7) then opens the case with a qualifying report present. It
// refuses the history before any dispatch: zero upstream calls, no attempt file. Two ways a history reaches 2.4:
// - created at 2.4: rc.2.3 refuses the genesis itself (position 0, EVENT_DATA_INVALID on `writtenBy`, a field it predates);
// - created at 2.0, which rc.2.3 reads, then upgraded to 2.4 and recovered: rc.2.3 refuses at the HISTORY_VERSION_UPGRADED.
// Runs when IRONTRELLIS_PRIOR_READER names a built rc.2.3 checkout (the VM evidence run sets it); skipped, saying so, otherwise.
const priorReader=process.env.IRONTRELLIS_PRIOR_READER;
for (const start of ['2.4','2.0']) {
  test(`B2 downgrade fence (history ${start==='2.4'?'created at 2.4':'created at 2.0, upgraded to 2.4'}): after migration, the rc.2.3 reader with a qualifying report makes zero calls and no attempt`,
    {skip: priorReader === undefined ? 'IRONTRELLIS_PRIOR_READER is not set (needs a built rc.2.3 checkout); docs/TESTING.md says when it last ran' : false},
    async t=>{
    const f=await fixture(t,start==='2.0'?{versionSet:'2.0'}:{});
    let storage={};
    if (start==='2.0') {
      await f.owner.upgradeHistoryVersion({to:'2.4',reason:'b2-downgrade-fence'});
      await recoverAttemptStorage(f.configFile);
      const {storageId,storageSlot}=readGatewayConfig(f.configFile);storage={storageId,storageSlot};
    }
    const g=await f.open(storage);
    assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');await g.close();
    // A barrier-only chain written before B2: record 0 under its legacy root name.
    const encoded=f.persist(),r=f.report(),stem=f.operationId.slice(f.operationId.indexOf(':')+1);
    appendBarrier(f.config.storage,{...f.context(),resumed:false},{statementDigest:r.statement.digest,statementHead:r.statement.head,profileId:f.manifest.id,chainId:f.manifest.chain.id,
      label:'L1_FINAL',mode:'CONSENSUS_VERIFIED',reportDigest:encoded.reportDigest}, undefined, liveAttempt(f.config.storage));
    renameSync(f.paths.barrier,join(f.config.storage,`${stem}.barrier.json`));rmdirSync(dirname(f.paths.barrier));
    // A 2.4 open migrates it.
    const migrating=await f.open(storage);await migrating.close();
    assert.equal(existsSync(join(f.config.storage,`${stem}.barrier.json`)),false,'migrated out of the root');assert.equal(existsSync(f.paths.barrier),true);
    const upgradeAt=f.state().events.findIndex((e)=>e.type==='HISTORY_VERSION_UPGRADED');
    assert.equal(upgradeAt>0,start==='2.0');
    // The prior reader, with the qualifying report present.
    const prior=await import(pathToFileURL(join(priorReader,'packages','mcp-gateway','dist','gateway.js')).href);
    const {storageId:_id,storageSlot:_slot,...priorConfig}=f.config;
    let outcome;
    try {const pg=await prior.createGateway({...priorConfig,local:f.local,anchoring:f.anchoring});try{outcome=await pg.run('create_incident_ticket',title);}finally{await pg.close();}}
    catch(error){outcome=error;}
    assert.equal(f.count(),0,`zero upstream calls (${JSON.stringify(outcome)})`);assert.equal(existsSync(f.paths.attempt),false,'no attempt file');
    // The refusal is the history itself, at the first event rc.2.3 cannot read.
    assert.equal(outcome?.code,'INVALID_HISTORY',JSON.stringify(outcome));
    assert.equal(outcome?.detail?.position,start==='2.4'?0:upgradeAt,JSON.stringify(outcome));
    if (start==='2.4') assert.match(String(outcome?.message),/EVENT_DATA_INVALID \(\$\.data\.writtenBy: is not a declared field\)/);
  });
}

test('A-181.3: finality.l1BlockTime is a U53 under CONSENSUS_VERIFIED and null in any other mode; the closed codec refuses a missing key or the wrong kind',async t=>{
  const f=await fixture(t),r=f.report(),codec=v=>encodeAnchorVerifyReport(canonicalEncode(v));
  assert.equal(codec(r).claimedReport.finality.l1BlockTime,1_760_000_000_000);
  assert.equal(codec({...r,finality:{...r.finality,mode:'TRUSTED_NODE',l1BlockTime:null}}).claimedReport.finality.l1BlockTime,null);
  const {l1BlockTime:_,...missing}=r.finality;
  for(const [finality,why] of [[missing,/finality/],[{...r.finality,l1BlockTime:null},/l1BlockTime/],[{...r.finality,l1BlockTime:-1},/l1BlockTime/],[{...r.finality,mode:'TRUSTED_NODE'},/NULL_UNLESS_CONSENSUS_VERIFIED/],[{...r.finality,mode:'UNVERIFIED'},/NULL_UNLESS_CONSENSUS_VERIFIED/]])
    assert.throws(()=>codec({...r,finality}),e=>e.code==='REPORT_CODEC_INVALID'&&why.test(e.message),JSON.stringify(finality));
});

test('report eligibility never falls back to trusted-node mode',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);
  const r=f.report();f.persist({...r,finality:{...r.finality,mode:'TRUSTED_NODE',l1BlockTime:null}}); // A-181.3: null unless CONSENSUS_VERIFIED
  const before=readFileSync(f.local.historyFile);assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  assert.deepEqual(readFileSync(f.local.historyFile),before);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('changed original arguments on an undispatched admission are ADMISSION_MISMATCH, no writes',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();const before=readFileSync(f.local.historyFile);
  const answer=await g.run('create_incident_ticket',{title:'changed'});assert.equal(answer.status,'NOT_DISPATCHED');assert.equal(answer.reason,'ADMISSION_MISMATCH');assert.equal(f.count(),0);assert.deepEqual(readFileSync(f.local.historyFile),before);
});

// The owner looked at the provider: they permit one more send, or state that it shows no such call. Without one of the two the command
// changes nothing when the call may have been sent (attempt-gone.test.mjs).
const LOOKED={allowPossibleSecondSend:true},NO_CALL={providerShowsNoCall:true};
function needsPermit(f,answer){assert.equal(answer.status,'OUTCOME_UNKNOWN',JSON.stringify(answer));assert.equal(answer.reason,'RECOVERY_PERMIT_REQUIRED',JSON.stringify(answer));assert.equal(answer.mayHaveCommitted,true);assert.equal(f.count(),0);}
async function sentOnlyWithThePermit(f,gateway){
  needsPermit(f,await gateway.run('create_incident_ticket',title));
  assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'RECOVERY_PERMIT_ISSUED');
  const sent=await gateway.run('create_incident_ticket',title);assert.equal(sent.status,'RESPONSE_RETAINED',JSON.stringify(sent));
}
for(const priorCount of [1,2])test(`barrier-only crash: nothing is sent without the owner; with their permit it resumes with sequence ${priorCount} and preserves every earlier byte`,async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.persist();
  const context=f.context();const evidence={statementDigest:r.claimedReport.statement.digest,statementHead:r.claimedReport.statement.head,profileId:r.claimedReport.profileId,chainId:r.claimedReport.chainId,label:r.claimedReport.finality.label,mode:r.claimedReport.finality.mode,reportDigest:r.reportDigest};
  // Synthetic crash snapshot has the durable barrier and no durable start. Actual append helper is used under the real writer lock.
  const store=openHistoryStore(f.local.historyFile);for(let n=0;n<priorCount;n++)store.withExclusiveWriter(()=>appendBarrier(f.config.storage,{...context,resumed:n>0},evidence, undefined, liveAttempt(f.config.storage)));
  const old=Array.from({length:priorCount},(_,n)=>readFileSync(n===0?f.paths.barrier:f.paths.barrier.replace(/barrier-0\.json$/,`barrier-${n}.json`)));await g.close();const second=await f.open();
  await sentOnlyWithThePermit(f,second);
  assert.equal(f.count(),1);for(let n=0;n<priorCount;n++)assert.deepEqual(readFileSync(n===0?f.paths.barrier:f.paths.barrier.replace(/barrier-0\.json$/,`barrier-${n}.json`)),old[n]);
  const records=readBarrierChain(f.config.storage,context);assert.equal(records.length,priorCount+1);assert.equal(records[priorCount].resumed,true);assert.equal(records[priorCount].previousBarrierDigest,hashCanonical(records[priorCount-1],'sha256'));
  await second.run('create_incident_ticket',title);assert.equal(readBarrierChain(f.config.storage,context).length,priorCount+1);assert.equal(f.count(),1);
});

test('broken barrier chain is ADMISSION_MISMATCH and never becomes a start record',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();mkdirSync(dirname(f.paths.barrier),{recursive:true,mode:0o700});writeFileSync(f.paths.barrier,'{"broken":true}',{mode:0o600});
  const before=readFileSync(f.local.historyFile),answer=await g.run('create_incident_ticket',title);
  assert.equal(answer.status,'OUTCOME_UNKNOWN');assert.equal(answer.reason,'ADMISSION_MISMATCH');assert.equal(f.count(),0);assert.deepEqual(readFileSync(f.local.historyFile),before);
});

test('profile rejects Shadownet before any instance-read callback',async t=>{
  const f=await fixture(t),manifest={...f.manifest,chain:{id:'eip155:127823'},nodes:{...f.manifest.nodes,evm:{...f.manifest.nodes.evm,chainId:'eip155:127823'}}};
  const n=deriveNamespace(canonicalEncode(manifest)),root={...f.root,manifest,manifestHash:n.manifestHash,namespaceId:n.namespaceId};
  await assert.rejects(f.open({anchoring:{...f.anchoring,trustRootBytes:canonicalEncode(root)}}),e=>e.code==='TRUST_ROOT_INVALID'&&/^T6/.test(e.detail));assert.equal(f.reads(),0);assert.equal(f.count(),0);
});

// ---------------------------------------------------------------- A-183.1 / A-183.2 / A-195: classes, the TEST opt-in, the trusted-node barrier
/** The fixture moved onto another (chain, profile id) pair; its instance read answers for the new root. */
async function onPair(t,{chainId,profileId,observed='CONSENSUS_VERIFIED',l1Operator}={},extra={}) {
  const f=await fixture(t);
  const manifest={...f.manifest,id:profileId,chain:{id:chainId},nodes:{...f.manifest.nodes,evm:{...f.manifest.nodes.evm,chainId},l1:{...f.manifest.nodes.l1,operator:l1Operator??f.manifest.nodes.l1.operator}}};
  const n=deriveNamespace(canonicalEncode(manifest)),root={...f.root,manifest,manifestHash:n.manifestHash,namespaceId:n.namespaceId};
  let reads=0;
  const anchoring={...f.anchoring,trustRootBytes:canonicalEncode(root),...extra,
    async readInstanceImmutables(){reads++;return {destination:root.destination,namespaceId:root.namespaceId,publisher:manifest.publisher,chainId,mode:observed};}};
  const report=(finality={})=>{const r=f.report();return {...r,profileId,chainId,nodes:{...r.nodes,evm:{...r.nodes.evm,chainId},l1:{...r.nodes.l1,operator:manifest.nodes.l1.operator}},finality:{...r.finality,...finality}};};
  const warnings=[],write=process.stderr.write;
  process.stderr.write=(chunk,...rest)=>{if(/allowTestProfile/.test(String(chunk)))warnings.push(String(chunk));return write.call(process.stderr,chunk,...rest);};
  t.after(()=>{process.stderr.write=write;});
  return {...f,anchoring,report,warnings,reads:()=>reads,open:(overrides={})=>f.open({anchoring,...overrides})};
}
const TEST_PAIR={chainId:TEST_ANCHORING_PROFILE.chainId,profileId:TEST_ANCHORING_PROFILE.profileId};

test('A-195.2 T6: a pair outside the class table is TRUST_ROOT_INVALID before the instance read, the production id on another chain and a synthetic id on mainnet alike',async t=>{
  for(const pair of [{chainId:'eip155:42793',profileId:'synthetic-offline-gateway'},{chainId:TEST_ANCHORING_PROFILE.chainId,profileId:PRODUCTION_ANCHORING_PROFILE.profileId},{chainId:PRODUCTION_ANCHORING_PROFILE.chainId,profileId:TEST_ANCHORING_PROFILE.profileId}]) {
    const f=await onPair(t,pair,{allowTestProfile:true});
    await assert.rejects(f.open(),e=>e.code==='TRUST_ROOT_INVALID'&&/^T6/.test(e.detail),JSON.stringify(pair));assert.equal(f.reads(),0);
  }
});

test('A-183.2 (i): the TEST pair is TRUST_ROOT_INVALID {TEST_PROFILE_NOT_ALLOWED} without anchoring.allowTestProfile; with it the gateway opens, warns on every open and labels status()',async t=>{
  const refused=await onPair(t,TEST_PAIR);
  await assert.rejects(refused.open(),e=>e.code==='TRUST_ROOT_INVALID'&&/^TEST_PROFILE_NOT_ALLOWED/.test(e.detail));assert.equal(refused.reads(),0);
  await assert.rejects(refused.open({anchoring:{...refused.anchoring,allowTestProfile:false}}),e=>/^TEST_PROFILE_NOT_ALLOWED/.test(e.detail));
  await assert.rejects(refused.open({anchoring:{...refused.anchoring,allowTestProfile:'yes'}}),e=>e.code==='INVALID_INPUT');
  const f=await onPair(t,TEST_PAIR,{allowTestProfile:true});
  const g=await f.open();await g.close();const again=await f.open();
  assert.equal(f.warnings.length,2,'logged on every open');assert.match(f.warnings[0],/barrier mode CONSENSUS_VERIFIED/);
  const status=again.status('create_incident_ticket');
  assert.deepEqual([status.profileClass,status.barrierMode,status.classLabel],['TEST','CONSENSUS_VERIFIED',TEST_PROFILE_LABEL]);
  // Default barrier: a TEST profile is measured in CONSENSUS_VERIFIED, so a trusted-node report never satisfies it.
  await again.run('create_incident_ticket',title);f.persist(f.report({mode:'TRUSTED_NODE',l1BlockTime:null}));
  assert.equal((await again.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
  f.persist(f.report());
  assert.equal((await again.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

test('A-195.1: testBarrierMode TRUSTED_NODE is refused on the production profile {TRUSTED_NODE_BARRIER_NOT_ALLOWED}, with the opt-in set or not',async t=>{
  for(const extra of [{testBarrierMode:'TRUSTED_NODE'},{testBarrierMode:'TRUSTED_NODE',allowTestProfile:true}]) {
    const f=await onPair(t,{chainId:PRODUCTION_ANCHORING_PROFILE.chainId,profileId:PRODUCTION_ANCHORING_PROFILE.profileId},extra);
    await assert.rejects(f.open(),e=>e.code==='TRUST_ROOT_INVALID'&&/^TRUSTED_NODE_BARRIER_NOT_ALLOWED/.test(e.detail),JSON.stringify(extra));assert.equal(f.reads(),0);
  }
  const f=await onPair(t,TEST_PAIR,{testBarrierMode:'trusted-node',allowTestProfile:true});
  await assert.rejects(f.open(),e=>e.code==='INVALID_INPUT');
  const production=await onPair(t,{chainId:PRODUCTION_ANCHORING_PROFILE.chainId,profileId:PRODUCTION_ANCHORING_PROFILE.profileId});
  const g=await production.open(),status=g.status('create_incident_ticket');
  assert.deepEqual([status.profileClass,status.barrierMode,status.classLabel],['PRODUCTION','CONSENSUS_VERIFIED',null]);
});

test('KNOWN-ISSUES 86: the barrier refusals carry TRUST_ROOT_INVALID {reason} as a field; the detail keeps its prefix',async t=>{
  const refused=await onPair(t,TEST_PAIR);
  await assert.rejects(refused.open(),e=>e.code==='TRUST_ROOT_INVALID'&&e.reason==='TEST_PROFILE_NOT_ALLOWED'&&/^TEST_PROFILE_NOT_ALLOWED: /.test(e.detail));
  const production=await onPair(t,{chainId:PRODUCTION_ANCHORING_PROFILE.chainId,profileId:PRODUCTION_ANCHORING_PROFILE.profileId},{testBarrierMode:'TRUSTED_NODE'});
  await assert.rejects(production.open(),e=>e.code==='TRUST_ROOT_INVALID'&&e.reason==='TRUSTED_NODE_BARRIER_NOT_ALLOWED'&&/^TRUSTED_NODE_BARRIER_NOT_ALLOWED: /.test(e.detail));
  // The specification names no reason for the other TRUST_ROOT_INVALID refusals; they have none.
  const unlisted=await onPair(t,{chainId:'eip155:42793',profileId:'synthetic-offline-gateway'},{allowTestProfile:true});
  await assert.rejects(unlisted.open(),e=>e.code==='TRUST_ROOT_INVALID'&&e.reason===undefined&&/^T6/.test(e.detail));
});

test('A-168.4: status() lists the whole barrier chain; before the attempt no record is relied on, after it the last one is',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.persist();
  const context=f.context(),store=openHistoryStore(f.local.historyFile);
  const evidence={statementDigest:r.claimedReport.statement.digest,statementHead:r.claimedReport.statement.head,profileId:r.claimedReport.profileId,chainId:r.claimedReport.chainId,label:r.claimedReport.finality.label,mode:r.claimedReport.finality.mode,reportDigest:r.reportDigest};
  store.withExclusiveWriter(()=>appendBarrier(f.config.storage,{...context,resumed:false},evidence, undefined, liveAttempt(f.config.storage))); // a barrier-only crash
  const before=g.status('create_incident_ticket');
  assert.equal(before.status,'OUTCOME_UNKNOWN');assert.equal(before.barrierChain.length,1);assert.equal(before.barrierChain[0].reliedOn,false);assert.equal(before.reliedOnBarrierDigest,null);
  await g.close();const resumed=await f.open();await sentOnlyWithThePermit(f,resumed);
  const after=resumed.status('create_incident_ticket'),chain=readBarrierChain(f.config.storage,context);
  assert.equal(after.status,'RESPONSE_RETAINED');
  assert.deepEqual(after.barrierChain.map(b=>[b.barrierSeq,b.resumed,b.reliedOn,b.digest]),chain.map((b,i)=>[i,i>0,i===chain.length-1,hashCanonical(b,'sha256')]));
  assert.equal(after.barrierChain.length,2);assert.equal(after.reliedOnBarrierDigest,hashCanonical(chain[1],'sha256'));
  assert.equal(after.barrierChain[1].reportDigest,r.reportDigest);
  writeFileSync(f.paths.barrier,'{"broken":true}',{mode:0o600,flag:'w'});
  assert.deepEqual([resumed.status('create_incident_ticket').barrierChain,resumed.status('create_incident_ticket').barrierChainStatus],[null,'ADMISSION_MISMATCH']);
});

test('A-195.1: a TRUSTED_NODE barrier record is refused for the production pair and accepted for the TEST pair',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.persist();
  const context=f.context(),store=openHistoryStore(f.local.historyFile);
  const evidence={statementDigest:r.claimedReport.statement.digest,statementHead:r.claimedReport.statement.head,profileId:r.claimedReport.profileId,chainId:r.claimedReport.chainId,label:'L1_FINAL',mode:'TRUSTED_NODE',reportDigest:r.reportDigest};
  assert.throws(()=>store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,evidence, undefined, liveAttempt(f.config.storage))),e=>e.code==='ADMISSION_MISMATCH');
  assert.equal(existsSync(f.paths.barrier),false);
  store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,{...evidence,...TEST_PAIR}, undefined, liveAttempt(f.config.storage)));
  assert.equal(readBarrierChain(f.config.storage,context)[0].mode,'TRUSTED_NODE');
});

test('J77-10: a barrier record must name the open trust root\'s pair; a TEST-pair record in a production gateway\'s storage is listed as ADMISSION_MISMATCH and never relied on',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.persist();
  const context=f.context(),store=openHistoryStore(f.local.historyFile),production={profileId:r.claimedReport.profileId,chainId:r.claimedReport.chainId,mode:'CONSENSUS_VERIFIED'};
  const evidence={statementDigest:r.claimedReport.statement.digest,statementHead:r.claimedReport.statement.head,label:'L1_FINAL',mode:'TRUSTED_NODE',reportDigest:r.reportDigest,...TEST_PAIR};
  assert.throws(()=>store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,evidence,production, liveAttempt(f.config.storage))),e=>e.code==='ADMISSION_MISMATCH');
  assert.equal(existsSync(f.paths.barrier),false);
  store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,evidence, undefined, liveAttempt(f.config.storage))); // valid on its own pair: a record planted for the TEST profile
  assert.equal(readBarrierChain(f.config.storage,context).length,1);
  assert.throws(()=>readBarrierChain(f.config.storage,context,production),e=>e.code==='ADMISSION_MISMATCH');
  assert.deepEqual([g.status('create_incident_ticket').barrierChain,g.status('create_incident_ticket').barrierChainStatus],[null,'ADMISSION_MISMATCH']);
  const result=await g.run('create_incident_ticket',title);
  assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('step 5b review (defence in depth): a barrier record must also carry the open barrier mode; a CONSENSUS_VERIFIED record planted under the trusted-node barrier is listed as ADMISSION_MISMATCH and never relied on',async t=>{
  const f=await onPair(t,{...TEST_PAIR,observed:'TRUSTED_NODE',l1Operator:'synthetic-evm'},{allowTestProfile:true,testBarrierMode:'TRUSTED_NODE'});
  const g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  const r=f.persist(f.report({mode:'TRUSTED_NODE',l1BlockTime:null})),context=f.context(),store=openHistoryStore(f.local.historyFile);
  const evidence={statementDigest:r.claimedReport.statement.digest,statementHead:r.claimedReport.statement.head,profileId:r.claimedReport.profileId,chainId:r.claimedReport.chainId,label:'L1_FINAL',mode:'CONSENSUS_VERIFIED',reportDigest:r.reportDigest};
  assert.throws(()=>store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,evidence,{profileId:evidence.profileId,chainId:evidence.chainId,mode:'TRUSTED_NODE'}, liveAttempt(f.config.storage))),e=>e.code==='ADMISSION_MISMATCH');
  store.withExclusiveWriter(()=>appendBarrier(f.config.storage,context,evidence, undefined, liveAttempt(f.config.storage))); // valid on its own: a CONSENSUS_VERIFIED record for the TEST pair
  assert.deepEqual([g.status('create_incident_ticket').barrierChain,g.status('create_incident_ticket').barrierChainStatus],[null,'ADMISSION_MISMATCH']);
  const result=await g.run('create_incident_ticket',title);
  assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('A-195.1: under a TEST profile with testBarrierMode TRUSTED_NODE, an L1_FINAL trusted-node report is ELIGIBLE (no independent L1 node needed); the barrier record says TRUSTED_NODE',async t=>{
  const f=await onPair(t,{...TEST_PAIR,observed:'TRUSTED_NODE',l1Operator:'synthetic-evm'},{allowTestProfile:true,testBarrierMode:'TRUSTED_NODE'});
  const g=await f.open();assert.match(f.warnings[0],/barrier mode TRUSTED_NODE/);
  assert.equal(g.status('create_incident_ticket').classLabel,TEST_TRUSTED_NODE_BARRIER_LABEL);
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  f.persist(f.report({label:'L1_POSTED',mode:'TRUSTED_NODE',l1BlockTime:null}));
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED','below L1_FINAL stays delayed');
  f.persist(f.report({mode:'TRUSTED_NODE',l1BlockTime:null}));
  const delivered=await g.run('create_incident_ticket',title);assert.equal(delivered.status,'RESPONSE_RETAINED',JSON.stringify(delivered));assert.equal(f.count(),1);
  assert.match(readFileSync(f.paths.barrier,'utf8'),/"mode":"TRUSTED_NODE"/);
});


test('stop after attempt fsync leaves UNKNOWN and zero calls, including after restart',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();
  const result=await g.run('create_incident_ticket',title,{assertCurrent(){if(existsSync(f.paths.attempt)&&!existsSync(f.anchoring.stopFile))f.stop();}});
  assert.equal(result.status,'OUTCOME_UNKNOWN');assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),true);
  await g.close();const next=await f.open();assert.equal(next.status('create_incident_ticket').status,'OUTCOME_UNKNOWN');
  const barrierNames=()=>{const d=dirname(f.paths.barrier);return existsSync(d)?readdirSync(d).sort():[];},before=barrierNames();
  await next.run('create_incident_ticket',title);assert.equal(f.count(),0);assert.deepEqual(barrierNames(),before);
});

test('explicit resume horizon is disclosed and refuses an old undispatched admission',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();await f.owner.createRole({id:'horizon-probe'});await g.close();
  const next=await f.open({anchoring:{...f.anchoring,resumeHorizon:{kind:'HEAD_POSITIONS',limit:0}}});
  const before=readFileSync(f.local.historyFile),result=await next.run('create_incident_ticket',title);
  assert.equal(result.status,'NOT_DISPATCHED');assert.equal(result.reason,'RESUME_HORIZON');assert.equal(f.count(),0);
  assert.deepEqual(next.status('create_incident_ticket').resumeHorizon,{kind:'HEAD_POSITIONS',limit:0});assert.deepEqual(readFileSync(f.local.historyFile),before);
});

test('control fencing during the wait records STOPPED with no attempted call',async t=>{
  const f=await fixture(t,{waitMs:2000}),g=await f.open(),pending=g.run('create_incident_ticket',title);
  await waitFor(()=>f.state().intentAdmissions.size===1);await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const result=await pending;assert.equal(result.status,'STOPPED');assert.equal(result.reason,'STOPPING');assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.state().refusals.size,0);
});

for (const change of ['revocation', 'control fence']) test(`${change} during the wait leaves a durable closure or a visible stopping marker`, async t => {
  const f=await fixture(t,{waitMs:2000}),g=await f.open(),pending=g.run('create_incident_ticket',title);
  await waitFor(()=>f.state().intentAdmissions.size===1);
  if(change==='revocation') await f.owner.revoke('write');
  else await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  await pending;
  assert.equal(f.count(),0);
  assert.equal(existsSync(f.paths.attempt),false);
  const state=f.state(), closed=state.admissionLapses.has(f.operationId), marker=existsSync(stoppingPath(f.config.storage,f.operationId));
  assert.ok(closed || marker,'a refused dispatch needs a durable signed closure or a stopping marker');
  const status=g.status('create_incident_ticket');
  assert.ok(['NOT_DISPATCHED_AUTHORITY_LAPSED','STOPPED'].includes(status.status) ||
    (status.status==='REFUSED' && status.reason==='RUNTIME_NOT_CURRENT'),JSON.stringify(status));
  if(status.status!=='REFUSED')assert.equal(status.externalOutcome,'NOT_PROVEN');
});

test('owner reconciliation closes a fenced undispatched admission and removes its bound stop', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const request={configFile:f.configFile,operationId:f.operationId};
  const result=await reconcileFencedAdmission({...request,...NO_CALL});
  assert.equal(result.status,'NOT_DISPATCHED_AUTHORITY_LAPSED');assert.equal(result.externalOutcome,'NOT_PROVEN');
  assert.equal(result.markerCleanup,'REMOVED');assert.equal(f.state().admissionLapses.has(f.operationId),true);
  assert.equal(existsSync(f.paths.attempt),false);assert.equal(existsSync(stoppingPath(f.config.storage,f.operationId)),false);assert.equal(f.count(),0);
  const again=await reconcileFencedAdmission(request);assert.equal(again.eventId,result.eventId);assert.equal(again.markerCleanup,'ABSENT');
  // Simulate a crash after the closure append but before the old, admission-bound stop was removed.
  createTestStop(f);const historyBeforeRetry=readFileSync(f.local.historyFile);
  const recovered=await reconcileFencedAdmission(request);
  assert.equal(recovered.eventId,result.eventId);assert.equal(recovered.markerCleanup,'REMOVED');
  assert.deepEqual(readFileSync(f.local.historyFile),historyBeforeRetry);
  createTestStop(f);const wrongPath=stoppingPath(f.config.storage,f.operationId),wrong=JSON.parse(readFileSync(wrongPath,'utf8'));
  wrong.historyId='0x'+'f'.repeat(64);writeFileSync(wrongPath,JSON.stringify(wrong),{mode:0o600});
  const mismatch=await reconcileFencedAdmission(request);assert.equal(mismatch.markerCleanup,'PENDING');
  assert.equal(JSON.parse(readFileSync(wrongPath,'utf8')).historyId,wrong.historyId);assert.deepEqual(readFileSync(f.local.historyFile),historyBeforeRetry);
  rmSync(wrongPath);
  createTestStop(f);writeFileSync(f.paths.attempt,'{}',{mode:0o600});
  const conflicting=await reconcileFencedAdmission(request);assert.equal(conflicting.markerCleanup,'PENDING');
  assert.equal(existsSync(wrongPath),true);assert.equal(existsSync(f.paths.attempt),true);
  rmSync(f.paths.attempt);rmSync(wrongPath);
  const marker=stoppingPath(f.config.storage,f.operationId);writeFileSync(marker,'{',{mode:0o600});
  const before=readFileSync(f.local.historyFile),malformed=await reconcileFencedAdmission(request);
  assert.equal(malformed.eventId,result.eventId);assert.equal(malformed.markerCleanup,'PENDING');
  assert.equal(readFileSync(marker,'utf8'),'{');assert.deepEqual(readFileSync(f.local.historyFile),before);
});

test('owner reconciliation refuses while the admitted session is still current', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  const before=readFileSync(f.local.historyFile);
  await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}),e=>e.code==='TRANSITION_REJECTED'&&e.detail?.reason==='OWNER_RECONCILE_INELIGIBLE');
  assert.deepEqual(readFileSync(f.local.historyFile),before);assert.equal(existsSync(stoppingPath(f.config.storage,f.operationId)),false);
  assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.count(),0);
});

test('current session with a missing configured key and revoked authority closes only on this host', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.revoke('write');rmSync(f.config.keyFile);
  const result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL});
  assert.equal(result.status,'NOT_DISPATCHED_AUTHORITY_LAPSED');assert.equal(result.externalOutcome,'NOT_PROVEN');
  assert.ok(f.state().admissionLapses.get(f.operationId).lapses.some(x=>x.cause==='REVOKED'));
  assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.count(),0);
});

for (const condition of ['key-present','still-allowed','lease-held','attempt-present']) test(`credential fallback refuses ${condition}`, async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  if(condition!=='still-allowed')await f.owner.revoke('write');
  if(condition!=='key-present')rmSync(f.config.keyFile);
  if(condition==='attempt-present')writeFileSync(f.paths.attempt,'{}',{mode:0o600});
  const lease=condition==='lease-held'?acquireHostLease(f.config.storage):undefined;
  const before=readFileSync(f.local.historyFile);
  // Each condition refuses at its own step: the key still present (fallback guard), no current denial (Core finds no
  // candidate), the host lease taken (fallback lease), an attempt on disk (the pre-owner attempt check).
  const refusal={'key-present':e=>e.code==='KEY_UNAVAILABLE','still-allowed':e=>e.code==='TRANSITION_REJECTED'&&e.detail?.reason==='OWNER_RECONCILE_INELIGIBLE',
    'lease-held':e=>e.code==='HOST_ALREADY_OWNED','attempt-present':e=>e.code==='DISPATCH_STARTED'}[condition];
  try { await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}),refusal); }
  finally { lease?.release(); }
  assert.deepEqual(readFileSync(f.local.historyFile),before);assert.equal(f.count(),0);
  assert.equal(f.state().admissionLapses.has(f.operationId),false);
});

test('credential fallback retains the stop when the key returns before append', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.revoke('write');const key=readFileSync(f.config.keyFile);rmSync(f.config.keyFile);
  const original=fs.lstatSync;let checks=0;
  fs.lstatSync=function(path,...args){if(String(path)===f.config.keyFile&&++checks===2)writeFileSync(path,key,{mode:0o600,flag:'wx'});return original(path,...args);};
  syncBuiltinESMExports();
  try { await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL}),
      e=>e.code==='TRANSITION_REJECTED' && e.detail?.reason==='HOST_PRECONDITION_REFUSED' && e.detail?.hostCode==='KEY_UNAVAILABLE'); }
  finally { fs.lstatSync=original;syncBuiltinESMExports(); }
  assert.equal(checks,2);assert.equal(f.state().admissionLapses.has(f.operationId),false);
  assert.equal(existsSync(stoppingPath(f.config.storage,f.operationId)),true);assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.count(),0);
});

test('an attempt appearing at the second owner guard does not trigger credential fallback', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const before=readFileSync(f.local.historyFile), original=fs.lstatSync;let checks=0;
  fs.lstatSync=function(path,...args){
    if(String(path)===f.paths.attempt && ++checks===4) writeFileSync(path,'{}',{mode:0o600,flag:'wx'});
    return original(path,...args);
  };
  syncBuiltinESMExports();
  try {
    await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL}),
      e=>e.code==='TRANSITION_REJECTED' && e.detail?.reason==='HOST_PRECONDITION_REFUSED' && e.detail?.hostCode==='DISPATCH_STARTED');
  } finally { fs.lstatSync=original;syncBuiltinESMExports(); }
  assert.equal(checks,4);assert.deepEqual(readFileSync(f.local.historyFile),before);
  assert.equal(f.state().admissionLapses.has(f.operationId),false);assert.equal(f.count(),0);
});

test('owner reconciliation refuses an existing attempt and leaves history intact', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  writeFileSync(f.paths.attempt,'{}',{mode:0o600});const before=readFileSync(f.local.historyFile);
  await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}),e=>e.code==='DISPATCH_STARTED' && /may have reached the provider/.test(e.detail) && /cannot be closed as not dispatched/.test(e.detail) && /irontrellis_status/.test(e.detail) && /inspection permission/.test(e.detail) && /check with the provider before doing the work another way/.test(e.detail));
  const cli=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));const child=spawnSync(process.execPath,[cli,'reconcile-fenced','--config',f.configFile,'--operation',f.operationId],{encoding:'utf8'});assert.equal(child.status,2,child.stderr);assert.match(child.stderr,/"reason":"DISPATCH_STARTED"/);const error=JSON.parse(child.stderr.trim());assert.equal(error.reason,'DISPATCH_STARTED');assert.match(error.detail,/may have reached the provider/);assert.match(error.detail,/cannot be closed as not dispatched/);assert.match(error.detail,/irontrellis_status/);assert.match(error.detail,/inspection permission/);assert.match(error.detail,/check with the provider before doing the work another way/);
  assert.deepEqual(readFileSync(f.local.historyFile),before);assert.equal(f.count(),0);
});

test('owner reconciliation refuses a different configured history or an unconfigured operation', async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const badConfig={...JSON.parse(readFileSync(f.configFile,'utf8')),historyId:'0x'+'f'.repeat(64)};
  const path=join(f.dir,'wrong-config.json');writeFileSync(path,JSON.stringify(badConfig),{mode:0o600});
  const before=readFileSync(f.local.historyFile);
  await assert.rejects(reconcileFencedAdmission({configFile:path,operationId:f.operationId}),e=>e.code==='PROFILE_MISMATCH');
  await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:'mcp:'+'f'.repeat(64)}),e=>e.code==='PROFILE_MISMATCH');
  assert.deepEqual(readFileSync(f.local.historyFile),before);assert.equal(existsSync(stoppingPath(f.config.storage,f.operationId)),false);
});

test('owner reconciliation reports pending cleanup when its directory sync fails after unlink', { skip: WIN_SKIP_DIRSYNC }, async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const marker=stoppingPath(f.config.storage,f.operationId),originalUnlink=fs.unlinkSync,originalSync=fs.fsyncSync;
  let removed=false,fired=false;
  fs.unlinkSync=function(path,...args){const result=originalUnlink(path,...args);if(String(path)===marker)removed=true;return result;};
  fs.fsyncSync=function(fd){if(removed&&!fired){fired=true;throw Object.assign(new Error('synthetic cleanup sync failure'),{code:'EIO'});}return originalSync(fd);};
  syncBuiltinESMExports();let result;
  try { result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL}); }
  finally { fs.unlinkSync=originalUnlink;fs.fsyncSync=originalSync;syncBuiltinESMExports(); }
  assert.equal(fired,true);assert.equal(result.status,'NOT_DISPATCHED_AUTHORITY_LAPSED');assert.equal(result.markerCleanup,'PENDING');
  assert.equal(f.state().admissionLapses.has(f.operationId),true);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('a budget lowered during the wait records the denial without starting dispatch', async t => {
  const f=await fixture(t,{waitMs:2000});
  const subjects={actorIds:['worker'],roleIds:null,actions:['create-ticket'],resources:null};
  await f.owner.declareBudget({budgetId:'budget:ticket',subjects,metric:null,period:{kind:'NONE'},amountCap:null,countCap:1,perOperationCap:null,notBefore:null,expiresAt:null});
  const g=await f.open(),pending=g.run('create_incident_ticket',title);
  await waitFor(()=>f.state().intentAdmissions.has(f.operationId));
  await f.owner.updateBudget({budgetId:'budget:ticket',subjects,amountCap:null,countCap:0,perOperationCap:null,expiresAt:null});
  f.persist();
  const result=await pending,marker=stoppingPath(f.config.storage,f.operationId);
  assert.ok(['STOPPED','NOT_DISPATCHED_AUTHORITY_LAPSED'].includes(result.status),JSON.stringify(result));assert.equal(result.externalOutcome,'NOT_PROVEN');
  assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
  const lapses=result.status==='STOPPED'?JSON.parse(readFileSync(marker,'utf8')).lapses:f.state().admissionLapses.get(f.operationId).lapses;
  assert.deepEqual(lapses,[{cause:'OTHER',code:'BUDGET_COUNT_EXCEEDED'}]);
});

test('two gateway handles serialize on the durable attempt and issue only one call',async t=>{
  const f=await fixture(t),first=await f.open();await first.run('create_incident_ticket',title);f.persist();const second=await f.open();
  const results=await Promise.all([first.run('create_incident_ticket',title),second.run('create_incident_ticket',title)]);
  assert.equal(f.count(),1);assert.equal(results.filter(r=>r.status==='RESPONSE_RETAINED').length,1);
  assert.equal(readBarrierChain(f.config.storage,f.context()).length,1);assert.equal(f.state().refusals.size,0);
});

test('declared contradiction and stale node administration never release dispatch',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.report();
  f.persist({...r,continuity:{previousReportDigest:null,contradiction:true}});
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
  const other=f.report({statement:{...r.statement,digest:h('6')},nodes:{...r.nodes,l1:{...r.nodes.l1,operator:'changed-administration'}}});f.persist(other);
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
});


test('J77-08 / A-181.3: two reports for one statement with the same l1BlockHash and different l1BlockTime are a contradiction; dispatch stays delayed',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const r=f.report();
  f.persist(r);f.persist({...r,finality:{...r.finality,l1BlockTime:r.finality.l1BlockTime+1},observedAt:1});
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
});

test('A-150.0: a CEMENTED report with an OPEN refutation residual or a null cementedAt is listed CEMENTED_REQUIRES_CLOSED_AND_LEVEL and never releases dispatch; a closed CEMENTED report does',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const base=f.report();
  for(const finality of [{refutationResidual:'OPEN',cementedAt:101},{refutationResidual:'CLOSED',cementedAt:null}]){
    const r=f.persist({...base,finality:{...base.finality,label:'CEMENTED',...finality}});
    assert.deepEqual([r.claimConsistency.status,[...r.claimConsistency.codes]],['LISTED_CLAIM_CONTRADICTION',['CEMENTED_REQUIRES_CLOSED_AND_LEVEL']]);
  }
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
  const closed=f.persist({...base,finality:{...base.finality,label:'CEMENTED',refutationResidual:'CLOSED',cementedAt:101}});assert.equal(closed.claimConsistency.status,'NO_LISTED_CLAIM_CONTRADICTION');
  assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
  assert.match(readFileSync(f.paths.barrier,'utf8'),/"label":"CEMENTED"/);
});

test('later changed administration voids earlier matching reports, not just the later candidate',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);const first=f.persist();
  const changed=f.report({nodes:{...first.claimedReport.nodes,l1:{...first.claimedReport.nodes.l1,operator:'changed-admin'}},
    observedAt:1,continuity:{previousReportDigest:first.reportDigest,contradiction:false}});f.persist(changed);
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('report custody refuses a different profile trust root in the same directory',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();await g.close();
  const root={...f.root,destination:'0x'+'77'.repeat(20)};
  await assert.rejects(f.open({anchoring:{...f.anchoring,trustRootBytes:canonicalEncode(root),async readInstanceImmutables(){return {destination:root.destination,namespaceId:root.namespaceId,publisher:root.manifest.publisher,chainId:root.manifest.chain.id,mode:'CONSENSUS_VERIFIED'};}}}),e=>e.code==='TRUST_ROOT_INVALID');assert.equal(f.count(),0);
});


for(const kind of ['stop','retire'])test(`pre-existing ${kind} refuses resume as NOT_DISPATCHED without Core refusal`,async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();
  if(kind==='stop')f.stop();else await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const before=readFileSync(f.local.historyFile),result=await g.run('create_incident_ticket',title);
  assert.equal(result.status,'NOT_DISPATCHED');assert.equal(result.reason,kind==='stop'?'STOPPED':'ACCESS_NOT_CURRENT');
  assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.deepEqual(readFileSync(f.local.historyFile),before);
});


// A-38.4 on the anchored NOT_DISPATCHED answer (Astra-Review 20261122T085604Z finding 1; the Coordinator's ruling 20261122T092627Z
// item 1): an existing admission, no local attempt, a live barrier and a worker whose session is fenced: the anchored branch
// answers NOT_DISPATCHED / ACCESS_NOT_CURRENT as before, and with the gateway's connector session it first records the refusal
// once, as a CONNECTOR refusal (connector.refusalCode SESSION_FENCED, the code Core derives as the hook does); without one,
// nothing (the test above).
for(const withConnector of [true,false])test(`A-38.4 anchored: a fenced worker's resume is refused NOT_DISPATCHED / ACCESS_NOT_CURRENT unchanged and, ${withConnector?'with the connector session, recorded once as a CONNECTOR refusal (SESSION_FENCED), nothing else':'without a connector session, records nothing'}; no attempt, no upstream call`,async t=>{
  const f=await fixture(t),g=await f.open(withConnector?{connectorSigner:f.connectorSigner}:{});
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');f.persist();
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const before=readFileSync(f.local.historyFile),from=f.state().events.length,result=await g.run('create_incident_ticket',title);
  assert.deepEqual([result.status,result.reason,result.operationId,result.dispatchPerformed],['NOT_DISPATCHED','ACCESS_NOT_CURRENT',f.operationId,false],JSON.stringify(result));
  assert.equal(result.refusal,undefined,'the anchored answer carries no refusal field');
  assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
  const after=readFileSync(f.local.historyFile),added=f.state().events.slice(from);
  if(!withConnector){assert.deepEqual(after,before,'no connector session: nothing recorded');return;}
  assert.ok(after.subarray(0,before.length).equals(before),'appended only');
  assert.deepEqual(added.map(e=>e.type),['REQUEST_REFUSED'],'one CONNECTOR refusal, nothing else');
  const d=added[0].data,job=f.config.operations[1];
  assert.deepEqual([d.refusalSource,d.code,d.connector.connectorId,d.connector.refusalCode,d.request.actorId,d.request.action,d.request.resource,d.runtimeSessionId],
    ['CONNECTOR','CONNECTOR_REFUSED','gateway','SESSION_FENCED','worker',job.action,job.resource,'gateway']);
  assert.equal(d.connector.detailDigest,hashCanonical({actorId:'worker',action:job.action,resource:job.resource,claimedAt:d.request.claimedAt},'sha256'));
});

// Inject process-local filesystem failures at the actual shared durableCreate boundaries. This does not weaken production I/O.
function injectDurableFault(target, phase) {
  const original={open:fs.openSync,write:fs.writeFileSync,sync:fs.fsyncSync,close:fs.closeSync},files=new Map();let fired=false,created=false;
  const fail=()=>{fired=true;throw Object.assign(new Error('synthetic crash boundary'),{code:'STORAGE_UNAVAILABLE'});};
  fs.openSync=function(path,flags,...rest){
    const selected=String(path)===target && typeof flags==='number' && (flags&fs.constants.O_EXCL)!==0;
    if(selected&&phase==='before-create'&&!fired)fail();
    const fd=original.open(path,flags,...rest);files.set(fd,String(path));
    if(selected){created=true;if(phase==='after-create'&&!fired){original.close(fd);files.delete(fd);fail();}}
    return fd;
  };
  fs.writeFileSync=function(fd,...args){const selected=files.get(fd)===target;
    if(selected&&phase==='before-write'&&!fired)fail();const result=original.write(fd,...args);if(selected&&phase==='after-write'&&!fired)fail();return result;};
  fs.fsyncSync=function(fd){const selected=files.get(fd)===target, directory=created&&files.get(fd)===target.slice(0,target.lastIndexOf('/'));
    if(!fired&&((selected&&phase==='before-file-sync')||(directory&&phase==='before-directory-sync')))fail();
    const result=original.sync(fd);if(!fired&&((selected&&phase==='after-file-sync')||(directory&&phase==='after-directory-sync')))fail();return result;};
  fs.closeSync=function(fd){files.delete(fd);return original.close(fd);};syncBuiltinESMExports();
  return ()=>{fs.openSync=original.open;fs.writeFileSync=original.write;fs.fsyncSync=original.sync;fs.closeSync=original.close;syncBuiltinESMExports();return fired;};
}
for(const kind of ['barrier','attempt','report'])for(const phase of ['before-create','after-create','before-write','after-write','before-file-sync','after-file-sync','before-directory-sync','after-directory-sync']){
  test(`durable fault ${kind} ${phase}: callback count and retry disposition`,{ skip: phase.endsWith('directory-sync') && WIN_SKIP_DIRSYNC }, async t=>{
    const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);f.persist();const before=readFileSync(f.local.historyFile);
    const undo=injectDurableFault(f.paths[kind],phase);let result,fired;
    try{result=await g.run('create_incident_ticket',title);}finally{fired=undo();}
    assert.equal(fired,true,'actual production boundary was intercepted');
    assert.equal(f.count(),kind==='report'?1:0);
    if(kind!=='report')assert.deepEqual(readFileSync(f.local.historyFile),before,'failure never writes a Core refusal or outcome');
    await g.close();const next=await f.open();const again=await next.run('create_incident_ticket',title);
    if(kind==='report'){assert.equal(f.count(),1,'report failure cannot repeat an effect');assert.equal(existsSync(f.paths.attempt),true);}
    else if(kind==='attempt'&&phase!=='before-create'){
      assert.equal(result.status,'OUTCOME_UNKNOWN');assert.equal(again.status,'OUTCOME_UNKNOWN');assert.equal(f.count(),0,'durable start is reconcile-only even when empty');
    }else if(kind==='barrier'&&['after-create','before-write'].includes(phase)){
      assert.equal(again.status,'OUTCOME_UNKNOWN');assert.equal(again.reason,'ADMISSION_MISMATCH');assert.equal(f.count(),0,'broken chain cannot be skipped');
    }else if(kind==='barrier'&&phase==='before-create'){
      assert.equal(again.status,'RESPONSE_RETAINED');assert.equal(f.count(),1,'no barrier record and no durable start: exactly one resumption');
    }else{
      needsPermit(f,again);assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'RECOVERY_PERMIT_ISSUED');
      assert.equal((await next.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1,'a barrier record without a durable start: exactly one resumption, with the permit of the owner');
    }
  });
}


test('malformed protected report is a storage failure, never an authority failure or call',async t=>{
  const f=await fixture(t),g=await f.open();await g.run('create_incident_ticket',title);
  writeFileSync(join(f.anchoring.reportDirectory,'f'.repeat(64)+'.json'),'{',{mode:0o600});
  const before=readFileSync(f.local.historyFile),answer=await g.run('create_incident_ticket',title);
  assert.equal(answer.status,'NOT_DISPATCHED');assert.equal(answer.reason,'STORAGE_UNAVAILABLE');assert.equal(f.count(),0);assert.deepEqual(readFileSync(f.local.historyFile),before);
});

test('unverified instance observations cannot release a consensus barrier',async t=>{
  const f=await fixture(t),g=await f.open({anchoring:{...f.anchoring,async readInstanceImmutables(){return {destination:f.root.destination,namespaceId:f.root.namespaceId,publisher:f.manifest.publisher,chainId:f.manifest.chain.id,mode:'UNVERIFIED'};}}});
  await g.run('create_incident_ticket',title);f.persist();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');assert.equal(f.count(),0);
});

test('physical rollback before resume is HISTORY_DIVERGED, without any external call',async t=>{
  const f=await fixture(t),g=await f.open(),prefix=readFileSync(f.local.historyFile);
  await g.run('create_incident_ticket',title);f.persist();writeFileSync(f.local.historyFile,prefix,{mode:0o600});
  const answer=await g.run('create_incident_ticket',title);assert.equal(answer.status,'NOT_DISPATCHED');assert.equal(answer.reason,'HISTORY_DIVERGED');assert.equal(f.count(),0);assert.deepEqual(readFileSync(f.local.historyFile),prefix);assert.equal(existsSync(f.paths.attempt),false);
});

test('J77-01 / A-195.1 / A-207.1: under the trusted-node barrier a report claiming CONSENSUS_VERIFIED is not eligible (no independent L1 node qualified it), nor is a CONSENSUS_VERIFIED instance observation',async t=>{
  const claim=await onPair(t,{...TEST_PAIR,observed:'TRUSTED_NODE',l1Operator:'synthetic-evm'},{allowTestProfile:true,testBarrierMode:'TRUSTED_NODE'});
  const g=await claim.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  claim.persist(claim.report());// L1_FINAL, CONSENSUS_VERIFIED, with an l1BlockTime
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED','a consensus claim is not eligible under the trusted-node barrier');
  assert.equal(claim.count(),0);assert.equal(existsSync(claim.paths.attempt),false);
  const observed=await onPair(t,{...TEST_PAIR,observed:'CONSENSUS_VERIFIED',l1Operator:'synthetic-evm'},{allowTestProfile:true,testBarrierMode:'TRUSTED_NODE'});
  const h=await observed.open();assert.equal((await h.run('create_incident_ticket',title)).status,'DELAYED');
  observed.persist(observed.report({mode:'TRUSTED_NODE',l1BlockTime:null}));
  assert.equal((await h.run('create_incident_ticket',title)).status,'DELAYED','the observation mode must be TRUSTED_NODE too');
  assert.equal(observed.count(),0);
});

test('J77-04 / A-207.1: a TEST profile under the default CONSENSUS_VERIFIED barrier still needs independent node administration',async t=>{
  const f=await onPair(t,{...TEST_PAIR,l1Operator:'synthetic-evm'},{allowTestProfile:true});
  await assert.rejects(f.open(),e=>e.code==='TRUST_ROOT_INVALID'&&/Independent node administration/.test(e.detail));assert.equal(f.reads(),0);
});


test('storage recovered after admission but before dispatch never sends that operation', async t => {
 const f = await fixture(t), g = await f.open();
 const first = await g.run('create_incident_ticket', title);
 assert.equal(f.state().intentAdmissions.size, 1);
 assert.equal(f.count(), 0);
 assert.notEqual(first.status, 'RESPONSE_RETAINED');
 const before = readFileSync(f.config.historyFile);
 rmSync(f.config.storage, { recursive: true });
 assert.equal((await g.run('create_incident_ticket', title)).reason, 'STORAGE_UNAVAILABLE');
 mkdirSync(f.config.storage, { mode: 0o700 });
 assert.equal((await g.run('create_incident_ticket', title)).reason, 'STORAGE_UNAVAILABLE');
 assert.equal((await recoverAttemptStorage(f.configFile,{new:true})).status, 'STORAGE_RECOVERED');
 assert.equal((await g.run('create_incident_ticket', title)).status, 'OUTCOME_UNKNOWN');
 assert.equal(f.count(), 0);
 onlyRecoveryAppended(f.config.historyFile, before); // 2.4: the recovery is an owner event in the history
});


test('owner reconciliation cannot infer no dispatch from restored empty storage', async t => {
 const f = await fixture(t,{versionSet:'2.4'}), g = await f.open();
 assert.equal((await g.run('create_incident_ticket',title)).status, 'DELAYED');
 await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
 rmSync(f.config.storage,{recursive:true});
 mkdirSync(f.config.storage,{mode:0o700});
 const before = readFileSync(f.local.historyFile);
 await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}), e => e.code === 'STORAGE_UNAVAILABLE');
 assert.deepEqual(readFileSync(f.local.historyFile),before);
 await recoverAttemptStorage(f.configFile,{new:true});
 await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}), e => e.code === 'OUTCOME_UNKNOWN');
 onlyRecoveryAppended(f.local.historyFile,before); // 2.4: the recovery is an owner event in the history
 assert.equal(f.state().admissionLapses.has(f.operationId),false);
 assert.equal(f.count(),0);
});

for (const disposition of ['allow','fenced']) test(`ambiguous local stop recovers to ${disposition} under the history lock`, async t => {
  const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
  const record={version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'};
  writeFileSync(marker,JSON.stringify(record),{mode:0o600,flag:'wx'});
  f.persist(); const stopped=await g.run('create_incident_ticket',title);assert.equal(stopped.status,'STOPPED');
  assert.equal(stopped.reason,'AMBIGUOUS_STOP');assert.equal(g.status('create_incident_ticket').reason,'AMBIGUOUS_STOP');
  assert.match(stopped.notice,/accounting or authority identity could not be established/);assert.match(stopped.notice,/admission stays open/);
  assert.match(stopped.notice,/reconcile-fenced/);assert.match(g.status('create_incident_ticket').notice,/admission stays open/);assert.equal(f.count(),0);
  if(disposition==='fenced') await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...(disposition==='allow'?LOOKED:NO_CALL)});
  assert.equal(result.status,disposition==='allow'?'AMBIGUOUS_STOP_CLEARED':'NOT_DISPATCHED_AUTHORITY_LAPSED',JSON.stringify(result));
  assert.equal(existsSync(marker),false);assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.count(),0);
  if(disposition==='allow') {assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);}
  else assert.equal(f.state().admissionLapses.has(f.operationId),true);
});

test('ambiguous stop is retained when the current check cannot establish a result', async t => {
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const before=readFileSync(marker),old=Date.now;let result;try { Date.now=()=>NaN;result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId}); } finally {Date.now=old;}
 assert.equal(result.status,'AMBIGUOUS_STOP_RETAINED');assert.deepEqual(readFileSync(marker),before);assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.count(),0);
});

test('anchored repeat with an attempt and lost history keeps prior outcome unknown',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 f.persist();assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
 const original=f.config.historyFile,moved=original+'.probe-temporary';fs.renameSync(original,moved);
 let result;try { result=await g.run('create_incident_ticket',title); } finally {fs.renameSync(moved,original);}
 assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));assert.equal(result.reason,'ROLLBACK_DETECTED');assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(f.count(),1);
});

test('process death after ambiguous-stop fsync blocks restart until reviewed allow',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 const record={version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'};
 const worker=fileURLToPath(new URL('./ambiguous-crash-worker.mjs',import.meta.url));
 const child=spawnSync(process.execPath,[worker],{input:JSON.stringify({historyFile:f.local.historyFile,storage:f.config.storage,record}),encoding:'utf8'});
 killedBySignal(child, child.stderr);const original=readFileSync(marker);f.persist();await g.close();
 const restarted=await f.open(),stop=await restarted.run('create_incident_ticket',title);assert.equal(stop.status,'STOPPED');assert.match(stop.notice,/admission stays open/);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.deepEqual(readFileSync(marker),original);
 const recovery=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED});assert.equal(recovery.status,'AMBIGUOUS_STOP_CLEARED');assert.equal(f.count(),0);
 const result=await restarted.run('create_incident_ticket',title);assert.equal(result.status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

test('ambiguous stop with revoked authority and available session key can be reconciled',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 await f.owner.revoke('write');const result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL});
 assert.equal(result.status,'NOT_DISPATCHED_AUTHORITY_LAPSED');assert.equal(f.state().admissionLapses.has(f.operationId),true);assert.equal(existsSync(marker),false);assert.equal(f.count(),0);
});

test('ambiguous stop can resume on an unanchored gateway after allow',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED});assert.equal(result.status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const unanchored=await f.open({anchoring:undefined});const answer=await unanchored.run('create_incident_ticket',title);
 assert.equal(answer.status,'RESPONSE_RETAINED',JSON.stringify(answer));assert.equal(f.count(),1);
 const repeat=await unanchored.run('create_incident_ticket',title);assert.equal(repeat.status,'RECONCILIATION_ONLY',JSON.stringify(repeat));assert.equal(f.count(),1);
});

for (const condition of ['stale-head','expired','consumed']) test(`recovery permit refuses ${condition} without another dispatch`,async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const unanchored=await f.open({anchoring:undefined});
 if(condition==='stale-head')await f.owner.createRole({id:'permit-stale-role'});
 if(condition==='expired'){
   const stem=f.operationId.split(':')[1],file=join(f.config.storage,stem+'.recovery-permit.json'),p=JSON.parse(readFileSync(file,'utf8'));p.expiresAt=1;writeFileSync(file,JSON.stringify(p),{mode:0o600});
 }
 if(condition==='consumed'){
   const stem=f.operationId.split(':')[1],file=join(f.config.storage,stem+'.recovery-permit.json'),used=join(f.config.storage,stem+'.recovery-used.json');fs.renameSync(file,used);
 }
 const answer=await unanchored.run('create_incident_ticket',title);assert.equal(answer.status,'OUTCOME_UNKNOWN',JSON.stringify(answer));assert.equal(answer.reason,'RECOVERY_PERMIT_INVALID');assert.match(answer.notice,condition==='consumed'?/No second permit is given/:/reconcile-fenced/);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('recovery interruption after permit creation leaves stop and can be retried',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const unlink=fs.unlinkSync;let fired=false;fs.unlinkSync=function(path,...args){if(!fired&&String(path)===marker){fired=true;throw Object.assign(new Error('synthetic interrupted cleanup'),{code:'EIO'});}return unlink.call(this,path,...args);};syncBuiltinESMExports();
 try {await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED}),e=>e.code==='EIO');}finally{fs.unlinkSync=unlink;syncBuiltinESMExports();}
 assert.equal(fired,true);assert.equal(existsSync(marker),true);const stem=f.operationId.split(':')[1];assert.equal(existsSync(join(f.config.storage,stem+'.recovery-permit.json')),true);
 assert.equal((await g.run('create_incident_ticket',title)).status,'STOPPED');assert.equal(f.count(),0);
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');
});

test('a recovered storage generation cannot use an earlier recovery permit',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 await recoverAttemptStorage(f.configFile,{new:true});const unanchored=await f.open({anchoring:undefined});const answer=await unanchored.run('create_incident_ticket',title);
 assert.equal(answer.status,'OUTCOME_UNKNOWN',JSON.stringify(answer));assert.equal(answer.reason,'STORAGE_RECOVERED');assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

for(const stage of ['after-attempt','after-link','after-consumption']) test(`process death ${stage} cannot trigger another dispatch`,async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const worker=fileURLToPath(new URL('./recovery-permit-crash-worker.mjs',import.meta.url));const child=spawnSync(process.execPath,[worker],{input:JSON.stringify({historyFile:f.local.historyFile,storage:f.config.storage,operationId:f.operationId,stage}),encoding:'utf8'});killedBySignal(child, child.stderr);
 const unanchored=await f.open({anchoring:undefined}),answer=await unanchored.run('create_incident_ticket',title);assert.ok(['OUTCOME_UNKNOWN','RECONCILIATION_ONLY'].includes(answer.status),JSON.stringify(answer));assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),true);
 assert.match(answer.notice,/may have reached the provider/);assert.match(answer.notice,/cannot be closed as not dispatched/);assert.match(answer.notice,/irontrellis_status/);assert.match(answer.notice,/inspection permission/);assert.match(answer.notice,/check with the provider before doing the work another way/);
 const status=unanchored.status('create_incident_ticket');assert.notEqual(status.status,'NOT_DISPATCHED');assert.match(status.notice,/may have reached the provider/);assert.match(status.notice,/cannot be closed as not dispatched/);assert.match(status.notice,/irontrellis_status/);assert.match(status.notice,/inspection permission/);assert.match(status.notice,/check with the provider before doing the work another way/);
});

test('process death between permit creation and stop removal leaves the operation stopped',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const worker=fileURLToPath(new URL('./recovery-stop-crash-worker.mjs',import.meta.url)),child=spawnSync(process.execPath,[worker],{input:JSON.stringify({configFile:f.configFile,operationId:f.operationId,marker}),encoding:'utf8'});
 killedBySignal(child, child.stderr);assert.equal(existsSync(marker),true);assert.equal(existsSync(join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json')),true);
 f.persist();const blocked=await g.run('create_incident_ticket',title);assert.equal(blocked.status,'STOPPED');assert.equal(f.count(),0);
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');
});

// The stack is captured with a 50-frame limit: since the writer-lock series (int-fixes-rc3-01) the V1 inspection runs under
// enterV1, enterWriter and the validation boundary, so V8's default 10 frames end before DurableAdmissionCoordinator.invoke.
test('gateway invoke writes an ambiguous stop when authority identity is unavailable',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');f.persist();
 const get=Map.prototype.get;let fired=false;Map.prototype.get=function(key){const limit=Error.stackTraceLimit;Error.stackTraceLimit=50;const stack=new Error().stack??'';Error.stackTraceLimit=limit;if(!fired&&stack.includes('admittedProofAuthorityIds')&&stack.includes('DurableAdmissionCoordinator.invoke')){fired=true;return undefined;}return get.call(this,key);};
 let result;try{result=await g.run('create_incident_ticket',title);}finally{Map.prototype.get=get;}
 assert.equal(fired,true,'must inject the identity failure in invoke');assert.equal(result.status,'STOPPED',JSON.stringify(result));assert.match(result.notice,/accounting or authority identity could not be established/);
 const marker=JSON.parse(readFileSync(stoppingPath(f.config.storage,f.operationId),'utf8'));assert.equal(marker.version,'irontrellis-mcp-ambiguous/1');assert.equal(Object.hasOwn(marker,'lapses'),false);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);assert.equal(f.state().admissionLapses.has(f.operationId),false);
});

test('missing recovery permit never resumes and names the reconcile command',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 rmSync(join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json'));const unanchored=await f.open({anchoring:undefined});
 const answer=await unanchored.run('create_incident_ticket',title);assert.equal(answer.status,'OUTCOME_UNKNOWN',JSON.stringify(answer));assert.equal(answer.reason,'RECOVERY_PERMIT_REQUIRED');assert.equal(answer.dispatchPerformed,undefined);assert.equal(answer.mayHaveCommitted,true);assert.equal(answer.externalOutcome,'NOT_PROVEN');assert.match(answer.notice,/earlier external outcome is not proven/);assert.match(answer.notice,/reconcile-fenced/);assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('owner can refresh an expired unconsumed recovery permit after a new check',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const file=join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json'),p=JSON.parse(readFileSync(file,'utf8'));p.expiresAt=1;writeFileSync(file,JSON.stringify(p),{mode:0o600});
 const command=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED});assert.equal(command.status,'RECOVERY_PERMIT_RENEWED');
 const u=await f.open({anchoring:undefined}),answer=await u.run('create_incident_ticket',title);assert.equal(answer.status,'RESPONSE_RETAINED',JSON.stringify(answer));assert.equal(f.count(),1);
});

test('owner may refresh a stale-head unused permit only after current allow is rechecked',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();await f.owner.createRole({id:'changed-head-before-recovery'});
 const unanchored=await f.open({anchoring:undefined});assert.equal((await unanchored.run('create_incident_ticket',title)).reason,'RECOVERY_PERMIT_INVALID');assert.equal(f.count(),0);
 const renewed=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED});assert.equal(renewed.status,'RECOVERY_PERMIT_RENEWED');
 assert.equal((await unanchored.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

for(const stage of ['before-rename','after-rename']) test(`permit renewal survives process death ${stage}`,{ skip: WIN_SKIP_SYMLINK }, async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const file=join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json'),p=JSON.parse(readFileSync(file,'utf8'));p.expiresAt=1;writeFileSync(file,JSON.stringify(p),{mode:0o600});
 const worker=fileURLToPath(new URL('./recovery-renewal-crash-worker.mjs',import.meta.url));const child=spawnSync(process.execPath,[worker],{input:JSON.stringify({configFile:f.configFile,operationId:f.operationId,stage}),encoding:'utf8'});
 killedBySignal(child, child.stderr);assert.equal(existsSync(file),true);assert.equal(f.count(),0);
 const orphanNames=()=>readdirSync(f.config.storage).filter(n=>/^\.recovery-permit-[0-9a-f-]+\.tmp$/.test(n));
 const orphanedBefore=orphanNames();if(stage==='before-rename')assert.equal(orphanedBefore.length,1);else assert.equal(orphanedBefore.length,0);
 const partial=join(f.config.storage,'.recovery-permit-11111111-1111-4111-8111-111111111111.tmp');writeFileSync(partial,'',{mode:0o600,flag:'wx'});
 const unsafe=join(f.config.storage,'.recovery-permit-22222222-2222-4222-8222-222222222222.tmp');fs.symlinkSync(file,unsafe);
 const linkedSource=join(f.config.storage,'unrelated-hardlink-source'),linked=join(f.config.storage,'.recovery-permit-33333333-3333-4333-8333-333333333333.tmp');writeFileSync(linkedSource,'keep',{mode:0o600,flag:'wx'});fs.linkSync(linkedSource,linked);
 const publicFile=join(f.config.storage,'.recovery-permit-44444444-4444-4444-8444-444444444444.tmp');writeFileSync(publicFile,'keep',{mode:0o600,flag:'wx'});fs.chmodSync(publicFile,0o644);
 const unrelated=join(f.config.storage,'.recovery-permit-not-a-uuid.tmp');writeFileSync(unrelated,'keep',{mode:0o600,flag:'wx'});
 const recovered=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED});assert.equal(recovered.status,'RECOVERY_PERMIT_RENEWED');
 assert.equal(existsSync(partial),false);for(const n of orphanedBefore)assert.equal(existsSync(join(f.config.storage,n)),false);
 assert.equal(fs.lstatSync(unsafe).isSymbolicLink(),true);assert.equal(readFileSync(linked,'utf8'),'keep');assert.equal(readFileSync(publicFile,'utf8'),'keep');assert.equal(readFileSync(unrelated,'utf8'),'keep');
 const unanchored=await f.open({anchoring:undefined});assert.equal((await unanchored.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

test('unanchored recovery cannot resume an admission with different arguments',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const unanchored=await f.open({anchoring:undefined}),answer=await unanchored.run('create_incident_ticket',{title:'Different incident'});
 assert.notEqual(answer.status,'RESPONSE_RETAINED',JSON.stringify(answer));assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('reconciliation after a permit and authority lapse removes the unused permit',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');
 const file=join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json');assert.equal(existsSync(file),true);
 await f.owner.revoke('write');const result=await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...NO_CALL});
 assert.equal(result.status,'NOT_DISPATCHED_AUTHORITY_LAPSED',JSON.stringify(result));assert.equal(result.markerCleanup,'REMOVED');assert.equal(existsSync(file),false);assert.equal(f.count(),0);
});

test('renewal cleanup sync failure refuses safely and a later recheck succeeds',{ skip: WIN_SKIP_DIRSYNC }, async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 const permit=join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json'),p=JSON.parse(readFileSync(permit,'utf8'));p.expiresAt=1;writeFileSync(permit,JSON.stringify(p),{mode:0o600});
 const orphan=join(f.config.storage,'.recovery-permit-55555555-5555-4555-8555-555555555555.tmp');writeFileSync(orphan,'',{mode:0o600,flag:'wx'});
 const original=fs.fsyncSync;let fired=false;fs.fsyncSync=function(fd){if(!fired&&!existsSync(orphan)&&fs.fstatSync(fd).isDirectory()){fired=true;throw Object.assign(new Error('synthetic sync failure'),{code:'EIO'});}return original.call(this,fd);};syncBuiltinESMExports();
 try{await assert.rejects(reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED}),e=>e.code==='EIO');}finally{fs.fsyncSync=original;syncBuiltinESMExports();}
 assert.equal(fired,true);assert.equal(existsSync(permit),true);assert.equal(JSON.parse(readFileSync(permit,'utf8')).expiresAt,1);assert.equal(f.count(),0);
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'RECOVERY_PERMIT_RENEWED');assert.equal(f.count(),0);
});

test('missing recovery permit never hides a different-arguments refusal',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=f.state(),a=s.intentAdmissions.get(f.operationId),marker=stoppingPath(f.config.storage,f.operationId);
 writeFileSync(marker,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:f.operationId,historyId:historyIdOfGenesis(s.events[0]),admissionEventId:a.admissionEventId,admissionHead:a.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId:f.operationId,...LOOKED})).status,'AMBIGUOUS_STOP_CLEARED');await g.close();
 rmSync(join(f.config.storage,f.operationId.split(':')[1]+'.recovery-permit.json'));const u=await f.open({anchoring:undefined}),answer=await u.run('create_incident_ticket',{title:'Different incident'});
 assert.notEqual(answer.reason,'RECOVERY_PERMIT_REQUIRED',JSON.stringify(answer));assert.equal(f.count(),0);assert.equal(existsSync(f.paths.attempt),false);
});

test('missing attempt after a recorded dispatch is never called a permit-only stop',async t=>{
 const f=await fixture(t,{versionSet:'2.4'}),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');f.persist();assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);await g.close();
 rmSync(f.paths.attempt);const u=await f.open({anchoring:undefined}),answer=await u.run('create_incident_ticket',title);
 assert.notEqual(answer.reason,'RECOVERY_PERMIT_REQUIRED',JSON.stringify(answer));assert.notEqual(answer.status,'NOT_DISPATCHED',JSON.stringify(answer));assert.equal(f.count(),1);
});

test('wrong-history reconcile refuses before sweeping another history storage temp',async t=>{
 const a=await fixture(t),b=await fixture(t);
 const tmp=join(a.config.storage,'.recovery-permit-12345678-1234-4abc-8def-123456789abc.tmp');
 const bytes=Buffer.from('owner-private unfinished permit');
 writeFileSync(tmp,bytes,{mode:0o600,flag:'wx'});
 const config=JSON.parse(readFileSync(b.configFile,'utf8'));
 config.storage=a.config.storage;
 writeFileSync(b.configFile,JSON.stringify(config),{mode:0o600});
 const before=readFileSync(b.local.historyFile);
 await assert.rejects(reconcileFencedAdmission({configFile:b.configFile,operationId:b.operationId}),e=>e.code==='STORAGE_UNAVAILABLE');
 assert.deepEqual(readFileSync(tmp),bytes);
 assert.deepEqual(readFileSync(b.local.historyFile),before);
});

// T7-STORAGE-TEST-02 (9 Nov 2026): the test above pins which refusal comes first, but there B has no stop or permit in A's
// storage, so the renewal-temp sweep (inside createRecoveryPermit) can't be reached with or without the storage check. Here
// B has an open admission and an ambiguous stop bound to it in A's storage, exactly what makes reconcile issue a permit and
// sweep the directory's renewal temps. The storage-generation binding (A's marker names A's history; B has no anchor file
// naming A's storage) is what refuses it, both at the early check and again under the history lock: with only the early
// check removed the later one still refuses; with the binding disabled the call clears B's stop, writes B's permit into A's
// storage and deletes A's unfinished permit temp (irontrellistest, 9 Nov 2026).
test('wrong-history reconcile with a reachable sweep: A storage temp, B stop and B history all survive',async t=>{
 const a=await fixture(t),b=await fixture(t,{versionSet:'2.4'}),g=await b.open();
 assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=b.state(),admission=s.intentAdmissions.get(b.operationId);
 assert.ok(admission!==undefined,'B has an open admission');
 const stop=stoppingPath(a.config.storage,b.operationId);
 writeFileSync(stop,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:b.operationId,historyId:historyIdOfGenesis(s.events[0]),
  admissionEventId:admission.admissionEventId,admissionHead:admission.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const tmp=join(a.config.storage,'.recovery-permit-12345678-1234-4abc-8def-123456789abc.tmp'),bytes=Buffer.from('owner-private unfinished permit');
 writeFileSync(tmp,bytes,{mode:0o600,flag:'wx'});
 const config=JSON.parse(readFileSync(b.configFile,'utf8'));config.storage=a.config.storage;writeFileSync(b.configFile,JSON.stringify(config),{mode:0o600});
 const before=readFileSync(b.local.historyFile),stopBytes=readFileSync(stop),listing=readdirSync(a.config.storage).sort();
 // Behavior first, then the refusal: a regression shows as the swept temp, not only as another code.
 let outcome;try{outcome=await reconcileFencedAdmission({configFile:b.configFile,operationId:b.operationId});}catch(e){outcome=e;}
 assert.deepEqual(existsSync(tmp)?readFileSync(tmp):null,bytes,`A's unfinished permit temp was not swept (outcome: ${outcome?.code??outcome?.status})`);
 assert.deepEqual(readFileSync(stop),stopBytes,"B's stop in A's storage was not cleared");
 assert.deepEqual(readdirSync(a.config.storage).sort(),listing,"nothing was added to or removed from A's storage");
 assert.deepEqual(readFileSync(b.local.historyFile),before,"B's history is unchanged");
 assert.equal(b.count(),0);
 assert.equal(outcome?.code,'STORAGE_UNAVAILABLE',JSON.stringify(outcome));
});

// T7-STORAGE-TEST-03 (9 Nov 2026): the binding is checked at two sites before the sweep, "early" (before any lock or
// write) and "permit" (under the history lock, right before the permit). Each test below turns off one site through
// RECONCILE_STORAGE_TEST_SEAMS and shows the other still refuses on its own, behavior first; the control turns off both and
// shows the scenario does reach the sweep, so the two tests can't pass vacuously.
async function wrongHistoryWithReachableSweep(t,disabled,install){
 const {RECONCILE_STORAGE_TEST_SEAMS}=await import('#test-seams'),{requireStorageGeneration}=await import('../dist/storage-generation.js');
 const a=await fixture(t),b=await fixture(t,{versionSet:'2.4'}),g=await b.open();
 assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
 const s=b.state(),admission=s.intentAdmissions.get(b.operationId),stop=stoppingPath(a.config.storage,b.operationId);
 writeFileSync(stop,JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId:b.operationId,historyId:historyIdOfGenesis(s.events[0]),
  admissionEventId:admission.admissionEventId,admissionHead:admission.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
 const tmp=join(a.config.storage,'.recovery-permit-12345678-1234-4abc-8def-123456789abc.tmp'),bytes=Buffer.from('owner-private unfinished permit');
 writeFileSync(tmp,bytes,{mode:0o600,flag:'wx'});
 const config=JSON.parse(readFileSync(b.configFile,'utf8'));config.storage=a.config.storage;writeFileSync(b.configFile,JSON.stringify(config),{mode:0o600});
 const before=readFileSync(b.local.historyFile),stopBytes=readFileSync(stop),listing=readdirSync(a.config.storage).sort();
 // A disabled site returns the storage's own marker unchecked; an enabled one runs the real binding check.
 const seen=[];let refusedAt;
 const handler=(site,historyFile,storage,binding,state,historyId)=>{
  seen.push(site);
  if(disabled.includes(site))return JSON.parse(readFileSync(join(storage,'irontrellis-storage-generation.json'),'utf8'));
  try{return requireStorageGeneration(historyFile,storage,binding,state,historyId);}catch(e){refusedAt=site;throw e;}
 };
 // `install` (the pollution test) offers the replacement some other way than as the seam's own property.
 if(install)install(handler,RECONCILE_STORAGE_TEST_SEAMS);else RECONCILE_STORAGE_TEST_SEAMS.storageGeneration=handler;
 t.after(()=>{delete RECONCILE_STORAGE_TEST_SEAMS.storageGeneration;});
 let outcome;try{outcome=await reconcileFencedAdmission({configFile:b.configFile,operationId:b.operationId,...LOOKED});}catch(e){outcome=e;}
 delete RECONCILE_STORAGE_TEST_SEAMS.storageGeneration;
 const kept=()=>{
  assert.deepEqual(existsSync(tmp)?readFileSync(tmp):null,bytes,`A's unfinished permit temp was not swept (outcome: ${outcome?.code??outcome?.status})`);
  assert.deepEqual(readFileSync(stop),stopBytes,"B's stop in A's storage was not cleared");
  assert.deepEqual(readdirSync(a.config.storage).sort(),listing,"nothing was added to or removed from A's storage");
  assert.deepEqual(readFileSync(b.local.historyFile),before,"B's history is unchanged");
  assert.equal(b.count(),0);
 };
 return {outcome,seen,refusedAt:()=>refusedAt,kept,tmp};
}

// TEST-SEAMS-01 (Astra-Sec 20261109T131736Z, finding 1): the replacement that turns off BOTH sites (the control below shows
// that reaches the sweep) is offered only on a polluted Object.prototype. The call site reads the seam's own property, so
// neither site is replaced: the early check refuses, nothing is swept, and the poisoned replacement is never called.
test('wrong-history reconcile, a polluted Object.prototype: no storage check is replaced through the prototype',async t=>{
 const r=await wrongHistoryWithReachableSweep(t,['early','permit'],(handler,seams)=>{
  Object.defineProperty(Object.prototype,'storageGeneration',{configurable:true,set(v){Object.defineProperty(this,'storageGeneration',{value:v,writable:true,enumerable:true,configurable:true});},get(){return this===seams?handler:undefined;}});
  t.after(()=>{delete Object.prototype.storageGeneration;});
 });
 delete Object.prototype.storageGeneration;
 r.kept();
 assert.equal(r.outcome?.code,'STORAGE_UNAVAILABLE',JSON.stringify(r.outcome));
 assert.deepEqual(r.seen,[],'the poisoned replacement was never called');
});

test('wrong-history reconcile, early storage check off: the binding under the history lock still refuses before the sweep',async t=>{
 const r=await wrongHistoryWithReachableSweep(t,['early']);
 r.kept();
 assert.equal(r.outcome?.code,'STORAGE_UNAVAILABLE',JSON.stringify(r.outcome));
 assert.deepEqual([r.seen,r.refusedAt()],[['early','permit'],'permit'],'refused by the under-lock site');
});

test('wrong-history reconcile, under-lock storage check off: the early check still refuses before any lock',async t=>{
 const r=await wrongHistoryWithReachableSweep(t,['permit']);
 r.kept();
 assert.equal(r.outcome?.code,'STORAGE_UNAVAILABLE',JSON.stringify(r.outcome));
 assert.deepEqual([r.seen,r.refusedAt()],[['early'],'early'],'refused by the early site; the under-lock site was never reached');
});

test('wrong-history reconcile control: with both storage checks off the scenario reaches the sweep (A temp deleted)',async t=>{
 const r=await wrongHistoryWithReachableSweep(t,['early','permit']);
 assert.equal(r.outcome?.status,'AMBIGUOUS_STOP_CLEARED',JSON.stringify(r.outcome?.code??r.outcome));
 assert.equal(existsSync(r.tmp),false,"the sweep ran: without the binding, the other history deletes A's temp");
 assert.deepEqual(r.seen,['early','permit']);
});

test('bounded anchor facts require an explicitly supplied matching prefix; no whole replay object', async t=>{
  const f=await fixture(t),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  f.persist();
  const current=f.state(),identity={format:current.format,domain:current.genesis.domain,historyId:historyIdOfGenesis(current.events[0]),genesisEventHash:eventHash(current.events[0])};
  const barrier=await openAnchorBarrierFromIdentity(f.anchoring,identity,f.config.storage),positions=barrier.requestedPositions();
  assert.equal(Object.isFrozen(positions),true);
  assert.deepEqual(positions,[current.head.position]);
  const progress={historyId:identity.historyId,head:{...current.head},anchorHashes:positions.map(position=>({position,hash:current.eventHistoryHashes[position]}))};
  assert.ok(barrier.eligible(f.context(),progress));
  assert.equal(barrier.eligible(f.context(),{...progress,anchorHashes:[]}),undefined,'an omitted prefix is not inferred from the head');
  assert.equal(barrier.eligible(f.context(),{...progress,anchorHashes:[{position:positions[0],hash:h('f')}]}),undefined);
  assert.throws(()=>barrier.eligible(f.context(),{...progress,historyId:h('f')}),e=>e.code==='HISTORY_IDENTITY_MISMATCH');
  assert.throws(()=>barrier.eligible(f.context(),{...progress,anchorHashes:[...progress.anchorHashes,...progress.anchorHashes]}),e=>e.code==='STORAGE_UNAVAILABLE');
  assert.throws(()=>barrier.eligible(f.context(),{...progress,anchorHashes:Array.from({length:4097},(_,position)=>({position,hash:null}))}),e=>e.code==='STORAGE_UNAVAILABLE');
  await assert.rejects(openAnchorBarrierFromIdentity(f.anchoring,current,f.config.storage),e=>e.code==='INVALID_INPUT');
});

test('legacy anchor opener accepts a full replay state and projects eligibility, horizon and wait', async t=>{
  const f=await fixture(t,{resumeHorizon:{kind:'HEAD_POSITIONS',limit:100}}),g=await f.open();
  assert.equal((await g.run('create_incident_ticket',title)).status,'DELAYED');
  f.persist();
  const current=f.state(),barrier=await openAnchorBarrier(f.anchoring,current,f.config.storage),context=f.context();
  assert.ok(current.intentAdmissions instanceof Map,'the historical caller supplies the real map-rich replay state');
  const selected=barrier.eligible(context,current);assert.ok(selected);
  barrier.horizon(context,current,Date.now());
  let reads=0;
  const waited=await barrier.wait(context,()=>{reads++;return current;},()=>{},barrier.deadline(),Date.now);
  assert.equal(reads,1);assert.deepEqual(waited,selected);
});

// rc3-integ-01, Astra-Sec AMEND 20261110T180747Z (shape 181311Z, Astra 181328Z): the version set that authorizes
// converting legacy root barrier names is read at the moment of the conversion, inside one current validation boundary,
// never carried across gateway/await-022. A 2.4 history with a legacy root chain is replaced, while construction waits at
// await-022, by the SAME history's valid pre-2.4 prefix (exact saved bytes; create, fsync, rename; it stays in place).
// Construction refuses with the H2 integrity diagnostic; every storage-root entry keeps its bytes, name and inode; nothing
// is linked into a barrier folder; nothing reaches the upstream; no attempt is written. Against 9b11655 (the stale INIT
// fact) the legacy name is converted before the refusal, so this test fails there on behavior.
test('rc3-integ-01: a history rolled back below 2.4 during gateway/await-022 refuses before converting any legacy root barrier name', async t => {
  const { setH2AwaitHook } = await import('../../core/test/support/seams-live.mjs');
  t.after(() => setH2AwaitHook(undefined));
  const f = await fixture(t, { versionSet: '2.0' });
  const prefix = readFileSync(f.local.historyFile); // the valid pre-2.4 history, same genesis and history id
  await f.owner.upgradeHistoryVersion({ to: '2.4', reason: 'integ01-version-gate' });
  await recoverAttemptStorage(f.configFile);
  const { storageId, storageSlot } = readGatewayConfig(f.configFile), storage = { storageId, storageSlot };
  const g = await f.open(storage);
  assert.equal((await g.run('create_incident_ticket', title)).status, 'DELAYED'); await g.close();
  // A barrier-only chain under its legacy root name, as B2's downgrade-fence test plants it.
  const encoded = f.persist(), r = f.report(), stem = f.operationId.slice(f.operationId.indexOf(':') + 1);
  appendBarrier(f.config.storage, { ...f.context(), resumed: false }, { statementDigest: r.statement.digest, statementHead: r.statement.head, profileId: f.manifest.id, chainId: f.manifest.chain.id,
    label: 'L1_FINAL', mode: 'CONSENSUS_VERIFIED', reportDigest: encoded.reportDigest }, undefined, liveAttempt(f.config.storage));
  const legacy = join(f.config.storage, `${stem}.barrier.json`);
  renameSync(f.paths.barrier, legacy); rmdirSync(dirname(f.paths.barrier));
  const rootEntries = () => readdirSync(f.config.storage).sort().map((name) => {
    const s = fs.lstatSync(join(f.config.storage, name));
    return { name, ino: s.ino, nlink: s.nlink, kind: s.isDirectory() ? 'dir' : 'file', bytes: s.isFile() ? readFileSync(join(f.config.storage, name)).toString('base64') : null };
  });
  const before = rootEntries(), calls = f.count(), attempt = existsSync(f.paths.attempt);
  assert.equal(before.some((e) => e.name === `${stem}.barrier.json`), true);
  // At await-022 the history file becomes its valid pre-2.4 prefix, and stays that way.
  let swapped = false;
  setH2AwaitHook((name) => {
    if (name !== 'gateway/await-022' || swapped) return undefined;
    swapped = true;
    const temp = f.local.historyFile + '.integ01-swap';
    const fd = fs.openSync(temp, 'wx', 0o600); try { fs.writeSync(fd, prefix); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    renameSync(temp, f.local.historyFile);
    return undefined;
  });
  let refusal, opened;
  try { opened = await f.open(storage); } catch (error) { refusal = error; }
  if (opened !== undefined) await opened.close().catch(() => {});
  console.log('integ01 version-gate outcome', JSON.stringify({ opened: opened !== undefined, code: refusal?.code, reason: refusal?.detail?.reason, message: String(refusal?.message ?? '').slice(0, 200) }));
  assert.equal(swapped, true, 'the rollback happened at gateway/await-022');
  assert.deepEqual(readFileSync(f.local.historyFile), prefix, 'the pre-2.4 prefix stayed in place');
  // The storage first: on 9b11655 these fail because the stale fact converted the legacy root name.
  assert.deepEqual(rootEntries(), before, 'every storage-root entry kept its bytes, name and inode; nothing new appeared');
  assert.equal(existsSync(f.paths.barrier), false, 'nothing was linked into the barrier folder');
  assert.equal(f.count(), calls, 'zero upstream calls');
  assert.equal(existsSync(f.paths.attempt), attempt, 'no attempt written');
  // Then the refusal itself: the shared composite initialized over the 2.4 file refuses the same-identity older history.
  assert.equal(opened, undefined, 'construction refused');
  assert.equal(refusal?.code, 'ROLLBACK_DETECTED', `H2 integrity refusal (${refusal?.code})`);
  assert.equal(refusal?.detail?.reason, 'BEHIND_PIN');
});

test('rc3-integ-01: the normal shared 2.4 open still converts a legacy root barrier chain inside the version gate', async t => {
  const f = await fixture(t, { versionSet: '2.0' });
  await f.owner.upgradeHistoryVersion({ to: '2.4', reason: 'integ01-version-gate-control' });
  await recoverAttemptStorage(f.configFile);
  const { storageId, storageSlot } = readGatewayConfig(f.configFile), storage = { storageId, storageSlot };
  const g = await f.open(storage);
  assert.equal((await g.run('create_incident_ticket', title)).status, 'DELAYED'); await g.close();
  const encoded = f.persist(), r = f.report(), stem = f.operationId.slice(f.operationId.indexOf(':') + 1);
  appendBarrier(f.config.storage, { ...f.context(), resumed: false }, { statementDigest: r.statement.digest, statementHead: r.statement.head, profileId: f.manifest.id, chainId: f.manifest.chain.id,
    label: 'L1_FINAL', mode: 'CONSENSUS_VERIFIED', reportDigest: encoded.reportDigest }, undefined, liveAttempt(f.config.storage));
  const legacy = join(f.config.storage, `${stem}.barrier.json`), bytes = readFileSync(f.paths.barrier);
  renameSync(f.paths.barrier, legacy); rmdirSync(dirname(f.paths.barrier));
  const opened = await f.open(storage); await opened.close();
  assert.equal(existsSync(legacy), false, 'moved out of the root');
  assert.deepEqual(readFileSync(f.paths.barrier), bytes, 'the same record, now in its folder');
});

// With anchoring on, a job can be admitted and wait for its anchor, so "never sent" is an ordinary state. A repeat that is refused before the
// earlier attempt is looked at must not say that nothing was sent; only for an ended session may the answer say so, and only when the
// attempt record proves it. An attempt that is damaged, or that cannot be looked at, is no such proof.
for(const earlier of ['never sent','sent','sent, attempt file damaged','sent, attempt file cannot be looked at'])test(`anchored: a refused repeat after an earlier attempt (${earlier})`,async t=>{
  const f=await fixture(t),g=await f.open(),job='create_incident_ticket',sent=earlier==='never sent'?0:1;
  assert.equal((await g.run(job,title)).status,'DELAYED');
  if(sent===1){f.persist();assert.equal((await g.run(job,title)).status,'RESPONSE_RETAINED');}
  assert.deepEqual([f.count(),existsSync(f.paths.attempt)],[sent,sent===1]);
  if(earlier==='sent, attempt file damaged')writeFileSync(f.paths.attempt,'{',{mode:0o600});
  const lstat=fs.lstatSync;let asked=0;
  if(earlier==='sent, attempt file cannot be looked at'){
    fs.lstatSync=function(path,...rest){if(String(path)===f.paths.attempt){asked++;throw Object.assign(new Error('injected storage failure'),{code:'EIO'});}return lstat(path,...rest);};
    syncBuiltinESMExports();t.after(()=>{fs.lstatSync=lstat;syncBuiltinESMExports();});
  }
  const careful=(answer,reason)=>{
    const text=JSON.stringify(answer);
    assert.deepEqual([answer.status,answer.reason,answer.mayHaveCommitted],['REFUSED',reason,true],text);
    assert.match(answer.nextStep,/^Do not repeat this call\. .*operator/,text);
    assert.doesNotMatch(text,/nothing was (sent|dispatched)|NOT_DISPATCHED|"dispatchPerformed":false/i);
  };
  careful(await g.run(job,{heading:'x'}),'INVALID_ARGUMENTS');
  await f.owner.revoke('inspect');
  careful(await g.run(job,title),'INSPECTION_DENIED');careful(g.why(job),'INSPECTION_DENIED');careful(g.status(job),'INSPECTION_DENIED');
  await f.owner.advanceEpoch({agent:'worker',from:1,to:2});
  const ended=await g.run(job,title);
  if(earlier==='never sent')assert.deepEqual([ended.status,ended.reason,ended.dispatchPerformed],['NOT_DISPATCHED','ACCESS_NOT_CURRENT',false],JSON.stringify(ended));
  else careful(ended,'RUNTIME_NOT_CURRENT');
  if(earlier==='sent, attempt file cannot be looked at')assert.ok(asked>0,'the injected failure was met');
  assert.equal(f.count(),sent,'no call went out');
});

// The server can end while the call waits for its report. The gateway knows that before it writes the barrier record and the file of the attempt:
// the job was not sent, and a later run sends it once.
test('anchored: the server ends during the wait for the report: no barrier record, no attempt, and the next run sends once',async t=>{
  const f=await fixture(t,{waitMs:B2_WAIT_MS}),server=leavingUpstream(f.dir,f.config.upstreams,'tickets'),g=await f.open({upstreams:server.upstreams});
  server.leave();
  const pending=g.run('create_incident_ticket',title);
  await waitFor(()=>f.state().intentAdmissions.size===1);await server.ended();f.persist();
  const answer=await pending;
  assert.deepEqual([answer.status,answer.reason,answer.dispatchPerformed],['NOT_DISPATCHED','UPSTREAM_UNAVAILABLE',false],JSON.stringify(answer));
  assert.deepEqual([f.count(),existsSync(f.paths.barrier),existsSync(f.paths.attempt)],[0,false,false]);
  assert.equal(g.status('create_incident_ticket').status,'NOT_DISPATCHED');
  server.stay();
  const next=await g.run('create_incident_ticket',title);assert.equal(next.status,'RESPONSE_RETAINED',JSON.stringify(next));assert.equal(f.count(),1);
  assert.equal((await g.run('create_incident_ticket',title)).status,'RECONCILIATION_ONLY');assert.equal(f.count(),1);
});

// ---------------------------------------------------------------- more than 4,096 reports: no new dispatch, everything else goes on
const archiveAnchorReports=(f,keep)=>gatewayPackage.archiveAnchorReports({reportDirectory:f.anchoring.reportDirectory,state:f.state(),...(keep===undefined?{}:{keep})});
/** `count` old final reports of other statements, at position 0, from one L1 block earlier. */
function fill(f,count,from=0){
  const r=f.report();for(let i=from;i<from+count;i++)f.persist({...r,nodes:{...r.nodes,l1:{...r.nodes.l1,headLevel:101}},finality:{...r.finality,l1Level:99},statement:{...r.statement,digest:'0x'+(i+16).toString(16).padStart(64,'0'),head:{...r.statement.head,position:0}}});
}
const MARK='0'.repeat(64)+'.json';
const reportFiles=(f,...sub)=>readdirSync(join(f.anchoring.reportDirectory,...sub)).filter(name=>/^[0-9a-f]{64}\.json$/.test(name)&&name!==MARK).sort();
const TICKET='create_incident_ticket';

test('with 3,841 reports nothing is admitted, with 4,097 nothing is sent, status answers, and after archiveAnchorReports the same gateway sends once',async t=>{
  const f=await fixture(t),g=await f.open();fill(f,4097);
  const history=readFileSync(f.local.historyFile),refused=await g.run(TICKET,title);
  assert.deepEqual([refused.status,refused.mayHaveCommitted,refused.errorReason],['REFUSED',false,'ANCHOR_REPORTS_FULL'],JSON.stringify(refused));assert.match(refused.remedy,/Ask the operator to archive finished anchor reports/);assert.doesNotMatch(JSON.stringify(refused),/archiveAnchorReports/);
  assert.deepEqual(readFileSync(f.local.historyFile),history);assert.equal(f.state().intentAdmissions.size,0);assert.equal(readdirSync(f.config.storage).some(name=>name.includes('.request-')),false);
  assert.equal(g.status(TICKET).status,'NOT_STARTED');
  await g.close();const removeTo=count=>{for(const name of reportFiles(f).slice(count))rmSync(join(f.anchoring.reportDirectory,name));};
  // 3,841: still no new call. 3,840: the call is admitted and waits; the last 256 places are kept for the reports of the calls that wait.
  removeTo(3841);const near=await f.open();assert.equal((await near.run(TICKET,title)).errorReason,'ANCHOR_REPORTS_FULL');assert.equal(f.state().intentAdmissions.size,0);await near.close();
  removeTo(3840);const second=await f.open();assert.equal((await second.run(TICKET,title)).status,'DELAYED');
  // The limit itself is unchanged: with 4,097 nothing is sent, also not the call that waits, and its report is there.
  fill(f,256,6000);f.persist();
  const full=await second.run(TICKET,title);assert.deepEqual([full.status,full.reason,full.dispatchPerformed],['NOT_DISPATCHED','STORAGE_UNAVAILABLE',false],JSON.stringify(full));assert.equal(f.count(),0);
  assert.equal(second.status(TICKET).status,'NOT_DISPATCHED');
  assert.deepEqual(archiveAnchorReports(f,1),{archived:4096,remaining:1});assert.equal(reportFiles(f,'archive').length,4096);
  assert.equal((await second.run(TICKET,title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
  // The sent call stays sent, with its report archived, the directory full again and a new process.
  const later=f.report();f.persist({...later,nodes:{...later.nodes,l1:{...later.nodes.l1,headLevel:103}},statement:{...later.statement,digest:h('7'),head:{...later.statement.head,position:later.statement.head.position+1}}});
  assert.equal(archiveAnchorReports(f,1).archived,1);fill(f,4096,5000);
  for(const each of [second,undefined]){
    if(each===undefined)await second.close();const current=each??await f.open();
    assert.equal(current.status(TICKET).status,'RESPONSE_RETAINED');assert.equal((await current.run(TICKET,title)).status,'RECONCILIATION_ONLY');assert.equal(f.count(),1);
  }
});

test('archiveAnchorReports never moves a report that a waiting call may use; when the open calls are unknown, or too few reports qualify, nothing moves',async t=>{
  const f=await fixture(t),g=await f.open();fill(f,2);assert.equal((await g.run(TICKET,title)).status,'DELAYED');
  const r=f.report(),at=(digest,position,headLevel)=>({...r,nodes:{...r.nodes,l1:{...r.nodes.l1,headLevel}},finality:{...r.finality,l1Level:headLevel-2},statement:{...r.statement,digest,head:{...r.statement.head,position}}});
  f.persist(at(h('8'),r.statement.head.position,101));f.persist(at(h('9'),r.statement.head.position+50,103)); // the only one that can release this call, and a newer one of a head that this history doesn't have
  const all=reportFiles(f);
  for(const state of [undefined,{},{...f.state(),events:[]},(await fixture(t)).state()])assert.throws(()=>gatewayPackage.archiveAnchorReports({reportDirectory:f.anchoring.reportDirectory,state,keep:1}),e=>e.code==='INVALID_INPUT');
  assert.equal(existsSync(join(f.anchoring.reportDirectory,MARK)),false);assert.deepEqual(archiveAnchorReports(f,5),{archived:0,remaining:4});assert.deepEqual(archiveAnchorReports(f,3),{archived:0,remaining:4});assert.deepEqual(reportFiles(f),all); // 5: too few; 3: a tie at position 0
  assert.deepEqual(archiveAnchorReports(f,1),{archived:2,remaining:2});
  assert.equal((await g.run(TICKET,title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
  assert.deepEqual(archiveAnchorReports(f,1),{archived:1,remaining:1}); // the call is sent and recorded: its report is no longer needed
});

test('two block times for one statement contradict wherever a report without a block time lies in the order of the names',async t=>{
  for(const place of ['first','last']){
    const f=await fixture(t),g=await f.open();assert.equal((await g.run(TICKET,title)).status,'DELAYED');const r=f.report(),time=r.finality.l1BlockTime;
    const timed=[time,time+1].map(l1BlockTime=>({...r,finality:{...r.finality,l1BlockTime}})),digest=value=>encodeAnchorVerifyReport(canonicalEncode(value)).reportDigest,others=timed.map(digest);
    let without,observedAt=0;do without={...r,observedAt:observedAt++,finality:{...r.finality,mode:'TRUSTED_NODE',l1BlockTime:null}};while(!others.every(other=>place==='first'?digest(without)<other:digest(without)>other));
    f.persist(without);for(const value of timed)f.persist(value);
    const answer=await g.run(TICKET,title);assert.deepEqual([answer.status,f.count()],['DELAYED',0],place+JSON.stringify(answer));
  }
});

test('a call admitted after the operator replayed the history has a later admission than that history: its report stays, and it is sent',async t=>{
  const f=await fixture(t),g=await f.open(),before=f.state();fill(f,2);assert.equal((await g.run(TICKET,title)).status,'DELAYED');
  assert.ok(f.context().admissionHead.position>before.head.position);
  const r=f.report(),at=(digest,position,headLevel)=>f.persist({...r,nodes:{...r.nodes,l1:{...r.nodes.l1,headLevel}},finality:{...r.finality,l1Level:headLevel-2},statement:{...r.statement,digest,head:{...r.statement.head,position}}});
  at(h('8'),f.context().admissionHead.position,101);at(h('9'),r.statement.head.position+50,103);
  assert.deepEqual(gatewayPackage.archiveAnchorReports({reportDirectory:f.anchoring.reportDirectory,state:before,keep:1}),{archived:2,remaining:2});
  assert.equal((await g.run(TICKET,title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

test('archiveAnchorReports leaves every report that speaks against a release in the main folder, where an earlier release sees it',async t=>{
  const f=await fixture(t);await f.open();const r=f.report();
  const old=(digest,patch={},headLevel=101)=>f.persist({...r,...patch,nodes:{...r.nodes,...patch.nodes,l1:{...r.nodes.l1,headLevel}},finality:{...r.finality,...patch.finality,l1Level:headLevel-2},statement:{...r.statement,digest,head:{...r.statement.head,position:0}}}).reportDigest.slice(2)+'.json';
  const stay=[old(h('a')),old(h('a'),{finality:{...r.finality,l1BlockTime:r.finality.l1BlockTime+1}}),old(h('b'),{continuity:{previousReportDigest:null,contradiction:true}}),
    old(h('c'),{nodes:{evm:{...r.nodes.evm,operator:'another-operator'}}}),old(h('d'),{},104),f.persist().reportDigest.slice(2)+'.json'];
  const plain=[old(h('e')),old(h('f'))];
  // An earlier release reads every such name as a report. The mark isn't one, so that release refuses; it is there before the first report moves.
  const mark=join(f.anchoring.reportDirectory,MARK),realRename=fs.renameSync;assert.equal(existsSync(mark),false);
  fs.renameSync=()=>{throw Object.assign(new Error('stopped'),{code:'EIO'});};syncBuiltinESMExports();
  try{assert.throws(()=>archiveAnchorReports(f,1),e=>e.code==='EIO');}finally{fs.renameSync=realRename;syncBuiltinESMExports();}
  assert.equal(existsSync(mark),true);assert.equal(reportFiles(f).length,8);assert.throws(()=>decodeCanonicalAnchorVerifyReport(readFileSync(mark)),ReportCodecError);
  assert.deepEqual(archiveAnchorReports(f,1),{archived:2,remaining:6});assert.deepEqual(reportFiles(f),stay.sort());assert.deepEqual(reportFiles(f,'archive'),plain.sort());
  // A later report that disagrees with an archived one stays, too; one that agrees with nothing against it moves.
  const disagrees=old(h('e'),{finality:{...r.finality,l1BlockTime:r.finality.l1BlockTime+1}});old('0x'+'12'.repeat(32));
  assert.deepEqual(archiveAnchorReports(f,1),{archived:1,remaining:7});assert.deepEqual(reportFiles(f),[...stay,disagrees].sort());
});

test('an archived report still counts against a later one of the same statement',async t=>{
  for(const contradicted of [true,false]){
    const f=await fixture(t),g=await f.open();fill(f,1);const r=f.report();f.persist({...r,statement:{...r.statement,digest:h('9')}});
    const first='0x'+reportFiles(f).find(name=>JSON.parse(readFileSync(join(f.anchoring.reportDirectory,name))).statement.head.position===0).slice(0,-5);
    assert.deepEqual(archiveAnchorReports(f,1),{archived:1,remaining:1});
    assert.equal((await g.run(TICKET,title)).status,'DELAYED');const now=f.report();
    f.persist({...now,statement:{...now.statement,digest:contradicted?'0x'+(16).toString(16).padStart(64,'0'):h('8')},finality:{...now.finality,l1BlockTime:now.finality.l1BlockTime+1},continuity:{previousReportDigest:first,contradiction:false}});
    if(contradicted){assert.equal((await g.run(TICKET,title)).status,'DELAYED');await g.close();} // the running gateway, then a new one
    const next=contradicted?await f.open():g,answer=await next.run(TICKET,title);assert.equal(answer.status,contradicted?'DELAYED':'RESPONSE_RETAINED',JSON.stringify(answer));
    assert.equal(f.count(),contradicted?0:1);
  }
});

test('archiveAnchorReports: a stop half-way changes no answer and a repeat moves the rest; a report lost from the archive is an incident',async t=>{
  const f=await fixture(t),g=await f.open(),directory=f.anchoring.reportDirectory;assert.equal((await g.run(TICKET,title)).status,'DELAYED');
  fill(f,5);f.persist();const names=reportFiles(f),old=names.filter(name=>JSON.parse(readFileSync(join(directory,name))).statement.head.position===0);
  assert.equal(g.status(TICKET).status,'NOT_DISPATCHED');
  mkdirSync(join(directory,'archive'),{mode:0o700});for(const name of old.slice(0,2))renameSync(join(directory,name),join(directory,'archive',name)); // as a stop after two moves leaves it
  assert.equal(g.status(TICKET).status,'NOT_DISPATCHED');
  assert.deepEqual(archiveAnchorReports(f,1),{archived:3,remaining:1});assert.deepEqual([...reportFiles(f),...reportFiles(f,'archive')].sort(),names.sort());
  assert.deepEqual(archiveAnchorReports(f,1),{archived:0,remaining:1});assert.deepEqual(archiveAnchorReports(f),{archived:0,remaining:1});
  assert.equal(g.status(TICKET).status,'NOT_DISPATCHED');const lost=join(directory,'archive',old[0]),bytes=readFileSync(lost);rmSync(lost);
  const refused=await g.run(TICKET,title);assert.equal(refused.status,'NOT_DISPATCHED');assert.equal(refused.reason,'STORAGE_UNAVAILABLE');assert.equal(f.count(),0);
  writeFileSync(lost,bytes,{mode:0o600});assert.equal((await g.run(TICKET,title)).status,'RESPONSE_RETAINED');assert.equal(f.count(),1);
});

test('archiveAnchorReports refuses a directory without its trust root, a wrong keep and a malformed report, and moves nothing',async t=>{
  const f=await fixture(t),directory=f.anchoring.reportDirectory;assert.throws(()=>archiveAnchorReports(f),e=>e.code==='TRUST_ROOT_INVALID');
  await f.open();fill(f,3);f.persist();for(const keep of [0,4097,1.5,'1'])assert.throws(()=>archiveAnchorReports(f,keep),e=>e.code==='INVALID_INPUT');
  writeFileSync(join(directory,'f'.repeat(64)+'.json'),'{',{mode:0o600});assert.throws(()=>archiveAnchorReports(f,1),e=>e.code==='STORAGE_UNAVAILABLE');
  assert.equal(reportFiles(f).length,5);assert.equal(existsSync(join(directory,'archive')),false);
});
