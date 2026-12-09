import test from 'node:test';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, renameSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { canonicalEncode, eventHash, historyIdOfGenesis, openHistoryStore, hashCanonical, PRODUCTION_ANCHORING_PROFILE, TEST_ANCHORING_PROFILE, TEST_PROFILE_LABEL, TEST_TRUSTED_NODE_BARRIER_LABEL } from '@ramex-labs/irontrellis';
import { setup } from './fixtures.mjs';
import { createGateway, operationIdentity } from '../dist/gateway.js';
import { deriveNamespace, encodeTrustRoot, encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { dispatchPaths, appendBarrier, readBarrierChain, liveAttempt } from '../dist/dispatch-files.js';
import { createStopping, stoppingPath } from '../dist/stopping-files.js';
import { openAnchorBarrier, openAnchorBarrierFromIdentity } from '../dist/anchor-barrier.js';
import { acquireHostLease, reconcileFencedAdmission, recoverAttemptStorage } from '../dist/operations.js';
import { readGatewayConfig } from '../dist/config.js';
import { tracked } from "./support/tmp.mjs";
import { onlyRecoveryAppended } from "./support/storage.mjs";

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
async function waitFor(p){for(let i=0;i<500;i++){if(p())return;await new Promise(r=>setTimeout(r,5));}throw Error('deadline');}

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


test('H2 combined close keeps B2 refusal index until the admitted call drains', { timeout: 20000 }, async t => {
  const { setH2AwaitHook } = await import('../../core/test/support/seams-live.mjs');
  const { readBarrierChain } = await import('../dist/dispatch-files.js');
  const f = await fixture(t), bad = 'mcp:' + 'cd'.repeat(32);
  const orphan = join(f.config.storage, bad.slice(4) + '.barrier-odd');
  writeFileSync(orphan, '{}', { mode: 0o600 });
  const gateway = await f.open();
  fs.unlinkSync(orphan);
  const context = { operationId: bad, admissionHead: { hash: h('a'), position: 1 } };
  const refused = () => assert.throws(() => readBarrierChain(f.config.storage, context), e => e.code === 'ADMISSION_MISMATCH');
  refused();
  let release, reached, intercepted = false, closed = false;
  const held = new Promise(resolve => { release = resolve; }), entered = new Promise(resolve => { reached = resolve; });
  t.after(() => { setH2AwaitHook(undefined); release(); });
  setH2AwaitHook(name => {
    if (name !== 'gateway/await-023' || intercepted) return;
    intercepted = true; reached(); return held;
  });
  const pending = gateway.run('create_incident_ticket', title);
  await Promise.race([entered, pending.then(result => assert.fail('did not reach hold: ' + JSON.stringify(result)))]);
  const closing = gateway.close(); closing.then(() => { closed = true; });
  try {
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(closed, false, 'close waits for admitted work');
    refused();
    assert.equal(existsSync(f.paths.attempt), false);
  } finally { release(); setH2AwaitHook(undefined); }
  const result = await pending; await closing;
  assert.equal(result.status, 'DELAYED', JSON.stringify(result));
  assert.equal(closed, true); assert.equal(f.count(), 0); assert.equal(existsSync(f.paths.attempt), false);
  assert.deepEqual(readBarrierChain(f.config.storage, context), [], 'the last index reference is released after drain');
});

// H2-STAGE1-CONSTRUCTION-01 (Astra 20261111T101231Z): the record execution takes its registry hold before the barrier index
// is opened. A construction that fails there releases exactly that hold; another live holder keeps its own and still works.
test('H2-STAGE1-CONSTRUCTION-01: a construction that fails after the execution took its registry hold releases that hold only; a live holder keeps the registry', async (t) => {
  const { recordLookupHolds } = await import('../dist/record-lookup.js');
  const f = await fixture(t, { versionSet: '2.4' });
  const baseline = recordLookupHolds();
  // The live holder: an ordinary gateway on the same storage (no anchoring, so no barrier index).
  const holder = await createGateway({ ...f.config, local: f.local });
  const withHolder = recordLookupHolds();
  assert.ok(withHolder > baseline, 'the holder holds the registry');
  // A regular file named `barriers` and a legacy root barrier name: converting it at open fails (ENOTDIR) after the
  // execution was created.
  const stem = basename(f.paths.attempt).slice(0, 64);
  writeFileSync(join(f.config.storage, 'barriers'), 'not a directory', { mode: 0o600 });
  writeFileSync(join(f.config.storage, `${stem}.barrier.json`), '{}', { mode: 0o600 });
  // f21 round 3: Windows reports a file in a folder's place as STORAGE_UNAVAILABLE (no ENOTDIR there); either way the construction fails.
  await assert.rejects(createGateway({ ...f.config, local: f.local, anchoring: f.anchoring }), (e) => /ENOTDIR/.test(String(e?.code ?? e?.message ?? e)) || (process.platform === 'win32' && e?.code === 'STORAGE_UNAVAILABLE'));
  assert.equal(recordLookupHolds(), withHolder, 'the failed construction released its own hold, and only its own');
  // The registry is still alive for the holder (its first status may add its inspector's own hold), and once the holder
  // closes every hold is gone: nothing of the failed construction is left behind.
  assert.notEqual(holder.status('create_incident_ticket').status, undefined);
  await holder.close();
  assert.equal(recordLookupHolds(), baseline, 'back to the baseline once the only holder closes');
});

test('H2-STAGE1-CONSTRUCTION-01 positive: an anchored gateway at version set 2.4 constructs and closes; holds return to the baseline and the barrier index is released', async (t) => {
  const { recordLookupHolds } = await import('../dist/record-lookup.js');
  const f = await fixture(t, { versionSet: '2.4' });
  const baseline = recordLookupHolds();
  const g = await createGateway({ ...f.config, local: f.local, anchoring: f.anchoring });
  assert.ok(recordLookupHolds() > baseline, 'the open gateway holds the registry');
  await g.close();
  assert.equal(recordLookupHolds(), baseline);
  // The barrier index was released too: a second construction on the same storage opens a fresh one and closes cleanly.
  const again = await createGateway({ ...f.config, local: f.local, anchoring: f.anchoring });
  await again.close();
  assert.equal(recordLookupHolds(), baseline);
});
