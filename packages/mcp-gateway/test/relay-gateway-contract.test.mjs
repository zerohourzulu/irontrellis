// Accepted r4 Gateway contracts, exercised with real shared Core and signed rows.
// Native stdio/report fixtures are synthetic; this file is not VM/chain qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalEncode, loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor } from '@ramex-labs/irontrellis';
import { openRelayOperator } from '@ramex-labs/irontrellis/adapter';
import { createGateway } from '../dist/gateway.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { H2_TRACE, h2Trace, POST_APPEND, STORE_CUT, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { UPSTREAM_RATE } from './support/seams-live.mjs';
import { relayStorageFixture, relayTitle, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const INVOKE = 'execution/localExecutionWithHooks/run/coordinator.invoke:';
const relayTypes = new Set(['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED']);
const rows = f => f.state().events.filter(e => relayTypes.has(e.type) && e.data.intentId === f.operationId);
const immutables = f => ({ destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
  publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' });
const reason = r => r.reason ?? r.code ?? r.status;

async function fixture(t, label, options = {}) {
  const gateways = new Set(), allowedClose = new Set();
  // Registered before the shared fixture's directory cleanup. Expected integrity
  // alarms may reject close, but every handle must still be awaited.
  t.after(async () => {
    setH2AwaitHook(undefined); delete STORE_CUT.hook; delete POST_APPEND.attestation;
    for (const k of Object.keys(UPSTREAM_RATE)) delete UPSTREAM_RATE[k];
    for (const g of gateways) {
      try { await g.close(); } catch (e) { if (!allowedClose.has(e.code)) throw e; }
    }
  });
  const { policy = true, ...fixtureOptions } = options;
  const f = await relayStorageFixture(t, { label: `contract-${label}`, ...fixtureOptions });
  const operator = await f.installOperator();
  if (policy) await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'contract' });
  let floor = 0;
  f.local.now = () => Math.max(Date.now(), floor);
  const open = async (extra = {}) => {
    const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner,
      anchoring: f.anchoring, relay: { expiresAfterMs: 60_000 }, ...extra });
    gateways.add(g); return g;
  };
  const freshReport = () => setH2AwaitHook(name => {
    if (name !== 'gateway/await-018') return;
    const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), encoded.canonicalText);
    else f.persist(report);
  });
  return { ...f, operator, open, freshReport, advance(at) { floor = at; }, allowedClose,
    noRelayFiles() { assert.deepEqual(readdirSync(f.config.storage).filter(n => n.includes('relay')), []); } };
}
async function command(f, kind, id, extra = {}) {
  const h = await openRelayOperator({ ...f.local, session: f.operator.session, credential: f.operator.pair.credential,
    signHash: f.operator.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
  try { return await h.record({ intentId: f.operationId, kind, commandId: id, reason: 'contract', ...extra }); }
  finally { await h.close(); }
}
async function pending(f) {
  const g = await f.open(); const r = await g.run('create_incident_ticket', relayTitle);
  assert.equal(r.status, 'NOT_DISPATCHED', JSON.stringify(r)); assert.equal(r.reason, 'DELAYED');
  return g;
}
const run = g => g.run('create_incident_ticket', relayTitle);
function accept(f) {
  const s = openHistoryStore(f.local.historyFile, { acceptRollback: true, witness: false,
    signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)) });
  s.close();
}
function prefix(f, position) {
  return Buffer.from(f.historyBytes().toString().trimEnd().split('\n').slice(0, position).join('\n') + '\n');
}

// A real child gateway is killed at the selected production seam. The report
// producer is local test custody, and is never described as chain verification.
function childSource() {
  return `
import {existsSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {canonicalEncode,openHistoryStore} from ${JSON.stringify(new URL('../../core/dist/index.js', import.meta.url).href)};
import {createGateway} from ${JSON.stringify(new URL('../dist/gateway.js', import.meta.url).href)};
import {loadGatewayConfig} from ${JSON.stringify(new URL('../dist/config.js', import.meta.url).href)};
import {encodeAnchorVerifyReport} from ${JSON.stringify(new URL('../dist/anchor-profile/index.js', import.meta.url).href)};
import {H2_TRACE,h2Trace,STORE_CUT,setH2AwaitHook} from ${JSON.stringify(new URL('../../core/test/support/seams-live.mjs', import.meta.url).href)};
const p=JSON.parse(readFileSync(0,'utf8')),loaded=loadGatewayConfig(p.configFile);
const kill=()=>process.kill(process.pid,'SIGKILL');
setH2AwaitHook(name=>{
 if(name===p.point||(p.point.endsWith('coordinator.invoke:')&&name.startsWith(p.point))){
  if(p.park){
   writeFileSync(p.entered,'ready',{mode:0o600});
   return new Promise(resolve=>{const poll=setInterval(()=>{if(existsSync(p.release)){clearInterval(poll);resolve();}},10);});
  } else if(p.cut) STORE_CUT.hook=n=>{if(n===p.cut)kill();}; else kill();
 }
 if(name==='gateway/await-018'){
  const s=openHistoryStore(loaded.options.local.historyFile,{inspect:true,witness:false});
  let head;try{head=s.state().head;}finally{s.close();}
  const r={...p.report,statement:{...p.report.statement,head:{hash:head.hash,position:head.position}}};
  const b=encodeAnchorVerifyReport(canonicalEncode(r));
  writeFileSync(join(p.anchoring.reportDirectory,b.reportDigest.slice(2)+'.json'),b.canonicalText,{mode:0o600});
 }
});
if(p.point==='DISPATCH_START'){
 const old=H2_TRACE.record;H2_TRACE.record=e=>{old(e);if(e.kind==='DISPATCH_START')kill();};
}
const anchoring={...p.anchoring,async readInstanceImmutables(){return p.immutables;}};
const local={...loaded.options.local,...(p.now===undefined?{}:{now:()=>p.now})};
const g=await createGateway({...loaded.options,local,anchoring,relay:{expiresAfterMs:60000}});
const r=await g.run('create_incident_ticket',p.title);await g.close();
if(!p.park)throw new Error('CRASH_POINT_NOT_REACHED '+JSON.stringify({result:r,trace:h2Trace.slice(-32)}));
process.stdout.write(JSON.stringify(r)+'\\n');
`;
}
function childInput(f, point, options) {
  const { readInstanceImmutables: _callback, ...anchoring } = f.anchoring;
  return JSON.stringify({ configFile: f.configFile, point, ...options, anchoring,
    immutables: immutables(f), report: f.report(), title: relayTitle });
}
function crash(f, point, options = {}) {
  const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childSource()], {
    encoding: 'utf8', timeout: 25_000, input: childInput(f, point, options),
  });
  killedBySignal(child, child.stderr || child.stdout || String(child.error));
}
async function parkedChild(t, f) {
  const entered = join(f.directory, 'child-entered'), release = join(f.directory, 'child-release');
  const child = spawn(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childSource()], { stdio: ['pipe', 'pipe', 'pipe'], timeout: 25_000 });
  let stdout = '', stderr = '';
  child.stdout.on('data', c => { stdout += c; }); child.stderr.on('data', c => { stderr += c; });
  const completed = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', (status, signal) => resolve({ status, signal, stdout, stderr })); });
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); await completed; });
  child.stdin.end(childInput(f, 'sign-admission', { park: true, entered, release }));
  const deadline = Date.now() + 10_000;
  while (!existsSync(entered)) {
    assert.ok(child.exitCode === null && child.signalCode === null && Date.now() < deadline, stderr || stdout || 'child did not park');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  return { completed, kill() { child.kill('SIGKILL'); }, release() { writeFileSync(release, 'continue', { mode: 0o600 }); } };
}

test('AT-027(c,d), AT-028: Core boundary files with explicit MEM ownership wrapper and closed relay awaits before V1/V2', async t => {
  // Original H2 bytes remain pinned. Coordinators differs only by the explicit MEM
  // ownership wrapper below; pin current bytes and reconstruct the old bytes too.
  for (const [name, expected] of [['h2-boundaries.ts', '1b319d213f9f0e48d83a308a76c4753461dbcc6f7847af449725a175f0b89db6'],
    ['coordinators.ts', '18a1d7f11709bad0b322a078c5344024dc71efe8f11b9005e1e7f22f32d406b5']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(`../../core/src/${name}`, import.meta.url))).digest('hex'), expected);
  }
  // The bounded writer-lock wait at the coordinator's writer entries (int-fixes-rc3-01 88704314 and its amendment) changes
  // coordinators.ts at those entries only: undoing exactly its hunks, each found once, gives the bytes pinned before it.
  let coordinators = readFileSync(new URL('../../core/src/coordinators.ts', import.meta.url), 'utf8');
  for (const [now, before] of JSON.parse(readFileSync(new URL('./fixtures/coordinators-writer-lock-hunks.json', import.meta.url), 'utf8')).hunks) {
    assert.equal(coordinators.split(now).length, 2, 'each writer-lock hunk is present exactly once');
    coordinators = coordinators.replace(now, () => before);
  }
  assert.equal(createHash('sha256').update(coordinators).digest('hex'), '90c0094a819c87e9cad3202e72d085cba9417fa6755a721a0fbee64e7e658e1b', 'only the writer-lock hunks changed');
  const historical = coordinators.replace('import {withOwnedStateRead} from "./owned-state-read.ts";\n', '')
    .replace('withOwnedStateRead(state,()=>proposeReceiptRecordState(state, input, this.#replay))', 'proposeReceiptRecordState(state, input, this.#replay)');
  assert.notEqual(historical, coordinators, 'the MEM ownership wrapper is present');
  assert.equal(createHash('sha256').update(historical).digest('hex'), '97f1a11004b7155c34b88978536a6995ca1d283d2f2224b1a64d7eba1b9e5049', 'all other original coordinator bytes remain unchanged');
  const f = await fixture(t, 'awaits'); h2Trace.length = 0; const g = await pending(f);
  const delayed = h2Trace.slice(); h2Trace.length = 0;
  f.freshReport(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED');
  const trace = h2Trace.slice(), v1 = trace.findIndex(e => e.kind === 'VALIDATE' && e.name === 'V1');
  assert.ok(v1 >= 0); assert.ok(trace.some(e => e.name === 'gateway/relay-await-003'));
  assert.equal(trace.slice(v1).some(e => e.kind === 'AWAIT' && /relay/.test(e.name)), false);
  const expiry = await fixture(t, 'awaits-open-expiry'), held = await pending(expiry); await held.close();
  expiry.advance(expiry.state().relays.get(expiry.operationId).expiresAt + 1); h2Trace.length = 0;
  await expiry.open(); const openTrace = h2Trace.slice();
  const observed = new Set([...delayed, ...trace, ...openTrace].filter(e => e.kind === 'AWAIT' && e.name.startsWith('gateway/relay-await-')).map(e => e.name));
  assert.deepEqual([...observed].sort(), ['gateway/relay-await-001', 'gateway/relay-await-002', 'gateway/relay-await-003']);
  const source = readFileSync(new URL('../src/gateway.ts', import.meta.url), 'utf8');
  const submit = source.slice(source.indexOf('submit(submission, facts)'), source.indexOf('reconcile(submission, facts)'));
  assert.ok(submit.indexOf('confirmRelay(facts') < submit.indexOf('if (barrier !== undefined)'));
  assert.ok(submit.indexOf('confirmRelayFolder(') < submit.indexOf('if (barrier !== undefined)'));
  assert.ok(submit.indexOf('confirmRelayFolder(') < submit.indexOf('durableCreate('));
  const names = new Set([...readFileSync(new URL('../src/outbox-relay.ts', import.meta.url), 'utf8').matchAll(/gateway\/relay-await-\d+/g)].map(x => x[0]));
  assert.deepEqual([...names].sort(), ['gateway/relay-await-001', 'gateway/relay-await-002', 'gateway/relay-await-003']);
});

test('AT-029: native shared-Core relay dispatch has one bound chain, barrier and attempt', async t => {
  const f = await fixture(t, 'success'); f.freshReport(); const g = await f.open();
  const before = f.state().events.length, result = await run(g);
  assert.equal(result.status, 'RESPONSE_RETAINED', JSON.stringify(result)); assert.equal(f.countCalls(), 1);
  assert.deepEqual(rows(f).map(e => e.type), ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
  assert.equal(rows(f)[0].data.storageId, f.binding().id);
  assert.deepEqual(f.state().events.slice(before, before + 4).map(e => e.type), ['TRANSACTION_INTENT_DECLARED', 'TRANSACTION_INTENT_ADMITTED', 'RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
  assert.ok(f.state().events.length > before + 4); assert.ok(existsSync(f.paths().barrier)); assert.ok(existsSync(f.paths().attempt));
  const status = await g.status('create_incident_ticket');
  assert.equal(status.relay.status, 'ANCHORED'); assert.equal(status.relay.reasonCode, 'DISPATCH_STARTED');
  f.noRelayFiles();
});

test('AT-030 native r4 relay-off control: no chain writes and one successful send (base parity external)', async t => {
  const f = await fixture(t, 'off'); f.freshReport(); const g = await f.open({ relay: undefined });
  const r = await run(g); assert.equal(r.status, 'RESPONSE_RETAINED', JSON.stringify(r));
  assert.equal(f.countCalls(), 1); assert.deepEqual(rows(f), []); f.noRelayFiles();
});

test('AT-031: delayed then resumed through the actual Gateway records exactly one intent', async t => {
  const f = await fixture(t, 'resume'), g = await pending(f);
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING'); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  f.freshReport(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED');
  assert.equal(f.countCalls(), 1); assert.equal(rows(f).filter(e => e.type === 'RELAY_INTENT_RECORDED').length, 1);
});

for (const fault of ['none', 'before-append', 'line-appended', 'post']) {
  test(`AT-032: own expiry ${fault} preserves required-write precedence and resumes from history`, async t => {
    const f = await fixture(t, `deadline-${fault}`), g = await pending(f);
    f.advance(f.state().relays.get(f.operationId).expiresAt + 1);
    let hit = false;
    setH2AwaitHook(name => {
      if (name !== 'gateway/relay-await-002' || hit || fault === 'none') return;
      if (fault === 'post') POST_APPEND.attestation = () => { hit = true; delete POST_APPEND.attestation; throw new Error('SYNTHETIC_POST_FINDING'); };
      else STORE_CUT.hook = name => { if (name === fault) { hit = true; delete STORE_CUT.hook; throw Object.assign(new Error('SYNTHETIC_CUT'), { code: 'EIO' }); } };
    });
    const r = await run(g); setH2AwaitHook(undefined); delete STORE_CUT.hook; delete POST_APPEND.attestation;
    assert.equal(r.status, 'NOT_DISPATCHED', JSON.stringify(r));
    assert.equal(r.reason, fault === 'before-append' ? 'WRITE_UNCONFIRMED' : fault === 'post' ? 'COMMITTED_WITH_FINDING' : 'ANCHOR_EXPIRED');
    if (fault !== 'none') assert.equal(hit, true);
    if (fault === 'before-append') assert.equal(r.relayWrite.written, 'UNKNOWN');
    if (fault === 'post') { assert.equal(r.relayWrite.written, true); assert.equal(r.relayWrite.eventId, rows(f).at(-1).id); }
    f.persist(); assert.equal(reason(await run(g)), 'ANCHOR_EXPIRED');
    assert.equal(rows(f).filter(e => e.data.kind === 'EXPIRED').length, 1);
    assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  });
}

for (const variant of ['before', 'at', 'wrong-hash', 'wrong-target']) {
  test(`AT-033: report ${variant} the admission uses real barrier eligibility`, async t => {
    const f = await fixture(t, `report-${variant}`), g = await pending(f), s = f.state();
    const a = s.intentAdmissions.get(f.operationId).admissionHead, base = f.report();
    const head = variant === 'before' ? { position: a.position - 1, hash: s.eventHistoryHashes[a.position - 1] }
      : { position: a.position, hash: variant === 'wrong-hash' ? `0x${'00'.repeat(32)}` : a.hash };
    f.persist({ ...base, ...(variant === 'wrong-target' ? { chainId: 'eip155:1' } : {}), statement: { ...base.statement, head } });
    const result = await run(g); t.diagnostic(`baseBarrierCode=${reason(result)}`);
    assert.equal(f.countCalls(), variant === 'at' ? 1 : 0);
    assert.equal(rows(f).filter(e => e.type === 'RELAY_RESULT_RECORDED').length, variant === 'at' ? 1 : 0);
    if (variant === 'at') assert.equal(result.status, 'RESPONSE_RETAINED');
    else { assert.equal(result.status, 'NOT_DISPATCHED'); assert.ok(['DELAYED', 'REPORT_HEAD_BEFORE_ADMISSION', 'REPORT_HEAD_MISMATCH', 'RELAY_TARGET_MISMATCH'].includes(result.reason)); }
  });
}

for (const variant of ['policy-denied', 'admission-revoked']) {
  test(`AT-035: ${variant} leaves no admission or relay chain`, async t => {
    const f = await fixture(t, variant); let revoked = false;
    if (variant === 'policy-denied') await f.owner.revoke('write');
    else setH2AwaitHook(name => { if (name === 'sign-admission' && !revoked) { revoked = true; return f.owner.revoke('write'); } });
    const g = await f.open(), r = await run(g); setH2AwaitHook(undefined);
    assert.ok(['DENIED', 'REFUSED', 'NOT_DISPATCHED'].includes(r.status), JSON.stringify(r));
    assert.equal(f.state().intentAdmissions.has(f.operationId), false); assert.deepEqual(rows(f), []);
    assert.deepEqual((await g.relayQueue()).rows, []); assert.equal(f.countCalls(), 0); f.noRelayFiles();
    await f.owner.grant({ id: 'restored-write', to: 'worker', actions: ['create-ticket'], resources: ['queue:incident'], expiresAt: Date.now() + 60_000 });
    f.freshReport(); const reopened = await f.open(); assert.equal((await run(reopened)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
  });
}

test('AT-036 native P4 variant: resumed ANCHORED call accepts a newer report without a second result row', async t => {
  const f = await fixture(t, 'new-report'); crash(f, INVOKE);
  assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED'); assert.equal(existsSync(f.paths().attempt), false);
  for (const name of readdirSync(f.anchoring.reportDirectory)) if (/^[0-9a-f]{64}\.json$/.test(name)) rmSync(join(f.anchoring.reportDirectory, name));
  await f.owner.createRole({ id: 'newer-report-head' }); const r2 = f.persist();
  const g = await f.open();
  const resumed = await run(g); assert.equal(resumed.status, 'RESPONSE_RETAINED', JSON.stringify(resumed)); assert.equal(f.countCalls(), 1);
  assert.equal(rows(f).filter(e => e.type === 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(g.status('create_incident_ticket').barrierChain.at(-1).reportDigest, r2.reportDigest);
});

test('AT-035(b): rate refusal before admission has no relay row and a fresh window dispatches', async t => {
  const f = await fixture(t, 'rate-before-admission'); let tick = 1_000;
  Object.assign(UPSTREAM_RATE, { maxFrames: 2, windowMs: 60_000, frameClock: () => tick });
  const g = await f.open(), first = await run(g);
  assert.equal(first.reason, 'UPSTREAM_RATE_LIMIT', JSON.stringify(first));
  assert.equal(f.state().intentAdmissions.has(f.operationId), false); assert.deepEqual(rows(f), []);
  assert.deepEqual(g.relayQueue().rows, []); assert.equal(f.countCalls(), 0); f.noRelayFiles();
  // The replacement handle captures a larger allowance only after the denial;
  // the refused operation still needs its first real admission.
  await g.close(); tick += 60_000; UPSTREAM_RATE.maxFrames = 20;
  f.freshReport(); const restored = await f.open(); assert.equal((await run(restored)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});

test('AT-037:300 real chains sweep64 then at most8 per call, oldest deadline first, including foreign finding', { timeout: 600_000 }, async t => {
  const f = await fixture(t, '300-sweep'), base = Date.now();
  const ticket = f.config.operations.find(o => o.name === 'create_incident_ticket');
  const operations = Array.from({ length: 5 }, (_, i) => ({ ...ticket, name: `sweep_job_${i}`, businessKey: `sweep-job:${i}` }));
  const producer = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner,
    storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  const seeded = [];
  try {
    for (let i = 0; i < 300; i++) {
      // Even the oldest deadline stays ahead of the real clock while300
      // admissions are signed. Only the gateway's clock moves past it later.
      const op = retainRelayOperation(f, `300:${i}`), expiresAt = i < 200 ? base + 3_600_000 : i === 299 ? base + 480_000 : base + 490_000 + i;
      await producer.seedPending(op, { target: `anchor:${f.manifest.chain.id}`, expiresAt }); seeded.push({ intentId: op.intentId, expiresAt });
    }
  } finally { await producer.close(); }
  f.advance(base + 600_000);
  const g = await f.open({ operations }), expired = () => f.state().events.filter(e => e.type === 'RELAY_COMPENSATION_RECORDED' && e.data.kind === 'EXPIRED');
  const expected = seeded.filter(x => x.expiresAt <= base + 600_000).sort((a, b) => a.expiresAt - b.expiresAt);
  assert.equal(expired().length, 64); assert.deepEqual(expired().map(e => e.data.intentId), expected.slice(0, 64).map(x => x.intentId));
  assert.equal(expired()[0].data.intentId, seeded[299].intentId);
  let finding = false;
  setH2AwaitHook(name => {
    if (name === 'gateway/relay-await-002' && !finding) POST_APPEND.attestation = () => { finding = true; delete POST_APPEND.attestation; throw new Error('SYNTHETIC_FOREIGN_SWEEP_FINDING'); };
    if (name === 'gateway/await-018') f.persist();
  });
  for (let i = 0; i < operations.length; i++) {
    const before = expired().length, result = await g.run(operations[i].name, relayTitle);
    assert.equal(result.status, 'RESPONSE_RETAINED', JSON.stringify(result));
    assert.equal(expired().length - before, Math.min(8, 100 - before));
  }
  assert.equal(finding, true); assert.equal(expired().length, 100); assert.equal(f.countCalls(), 5);
  assert.deepEqual(expired().map(e => e.data.intentId), expected.map(x => x.intentId));
  assert.equal(f.state().relays.get(seeded[0].intentId).status, 'PENDING'); f.noRelayFiles();
});

test('AT-037 folder-loss variant: opening cannot reach an expiry step from an unmatched folder', async t => {
  const f = await fixture(t, 'sweep-lost-folder'), operation = retainRelayOperation(f, 'lost-folder');
  const expiresAt = Date.now() + 60_000, producer = await openRelayProducer({ owner: f.owner, local: f.local,
    connectorSigner: f.connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try { await producer.seedPending(operation, { target: `anchor:${f.manifest.chain.id}`, expiresAt }); }
  finally { await producer.close(); }
  f.advance(expiresAt + 1); f.replaceStorage(); const before = f.historyBytes(); let signs = 0; h2Trace.length = 0;
  const g = await f.open({ connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
  assert.equal(signs, 0); assert.equal(h2Trace.some(e => e.name === 'gateway/relay-await-002'), false);
  assert.equal(g.relayQueue().storage.state, 'UNVERIFIED');
  assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

for (const [label, extra, code] of [
  ['no-anchoring', { anchoring: undefined }, 'INVALID_CONFIG'],
  ['no-connector', { connectorSigner: undefined }, 'INVALID_CONFIG'],
  ['short-expiry', { relay: { expiresAfterMs: 999 } }, 'INVALID_INPUT'],
  ['string-expiry', { relay: { expiresAfterMs: '1000' } }, 'INVALID_INPUT'],
  ['extra-relay-key', { relay: { extra: true } }, 'INVALID_INPUT'],
]) {
  test(`AT-038 embedded startup: ${label} fails closed before a call`, async t => {
    const f = await fixture(t, label);
    await assert.rejects(f.open(extra), e => { t.diagnostic(`startupCode=${e.code} detail=${e.detail ?? e.message}`); return e.code === code; });
    assert.equal(f.countCalls(), 0); assert.deepEqual(rows(f), []);
  });
}
for (const [label, options, code] of [
  ['no-policy', { policy: false }, 'RELAY_POLICY_REQUIRED'],
  ['history23', { versionSet: '2.3', policy: false }, 'RELAY_VERSION_REQUIRED'],
]) {
  test(`AT-038 embedded startup: ${label} reports its exact prerequisite`, async t => {
    const f = await fixture(t, label, options); await assert.rejects(f.open(), e => e.code === code); assert.equal(f.countCalls(), 0);
  });
}

for (const kind of ['CANCELLED', 'HELD']) {
  test(`AT-039: ${kind} after R4 is refused by confirm inside V1 before barrier/attempt`, async t => {
    const f = await fixture(t, `confirm-${kind}`), g = await pending(f); f.persist(); let changed = false;
    h2Trace.length = 0;
    setH2AwaitHook(name => { if (name.startsWith(INVOKE) && !changed) { changed = true; return command(f, kind, 'after-r4'); } });
    const r = await run(g); assert.equal(changed, true); assert.equal(r.status, 'NOT_DISPATCHED', JSON.stringify(r));
    assert.equal(r.reason, kind === 'HELD' ? 'RELAY_HELD' : 'RELAY_CANCELLED');
    assert.ok(h2Trace.some(e => e.kind === 'VALIDATE' && e.name === 'V1'));
    assert.equal(existsSync(f.paths().barrier), false); assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
  });
}

test('AT-040 case2: three actual moved-head signatures stop without an intent row', async t => {
  const f = await fixture(t, 'three-conflicts'); let signs = 0;
  const g = await f.open({ connectorSigner: { session: f.connectorSigner.session, async signHash(hash) {
    signs++; await f.owner.createRole({ id: `foreign-${signs}` }); return f.connectorSigner.signHash(hash);
  } } });
  const r = await run(g); assert.equal(r.status, 'NOT_DISPATCHED', JSON.stringify(r)); assert.equal(r.reason, 'RELAY_STATE_CHANGED');
  assert.equal(signs, 3); assert.deepEqual(rows(f), []); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
});

for (const [id, point, state, queueCode] of [
  ['041', 'sign-admission', null, null], ['042', 'gateway/relay-await-001', null, 'WAIT_NOT_REGISTERED'],
  ['043', 'gateway/await-018', 'PENDING', 'WAITING_ANCHOR'], ['044', INVOKE, 'ANCHORED', 'ANCHORED_NOT_STARTED'],
  ['045', 'DISPATCH_START', 'ANCHORED', 'DISPATCH_STARTED'],
]) {
  test(`AT-${id}: native child crash at ${point} reopens from actual signed history`, async t => {
    const f = await fixture(t, `crash-${id}`); crash(f, point);
    assert.equal(f.state().relays.get(f.operationId)?.status ?? null, state); assert.equal(f.countCalls(), 0);
    assert.equal(existsSync(f.paths().attempt), id === '045');
    const g = await f.open(), q = await g.relayQueue();
    if (queueCode === null) assert.deepEqual(q.rows, []); else assert.equal(q.rows[0].reasonCode, queueCode);
    if (id === '044') assert.deepEqual(q.rows[0].remedies.map(r => r.name).sort(), ['cancel', 'hold']);
    if (id === '045') {
      assert.deepEqual(q.rows[0].remedies, []); const before = f.historyBytes();
      await assert.rejects(command(f, 'CANCELLED', 'after-start'), e => e.detail?.hostCode === 'DISPATCH_STARTED' || e.detail?.reason === 'RELAY_DISPATCHED');
      assert.deepEqual(f.historyBytes(), before); await run(g); assert.equal(f.countCalls(), 0);
    } else {
      f.freshReport(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
      assert.equal(rows(f).filter(e => e.type === 'RELAY_INTENT_RECORDED').length, 1);
    }
    f.noRelayFiles();
  });
}

for (const kind of ['INTENT', 'ANCHORED', 'EXPIRED']) for (const cut of ['before-append', 'line-appended']) {
  test(`AT-${kind === 'INTENT' ? '046' : '047'}: child kill at ${kind} ${cut} recovers without a duplicate`, async t => {
    const f = await fixture(t, `cut-${kind}-${cut}`);
    if (kind === 'EXPIRED') { const g = await pending(f); await g.close(); }
    const now = kind === 'EXPIRED' ? f.state().relays.get(f.operationId).expiresAt + 1 : undefined;
    crash(f, `gateway/relay-await-${kind === 'INTENT' ? '001' : kind === 'ANCHORED' ? '003' : '002'}`, { cut, now });
    const before = rows(f), type = kind === 'INTENT' ? 'RELAY_INTENT_RECORDED' : kind === 'ANCHORED' ? 'RELAY_RESULT_RECORDED' : 'RELAY_COMPENSATION_RECORDED';
    assert.equal(before.filter(e => e.type === type).length, cut === 'line-appended' ? 1 : 0);
    if (now !== undefined) f.advance(now); const g = await f.open(); f.freshReport(); const r = await run(g);
    if (kind === 'EXPIRED') { assert.equal(reason(r), 'ANCHOR_EXPIRED'); assert.equal(f.countCalls(), 0); }
    else { t.diagnostic(`retry=${JSON.stringify(r)} permission=${JSON.stringify(g.why('create_incident_ticket'))}`); assert.equal(r.status, 'RESPONSE_RETAINED', JSON.stringify(r)); assert.equal(f.countCalls(), 1); }
    assert.equal(rows(f).filter(e => e.type === type).length, 1); f.noRelayFiles();
  });
}

test('AT-043 deadline variant: P3 child death followed by overdue reopen expires without send', async t => {
  const f = await fixture(t, 'crash-wait-overdue'); crash(f, 'gateway/await-018');
  f.advance(f.state().relays.get(f.operationId).expiresAt + 1); const g = await f.open();
  assert.equal(reason(await run(g)), 'ANCHOR_EXPIRED'); assert.equal(rows(f).filter(e => e.data.kind === 'EXPIRED').length, 1);
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
});

for (const finish of [false, true]) {
  test(`AT-048 native two processes: parent finishes=${finish}, parked peer ${finish ? 'resumes' : 'is killed'}`, { timeout: 30_000 }, async t => {
    const f = await fixture(t, `two-handles-${finish}`), child = await parkedChild(t, f), g = await f.open();
    if (finish) {
      f.freshReport(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); child.release();
      const peer = await child.completed; assert.equal(peer.status, 0, peer.stderr);
      assert.equal(f.countCalls(), 1); assert.deepEqual(rows(f).map(e => e.type), ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
    } else {
      let revoked = false;
      setH2AwaitHook(name => { if (name === 'sign-admission' && !revoked) { revoked = true; return f.owner.revoke('write'); } });
      const refused = await run(g); setH2AwaitHook(undefined); assert.equal(revoked, true); assert.notEqual(refused.status, 'RESPONSE_RETAINED');
      child.kill(); assert.equal((await child.completed).signal, 'SIGKILL');
      assert.equal(f.state().intentAdmissions.has(f.operationId), false); assert.deepEqual(rows(f), []); assert.equal(f.countCalls(), 0);
      await g.close(); await f.owner.grant({ id: 'after-peer-kill', to: 'worker', actions: ['create-ticket'], resources: ['queue:incident'], expiresAt: Date.now() + 60_000 });
      const reopened = await f.open(); assert.deepEqual(reopened.relayQueue().rows, []); f.freshReport();
      assert.equal((await run(reopened)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
    }
    f.noRelayFiles();
  });
}

test('AT-050: truncated pinned history halts Gateway and both queue/operator CLI views without writes', async t => {
  const f = await fixture(t, 'truncated'); crash(f, 'gateway/await-018');
  const full = f.historyBytes(), old = f.state(), truncated = prefix(f, old.intentAdmissions.get(f.operationId).admissionHead.position);
  writeFileSync(f.local.historyFile, truncated);
  for (let i = 0; i < 2; i++) await assert.rejects(f.open(), e => e.code === 'ROLLBACK_DETECTED');
  const ops = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
  for (const args of [['relay-queue', '--config', f.configFile], ['relay-cancel', '--config', f.configFile,
    '--operation', f.operationId, '--command-id', 'truncated', '--reason', 'test', '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile]]) {
    const c = spawnSync(process.execPath, [ops, ...args], { encoding: 'utf8', timeout: 10_000 });
    assert.equal(c.status, 2, c.stderr || c.stdout); const answer = JSON.parse(c.stdout);
    assert.equal(answer.health ?? answer.status, 'HALTED'); assert.equal(answer.halt?.code ?? answer.reason, 'ROLLBACK_DETECTED');
    assert.deepEqual(f.historyBytes(), truncated);
  }
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  // Restore original bytes for the shared fixture's owner cleanup; no acceptance is implied.
  writeFileSync(f.local.historyFile, full);
});

for (const id of ['051', '052', '053', '054']) {
  test(`AT-${id}: accepted rollback uses only the accepted chain and retained attempt`, async t => {
    const f = await fixture(t, `rollback-${id}`);
    crash(f, id === '052' ? 'DISPATCH_START' : id === '053' ? INVOKE : 'gateway/await-018');
    let old = f.state(), cut;
    if (id === '054') { cut = f.historyBytes(); await command(f, 'CANCELLED', 'removed-cancel'); assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED'); }
    else if (id === '053') cut = prefix(f, old.events.findIndex(e => e.type === 'RELAY_INTENT_RECORDED') + 1);
    else cut = prefix(f, old.intentAdmissions.get(f.operationId).admissionHead.position);
    writeFileSync(f.local.historyFile, cut); accept(f); f.advance(Math.max(Date.now(), old.head.canonicalTime) + 1000);
    if (id === '051') await f.owner.createRole({ id: 'distinct-accepted-lineage' });
    const g = await f.open(), q = await g.relayQueue();
    if (id === '051' || id === '052') assert.deepEqual(q.rows, []);
    else { assert.equal(f.state().relays.get(f.operationId).status, 'PENDING'); assert.ok(q.rows[0].remedies.some(r => r.name === 'cancel')); }
    if (id === '052') {
      const r = await run(g); assert.equal(r.status, 'RECONCILIATION_ONLY'); assert.equal(r.reason, 'ATTEMPT_PRESENT');
      const cli = spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), 'relay-cancel', '--config', f.configFile,
        '--operation', f.operationId, '--command-id', 'no-chain', '--reason', 'test', '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile], { encoding: 'utf8', timeout: 10_000 });
      assert.equal(cli.status, 2, cli.stderr || cli.stdout); assert.equal(JSON.parse(cli.stdout).reason, 'RELAY_UNKNOWN_INTENT');
      assert.deepEqual(rows(f), []); assert.equal(f.countCalls(), 0);
    } else {
      if (id === '051') { const r = await run(g); assert.equal(r.reason, 'DELAYED'); assert.notEqual(f.state().intentAdmissions.get(f.operationId).admissionEventId, old.intentAdmissions.get(f.operationId).admissionEventId); }
      f.freshReport(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
      assert.equal(rows(f).filter(e => e.type === 'RELAY_RESULT_RECORDED').length, 1);
    }
    f.noRelayFiles();
  });
}

for (const attempt of [false, true]) {
  test(`AT-053 deadline/attempt variant: removed ANCHORED with attempt=${attempt}`, async t => {
    const f = await fixture(t, `rollback-result-${attempt}`); crash(f, attempt ? 'DISPATCH_START' : INVOKE);
    const s = f.state(), end = s.events.findIndex(e => e.type === 'RELAY_INTENT_RECORDED') + 1;
    writeFileSync(f.local.historyFile, prefix(f, end)); accept(f); f.advance(s.relays.get(f.operationId).expiresAt + 1);
    const g = await f.open(), r = await run(g);
    assert.equal(f.countCalls(), 0);
    if (attempt) {
      assert.ok(['RECONCILIATION_ONLY', 'OUTCOME_UNKNOWN'].includes(r.status), JSON.stringify(r));
      assert.equal(rows(f).some(e => e.data.kind === 'EXPIRED'), false);
      const q = g.relayQueue(); assert.equal(q.rows[0].reasonCode, 'DISPATCH_STARTED'); assert.deepEqual(q.rows[0].remedies, []);
      for (const action of ['cancel', 'hold', 'release', 'reschedule']) {
        const c = spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), `relay-${action}`, '--config', f.configFile,
          '--operation', f.operationId, '--command-id', `attempt-${action}`, '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile,
          ...(action === 'reschedule' ? ['--expires-at', new Date(f.local.now() + 60_000).toISOString()] : ['--reason', 'test'])], { encoding: 'utf8', timeout: 10_000 });
        assert.equal(c.status, 2, c.stderr || c.stdout); assert.equal(JSON.parse(c.stdout).reason, 'DISPATCH_STARTED');
      }
    } else { assert.equal(reason(r), 'ANCHOR_EXPIRED'); assert.equal(rows(f).filter(e => e.data.kind === 'EXPIRED').length, 1); }
  });
}

test('AT-055: accepted lineage replacement never carries a removed cancel across histories', async t => {
  const f = await fixture(t, 'lineage'), fork = f.historyBytes();
  crash(f, 'gateway/await-018'); await command(f, 'CANCELLED', 'lineage-one-cancel');
  const l1 = f.historyBytes(), record = structuredClone(f.state().relays.get(f.operationId));
  writeFileSync(f.local.historyFile, fork); accept(f); await f.owner.createRole({ id: 'lineage-two' });
  crash(f, 'gateway/await-018'); assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  writeFileSync(f.local.historyFile, l1); accept(f);
  assert.deepEqual(f.state().relays.get(f.operationId), record);
  const g = await f.open(); assert.equal(reason(await run(g)), 'RELAY_CANCELLED'); assert.deepEqual(f.historyBytes(), l1);
  assert.equal(f.countCalls(), 0); f.noRelayFiles();
});

test('AT-056: same-size report-digest tamper while parked before V1 is rejected before attempt', async t => {
  const f = await fixture(t, 'tamper'), g = await pending(f); f.persist(); let edited, original;
  setH2AwaitHook(name => {
    if (name === 'gateway/relay-await-003') STORE_CUT.hook = cut => {
      if (cut !== 'line-appended') return;
      delete STORE_CUT.hook;
      // Normalize the just-written row's mtime before the successful append
      // completes, so the later attack can preserve it exactly (nanoseconds).
      const second = Math.floor(Date.now() / 1000); utimesSync(f.local.historyFile, second, second);
    };
    if (!name.startsWith(INVOKE) || edited !== undefined) return;
    original = f.historyBytes(); const meta = statSync(f.local.historyFile, { bigint: true }), text = original.toString();
    const row = rows(f).find(e => e.type === 'RELAY_RESULT_RECORDED'); assert.ok(row);
    const digest = row.data.reportDigest, replacement = digest.slice(0, -1) + (digest.at(-1) === '0' ? '1' : '0');
    edited = Buffer.from(text.replace(digest, replacement)); assert.equal(edited.length, original.length); assert.notDeepEqual(edited, original);
    writeFileSync(f.local.historyFile, edited); utimesSync(f.local.historyFile, Number(meta.atimeNs) / 1e9, Number(meta.mtimeNs) / 1e9);
    const after = statSync(f.local.historyFile, { bigint: true }); assert.equal(after.size, meta.size); assert.equal(after.mtimeNs, meta.mtimeNs);
  });
  try {
    const r = await run(g); t.diagnostic(`tamperResult=${JSON.stringify(r)}`);
    assert.equal(r.reason, 'INVALID_HISTORY'); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
    assert.deepEqual(f.historyBytes(), edited);
  } finally {
    setH2AwaitHook(undefined); if (original !== undefined) writeFileSync(f.local.historyFile, original);
    f.allowedClose.add('INVALID_HISTORY'); f.allowedClose.add('HISTORY_DIVERGED');
  }
});

test('the server ends during the wait with the relay on: the relay row stays open, no barrier record, no attempt, and the next run sends once', async t => {
  const { leavingUpstream } = await import('./support/leaving.mjs');
  const f = await fixture(t, 'server-ends'), server = leavingUpstream(dirname(f.anchoring.reportDirectory), f.config.upstreams, 'tickets');
  const g = await f.open({ upstreams: server.upstreams });
  server.leave();
  setH2AwaitHook(async name => { if (name === 'gateway/await-018') { await server.ended(); f.persist(f.report()); } });
  const stopped = await run(g), text = JSON.stringify(stopped);
  assert.deepEqual([stopped.status, stopped.reason, stopped.dispatchPerformed], ['NOT_DISPATCHED', 'UPSTREAM_UNAVAILABLE', false], text);
  assert.deepEqual([f.countCalls(), rows(f).map(e => e.type), existsSync(f.paths().barrier), existsSync(f.paths().attempt)], [0, ['RELAY_INTENT_RECORDED'], false, false]);
  server.stay(); f.freshReport();
  assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});
