// AT049 native200-operation crash soak. Real Gateway/shared-Core writes and
// local stdio upstreams. No VM or relay-off branch-point parity is implied.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { createGateway, operationIdentity } from '../dist/gateway.js';
import { dispatchPaths } from '../dist/dispatch-files.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture } from './support/relay-storage-fixture.mjs';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const TOTAL = 200, BATCH = 32, SEED = 0x49a57a24;
const evidence = process.env.IRONTRELLIS_RELAY_SOAK_EVIDENCE;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function artifact(name, value) {
  if (evidence === undefined) return;
  mkdirSync(evidence, { recursive: true });
  writeFileSync(join(evidence, name), JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
}
function journal(value) {
  if (evidence !== undefined) appendFileSync(join(evidence, 'operations.jsonl'), JSON.stringify(value) + '\n', { mode: 0o600 });
}
function plan() {
  let state = SEED;
  const random = () => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return (state >>> 0) / 0x100000000; };
  return Array.from({ length: TOTAL }, (_, index) => {
    const kill = random() < 0.5, point = kill ? 1 + Math.floor(random() * 6) : null;
    const kind = point === 6 ? ['INTENT', 'ANCHORED', 'EXPIRED'][Math.floor(random() * 3)] : null;
    const cut = point === 6 ? (random() < 0.5 ? 'before-append' : 'line-appended') : null;
    return { index, label: String(index).padStart(3, '0'), kill, point, kind, cut };
  });
}
function files(root) {
  const result = [];
  function walk(directory, prefix = '') {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(directory, entry.name), relative = prefix + entry.name;
      if (entry.isDirectory()) { result.push({ path: relative, kind: 'directory' }); walk(path, relative + '/'); }
      else { assert.equal(entry.isFile(), true, `unexpected storage entry ${relative}`); const bytes = readFileSync(path); result.push({ path: relative, kind: 'file', bytes: bytes.length, sha256: sha(bytes) }); }
    }
  }
  walk(root); return result;
}
const resourceFacts = () => ({ memory: process.memoryUsage(), usage: process.resourceUsage(), activeResources: process.getActiveResourcesInfo().slice().sort() });

function childSource() {
  return `
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {canonicalEncode,openHistoryStore} from ${JSON.stringify(new URL('../../core/dist/index.js', import.meta.url).href)};
import {createGateway} from ${JSON.stringify(new URL('../dist/gateway.js', import.meta.url).href)};
import {loadGatewayConfig} from ${JSON.stringify(new URL('../dist/config.js', import.meta.url).href)};
import {encodeAnchorVerifyReport} from ${JSON.stringify(new URL('../dist/anchor-profile/index.js', import.meta.url).href)};
import {H2_TRACE,STORE_CUT,setH2AwaitHook} from ${JSON.stringify(new URL('../../core/test/support/seams-live.mjs', import.meta.url).href)};
const p=JSON.parse(readFileSync(0,'utf8')),loaded=loadGatewayConfig(p.configFile);
const selected=name=>p.point===1&&name==='sign-admission'||p.point===2&&name==='gateway/relay-await-001'||
 p.point===3&&name==='gateway/await-018'||p.point===4&&name.startsWith('execution/localExecutionWithHooks/run/coordinator.invoke:');
const kill=()=>process.kill(process.pid,'SIGKILL');
setH2AwaitHook(name=>{
 if(p.kill&&selected(name))kill();
 if(p.kill&&p.point===6&&name==='gateway/relay-await-'+({INTENT:'001',ANCHORED:'003',EXPIRED:'002'}[p.kind]))
  STORE_CUT.hook=cut=>{if(cut===p.cut)kill();};
 if(name==='gateway/await-018'){
  const store=openHistoryStore(loaded.options.local.historyFile,{inspect:true,witness:false});
  let head;try{head=store.state().head;}finally{store.close();}
  const report={...p.report,statement:{...p.report.statement,head:{hash:head.hash,position:head.position}}};
  const b=encodeAnchorVerifyReport(canonicalEncode(report)),path=join(p.anchoring.reportDirectory,b.reportDigest.slice(2)+'.json');
  if(existsSync(path)){if(readFileSync(path,'utf8')!==b.canonicalText)throw new Error('REPORT_CUSTODY_MISMATCH');}
  else writeFileSync(path,b.canonicalText,{mode:0o600,flag:'wx'});
 }
});
if(p.kill&&p.point===5){const old=H2_TRACE.record;H2_TRACE.record=e=>{old(e);if(e.kind==='DISPATCH_START')kill();};}
const anchoring={...p.anchoring,async readInstanceImmutables(){return p.immutables;}};
const local={...loaded.options.local,now:()=>Math.max(Date.now(),p.clockFloor)};
const g=await createGateway({...loaded.options,local,anchoring,relay:{expiresAfterMs:60000}});
const result=await g.run(p.name,p.args);await g.close();
if(p.kill)throw new Error('CRASH_POINT_NOT_REACHED '+JSON.stringify(result));
process.stdout.write(JSON.stringify(result)+'\\n');
`;
}

test('AT-049 native:200 distinct operations, seeded half-probability P1–P6 crashes, at most one send each', { timeout: 1_800_000 }, async t => {
  // MR-104: 900 s left 10-19 s of margin on a quiet x86_64 VM (881/883/890 s at b2900dc1); the same 200 operations and seeded crashes.
  const planned = plan(), gateways = new Set(), observed = [], batches = [], baseline = resourceFacts();
  t.after(async () => { setH2AwaitHook(undefined); await Promise.all([...gateways].map(g => g.close())); });
  const f = await relayStorageFixture(t, { label: 'native-200-soak' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'native-soak' });
  let clockFloor = 0;
  f.local.now = () => Math.max(Date.now(), clockFloor);
  const callsFile = join(dirname(f.local.historyFile), 'tickets.calls.jsonl');
  const calls = () => existsSync(callsFile) ? readFileSync(callsFile, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : [];
  const counts = title => calls().filter(row => row.arguments.title === title).length;
  const ticket = f.config.operations.find(o => o.name === 'create_incident_ticket'); assert.ok(ticket);
  const all = planned.map(p => ({ ...ticket, name: `soak_job_${p.label}`, businessKey: `native-soak:${p.label}` }));
  const { readInstanceImmutables: _callback, ...anchoring } = f.anchoring;
  const immutables = { destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
    publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' };
  const freshReport = () => setH2AwaitHook(name => {
    if (name !== 'gateway/await-018') return;
    const report = f.report(), b = encodeAnchorVerifyReport(canonicalEncode(report)), path = join(f.anchoring.reportDirectory, `${b.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), b.canonicalText); else f.persist(report);
  });
  const open = async () => {
    const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, anchoring: f.anchoring, relay: { expiresAfterMs: 60_000 } });
    gateways.add(g); return g;
  };
  artifact('plan.json', { version: 1, seed: SEED, rng: 'xorshift32 unsigned /2^32', killProbability: 0.5, total: TOTAL, configuredJobLimit: BATCH, operations: planned });
  let firstProjection, lastProjection;
  for (let start = 0; start < TOTAL; start += BATCH) {
    const configured = all.slice(start, start + BATCH); assert.ok(configured.length <= 32);
    writeFileSync(f.configFile, JSON.stringify({ ...f.config, operations: configured }) + '\n', { mode: 0o600 });
    let g = await open();
    if (firstProjection === undefined) firstProjection = g.relayQueue();
    const batchBefore = resourceFacts();
    for (let i = start; i < start + configured.length; i++) {
      const p = planned[i], job = all[i], args = { title: `Native soak operation ${p.label}` }, intentId = operationIdentity(f.local.domain, job.businessKey), paths = dispatchPaths(f.config.storage, intentId);
      setH2AwaitHook(undefined);
      if (p.kind === 'EXPIRED') {
        const pending = await g.run(job.name, args); assert.equal(pending.reason, 'DELAYED', JSON.stringify(pending));
        clockFloor = f.state().relays.get(intentId).expiresAt + 1;
      }
      const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childSource()], {
        encoding: 'utf8', timeout: 30_000, input: JSON.stringify({ ...p, configFile: f.configFile, anchoring, immutables,
          clockFloor, name: job.name, args, report: f.report() }),
      });
      if (p.kill) killedBySignal(child, child.stderr || child.stdout || String(child.error));
      else {
        assert.equal(child.status, 0, child.stderr || child.stdout || String(child.error)); assert.equal(JSON.parse(child.stdout).status, 'RESPONSE_RETAINED');
        assert.equal(counts(args.title), 1, `successful child requires its actual provider log ${p.label}`);
      }
      assert.ok(counts(args.title) <= 1, `duplicate child send ${p.label}`);
      freshReport(); let result, terminal;
      for (let retry = 0; retry < 3; retry++) {
        result = await g.run(job.name, args);
        const chain = f.state().relays.get(intentId), sent = counts(args.title);
        assert.ok(sent <= 1, `duplicate resumed send ${p.label}`);
        terminal = chain?.status === 'EXPIRED' ? 'EXPIRED' : sent === 1 ? 'DISPATCHED' : existsSync(paths.attempt) ? 'DISPATCH_STARTED' : undefined;
        if (terminal !== undefined) break;
      }
      assert.ok(['DISPATCHED', 'EXPIRED', 'DISPATCH_STARTED'].includes(terminal), JSON.stringify({ label: p.label, result }));
      if (terminal === 'DISPATCH_STARTED') assert.ok(p.kill && p.point === 5, `only the deliberate pre-call P5 crash may end without a provider send: ${p.label}`);
      const state = f.state(), chain = state.relays.get(intentId), relayRows = state.events.filter(e => e.data.intentId === intentId && ['RELAY_INTENT_RECORDED','RELAY_RESULT_RECORDED','RELAY_COMPENSATION_RECORDED'].includes(e.type));
      assert.equal(relayRows.filter(e => e.type === 'RELAY_INTENT_RECORDED').length, 1);
      assert.equal(relayRows.filter(e => e.type === 'RELAY_RESULT_RECORDED').length, terminal === 'EXPIRED' ? 0 : 1);
      assert.equal(relayRows.filter(e => e.data.kind === 'EXPIRED').length, terminal === 'EXPIRED' ? 1 : 0);
      const record = { ...p, name: job.name, businessKey: job.businessKey, intentId, title: args.title, childStatus: child.status,
        childSignal: child.signal, terminal, sends: counts(args.title), chain: { status: chain.status, seq: chain.seq, storageId: chain.storageId },
        attemptPresent: existsSync(paths.attempt), barrierPresent: existsSync(paths.barrier), resultStatus: result.status, resultReason: result.reason ?? null };
      observed.push(record); journal(record);
      const listing = files(f.config.storage); assert.equal(listing.some(row => row.path.split('/').some(name => name.includes('relay'))), false);
      if ((i + 1) % 20 === 0) t.diagnostic(`AT049_PROGRESS ${JSON.stringify({ complete: i + 1, total: TOTAL, sends: calls().length, historyBytes: statSync(f.local.historyFile).size })}`);
    }
    lastProjection = g.relayQueue(); await g.close(); gateways.delete(g); g = undefined;
    batches.push({ first: start, count: configured.length, before: batchBefore, afterClose: resourceFacts() });
  }
  const state = f.state(), inventory = files(f.config.storage), regular = inventory.filter(row => row.kind === 'file');
  assert.equal(observed.length, 200); assert.equal(new Set(observed.map(row => row.intentId)).size, 200);
  assert.equal(observed.filter(row => row.sends > 1).length, 0); assert.equal(new Set(calls().map(row => row.arguments.title)).size, calls().length);
  assert.ok(firstProjection.rows.length <= 1024 && lastProjection.rows.length <= 1024);
  const result = { scope: 'AT049 native CHILD subset; no VM or exact base parity', seed: SEED, plannedKills: planned.filter(p => p.kill).length,
    operations: observed.length, sends: calls().length, terminalCounts: Object.fromEntries(['DISPATCHED','EXPIRED','DISPATCH_STARTED'].map(kind => [kind, observed.filter(row => row.terminal === kind).length])),
    points: Object.fromEntries([1,2,3,4,5,6].map(point => [String(point), planned.filter(row => row.point === point).length])),
    maxConfiguredJobs: Math.max(...batches.map(row => row.count)), batchCount: batches.length,
    storageFiles: regular.length, storageDirectories: inventory.length - regular.length, historyBytes: statSync(f.local.historyFile).size,
    historyHead: { hash: state.head.hash, position: state.head.position, canonicalTime: state.head.canonicalTime },
    relayRecords: state.relays.size, firstProjection, lastProjection, resourceBefore: baseline, resourceAfterClose: resourceFacts(), batches,
    baseParity: { status: 'NOT_RUN', reason: 'No branch-point build or accepted mapping of relay-only P2/P6 crash points to the relay-off soak is claimed.' }, vm: 'NOT_RUN' };
  artifact('result.json', result); artifact('storage-inventory.json', inventory); artifact('provider-oracle.json', calls());
  t.diagnostic(`AT049_RESULT ${JSON.stringify({ ...result, firstProjection: undefined, lastProjection: undefined, batches: undefined, resourceBefore: undefined, resourceAfterClose: undefined })}`);
});
