// Native AT111(h) only. Real child P2, ordinary Gateway sends, actual CLI refusals.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { h2AwaitHook, h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const P2 = 'gateway/relay-await-001';
const relayRows = f => f.state().events.filter(event => event.type.startsWith('RELAY_') && event.data.intentId === f.operationId);
const expiredRows = f => relayRows(f).filter(event => event.data.kind === 'EXPIRED');
async function bounded(promise, milliseconds, label) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), milliseconds); })]); }
  finally { clearTimeout(timer); }
}

// Same actual production checkpoint as retained AT042. IPC announces entry;
// only the parent-owned ChildProcess receives the one deliberate SIGKILL.
function childSource() {
  return `
import {readFileSync} from 'node:fs';
import {createGateway} from ${JSON.stringify(new URL('../dist/gateway.js', import.meta.url).href)};
import {loadGatewayConfig} from ${JSON.stringify(new URL('../dist/config.js', import.meta.url).href)};
import {h2Trace,setH2AwaitHook} from ${JSON.stringify(new URL('../../core/test/support/seams-live.mjs', import.meta.url).href)};
const input=JSON.parse(readFileSync(0,'utf8')),loaded=loadGatewayConfig(input.configFile);
setH2AwaitHook(name=>{
 if(name!==${JSON.stringify(P2)})return;
 process.send({kind:'P2_ENTERED',point:name,pid:process.pid,trace:h2Trace.slice(-32)});
 return new Promise(()=>{});
});
const anchoring={...input.anchoring,async readInstanceImmutables(){return input.immutables;}};
const gateway=await createGateway({...loaded.options,anchoring,relay:{expiresAfterMs:1000}});
const answer=await gateway.run('create_incident_ticket',input.title);
await gateway.close();throw new Error('P2_NOT_REACHED '+JSON.stringify(answer));
`;
}

test('AT111(h): relay-off B sends before P2-killed A registers; fresh A and all commands cannot undo the send', { timeout: 60_000 }, async t => {
  const ledger = { component: 'AT111(h) native only', phases: [], cli: [], killCount: 0 };
  const handles = new Set(), oldAwait = h2AwaitHook;
  const output = process.env.RELAY_111H_EVIDENCE;
  let f, child, completed, childStdout = '', childStderr = '', clockFloor = 0;
  const save = (name, value) => {
    if (output === undefined) return;
    mkdirSync(output, { recursive: true }); writeFileSync(join(output, name), JSON.stringify(value, null, 2) + '\n');
  };
  const snapshot = label => {
    if (f === undefined) return;
    const attempt = f.paths().attempt;
    ledger.phases.push({ label, providerCalls: f.countCalls(), attemptPresent: existsSync(attempt), historyBytes: f.historyBytes().length });
    if (output === undefined) return;
    mkdirSync(output, { recursive: true });
    copyFileSync(f.local.historyFile, join(output, `${label}.history.jsonl`));
    if (existsSync(attempt)) copyFileSync(attempt, join(output, `${label}.attempt.json`));
    const provider = join(f.directory, 'case', 'tickets.calls.jsonl');
    if (existsSync(provider)) copyFileSync(provider, join(output, `${label}.provider.jsonl`));
  };
  const killOwnedChild = () => {
    if (child === undefined || ledger.killCount !== 0 || child.exitCode !== null || child.signalCode !== null) return;
    assert.ok(Number.isSafeInteger(child.pid) && child.pid > 0);
    ledger.killTargetPid = child.pid; ledger.killCount++;
    assert.equal(child.kill('SIGKILL'), true, 'signal only this exact owned P2 child');
  };
  // Before the shared fixture removes its directory, retain failure and success
  // bytes alike. No key/config file is copied.
  t.after(async () => {
    setH2AwaitHook(oldAwait);
    try {
      killOwnedChild();
      if (completed !== undefined) ledger.childFinal = await bounded(completed, 5000, 'OWNED_CHILD_DID_NOT_CLOSE');
      await Promise.allSettled([...handles].map(handle => handle.close()));
      if (f !== undefined) { await f.owner.flush(); snapshot('final'); }
    } finally {
      ledger.childStdout = childStdout; ledger.childStderr = childStderr;
      ledger.parentTrace = h2Trace; save('observation.json', ledger);
      if (f !== undefined && output !== undefined) {
        const reports = readdirSync(f.anchoring.reportDirectory).filter(name => name.endsWith('.json'));
        for (const name of reports) copyFileSync(join(f.anchoring.reportDirectory, name), join(output, `report-${name}`));
        const bytes = readdirSync(output).reduce((total, name) => total + readFileSync(join(output, name)).length, 0);
        assert.ok(bytes <= 5 * 1024 * 1024, `bounded synthetic artifacts: ${bytes}`);
      }
    }
  });

  f = await relayStorageFixture(t, { label: 'before-register-off-send' });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'AT111h' });
  f.local.now = () => Math.max(Date.now(), clockFloor);
  const open = async relay => { const gateway = await f.open({ relay }); handles.add(gateway); return gateway; };
  const { readInstanceImmutables: _callback, ...anchoring } = f.anchoring;
  child = spawn(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childSource()],
    { stdio: ['pipe', 'pipe', 'pipe', 'ipc'] });
  child.stdout.on('data', bytes => { childStdout += bytes; }); child.stderr.on('data', bytes => { childStderr += bytes; });
  completed = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', (status, signal) => resolve({ status, signal })); });
  const checkpoint = new Promise(resolve => child.once('message', resolve));
  child.stdin.end(JSON.stringify({ configFile: f.configFile, anchoring, title: relayTitle,
    immutables: { destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
      publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' } }));
  ledger.checkpoint = await bounded(Promise.race([checkpoint, completed.then(value => { throw new Error('P2_CHILD_EXITED '+JSON.stringify({ value, childStdout, childStderr })); })]), 10_000, 'P2_CHECKPOINT_NOT_REACHED');
  assert.equal(ledger.checkpoint.kind, 'P2_ENTERED'); assert.equal(ledger.checkpoint.point, P2);
  assert.equal(ledger.checkpoint.pid, child.pid);
  assert.ok(ledger.checkpoint.trace.some(mark => mark.kind === 'AWAIT' && mark.name === P2));
  const atP2 = f.state(), admission = atP2.intentAdmissions.get(f.operationId);
  assert.ok(admission); assert.equal(atP2.relays.has(f.operationId), false);
  assert.equal(atP2.intentConsumptions.has(f.operationId), false);
  assert.ok(existsSync(f.requestPath())); assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
  ledger.admission = { eventId: admission.admissionEventId, head: admission.admissionHead };
  snapshot('p2-checkpoint'); const p2Bytes = f.historyBytes();
  killOwnedChild();
  ledger.childKilled = await bounded(completed, 5000, 'P2_KILL_DID_NOT_CLOSE');
  assert.deepEqual(ledger.childKilled, { status: null, signal: 'SIGKILL' }); assert.equal(ledger.killCount, 1);
  assert.deepEqual(f.historyBytes(), p2Bytes); snapshot('p2-killed');

  const off = await open(undefined); let reportOffered = false;
  setH2AwaitHook(name => {
    const prior = oldAwait?.(name);
    if (name === 'gateway/await-018' && !reportOffered) {
      reportOffered = true; const report = f.report(), encoded = f.persist(report);
      ledger.report = { reportDigest: encoded.reportDigest, head: report.statement.head };
    }
    return prior;
  });
  ledger.b = await off.run('create_incident_ticket', relayTitle); setH2AwaitHook(oldAwait);
  assert.equal(reportOffered, true); assert.equal(ledger.b.status, 'RESPONSE_RETAINED', JSON.stringify(ledger.b));
  assert.equal(f.countCalls(), 1); assert.equal(existsSync(f.paths().attempt), true); assert.deepEqual(relayRows(f), []);
  snapshot('b-sent'); await off.close();

  const on = await open({ expiresAfterMs: 1000 });
  ledger.a = await on.run('create_incident_ticket', relayTitle);
  assert.equal(f.countCalls(), 1); assert.equal(existsSync(f.paths().attempt), true);
  const queue = on.relayQueue(); ledger.queueAfterA = queue;
  for (const row of queue.rows.filter(row => row.intentId === f.operationId)) {
    assert.equal(row.reasonCode, 'DISPATCH_STARTED'); assert.deepEqual(row.remedies, []);
  }
  assert.equal(expiredRows(f).length, 0); snapshot('a-rerun');
  const beforeCommands = f.historyBytes(), ops = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
  for (const command of ['cancel', 'hold', 'release', 'reschedule']) {
    const args = [`relay-${command}`, '--config', f.configFile, '--operation', f.operationId,
      '--command-id', `AT111h:${command}`, '--operator-session', operator.session, '--operator-key', operator.keyFile,
      ...(command === 'reschedule' ? ['--expires-at', new Date(Date.now() + 3_600_000).toISOString()] : ['--reason', 'AT111h'])];
    const result = spawnSync(process.execPath, [ops, ...args], { encoding: 'utf8', timeout: 5000 });
    const observed = { command, args, status: result.status, signal: result.signal, stdout: result.stdout, stderr: result.stderr };
    ledger.cli.push(observed); save(`cli-${command}.json`, observed);
    assert.equal(result.error, undefined, String(result.error)); assert.equal(result.signal, null);
    assert.equal(result.status, 2, result.stdout + result.stderr);
    const answer = JSON.parse(result.stdout); assert.equal(answer.status, 'REFUSED');
    assert.ok(['DISPATCH_STARTED', 'RELAY_UNKNOWN_INTENT'].includes(answer.reason), JSON.stringify(answer)); assert.equal(answer.written, false);
    assert.deepEqual(f.historyBytes(), beforeCommands); assert.equal(f.countCalls(), 1);
  }
  const chain = f.state().relays.get(f.operationId);
  clockFloor = Math.max(Date.now(), f.state().head.canonicalTime, chain?.expiresAt ?? 0) + 2000;
  ledger.expiryOpportunityAt = clockFloor; await on.close();
  const late = await open({ expiresAfterMs: 1000 }), beforeLate = relayRows(f).map(event => event.id);
  ledger.late = await late.run('create_incident_ticket', relayTitle); ledger.queueAfterExpiryOpportunity = late.relayQueue();
  assert.equal(f.countCalls(), 1); assert.equal(existsSync(f.paths().attempt), true);
  assert.equal(expiredRows(f).length, 0); assert.deepEqual(relayRows(f).map(event => event.id), beforeLate);
  for (const row of ledger.queueAfterExpiryOpportunity.rows.filter(row => row.intentId === f.operationId)) {
    assert.equal(row.reasonCode, 'DISPATCH_STARTED'); assert.deepEqual(row.remedies, []);
  }
  snapshot('late-rerun');
  t.diagnostic(JSON.stringify({ component: ledger.component, checkpoint: P2, childSignal: ledger.childKilled.signal,
    relayRowsAfterSend: relayRows(f).length, commands: ledger.cli.map(row => ({ command: row.command, status: row.status, reason: JSON.parse(row.stdout).reason })),
    providerCalls: f.countCalls(), attemptPresent: existsSync(f.paths().attempt), expiredRows: expiredRows(f).length,
    qualification: 'one actual native h component; conditional no-chain branch is allowed; no wholeAT111/VM claim' }));
});
