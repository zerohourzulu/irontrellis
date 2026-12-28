// Incremental H2 coverage: actual local HTTP witness round trips and the
// staged shared owner. This does not certify every internal witness await.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, statSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import { startFakeWitness } from './helpers/fake-witness.mjs';
import { inWords, measured, stallOf } from './helpers/machine-time.mjs';
import { h2Trace, setH2AwaitHook, HISTORY_READS } from '#test-seams';
import * as SEAMS from '#test-seams';
import { writerLockHolder } from './support/writer-lock-holder.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { WitnessSession } from '../src/witness-session.ts';
import { WRITER_LOCK_WAIT_MS, writerBudget, inWriterBudget } from '../src/writer-wait.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

async function proxyWitness(t, name, seed) {
  const witness = await startFakeWitness({ name, seed });
  t.after(() => witness.close());
  let intercept;
  const requests = [], failures = [];
  const server = createServer(async (request, response) => {
    try {
      const chunks = []; for await (const chunk of request) chunks.push(chunk);
      const body = chunks.length === 0 ? undefined : Buffer.concat(chunks);
      requests.push({ method: request.method, path: new URL(request.url, 'http://localhost').pathname });
      // Mutation is made after the client sent a real request, before the
      // original server's authenticated response is forwarded unchanged.
      if (intercept !== undefined) { const once = intercept; intercept = undefined; await once(); }
      const remote = await fetch(witness.url + request.url, { method: request.method, body,
        headers: body === undefined ? undefined : { 'content-type': 'application/json' } });
      response.writeHead(remote.status, { 'content-type': remote.headers.get('content-type') ?? 'application/json' });
      response.end(Buffer.from(await remote.arrayBuffer()));
    } catch (error) {
      failures.push(error?.name ?? 'PROXY_ERROR');
      response.writeHead(500, { 'content-type': 'application/json' }); response.end(JSON.stringify({ error: 'TEST_PROXY_FAILED' }));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  return { witness, requests, failures, url: `http://127.0.0.1:${server.address().port}`, verifierKey: witness.verifierKey,
    arm(work) { assert.equal(intercept, undefined); intercept = work; } };
}
async function setup(t, { count = 1, quorum = count, requireOnOpen = true, transportInterception = false, rotationReplyLoss = false } = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-witness-'))), proxies = [];
  for (let n = 0; n < count; n++) proxies.push(await proxyWitness(t, `staged-witness-${n}`, 12300 + n));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100 };
  let armedTransport;
  let networkMode = 'pass';
  let lostRotationReply = false;
  const interceptedTransport = [];
  const interceptAt = (window, url, init) => {
    if (armedTransport?.window !== window) return;
    if (armedTransport.path !== undefined && new URL(url).pathname !== armedTransport.path) return;
    if (armedTransport.origin !== undefined && new URL(url).origin !== armedTransport.origin) return;
    const work = armedTransport.work; armedTransport = undefined;
    interceptedTransport.push({ window, method: init.method, path: new URL(url).pathname });
    work();
  };
  // A trusted test transport around REAL HTTP. Status and authenticated body
  // bytes pass unchanged; only the local history is mutated at client awaits.
  const transport = async (url, init) => {
    if (networkMode === 'partition') throw new Error('TEST_WITNESS_PARTITION');
    const response = await fetch(url, init);
    if (networkMode === 'lose-key-event' && init.method === 'POST' && new URL(url).pathname.endsWith('/key-events')) {
      await response.text();
      assert.equal(response.status, 201, 'lose an accepted real key-event response');
      networkMode = 'partition'; lostRotationReply = true;
      throw new Error('TEST_LOST_ROTATION_REPLY');
    }
    interceptAt('headers-resolved', url, init);
    return { status: response.status, ok: response.ok, async text() {
      interceptAt('body-before', url, init);
      const text = await response.text();
      interceptAt('body-resolved', url, init);
      return text;
    } };
  };
  const policy = { witnesses: proxies.map(p => ({ url: p.url, verifierKey: p.verifierKey })), quorum, mode: 'sync',
    maxUnwitnessedEvents: 1000, requireOnOpen, cacheMs: 0, ...(transportInterception || rotationReplyLoss ? { fetch: transport } : {}) };
  const owner = await core.createLocalAttemptOwner({ ...config, witness: policy });
  t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'staged-witness-session');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  await owner.grant({ id: 'read', to: 'bea', actions: ['read'], resources: ['incident:42'], expiresAt: 9000 });
  await owner.flush();
  return { config, owner, proxies, interceptedTransport,
    armTransport(window, work, path, origin) { assert.equal(armedTransport, undefined); armedTransport = { window, work, path, origin }; },
    loseRotationReply() { assert.equal(networkMode, 'pass'); networkMode = 'lose-key-event'; },
    restoreNetwork() { networkMode = 'pass'; },
    get lostRotationReply() { return lostRotationReply; },
    local: { ...config, session: 'session:1', signHash: signHashWith(pair), ...(transportInterception || rotationReplyLoss ? { witness: policy } : {}) } };
}
const operation = id => ({ id, intentId: 'intent:' + id, action: 'read', resource: 'incident:42', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ fixture: id }) });
const hooks = () => ({ stageFirstAdmission: true, resumeUndispatched: true, noDispatchStart: () => true,
  async beforeInvoke() { return { status: 'READY' }; } });
function adapter() {
  const simulator = core.createSimulatedAdapter(); let calls = 0;
  return { get calls() { return calls; }, value: { adapterProfile: simulator.adapterProfile,
    submit(input) { calls++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } } };
}
const tick = () => new Promise(resolve => setTimeout(resolve, 3));

function mutateCanonicalBody(path) {
  const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
  const before = statSync(path, { bigint: true }), raw = readFileSync(path), lines = raw.toString('utf8').split('\n');
  const at = lines.findIndex(line => {
    if (line === '') return false;
    const record = JSON.parse(line);
    return record.event?.type === 'AGENT_CREATED' && record.event.data.agentId === 'bea';
  });
  assert.ok(at > 0, 'mutate a signed non-genesis event, keeping the original history identity');
  const original = lines[at]; lines[at] = original.replace(/("agentId"\s*:\s*")bea(")/, '$1cea$2');
  assert.notEqual(lines[at], original);
  const changed = Buffer.from(lines.join('\n'));
  assert.equal(changed.length, raw.length);
  assert.equal(lines[0], raw.toString('utf8').split('\n')[0]);
  for (const line of lines) if (line !== '') JSON.parse(line);
  const pin = readFileSync(path + '.head');
  writeFileSync(path, changed); utimesSync(path, second, second);
  assert.equal(statSync(path, { bigint: true }).size, before.size);
  assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
  assert.deepEqual(readFileSync(path + '.head'), pin);
}

async function leaveAcceptedRotationPending(f) {
  const before = readFileSync(f.config.historyFile);
  const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]);
  f.loseRotationReply();
  await assert.rejects(f.owner.rotateOwnerKey(), error => error.code === 'WITNESS_UNAVAILABLE' && error.detail?.reason === 'ROTATION_OUTCOME_UNKNOWN');
  assert.equal(f.lostRotationReply, true);
  assert.deepEqual(readFileSync(f.config.historyFile), before, 'accepted remote rotation was not appended locally after its reply was lost');
  const record = core.readPendingRotation(core.pendingRotationPathFor(f.config.historyFile));
  assert.ok(record);
  assert.equal(f.proxies[0].witness.latest(historyId).hash, record.head.hash);
  return { record, historyId, before };
}

test('staged shared witness recovery: reconcile a remotely accepted rotation after a lost reply', { timeout: 60000 }, async t => {
  const f = await setup(t, { rotationReplyLoss: true }), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const { record, before } = await leaveAcceptedRotationPending(f), a = adapter();
  let result, error;
  try { await shared.prepareWitness(); result = await shared.run(operation('partitioned-rotation'), a.value, hooks()); }
  catch (caught) { error = caught; }
  assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED'); assert.equal(a.calls, 0);
  assert.deepEqual(readFileSync(f.config.historyFile), before);
  const pending = core.pendingRotationPathFor(f.config.historyFile), kept = readFileSync(pending);
  const stillPending = async what => {
    await f.owner.flush().catch(() => undefined);
    assert.deepEqual([readFileSync(f.config.historyFile), readFileSync(pending)], [before, kept], what);
  };
  await stillPending('a silent witness: the owner completes nothing');
  f.restoreNetwork();
  await assert.rejects(shared.prepareWitness(), error => error.code === 'WITNESS_UNAVAILABLE' && error.detail?.reason === 'ROTATION_PENDING');
  assert.deepEqual(readFileSync(f.config.historyFile), before, 'the gateway settles no owner key change');
  const asked = f.proxies[0].requests.length; let lengthAtQuestion;
  f.armTransport('headers-resolved', () => { lengthAtQuestion = statSync(f.config.historyFile).size; }, `/v1/histories/${core.historyIdOfGenesis(f.owner.exportHistory()[0])}`);
  await f.owner.flush(); // what "irontrellis witness sync" does
  assert.ok(f.proxies[0].requests.slice(asked).some(request => request.method === 'GET'), 'the owner asks the witness again');
  assert.equal(lengthAtQuestion, before.length, 'and asks before it completes the change');
  await shared.prepareWitness();
  const events = readFileSync(f.config.historyFile, 'utf8').trim().split('\n').map(line => JSON.parse(line).event);
  assert.equal(events.filter(event => event.id === record.event.id).length, 1, 'reconciliation appends exactly the accepted prepared event once');
  h2Trace.length = 0;
  result = await shared.run(operation('reconciled-rotation'), a.value, hooks());
  assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(a.calls, 1);
  assert.deepEqual(h2Trace.filter(entry => entry.kind === 'VALIDATE').map(entry => entry.name), ['V1', 'V2']);
  assert.deepEqual(f.proxies[0].failures, []);
});

test('staged shared witness recovery: an answer that does not verify completes no owner key change', { timeout: 60000 }, async t => {
  const f = await setup(t, { rotationReplyLoss: true }), { before } = await leaveAcceptedRotationPending(f);
  const pending = core.pendingRotationPathFor(f.config.historyFile), kept = readFileSync(pending);
  f.restoreNetwork(); f.proxies[0].witness.tamper = 'proof';
  const asked = f.proxies[0].requests.length;
  await assert.rejects(f.owner.flush(), error => error.code === 'WITNESS_UNAVAILABLE' || error.code === 'WITNESS_INVALID_RESPONSE');
  assert.ok(f.proxies[0].requests.length > asked, 'the witness was asked');
  assert.deepEqual([readFileSync(f.config.historyFile), readFileSync(pending)], [before, kept]);
});

test('staged shared witness queue: close delivers a missed emergency rotation before later heads', { timeout: 60000 }, async t => {
  const f = await setup(t, { count: 2, quorum: 2 }), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]), lagging = f.proxies[1];
  lagging.witness.down = true;
  const rotated = await f.owner.rotateOwnerKey({ emergency: true, reason: 'synthetic queue control' });
  const queued = JSON.parse(readFileSync(f.config.historyFile + '.witness.json', 'utf8'));
  assert.ok(queued.pending.some(item => item.kind === 'statement' && Object.keys(item.statements ?? {}).length > 0),
    'a real missed delivery queued its old-key signed statement');
  await shared.prepareWitness();
  const a = adapter(), accepted = await shared.run(operation('queued-delivery-control'), a.value, hooks());
  assert.equal(accepted.invocation.status, 'SUBMITTED', JSON.stringify(accepted)); assert.equal(a.calls, 1);
  const bytes = readFileSync(f.config.historyFile), keyEvents = lagging.witness.state.keyEventsReceived.length;
  const inspect = core.openHistoryStore(f.config.historyFile, { inspect: true, witness: false });
  let currentHead;
  try { currentHead = inspect.state().head; } finally { inspect.close(); }
  lagging.witness.down = false;
  await shared.close();
  assert.deepEqual(readFileSync(f.config.historyFile), bytes, 'delivery does not duplicate the already committed local rotation');
  assert.ok(lagging.witness.state.keyEventsReceived.length > keyEvents, 'close sent a real queued key-event request');
  assert.equal(lagging.witness.histories.get(historyId).epochs.at(-1).fromPosition, rotated.fromPosition);
  assert.equal(lagging.witness.latest(historyId).hash, currentHead.hash, 'rotation and its ordinary checkpoint head were delivered');
  const after = JSON.parse(readFileSync(f.config.historyFile + '.witness.json', 'utf8'));
  assert.equal(after.pending.length, 0);
  assert.equal(accepted.invocation.status, 'SUBMITTED'); assert.equal(a.calls, 1);
  assert.deepEqual(f.proxies.flatMap(proxy => proxy.failures), []);
});

for (const route of ['history', 'key-events', 'heads']) for (const window of ['headers-resolved', 'body-before', 'body-resolved']) for (const mutation of ['prefix', 'canonical-body', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness queue: ${mutation} at ${route}/${window} cannot append locally or reopen dispatch`, { timeout: 60000 }, async t => {
    const f = await setup(t, { count: 2, quorum: 2, transportInterception: true }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]), lagging = f.proxies[1];
    lagging.witness.down = true;
    await f.owner.rotateOwnerKey({ emergency: true, reason: 'synthetic queued response mutation' });
    const queued = JSON.parse(readFileSync(f.config.historyFile + '.witness.json', 'utf8'));
    assert.ok(queued.pending.some(item => item.kind === 'statement' && Object.keys(item.statements ?? {}).length > 0));
    await shared.prepareWitness();
    const a = adapter(), op = operation(`queue-submitted-${route}-${window}-${mutation}`);
    const accepted = await shared.run(op, a.value, hooks());
    assert.equal(accepted.invocation.status, 'SUBMITTED', JSON.stringify(accepted)); assert.equal(a.calls, 1);
    assert.equal(f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === op.intentId).length, 1);
    const entriesBefore = lagging.witness.entries.length;
    lagging.witness.down = false; let injected = false, bytesAfter;
    const responsePath = `/v1/histories/${historyId}` + (route === 'history' ? '' : `/${route}`);
    f.armTransport(window, () => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') {
        const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
        const before = statSync(path, { bigint: true }), raw = readFileSync(path); raw[10] ^= 1;
        writeFileSync(path, raw); utimesSync(path, second, second);
        assert.equal(statSync(path, { bigint: true }).size, before.size);
        assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
      } else if (mutation === 'canonical-body') mutateCanonicalBody(path);
      else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    }, responsePath, lagging.url);
    let closeError;
    try { await shared.close(); } catch (error) { closeError = error; }
    assert.equal(injected, true, 'mutation ran at the restored lagging witness response, not the healthy witness');
    assert.deepEqual(f.interceptedTransport.map(entry => entry.path), [responsePath]);
    assert.deepEqual(f.proxies.flatMap(proxy => proxy.failures), []);
    assert.equal(readFileSync(f.config.historyFile).equals(bytesAfter), true, 'delivery cannot append any new local event after tamper');
    await assert.rejects(shared.run(operation(`queue-closed-${window}-${mutation}`), a.value, hooks()), error => error.code === 'READ_UNAVAILABLE');
    assert.equal(a.calls, 1, 'the earlier accepted submission is never redispatched');
    assert.equal(accepted.invocation.status, 'SUBMITTED', 'later queue trouble cannot recall the established canonical outcome');
    let reopenError;
    if (mutation === 'canonical-body') {
      let reopened;
      try { reopened = await openGatewaySharedCore(f.local); } catch (error) { reopenError = error; }
      await reopened?.close().catch(() => {});
      assert.ok(['INVALID_HISTORY', 'ROLLBACK_DETECTED'].includes(reopenError?.code),
        'a new handle must reject parseable but altered signed content, even if close returned successfully');
      assert.equal(readFileSync(f.config.historyFile).equals(bytesAfter), true);
    }
    // Delivery concerns an already committed owner rotation. Record whether
    // pre-signed remote work proceeded; do not pretend that it was recalled.
    console.log(JSON.stringify({ queuedDeliveryMutation: mutation, route, window, closeError: closeError?.code ?? null,
      canonicalBefore: 'SUBMITTED', canonicalAfter: accepted.invocation.status, localAppendBytes: 0,
      adapterCallsBefore: 1, adapterCallsAfter: a.calls, additionalAdapterCalls: a.calls - 1,
      ...(mutation === 'canonical-body' ? { jsonSyntaxValid: true, genesisUnchanged: true, freshOpenError: reopenError.code } : {}),
      remoteEntriesDelta: lagging.witness.entries.length - entriesBefore }));
  });
}

for (const window of ['headers-resolved', 'body-before', 'body-resolved']) for (const mutation of ['prefix', 'canonical-body', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness recovery: ${mutation} at ${window} cannot append the pending rotation`, { timeout: 60000 }, async t => {
    const f = await setup(t, { rotationReplyLoss: true, transportInterception: true }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    const { record, historyId } = await leaveAcceptedRotationPending(f);
    f.restoreNetwork(); let injected = false, bytesAfter; const a = adapter();
    f.armTransport(window, () => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') {
        const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
        const before = statSync(path, { bigint: true }), raw = readFileSync(path); raw[10] ^= 1;
        writeFileSync(path, raw); utimesSync(path, second, second);
        assert.equal(statSync(path, { bigint: true }).size, before.size);
        assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
      } else if (mutation === 'canonical-body') mutateCanonicalBody(path);
      else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    }, `/v1/histories/${historyId}`);
    let result, error;
    try { await shared.prepareWitness(); result = await shared.run(operation(`recovery-${window}-${mutation}`), a.value, hooks()); }
    catch (caught) { error = caught; }
    assert.equal(injected, true); assert.equal(a.calls, 0);
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    assert.deepEqual(f.proxies[0].failures, []);
    const finalBytes = readFileSync(f.config.historyFile);
    console.log(JSON.stringify({ recoveryAppendCheck: mutation, window, beforeBytes: bytesAfter.length, afterBytes: finalBytes.length,
      appendedBytes: finalBytes.length - bytesAfter.length, error: error?.code, adapterCalls: a.calls }));
    assert.equal(finalBytes.equals(bytesAfter), true, 'neither prepared rotation nor staged operation may append after tamper');
    console.log(JSON.stringify({ recoveryMutation: mutation, window, error: error?.code, status: result?.status,
      ...(mutation === 'canonical-body' ? { jsonSyntaxValid: true, genesisUnchanged: true } : {}),
      pendingEventId: record.event.id, adapterCalls: a.calls }));
  });
}

async function growUnrelatedWitnessHistory(f) {
  const other = await core.createLocalAttemptOwner({ ...f.config,
    historyFile: join(dirname(f.config.historyFile), 'unrelated.jsonl'), owner: 'independent-owner',
    witness: { witnesses: f.proxies.map(p => ({ url: p.url, verifierKey: p.verifierKey })),
      quorum: 1, mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 } });
  try { await other.createAgent({ id: 'unrelated-log-growth' }); await other.flush(); }
  finally { other.close(); }
}

test('staged shared witness promotion: owner key rotation on an open shared handle preserves dispatch', { timeout: 60000 }, async t => {
  const f = await setup(t), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  const before = f.proxies[0].witness.state.keyEventsReceived.length;
  await f.owner.rotateOwnerKey(); await f.owner.flush();
  assert.ok(f.proxies[0].witness.state.keyEventsReceived.length > before, 'the real witness received the owner-key event');
  await tick(); await shared.prepareWitness();
  h2Trace.length = 0; const a = adapter(), op = operation('promoted-owner-key');
  const result = await shared.run(op, a.value, hooks());
  assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(a.calls, 1);
  assert.deepEqual(h2Trace.filter(entry => entry.kind === 'VALIDATE').map(entry => entry.name), ['V1', 'V2']);
  assert.equal(f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === op.intentId).length, 1);
  assert.deepEqual(f.proxies[0].failures, []);
});

for (const window of ['headers-resolved', 'body-before', 'body-resolved']) for (const mutation of ['prefix', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness promotion: ${mutation} at ${window} after rotation refuses dispatch`, { timeout: 60000 }, async t => {
    const f = await setup(t, { transportInterception: true }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    const keyEventsBefore = f.proxies[0].witness.state.keyEventsReceived.length;
    await f.owner.rotateOwnerKey(); await f.owner.flush();
    assert.ok(f.proxies[0].witness.state.keyEventsReceived.length > keyEventsBefore);
    const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]);
    await tick(); let injected = false, bytesAfter; const a = adapter();
    f.armTransport(window, () => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') {
        const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
        const before = statSync(path, { bigint: true }), raw = readFileSync(path); raw[10] ^= 1;
        writeFileSync(path, raw); utimesSync(path, second, second);
        assert.equal(statSync(path, { bigint: true }).size, before.size);
        assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
      } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    }, `/v1/histories/${historyId}`);
    let result, error;
    try { await shared.prepareWitness(); result = await shared.run(operation(`promotion-${window}-${mutation}`), a.value, hooks()); }
    catch (caught) { error = caught; }
    assert.equal(injected, true, 'the existing handle received a real post-rotation history response');
    assert.deepEqual(f.interceptedTransport.map(entry => entry.path), [`/v1/histories/${historyId}`]);
    assert.deepEqual(f.proxies[0].failures, []); assert.equal(a.calls, 0);
    assert.notEqual(result?.invocation?.status, 'SUBMITTED');
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    if (error !== undefined) assert.ok(['INVALID_HISTORY', 'ROLLBACK_DETECTED', 'ANCHOR_LOG_UNREADABLE', 'WITNESS_UNREADABLE'].includes(error.code),
      `an integrity refusal is required: ${error.code} ${error.message}`);
    assert.deepEqual(readFileSync(f.local.historyFile), bytesAfter);
    console.log(JSON.stringify({ postRotationMutation: mutation, window, error: error?.code, status: result?.status,
      keyEventDelivered: true, transport: f.interceptedTransport[0], adapterCalls: a.calls }));
  });
}

test('staged shared witness consistency: unrelated authenticated log growth preserves V1/V2', { timeout: 60000 }, async t => {
  const f = await setup(t), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  await growUnrelatedWitnessHistory(f); await tick();
  const from = f.proxies[0].requests.length;
  await shared.prepareWitness();
  assert.ok(f.proxies[0].requests.slice(from).some(request => request.path === '/v1/proofs/consistency'),
    'the target handle checked a real consistency proof after another history extended the log');
  h2Trace.length = 0; const a = adapter(), op = operation('consistency-control');
  const result = await shared.run(op, a.value, hooks());
  assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(a.calls, 1);
  assert.deepEqual(h2Trace.filter(entry => entry.kind === 'VALIDATE').map(entry => entry.name), ['V1', 'V2']);
  assert.equal(f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === op.intentId).length, 1);
  assert.deepEqual(f.proxies[0].failures, []);
});

for (const window of ['headers-resolved', 'body-before', 'body-resolved']) for (const mutation of ['prefix', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness consistency: ${mutation} at ${window} refuses before staged append`, { timeout: 60000 }, async t => {
    const f = await setup(t, { transportInterception: true }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await growUnrelatedWitnessHistory(f); await tick();
    let injected = false, bytesAfter; const a = adapter();
    f.armTransport(window, () => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') {
        const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
        const before = statSync(path, { bigint: true }), raw = readFileSync(path); raw[10] ^= 1;
        writeFileSync(path, raw); utimesSync(path, second, second);
        assert.equal(statSync(path, { bigint: true }).size, before.size);
        assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
      } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    }, '/v1/proofs/consistency');
    let result, error;
    try { await shared.prepareWitness(); result = await shared.run(operation(`consistency-${window}-${mutation}`), a.value, hooks()); }
    catch (caught) { error = caught; }
    assert.equal(injected, true, 'mutation ran at the real consistency-proof response, not an earlier history response');
    assert.deepEqual(f.interceptedTransport.map(entry => entry.path), ['/v1/proofs/consistency']);
    assert.deepEqual(f.proxies[0].failures, [], 'authenticated server responses were forwarded without transport substitution');
    assert.equal(a.calls, 0); assert.notEqual(result?.invocation?.status, 'SUBMITTED');
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    if (error !== undefined) assert.ok(['INVALID_HISTORY', 'ROLLBACK_DETECTED', 'ANCHOR_LOG_UNREADABLE', 'WITNESS_UNREADABLE'].includes(error.code),
      `an integrity refusal is required, not an unrelated exception: ${error.code} ${error.message}`);
    assert.deepEqual(readFileSync(f.local.historyFile), bytesAfter, 'no staged declaration, admission or outcome follows mutation');
    console.log(JSON.stringify({ consistencyProofMutation: mutation, window, error: error?.code, status: result?.status,
      transport: f.interceptedTransport[0], adapterCalls: a.calls }));
  });
}

test('staged shared witness: real HTTP control retains V1/V2, one call and one consumption', { timeout: 60000 }, async t => {
  const f = await setup(t), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  await tick(); const requests = f.proxies[0].requests.length; await shared.prepareWitness();
  assert.ok(f.proxies[0].requests.length > requests, 'the preparation performed actual HTTP');
  h2Trace.length = 0; const a = adapter(), op = operation('witness-control');
  const result = await shared.run(op, a.value, hooks());
  assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(a.calls, 1);
  assert.deepEqual(h2Trace.filter(x => x.kind === 'VALIDATE').map(x => x.name), ['V1', 'V2']);
  assert.equal(f.owner.exportHistory().filter(e => e.type === 'TRANSACTION_INTENT_CONSUMED' && e.data.intentId === op.intentId).length, 1);
});

for (const phase of ['open', 'prepare']) for (const mutation of ['prefix', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness: ${mutation} during actual ${phase} HTTP refuses without history append`, { timeout: 60000 }, async t => {
    const f = await setup(t); let shared, injected = false, bytesAfter; const a = adapter();
    t.after(() => shared?.close().catch(() => {}));
    if (phase === 'prepare') shared = await openGatewaySharedCore(f.local);
    await tick();
    f.proxies[0].arm(() => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') { const old = statSync(path), raw = readFileSync(path); raw[10] ^= 1; writeFileSync(path, raw); utimesSync(path, old.atime, old.mtime); }
      else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    });
    let result, error;
    try {
      if (phase === 'open') shared = await openGatewaySharedCore(f.local);
      else await shared.prepareWitness();
      result = await shared.run(operation(`http-${phase}-${mutation}`), a.value, hooks());
    } catch (caught) { error = caught; }
    assert.equal(injected, true, 'the real HTTP request reached the armed proxy');
    assert.deepEqual(f.proxies[0].failures, [], 'the response proxy must not substitute a transport/setup failure');
    assert.equal(a.calls, 0); assert.notEqual(result?.invocation?.status, 'SUBMITTED');
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    assert.deepEqual(readFileSync(f.local.historyFile), bytesAfter, 'no history append followed the in-flight mutation');
  });
}

for (const unavailable of [1, 2]) test(`staged shared witness: 2-of-3 quorum with ${unavailable} unavailable`, { timeout: 60000 }, async t => {
  const f = await setup(t, { count: 3, quorum: 2 }), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  for (const p of f.proxies.slice(0, unavailable)) p.witness.down = true;
  await tick(); const before = readFileSync(f.local.historyFile), a = adapter(); let result, error;
  try { await shared.prepareWitness(); result = await shared.run(operation(`quorum-${unavailable}`), a.value, hooks()); } catch (caught) { error = caught; }
  if (unavailable === 1) { assert.equal(error, undefined); assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(a.calls, 1); }
  else { assert.equal(error?.code, 'WITNESS_UNAVAILABLE'); assert.equal(a.calls, 0); assert.deepEqual(readFileSync(f.local.historyFile), before); }
});

test('staged shared witness: sticky refusal before run rejects before declaration or admission', { timeout: 60000 }, async t => {
  const f = await setup(t), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  f.proxies[0].witness.rejectHeads = 'HEAD_REFUSED_BY_TEST';
  await assert.rejects(f.owner.createAgent({ id: 'triggers-witness-refusal' }), e => e.code === 'COMMITTED_WITH_FINDING');
  const before = readFileSync(f.local.historyFile), a = adapter(); let result, error;
  try { await shared.prepareWitness(); result = await shared.run(operation('sticky-refused'), a.value, hooks()); } catch (caught) { error = caught; }
  assert.equal(a.calls, 0); assert.deepEqual(readFileSync(f.local.historyFile), before);
  assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
});


test('staged shared witness: refusal arriving after dispatch does not suppress the signed consumption record', { timeout: 60000 }, async t => {
  // Isolate the sticky initiation gate from requireOnOpen's independent read
  // availability gate. This is the existing RECORDS-versus-INITIATES contract.
  const f = await setup(t, { requireOnOpen: false }), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close()); const simulator = core.createSimulatedAdapter(), op = operation('refusal-after-dispatch'); let calls = 0;
  const result = await shared.run(op, { adapterProfile: simulator.adapterProfile,
    async submit(input) {
      calls++;
      // V1 protects synchronous entry; owner work starts only after it unlocks.
      await Promise.resolve(); f.proxies[0].witness.rejectHeads = 'HEAD_REFUSED_BY_TEST';
      await assert.rejects(f.owner.createAgent({ id: 'post-dispatch-refusal' }), e => e.code === 'COMMITTED_WITH_FINDING');
      return simulator.submit(input);
    }, reconcile(input) { return simulator.reconcile(input); },
  }, hooks());
  assert.equal(calls, 1); assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result));
  assert.equal(result.invocation.recorded, true);
  assert.equal(f.owner.exportHistory().filter(e => e.type === 'TRANSACTION_INTENT_CONSUMED' && e.data.intentId === op.intentId).length, 1);
  assert.deepEqual(f.proxies[0].failures, []);
});


for (const phase of ['open', 'prepare']) for (const window of ['headers-resolved', 'body-before', 'body-resolved']) for (const mutation of ['prefix', 'torn-tail', 'head', 'anchors', 'witness']) {
  test(`staged shared witness client: ${mutation} at ${window} during ${phase}`, { timeout: 60000 }, async t => {
    const f = await setup(t, { transportInterception: true }); let shared, injected = false, bytesAfter;
    t.after(() => shared?.close().catch(() => {}));
    if (phase === 'prepare') shared = await openGatewaySharedCore(f.local);
    f.armTransport(window, () => {
      injected = true; const path = f.local.historyFile;
      if (mutation === 'prefix') {
        const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
        const before = statSync(path, { bigint: true }), raw = readFileSync(path); raw[10] ^= 1; writeFileSync(path, raw); utimesSync(path, second, second);
        assert.equal(statSync(path, { bigint: true }).size, before.size); assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs);
      } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    });
    const a = adapter(); let result, error;
    try {
      if (phase === 'open') shared = await openGatewaySharedCore(f.local);
      else await shared.prepareWitness();
      result = await shared.run(operation(`client-${phase}-${window}-${mutation}`), a.value, hooks());
    } catch (caught) { error = caught; }
    assert.equal(injected, true); assert.equal(f.interceptedTransport.length, 1);
    assert.equal(f.interceptedTransport[0].window, window);
    assert.deepEqual(f.proxies[0].failures, [], 'actual signed HTTP response forwarding must not be replaced by a proxy failure');
    assert.equal(a.calls, 0); assert.notEqual(result?.invocation?.status, 'SUBMITTED');
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    assert.deepEqual(readFileSync(f.local.historyFile), bytesAfter, 'no history append after mutation at the client transport await');
    console.log(JSON.stringify({ phase, mutation, transport: f.interceptedTransport[0], error: error?.code, status: result?.status }));
  });
}

// MR-217(2): load-proof witness timing. The witness session reads its two clocks through the live test seams (WITNESS_CLOCK).
// Here they follow the real clocks, except that they stand still while a witness check runs (WitnessSession.check, from its
// call until it settles): time a loaded machine spends inside a check (a slow answer, a descheduled VM, a slow side-file
// write) never ages an answer, so the renewal's decision does not depend on load. Inside a check the clocks move only by what
// a test adds: pass(ms) moves both, stepWall(ms) the wall clock alone (a wall-clock step, or a machine suspend as it looks to
// this process). learnedSince(url, from) waits until the session records an answer from that witness.
// A tree without the seam (2c9f14e7, for the base contrasts) gets undefined, and its tests run on the real clocks as before.
function witnessClock(t, { onCheckEnd } = {}) {
  if (typeof SEAMS.setWitnessClockForTests !== 'function') return undefined;
  let monoOffset = 0, wallOffset = 0, frozen, depth = 0, held = false;
  const learns = [], waiters = new Set();
  const sameOrigin = (a, b) => new URL(a).origin === new URL(b).origin;
  const clock = {
    mono: () => frozen !== undefined ? frozen.mono : performance.now() + monoOffset,
    wall: () => frozen !== undefined ? frozen.wall : Date.now() + wallOffset,
    pass(ms) { if (frozen !== undefined) { frozen.mono += ms; frozen.wall += ms; } else { monoOffset += ms; wallOffset += ms; } },
    stepWall(ms) { if (frozen !== undefined) frozen.wall += ms; else wallOffset += ms; },
    // MR-413 (gate69 round 3, Windows): from hold() on, the witness clocks move only by pass() and stepWall(), so a slow machine
    // cannot expire the view on its own; the stall a test plans is then the only expiry.
    hold() { if (!held) { held = true; frozen ??= { mono: clock.mono(), wall: clock.wall() }; } },
    get learnCount() { return learns.length; },
    learnedSince(url, from) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { waiters.delete(check); reject(new Error(`no answer from ${url} was recorded`)); }, 30000);
        const check = () => { if (learns.slice(from).some(u => sameOrigin(u, url))) { waiters.delete(check); clearTimeout(timer); resolve(); } };
        waiters.add(check); check();
      });
    },
  };
  SEAMS.setWitnessClockForTests({ mono: clock.mono, wall: clock.wall, learned: url => { learns.push(url); for (const waiter of [...waiters]) waiter(); } });
  const original = WitnessSession.prototype.check;
  WitnessSession.prototype.check = async function (...args) {
    if (depth++ === 0 && !held) frozen = { mono: clock.mono(), wall: clock.wall() };
    try { return await original.apply(this, args); }
    finally {
      if (--depth === 0) {
        try { onCheckEnd?.(); }
        finally { if (!held) { monoOffset = frozen.mono - performance.now(); wallOffset = frozen.wall - Date.now(); frozen = undefined; } }
      }
    }
  };
  t.after(() => { WitnessSession.prototype.check = original; SEAMS.setWitnessClockForTests(undefined); });
  return clock;
}

// The writer-lock waits on the gateway's shared core (Builder, 27 Nov 2026; the trial 02 OUTCOME_UNKNOWN; Coordinator rulings
// 20261127T004846Z and 20261127T012942Z; r14's findings). Another live process holds the history's writer lock
// (support/writer-lock-holder.mjs) from a trigger point; the release is armed once the first refused entry is seen at its
// named wait. After any wait the entry restarts from its prepare step, so a short hold ends SUBMITTED.
// releaseMs null: the lock is never released (held until the run returns).
async function sharedContended(t, { trigger, wait, releaseMs = 200, setupOptions = { count: 2, quorum: 2, transportInterception: true }, queued = true, op, runHooks, onEach }) {
  const f = await setup(t, setupOptions), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const holder = await writerLockHolder(t), seen = [];
  t.after(() => setH2AwaitHook(undefined));
  if (queued) {
    f.proxies[1].witness.down = true;
    await f.owner.rotateOwnerKey({ emergency: true, reason: 'synthetic queued response mutation' });
  }
  await shared.prepareWitness();
  let armed = true, waiting = false;
  setH2AwaitHook(name => { seen.push(name); onEach?.(name);
    if (armed && name.startsWith(trigger)) { armed = false; holder.hold(f.config.historyFile); }
    if (!waiting && name === wait && holder.isHolding(f.config.historyFile)) { waiting = true; if (releaseMs !== null) holder.releaseAfter(f.config.historyFile, releaseMs); }
    return undefined; });
  const a = adapter(), operationIn = op ?? operation('busy-lock-' + wait + '-' + (releaseMs ?? 'held'));
  const started = performance.now(), result = await shared.run(operationIn, a.value, runHooks ?? hooks()), ended = performance.now(), elapsedMs = Math.round(ended - started);
  setH2AwaitHook(undefined); holder.release(f.config.historyFile);
  const consumed = f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === operationIn.intentId).length;
  const waits = seen.filter(name => name === wait).length;
  console.log(JSON.stringify({ trigger, wait, releaseMs: releaseMs ?? null, status: result.invocation?.status ?? result.status, adapterCalls: a.calls, consumed, elapsedMs, waits }));
  return { f, shared, holder, a, result, consumed, seen, waits, started, ended, elapsedMs, op: operationIn };
}
for (const [site, trigger, wait] of [['the record prepare', 'upstream', 'record-prepare-lock-wait'], ['the record append', 'settlement-sign', 'record-append-lock-wait']]) {
  test(`outcome record: a writer lock another live process holds at ${site} is waited for at ${wait}; run() answers SUBMITTED and the consumption is recorded once`, { timeout: 60000 }, async t => {
    const r = await sharedContended(t, { trigger, wait });
    assert.ok(r.waits > 0, 'the record entry met the busy lock');
    assert.equal(r.result.invocation.status, 'SUBMITTED', JSON.stringify(r.result.invocation)); assert.equal(r.a.calls, 1); assert.equal(r.consumed, 1);
    if (wait === 'record-append-lock-wait') assert.ok(r.seen.filter(n => n === 'settlement-sign').length >= 2, 'the record was prepared and signed again after the wait');
  });
}
// rc.3.2 (Astra 20261214T085500Z, test-only; as admission-dispatch-boundary's bound test, 69f97d97). The bound is shown by the
// run's own budget and its MR-474 timer cause, not by a clock read around run() (writer-wait.ts:246-254: a pause to the budget's
// end ended by its timer is the budget spent, whatever performance.now() reads just after). The time around run() is printed
// only. Observed from the test side (no product instrumentation): at each writer-lock wait of the record (record-append-, then
// after the restart record-prepare-lock-wait), the run's own budget (writerBudget() inside the run) and the pause timer
// waitForWriterTurn arms next: its ms, the clock when it was armed and whether it fired.
function lockPauses(t) {
  const realSetTimeout = globalThis.setTimeout, waits = [];
  let next = false;
  const restore = () => { globalThis.setTimeout = realSetTimeout; };
  t.after(restore);
  globalThis.setTimeout = (fn, ms, ...rest) => {
    if (!next) return realSetTimeout(fn, ms, ...rest);
    const pause = { ms, armedAt: performance.now(), fired: false };
    next = false; waits.at(-1).pause = pause;
    return realSetTimeout((...args) => { pause.fired = true; return fn(...args); }, ms, ...rest);
  };
  return { waits, restore, onEach(name) {
    if (!name.endsWith('-lock-wait')) return;
    // waitForWriterTurn arms its pause synchronously after this hook, or returns without one (its budget already spent).
    waits.push({ name, inBudget: inWriterBudget(), budget: writerBudget(), at: performance.now(), pause: undefined });
    next = true; queueMicrotask(() => { next = false; });
  } };
}
// The bound's evidence, each part its own assertion. (1) A positive observed wait: record-append-lock-wait was met and every
// pause at a lock wait ran until its timer fired. (2) The configured bound: one budget for the run, WRITER_LOCK_WAIT_MS
// (5,000 ms) from the run's start (created after `started`, before the first wait). (3) Its exhaustion: a timer observation
// (MR-474; the last pause was armed to the budget's end, ms >= deadline - armedAt, and its timer fired; armedAt is read after
// the product's own `left`) or a deadline reached by return (the product's clock-decided branches, writer-wait.ts:255 and
// writerBudgetSpent: a read taken after run() returned, so after the product's deciding read, is at or past the deadline).
// An immediate refusal fails (1); a wait that ends short of the budget fails (3) unless that clock had itself reached the
// deadline (a test that fakes the clock after a real short wait therefore passes (3): the short-wait limitation).
function assertRecordBoundSpent(r, pauses) {
  const armed = pauses.waits.filter(w => w.pause !== undefined), last = armed.at(-1)?.pause;
  assert.ok(r.waits > 0, 'the record append met the busy lock at record-append-lock-wait: ' + r.waits);
  assert.ok(armed.length > 0 && armed.every(w => w.pause.fired), 'a positive observed wait: each lock-wait pause ran until its timer fired: ' + JSON.stringify(pauses.waits.map(w => w.pause)));
  assert.equal(WRITER_LOCK_WAIT_MS, 5000, 'the configured writer-lock bound is 5,000 ms');
  const budget = pauses.waits[0].budget;
  assert.ok(pauses.waits.every(w => w.inBudget && w.budget === budget), "every lock wait ran in the run's one budget");
  assert.ok(budget.deadline >= r.started + WRITER_LOCK_WAIT_MS && budget.deadline <= pauses.waits[0].at + WRITER_LOCK_WAIT_MS, "the run's budget is WRITER_LOCK_WAIT_MS from the run's start: " + JSON.stringify({ deadline: budget.deadline, started: r.started, firstWait: pauses.waits[0].at }));
  const timer = last.ms >= budget.deadline - last.armedAt, byReturn = r.ended >= budget.deadline;
  assert.ok(timer || byReturn, 'the budget was spent: a timer observation (the last pause armed to its end, ended by its timer) or the deadline reached by return: ' + JSON.stringify({ lastPauseMs: last.ms, leftAtArming: budget.deadline - last.armedAt, endedBeforeDeadlineMs: budget.deadline - r.ended }));
  return { cause: timer ? 'timer observation' : 'deadline reached by return', lastWait: armed.at(-1).name, lastPauseMs: last.ms, leftAtArming: budget.deadline - last.armedAt, pauses: armed.length };
}
test('outcome record: a writer lock held past the bound is answered OUTCOME_UNKNOWN after the 5 s wait, with no consumption and one adapter call', { timeout: 60000 }, async t => {
  const pauses = lockPauses(t);
  const r = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, onEach: pauses.onEach });
  pauses.restore();
  t.diagnostic('time around run() (printed, not a criterion): ' + (r.ended - r.started) + ' ms; waits at record-append-lock-wait: ' + r.waits);
  const evidence = assertRecordBoundSpent(r, pauses);
  t.diagnostic('budget spent: ' + evidence.cause + '; last pause ' + evidence.lastPauseMs + ' ms at ' + evidence.lastWait + ' armed with ' + evidence.leftAtArming + ' ms left; ' + evidence.pauses + ' pauses');
  assert.equal(r.result.invocation.status, 'OUTCOME_UNKNOWN', 'the outcome is unknown');
  assert.equal(r.result.invocation.reason, 'The acknowledgment or simulator no-effect outcome could not be durably recorded.', 'the not-recorded reason');
  assert.equal(r.a.calls, 1, 'one adapter call');
  assert.equal(r.consumed, 0, 'no consumption recorded');
});
// CONTRAST (as the admission test's): the same answer given at once fails the bound's evidence. performance.now() jumps past
// the budget (test-side only) at the named point: at 'settlement-sign' the record is refused before any wait; at
// 'record-append-lock-wait' at its first wait, before any pause. The old criterion (waits > 0 && elapsed >= 5000) passed the
// second.
for (const at of ['settlement-sign', 'record-append-lock-wait']) test(`outcome record CONTRAST: an answer forced at once (clock jump at ${at}) fails the bound's evidence`, { timeout: 60000 }, async t => {
  const realNow = performance.now, pauses = lockPauses(t);
  const restoreNow = () => { performance.now = realNow; };
  t.after(restoreNow);
  let jumped = false;
  const onEach = (name) => { pauses.onEach(name);
    if (!jumped && name.startsWith(at)) { jumped = true; const now = realNow.bind(performance); performance.now = () => now() + WRITER_LOCK_WAIT_MS + 1000; } };
  const r = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, onEach });
  restoreNow(); pauses.restore();
  assert.ok(jumped, 'the premise: the clock jumped at ' + at);
  assert.equal(r.result.invocation.status, 'OUTCOME_UNKNOWN', JSON.stringify(r.result.invocation));
  assert.equal(r.result.invocation.reason, 'The acknowledgment or simulator no-effect outcome could not be durably recorded.', 'the same not-recorded reason');
  assert.equal(r.a.calls, 1, 'one adapter call');
  assert.equal(r.consumed, 0, 'no consumption recorded');
  assert.equal(r.waits > 0 && (r.ended - r.started) >= 5000, at === 'record-append-lock-wait', 'the old criterion passes the answer at the first wait: ' + JSON.stringify({ waits: r.waits, elapsedMs: r.ended - r.started }));
  const failing = at === 'settlement-sign' ? /the record append met the busy lock at record-append-lock-wait: 0/ : /a positive observed wait: each lock-wait pause ran until its timer fired: \[null\]/;
  assert.throws(() => assertRecordBoundSpent(r, pauses), (error) => error instanceof assert.AssertionError && failing.test(error.message), "the bound's evidence refuses an answer given at once");
});
// r14 finding 4: a healthy required witness (cacheMs 0) and a 1.6 s hold: the witness read is renewed before re-entry, so
// neither the dispatch start nor the record is refused by an expired read.
for (const [where, trigger, wait] of [['dispatch', 'coordinators/invokeStaged/invoke', 'dispatch-lock-wait'], ['settlement', 'settlement-sign', 'record-append-lock-wait']]) {
  test(`witness freshness: a healthy witness and a 1.6 s writer hold at the ${where} end SUBMITTED (the read is renewed before re-entry)`, { timeout: 60000 }, async t => {
    witnessClock(t); // MR-217(2): the hold still ages the answers (real time); a witness check's own duration does not
    const r = await sharedContended(t, { trigger, wait, releaseMs: 1600, setupOptions: {}, queued: false });
    assert.ok(r.waits > 0, 'the entry met the busy lock');
    assert.equal(r.result.invocation?.status, 'SUBMITTED', JSON.stringify(r.result)); assert.equal(r.a.calls, 1);
  });
}
// The recovery path: an earlier run's acknowledgment was not recorded (the lock held past the bound); the same operation with
// its dispatch marker present is reconciliation only. A busy lock at reconcile's QUERY read, or at the adapter wrapper's
// projection read, is waited for; the recovery is answered from the adapter, not OUTCOME_UNKNOWN.
for (const [site, trigger, wait] of [['the reconcile read', 'execution/localExecutionWithHooks/run/coordinator.reconcile:1', 'reconcile-lock-wait'],
  ['the adapter reconcile projection', 'coordinators/reconcile/withinPhase:1', 'reconcile-projection-lock-wait']]) {
  test(`reconcile: a writer lock another live process holds at ${site} is waited for at ${wait}; the recovery is answered, not OUTCOME_UNKNOWN`, { timeout: 60000 }, async t => {
    witnessClock(t); // MR-217(2): a witness check's own duration never ages its answers (load-proof)
    const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
    assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result)); assert.equal(first.a.calls, 1);
    const seen = []; let armed = true, waiting = false;
    setH2AwaitHook(name => { seen.push(name);
      if (armed && name === trigger) { armed = false; first.holder.hold(first.f.config.historyFile); }
      if (!waiting && name === wait && first.holder.isHolding(first.f.config.historyFile)) { waiting = true; first.holder.releaseAfter(first.f.config.historyFile, 200); }
      return undefined; });
    const second = await first.shared.run(first.op, first.a.value, { ...hooks(), noDispatchStart: () => false });
    setH2AwaitHook(undefined); first.holder.release(first.f.config.historyFile);
    console.log(JSON.stringify({ site, status: second.status, result: second.result?.status, waits: seen.filter(n => n === wait).length }));
    assert.ok(seen.includes(wait), 'the reconcile entry met the busy lock');
    assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
    assert.notEqual(second.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(second.result));
    assert.equal(first.a.calls, 1, 'reconciliation never submits again');
  });
}

// MR-298 (race297, red first): the witness read expires between the coordinator's renewal and the adapter wrapper's projection
// read (the window gate39 hit under load). The projection read is refused before the adapter is asked, so the recovery renews
// once and is answered; the adapter's reconcile runs once and nothing is submitted again.
test('reconcile (race297): a witness read that expires just before the adapter projection read is renewed once and the recovery is answered; the adapter is asked once', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result)); assert.equal(first.a.calls, 1);
  clock.hold(); // the planned expiries are the only expiries (pre93 race297: a natural expiry on a loaded VM spent the operation's renewal at the open entry)
  let reconcileCalls = 0, expired = 0; const seen = [];
  const base = first.a.value, counted = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { reconcileCalls++; return base.reconcile(input); } };
  setH2AwaitHook(name => { seen.push(name); if (expired === 0 && name === 'coordinators/reconcile/withinPhase:1') { expired++; clock.pass(1500); } return undefined; });
  const second = await first.shared.run(first.op, counted, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'red', status: second.status, result: second.result?.status, reason: second.result?.reason, reconcileCalls, submits: first.a.calls, seen }));
  assert.equal(expired, 1, 'the witness read was expired once, just before the projection read');
  assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
  assert.notEqual(second.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(second.result));
  assert.equal(reconcileCalls, 1, 'the adapter reconcile ran once');
  assert.equal(first.a.calls, 1, 'reconciliation never submits again');
});

// MR-298 contrasts: (1) an error from the adapter's own reconcile (an effect may have happened) is never retried, even when it
// looks like a witness refusal: OUTCOME_UNKNOWN, the adapter asked once; (2) the renewal is spent once: a read that expires
// again before the second projection read is OUTCOME_UNKNOWN, with the adapter never asked and exactly two projection attempts.
test('reconcile (race297 contrasts): an adapter-raised refusal stays OUTCOME_UNKNOWN; a second expiry, a forged refusal, an expiry past the deadline, an adapter-thrown lock refusal and a pause past the deadline before the adapter call are not retried', { timeout: 150000 }, async t => {
  const clock = witnessClock(t);
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN');
  clock.hold(); // the planned expiries are the only expiries (pre93 race297: a natural expiry on a loaded VM spent the operation's renewal at the open entry)
  const base = first.a.value;
  let calls1 = 0;
  const raising = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); },
    reconcile() { calls1++; throw Object.assign(new Error('adapter-side refusal after its call'), { code: 'WITNESS_UNAVAILABLE', detail: { reason: 'NOT_CHECKED' } }); } };
  const r1 = await first.shared.run(first.op, raising, { ...hooks(), noDispatchStart: () => false });
  console.log(JSON.stringify({ race297: 'contrast-adapter', status: r1.status, result: r1.result?.status, calls1 }));
  assert.equal(r1.status, 'RECONCILIATION_ONLY'); assert.equal(r1.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r1.result));
  assert.equal(calls1, 1, 'the adapter-raised refusal is not retried');
  let calls2 = 0, phases = 0; const seen = [];
  const counted = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { calls2++; return base.reconcile(input); } };
  setH2AwaitHook(name => { seen.push(name); if (name === 'coordinators/reconcile/withinPhase:1') { phases++; clock.pass(1500); } return undefined; });
  const r2 = await first.shared.run(first.op, counted, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'contrast-twice', status: r2.status, result: r2.result?.status, calls2, phases, seen }));
  assert.equal(r2.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r2.result));
  assert.equal(phases, 2, 'one renewal, one retry, no more'); assert.equal(calls2, 0, 'the adapter was never asked');
  // MR-298 review fixes: (3) an adapter that throws the wrapper's error class itself (unbranded) is not retried;
  // (4) an expiry after the operation's deadline is not retried, even though the lock was never contended.
  const { ProjectionWitnessExpired, WriterLockRefused, claimWrapperBrands, isWrapperProjectionWitnessExpired, isWrapperLockRefused } = await import('../src/writer-wait.ts');
  const late = claimWrapperBrands();
  assert.equal(isWrapperProjectionWitnessExpired(late.expired(new Error('late claim'))), false, 'the brands are handed out once (execution.ts took them at load): a later claim brands nothing');
  assert.equal(isWrapperLockRefused(late.lockRefused('late claim')), false);
  let calls3 = 0;
  const forging = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile() { calls3++; throw new ProjectionWitnessExpired(new Error('forged')); } };
  const r3 = await first.shared.run(first.op, forging, { ...hooks(), noDispatchStart: () => false });
  assert.equal(r3.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r3.result)); assert.equal(calls3, 1, 'an unbranded instance from the adapter is not retried');
  let calls4 = 0, phases4 = 0;
  const counted4 = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { calls4++; return base.reconcile(input); } };
  setH2AwaitHook(name => { if (name === 'coordinators/reconcile/withinPhase:1') { phases4++; clock.pass(1500); if (phases4 === 1) return new Promise(resolve => setTimeout(resolve, 5200)); } return undefined; });
  const r4 = await first.shared.run(first.op, counted4, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'contrast-deadline', result: r4.result?.status, calls4, phases4 }));
  assert.equal(r4.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r4.result)); assert.equal(phases4, 1, 'no retry after the deadline'); assert.equal(calls4, 0);
  // MR-299: (5) an adapter that throws WriterLockRefused after its effect is not retried as a lock wait; (6) a pause after the
  // retry's checks (here the h2 hook before the adapter wrapper) that crosses the deadline is caught by the check inside the
  // wrapper, immediately before the adapter call: OUTCOME_UNKNOWN, the adapter never asked.
  let calls5 = 0;
  const lockThrowing = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile() { calls5++; throw new WriterLockRefused('adapter-side, after its effect'); } };
  const r5 = await first.shared.run(first.op, lockThrowing, { ...hooks(), noDispatchStart: () => false });
  console.log(JSON.stringify({ race297: 'contrast-lock-refused', result: r5.result?.status, calls5 }));
  assert.equal(r5.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r5.result)); assert.equal(calls5, 1, 'an adapter-thrown WriterLockRefused is not retried');
  let calls6 = 0, phases6 = 0;
  const counted6 = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { calls6++; return base.reconcile(input); } };
  setH2AwaitHook(name => { if (name === 'coordinators/reconcile/withinPhase:1') { phases6++; if (phases6 === 1) clock.pass(1500); else return new Promise(resolve => setTimeout(resolve, 5200)); } return undefined; });
  const r6 = await first.shared.run(first.op, counted6, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'contrast-deadline-in-wrapper', result: r6.result?.status, calls6, phases6 }));
  assert.equal(r6.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r6.result)); assert.equal(phases6, 2); assert.equal(calls6, 0, 'the deadline check right before the adapter call held');
  // MR-299 (2): the expiry-triggered renewal is bounded by the remaining writer budget: a renewal held past it (the h2 hook at
  // witness/renew-read) is abandoned at the deadline and answered OUTCOME_UNKNOWN, the adapter never asked.
  let calls7 = 0, expired7 = 0;
  const counted7 = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { calls7++; return base.reconcile(input); } };
  setH2AwaitHook(name => {
    if (name === 'coordinators/reconcile/withinPhase:1' && expired7 === 0) { expired7++; clock.pass(1500); }
    if (name === 'witness/renew-read' && expired7 === 1) { expired7++; return new Promise(resolve => setTimeout(resolve, 7000)); }
    return undefined; });
  const t7a = performance.now();
  const r7 = await first.shared.run(first.op, counted7, { ...hooks(), noDispatchStart: () => false });
  const ms7 = Math.round(performance.now() - t7a);
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'contrast-renewal-bound', result: r7.result?.status, calls7, ms7 }));
  assert.equal(r7.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(r7.result)); assert.equal(calls7, 0);
  assert.ok(ms7 < 6500, 'answered at the writer deadline, not after the held renewal: ' + ms7);
  assert.equal(first.a.calls, 1, 'reconciliation never submits again');
});

// MR-298 (race297, the QUERY window; the 50-run load test hit it once): the witness read expires before reconcile's QUERY read.
// QUERY comes before the adapter is asked, so the same single renewal applies; the recovery is answered.
test('reconcile (race297, QUERY): a witness read that expires before the QUERY read is renewed once and the recovery is answered', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN');
  clock.hold(); // the planned expiries are the only expiries (pre93 race297: a natural expiry on a loaded VM spent the operation's renewal at the open entry)
  let reconcileCalls = 0, expired = 0; const seen = [];
  const base = first.a.value, counted = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); }, reconcile(input) { reconcileCalls++; return base.reconcile(input); } };
  setH2AwaitHook(name => { seen.push(name); if (expired === 0 && name === 'execution/localExecutionWithHooks/run/coordinator.reconcile:1') { expired++; clock.pass(1500); } return undefined; });
  const second = await first.shared.run(first.op, counted, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined);
  console.log(JSON.stringify({ race297: 'query', status: second.status, result: second.result?.status, reason: second.result?.reason, reconcileCalls, seen }));
  assert.equal(expired, 1);
  assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
  assert.notEqual(second.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(second.result));
  assert.equal(reconcileCalls, 1); assert.equal(first.a.calls, 1, 'reconciliation never submits again');
});

// MR-464 (Coordinator ruling on race297 (c)): each OUTCOME_UNKNOWN branch of reconcile names its real cause, with the next step;
// "Retained adapter evidence is unavailable or invalid." stays only for the adapter's own error. One test per branch, exact text.
const MR464 = {
  secondExpiry: "The witness read expired again after this operation's one renewal was spent; the adapter was not asked and the recovery was not decided. Run the command again: a later reconcile answers.",
  deadline: "The operation's deadline passed before the adapter was asked; the recovery was not decided. Run the command again: a later reconcile answers.",
  projectionLock: "The history's writer lock stayed busy past the wait bound before the adapter was asked; the recovery was not decided. Run the command again: a later reconcile answers.",
  retained: 'Retained adapter evidence is unavailable or invalid.',
};
const RECONCILE_ENTRY = 'execution/localExecutionWithHooks/run/coordinator.reconcile:1', PROJECTION = 'coordinators/reconcile/withinPhase:1';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
/** The recovery run of an operation whose acknowledgment was not recorded; the witness clock held, so only planned expiries count. */
async function mr464Recovery(t, label, { expireAtOpen = false, hook, adapterReconcile } = {}) {
  const clock = witnessClock(t);
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result)); assert.equal(first.a.calls, 1);
  clock.hold();
  if (expireAtOpen) clock.pass(1500); // the view is expired when the run opens: the open entry spends the operation's one renewal
  let calls = 0; const seen = [], hf = first.f.config.historyFile;
  const base = first.a.value, counted = { adapterProfile: base.adapterProfile, submit(input) { return base.submit(input); },
    reconcile(input) { calls++; return adapterReconcile !== undefined ? adapterReconcile(input) : base.reconcile(input); } };
  setH2AwaitHook(name => { seen.push(name); return hook?.(name, { clock, holder: first.holder, hf }); });
  const started = performance.now();
  const second = await first.shared.run(first.op, counted, { ...hooks(), noDispatchStart: () => false });
  const ms = Math.round(performance.now() - started);
  setH2AwaitHook(undefined); if (first.holder.isHolding(hf)) first.holder.release(hf);
  console.log(JSON.stringify({ mr464: label, status: second.status, result: second.result?.status, reason: second.result?.reason, calls, ms, seen }));
  assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
  assert.equal(second.result?.status, 'OUTCOME_UNKNOWN', JSON.stringify(second.result));
  assert.equal(first.a.calls, 1, 'reconciliation never submits again');
  return { second, calls, seen, ms };
}
/** Fires once per name: the n-th call of a hook name, counted. */
const onceAt = (plan) => { const count = new Map(); return (name, ctx) => {
  const n = (count.get(name) ?? 0) + 1; count.set(name, n);
  const step = plan[name + '#' + n]; return step === undefined ? undefined : step(ctx);
}; };

test('MR-464 reconcile cause (projection, second expiry): the renewal spent at the open entry, then the projection read expires: the second expiry is named, the adapter not asked', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-second-expiry', { expireAtOpen: true, hook: onceAt({ [PROJECTION + '#1']: ({ clock }) => { clock.pass(1500); } }) });
  assert.equal(r.second.result.reason, MR464.secondExpiry); assert.equal(r.calls, 0);
  assert.ok(r.seen.indexOf('witness/renew-read') < r.seen.indexOf(RECONCILE_ENTRY), 'the open entry renewed before the reconcile');
});
test('MR-464 reconcile cause (projection, expiry past the deadline): a projection read that expires after the deadline is named as the deadline', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-expired-deadline', { hook: onceAt({ [PROJECTION + '#1']: ({ clock }) => { clock.pass(1500); return pause(5200); } }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
});
test('MR-464 reconcile cause (projection, renewal past the deadline): the projection read\'s renewal that does not finish by the deadline is named as the deadline', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-renewal-deadline', { hook: onceAt({ [PROJECTION + '#1']: ({ clock }) => { clock.pass(1500); }, 'witness/renew-read#1': () => pause(7000) }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
  assert.ok(r.ms < 6500, 'answered at the deadline, not after the held renewal: ' + r.ms);
});
test('MR-464 reconcile cause (projection, deadline before the adapter call): after a projection lock wait, a renewal that ends past the deadline is named as the deadline', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-deadline-before-call', { hook: onceAt({
    [PROJECTION + '#1']: ({ holder, hf }) => { holder.hold(hf); },
    'reconcile-projection-lock-wait#1': ({ holder, hf, clock }) => { holder.releaseAfter(hf, 200); clock.pass(1500); },
    'witness/renew-read#1': () => pause(5200) }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
  assert.ok(r.seen.includes('reconcile-projection-lock-wait'));
});
test('MR-464 reconcile cause (projection, deadline inside the wrapper): a pause after the retry\'s checks that crosses the deadline is named as the deadline, the adapter not asked', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-deadline-in-wrapper', { hook: onceAt({ [PROJECTION + '#1']: ({ clock }) => { clock.pass(1500); }, [PROJECTION + '#2']: () => pause(5200) }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
});
test('MR-464 reconcile cause (projection, busy lock past the bound): a projection read whose writer lock stays busy past the wait bound is named as that', { timeout: 60000 }, async t => {
  // The lock is busy at the projection read and the wait there reaches the deadline (the hook inside the wait); at the QUERY read
  // the same bound is named by its own existing text.
  const r = await mr464Recovery(t, 'projection-lock-bound', { hook: onceAt({ [PROJECTION + '#1']: ({ holder, hf }) => { holder.hold(hf); }, 'reconcile-projection-lock-wait#1': () => pause(5200) }) });
  assert.equal(r.second.result.reason, MR464.projectionLock); assert.equal(r.calls, 0);
  assert.ok(r.seen.includes('reconcile-projection-lock-wait'));
});
test('MR-464 reconcile cause (projection, the adapter\'s own error): an error from the adapter\'s reconcile keeps "Retained adapter evidence is unavailable or invalid."', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'projection-adapter-error', { adapterReconcile: () => { throw new Error('adapter-side failure after its call'); } });
  assert.equal(r.second.result.reason, MR464.retained); assert.equal(r.calls, 1);
});
test('MR-464 reconcile cause (QUERY, second expiry): the renewal spent at the open entry, then the QUERY read expires: the second expiry is named, not a missing admission', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'query-second-expiry', { expireAtOpen: true, hook: onceAt({ [RECONCILE_ENTRY + '#1']: ({ clock }) => { clock.pass(1500); } }) });
  assert.equal(r.second.result.reason, MR464.secondExpiry); assert.equal(r.calls, 0);
});
test('MR-464 reconcile cause (QUERY, expiry past the deadline): a QUERY read that expires after the deadline is named as the deadline, not a missing admission', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'query-expired-deadline', { hook: onceAt({ [RECONCILE_ENTRY + '#1']: ({ clock }) => { clock.pass(1500); return pause(5200); } }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
});
// pre97 finding (race, red 1 in 5 at 8f82ed66 and at the batch-2 tree, Linux full runs): #renewWithinBudget returns false only
// when its deadline timer won the race against the held renewal, but the QUERY path re-derived the cause afterwards with
// writerDeadlinePassed() (performance.now() >= deadline). A timer and performance.now() are separate clocks (a timer counts from
// the event loop's cached time), so when the timer fires the clock can still read just short of the deadline, and the cause fell
// through to the second expiry. This arm makes that gap certain: from the moment the deadline timer is set (while the renewal is
// held), performance.now() reads 20 ms behind, so the timer wins while a re-derived clock check still says "not yet".
test('MR-464 reconcile cause (QUERY, renewal past the deadline, the clock just short of the deadline when the timer fires): still named as the deadline', { timeout: 60000 }, async t => {
  const realNow = performance.now, realSetTimeout = globalThis.setTimeout;
  const restore = () => { performance.now = realNow; globalThis.setTimeout = realSetTimeout; };
  t.after(restore);
  let lagFrom;
  const lagAfterTheDeadlineTimer = () => { globalThis.setTimeout = (fn, ms, ...rest) => {
    const timer = realSetTimeout(fn, ms, ...rest);
    if (typeof ms === 'number' && ms > 500 && ms < 6000) { globalThis.setTimeout = realSetTimeout; lagFrom = ms; const now = realNow.bind(performance); performance.now = () => now() - 20; }
    return timer;
  }; };
  const r = await mr464Recovery(t, 'query-renewal-deadline-clock-lag', { hook: onceAt({ [RECONCILE_ENTRY + '#1']: ({ clock }) => { clock.pass(1500); },
    'witness/renew-read#1': () => { const held = pause(7000); lagAfterTheDeadlineTimer(); return held; } }) });
  restore();
  assert.ok(lagFrom !== undefined, 'the premise: the deadline timer was set while the renewal was held, and the clock lagged from then');
  assert.equal(r.second.result.reason, MR464.deadline, 'the deadline timer won: named as the deadline, whatever the clock reads then'); assert.equal(r.calls, 0);
  assert.ok(r.ms < 6500, 'answered at the deadline, not after the held renewal: ' + r.ms);
});
test('MR-464 reconcile cause (QUERY, renewal past the deadline): the QUERY read\'s renewal that does not finish by the deadline is named as the deadline', { timeout: 60000 }, async t => {
  const r = await mr464Recovery(t, 'query-renewal-deadline', { hook: onceAt({ [RECONCILE_ENTRY + '#1']: ({ clock }) => { clock.pass(1500); }, 'witness/renew-read#1': () => pause(7000) }) });
  assert.equal(r.second.result.reason, MR464.deadline); assert.equal(r.calls, 0);
  assert.ok(r.ms < 6500, 'answered at the deadline, not after the held renewal: ' + r.ms);
});

// r14b (Coordinator 20261127T024134Z), on the gateway's shared core, from r14b's probes.
// Invalid when a step was refused because the witness answer was too old (an answer counts for 1,000 ms) and the disk took those
// 1,000 ms since the last witness check began. The refusal itself is right; it only ends this row before its subject.
// Only the two messages of an answer that is too old count. The same code and reason also stand for a witness binding that changed or
// cannot be loaded, and that stays a finding.
// The normal figures are fixed: 72 calls in the check and 20 more up to the step that is refused; the most the 72 took, 44 ms (the
// 20 were not timed in quiet). Source: 20 quiet runs, 10 on each of Node 22.23.5 and 24.19.0, local disk, 24 December 2026, in ms:
// 16 20 18 21 15 19 18 16 16 44, then 22 16 17 14 17 17 17 19 18 18. The 44 stands alone; it was one slower round of the whole disk.
const CHECK_DISK = { calls: 92, ms: 44 };
const TOO_OLD = /^A current witness view was not established by renewal\.$|requires a remote witness check before it is read \(requireOnOpen\)/;
test('reconcile (A, r14b-5): an outcome another handle records while the projection read waits is answered as recorded; the adapter is not asked', { timeout: 45000 }, t => measured(t, async (t, m) => {
  const checks = [], check = WitnessSession.prototype.check;
  WitnessSession.prototype.check = async function (...args) {
    const window = { from: performance.now() }; checks.push(window);
    try { return await check.apply(this, args); } finally { window.to = performance.now(); }
  };
  t.after(() => { WitnessSession.prototype.check = check; });
  m.invalidIf(error => {
    if (error?.code !== 'WITNESS_UNAVAILABLE' || error.detail?.reason !== 'NOT_CHECKED' || !TOO_OLD.test(error.message) || checks.length === 0) return undefined;
    const from = checks.at(-1).from, to = performance.now(), disk = m.disk.between(from, to);
    return to - from >= 1000 && to - from - stallOf(disk, CHECK_DISK) < 1000 ? `a witness answer counts for 1,000 ms, and since the last witness check began ${inWords(disk)}` : undefined;
  });
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN');
  const peer = await openGatewaySharedCore(first.f.local);
  t.after(() => peer.close().catch(() => {}));
  const recovery = { ...hooks(), noDispatchStart: () => false }, empty = core.createSimulatedAdapter();
  let armed = true, didWait = false, added, recoveryCalls = 0;
  setH2AwaitHook(name => {
    if (armed && name === 'coordinators/reconcile/withinPhase:1') { armed = false; first.holder.hold(first.f.config.historyFile); }
    if (!didWait && name === 'reconcile-projection-lock-wait') { didWait = true; first.holder.release(first.f.config.historyFile);
      // MR-415 (5): as the gateway does (gateway.ts prepareWitness before run), so this run starts with a current witness read.
      return peer.prepareWitness().then(() => peer.run(first.op, first.a.value, recovery)).then(r => { added = { status: r.result?.status, recorded: r.result?.recorded }; }); }
    return undefined; });
  const result = await first.shared.run(first.op, { adapterProfile: empty.adapterProfile, submit: x => empty.submit(x), reconcile(x) { recoveryCalls += 1; return empty.reconcile(x); } }, recovery);
  setH2AwaitHook(undefined);
  assert.ok(didWait); assert.equal(added?.recorded, true);
  assert.equal(result.status, 'RECONCILIATION_ONLY'); assert.equal(result.result?.status, 'RETRY', JSON.stringify(result.result));
  assert.equal(recoveryCalls, 0, 'answered from the fresh query, without the adapter'); assert.equal(first.a.calls, 1);
  t.diagnostic(`${checks.length} witness checks; the most disk calls in one: ${inWords(checks.map(c => m.disk.between(c.from, c.to)).reduce((a, b) => (b.count > a.count ? b : a)))}`);
}));
test('dispatch (A, r14b-2): after a dispatch-lock-wait, a witness renewal that ends past the 5 s deadline is refused before the adapter call', { timeout: 30000 }, async t => {
  const f = await setup(t), shared = await openGatewaySharedCore(f.local), holder = await writerLockHolder(t), a = adapter();
  t.after(() => shared.close().catch(() => {})); t.after(() => setH2AwaitHook(undefined));
  await shared.prepareWitness();
  let entered = false, waited = false, renewed = false, callTime; const start = performance.now();
  setH2AwaitHook(name => {
    if (name === 'coordinators/invokeStaged/invoke' && !entered) { entered = true; holder.hold(f.config.historyFile); }
    if (name === 'dispatch-lock-wait' && !waited) { waited = true; holder.releaseAfter(f.config.historyFile, 1600); }
    if (waited && name === 'witness/renew-read' && !renewed) { renewed = true; return new Promise(r => setTimeout(r, 5150)); }
    return undefined; });
  const op = operation('renew-cutoff');
  const result = await shared.run(op, { ...a.value, submit(s, p) { callTime = performance.now() - start; return a.value.submit(s, p); } }, hooks());
  setH2AwaitHook(undefined);
  assert.ok(renewed); assert.equal(a.calls, 0); assert.equal(callTime, undefined);
  assert.equal(f.owner.exportHistory().some(e => e.type === 'TRANSACTION_INTENT_CONSUMED' && e.data.intentId === op.intentId), false);
  assert.notEqual(result.invocation?.status, 'SUBMITTED', JSON.stringify(result));
});
// r14b's note: the matching outcome's check (record-check-lock-wait) forced at its entry boundary: a peer records the
// matching consumption during the recovery's adapter call, and the test holder takes the lock just before the V2 check.
test('record check: a writer lock another live process holds at the matching outcome\'s check is waited for at record-check-lock-wait; RETRY, recorded once', { timeout: 25000 }, async t => {
  const f = await setup(t), s = await openGatewaySharedCore(f.local), peer = await openGatewaySharedCore(f.local), holder = await writerLockHolder(t), op = operation('matching-check'), ad = adapter();
  t.after(() => setH2AwaitHook(undefined));
  const recovery = { ...hooks(), noDispatchStart: () => false };
  const first = await s.run(op, { ...ad.value, async submit(input) { const r = await ad.value.submit(input); return { status: 'OUTCOME_UNKNOWN', idempotencyKey: r.idempotencyKey, submissionFingerprint: r.submissionFingerprint }; } }, hooks());
  assert.equal(first.invocation.status, 'OUTCOME_UNKNOWN');
  const read = core.openHistoryStore(f.local.historyFile, { witness: false }), proto = Object.getPrototypeOf(read), original = proto.withExclusiveWriter;
  const { validationBoundaryOf } = await import('../src/h2-boundaries.ts');
  let arm = false, waits = 0, wrote, recoveryCalls = 0;
  proto.withExclusiveWriter = function (...args) { if (arm && validationBoundaryOf(this) === 'V2') { arm = false; holder.hold(f.local.historyFile); } return original.apply(this, args); };
  setH2AwaitHook(n => { if (n === 'record-check-lock-wait') { waits += 1; holder.release(f.local.historyFile); } });
  try {
    const observed = await s.run(op, { ...ad.value, async reconcile(input) { recoveryCalls += 1; const answer = ad.value.reconcile(input);
      const peerResult = await peer.run(op, ad.value, recovery); wrote = peerResult.result?.recorded; arm = true; return answer; } }, recovery);
    const count = f.owner.exportHistory().filter(e => e.type === 'TRANSACTION_INTENT_CONSUMED' && e.data.intentId === op.intentId).length;
    assert.equal(wrote, true); assert.equal(waits, 1); assert.equal(recoveryCalls, 1); assert.equal(count, 1); assert.equal(ad.calls, 1);
    assert.equal(observed.result?.status, 'RETRY');
  } finally { proto.withExclusiveWriter = original; setH2AwaitHook(undefined); holder.release(f.local.historyFile); read.close(); await peer.close(); await s.close(); }
});

// MR-195 (f23): the renewal decides from the answers of the check it just completed, on the monotonic clock, as the check
// ends. Forced at the reconcile projection retry of :559 (the base red): the projection read meets a busy writer lock, the
// wait is released after 200 ms and the next witness renewal is the one under test.
const IN_CHECK_ENTRIES = new Set(['store/#syncFile/entry', 'store/#tailIntact/entry', 'store/readRange/entry', 'store/witnessState/entry']);
function spinFor(ms) { const end = performance.now() + ms; while (performance.now() < end) { /* a synchronous stall: slow I/O, GC, a descheduled VM */ } }
async function renewalAtProjectionRetry(t, { count = 1, quorum = count, postCheckStallMs = 0, slowWitnessMs = 0, wallStepMs = 0, suspendAfterCheckMs = 0 }) {
  let first, skew = 0, phase = 0, stalledAt, renewsAfter = 0, requestsAtJump;
  const entries = []; // MR-302 (4): the store entries in order, with the phase at each, printed with the result
  // MR-217(2): with the clock seam the renewal's check ends exactly where the seam's wrapper says (checkEnded), and the
  // stall and the suspend land at the next gate's status read after it (store/witnessStatus/entry, where f23's receipts
  // place them). Whether a pooled reload of the query comes before that gate depends on when the other process lets the
  // lock go; it no longer decides where the stall lands. The stall stays a real synchronous stall: after the check the
  // clocks follow real time, so load can only lengthen it. The suspend moves the wall clock alone.
  // Without the seam (2c9f14e7, the base contrasts) the end of the check is the first store entry outside the check, as before.
  let checkEnded = false;
  const clock = witnessClock(t, { onCheckEnd() { if (phase === 2) checkEnded = true; } });
  first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count, quorum }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result));
  const hf = first.f.config.historyFile, realNow = Date.now;
  t.after(() => { Date.now = realNow; delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(m) {
    if (phase >= 1 && entries.length < 400) entries.push(phase + ':' + m.entry + (checkEnded ? '*' : ''));
    if (phase === 1 && m.entry === 'store/checkWitnesses/entry') phase = 2;
    else if (phase === 2 && (clock !== undefined ? checkEnded && m.entry === 'store/witnessStatus/entry' : !IN_CHECK_ENTRIES.has(m.entry))) { phase = 3; stalledAt = m.entry; spinFor(postCheckStallMs);
      // MR-212 (M1): a simulated suspend right after the check: the wall clock jumps, the monotonic clock does not.
      if (suspendAfterCheckMs !== 0) {
        if (clock !== undefined) clock.stepWall(suspendAfterCheckMs); else skew += suspendAfterCheckMs;
        requestsAtJump = first.f.proxies.map(p => p.requests.length);
      } }
    return undefined; } });
  if (clock === undefined) Date.now = () => realNow() + skew;
  const seen = []; let armed = true, waiting = false, waitAt;
  setH2AwaitHook(name => { seen.push(name);
    if (phase === 3 && name === 'witness/renew-read') renewsAfter += 1;
    if (armed && name === 'coordinators/reconcile/withinPhase:1') { armed = false; first.holder.hold(hf); }
    if (!waiting && name === 'reconcile-projection-lock-wait' && first.holder.isHolding(hf)) { waiting = true; waitAt = performance.now(); first.holder.releaseAfter(hf, 200);
      // MR-302 (4): the renewal under test is the next gate's; it renews only once the view is older than the window (max(cacheMs,
      // 1000) ms, cacheMs 0). Without the seam the lock waits age it past the window; with the seam, real time alone did not
      // always (Windows, 4 of 10 runs: no renewal, or only a background one after the sign), so the view is aged here on the
      // seam's clocks, both of them, past the window. The writer budget is on the real monotonic clock and is not moved.
      if (clock !== undefined) clock.pass(1001); }
    if (waiting && phase === 0 && name === 'witness/renew-read') {
      phase = 1;
      // The last witness answers slowly: the first answer ages inside the check; a wall-clock step lands mid-check.
      // With the clock seam (MR-217(2)) the last witness's answer is held until the first witness's answer is recorded, then
      // the clocks move by slowWitnessMs (and the step at its middle) and the answer goes on: no real wait.
      if (slowWitnessMs > 0 && clock !== undefined) {
        const from = clock.learnCount, half = Math.floor(slowWitnessMs / 2);
        first.f.proxies[count - 1].arm(async () => {
          if (count > 1) await clock.learnedSince(first.f.proxies[0].url, from);
          clock.pass(half); clock.stepWall(wallStepMs); clock.pass(slowWitnessMs - half);
        });
      } else if (slowWitnessMs > 0) first.f.proxies[count - 1].arm(() => new Promise(resolve => {
        setTimeout(() => { skew += wallStepMs; }, Math.floor(slowWitnessMs / 2));
        setTimeout(resolve, slowWitnessMs); }));
      else if (clock !== undefined) clock.stepWall(wallStepMs);
      else skew += wallStepMs;
    }
    return undefined; });
  let second, error;
  try { second = await first.shared.run(first.op, first.a.value, { ...hooks(), noDispatchStart: () => false }); } catch (caught) { error = caught; }
  setH2AwaitHook(undefined); first.holder.release(hf); Date.now = realNow; delete HISTORY_READS.beginEntry;
  const requestsAfter = requestsAtJump === undefined ? undefined : first.f.proxies.reduce((n, p, i) => n + p.requests.length - requestsAtJump[i], 0);
  console.log(JSON.stringify({ mr195: { count, quorum, postCheckStallMs, slowWitnessMs, wallStepMs, suspendAfterCheckMs }, clock: clock === undefined ? 'real' : 'seam', stalledAt, renewsAfter, requestsAfter, error: error?.message, status: second?.status, result: second?.result?.status, reason: second?.result?.reason }));
  // MR-302 (4): what ran, so a run whose trigger did not land can be read (the await hooks seen, the phase, the store entries).
  console.log(JSON.stringify({ mr212trace: { sinceWaitMs: waitAt === undefined ? undefined : Math.round(performance.now() - waitAt), phase, waiting, armed, checkEnded, seen: seen.slice(0, 300), entries, result: second?.result, errorStack: error?.stack?.slice(0, 1500) } }));
  assert.ok(seen.includes('reconcile-projection-lock-wait')); assert.ok(phase >= 2, 'the renewal under test ran its check');
  assert.equal(first.a.calls, 1, 'reconciliation never submits again');
  return { second, error, stalledAt, renewsAfter, requestsAfter };
}
const answered = ({ second, error }) => { assert.equal(error, undefined, String(error?.stack)); assert.equal(second.status, 'RECONCILIATION_ONLY'); assert.equal(second.result?.status, 'RETRY', JSON.stringify(second.result)); };
const notEstablished = ({ error }) => { assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error?.stack)); assert.equal(error.message, 'A current witness view was not established by renewal.'); assert.equal(error.detail?.reason, 'NOT_CHECKED'); };
test('MR-195: a 1100 ms stall after the renewal check completes, before the write, no longer refuses the view that check established', { timeout: 60000 }, async t => {
  const r = await renewalAtProjectionRetry(t, { postCheckStallMs: 1100 });
  assert.notEqual(r.stalledAt, undefined, 'the stall ran at the first store entry after the check');
  answered(r);
});
for (const [slowWitnessMs, refuses] of [[1100, true], [300, false]]) {
  test(`MR-195: an answer that ages ${slowWitnessMs} ms inside the check (a slow second witness) ${refuses ? 'refuses: the view is not established' : 'is within the window and answers'}`, { timeout: 60000 }, async t => {
    const r = await renewalAtProjectionRetry(t, { count: 2, quorum: 1, slowWitnessMs });
    if (refuses) notEstablished(r); else answered(r);
  });
}
// MR-303: the record step's OUTCOME_UNKNOWN carries its cause, identifiers only: the step, the error's class name, its code and
// errno when present; never message text or a path. Here the record append meets a writer lock that is never released.
test('MR-303: a record step that cannot record says why, in identifiers only', { timeout: 60000 }, async t => {
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1, quorum: 1 }, queued: false });
  const inv = first.result.invocation;
  assert.equal(inv?.status, 'OUTCOME_UNKNOWN', JSON.stringify(inv));
  assert.deepEqual(inv.cause, MR303_CAUSE, JSON.stringify(inv.cause));
  assert.deepEqual(Object.keys(inv.cause).filter(k => !['stage', 'name', 'code', 'errno'].includes(k)), [], 'no other field');
  for (const v of Object.values(inv.cause)) assert.ok(typeof v === 'number' || /^[A-Za-z0-9_-]{1,64}$/.test(v), 'an identifier, not text or a path: ' + v);
});
// The append's wait ends unanswered, the entry restarts at its prepare step, and that entry is refused: STORE_BUSY there.
const MR303_CAUSE = { stage: 'record-prepare', name: 'EngineError', code: 'STORE_BUSY' };
// MR-212 (M1) replaced the case [300 ms, +1100 ms, answered]: a forward wall-clock jump the monotonic clock does not see is
// what a machine suspend looks like to this process, so it now refuses (the suspend test below).
for (const [slowWitnessMs, wallStepMs, refuses] of [[300, -1100, false], [1100, 1100, true], [1100, -1100, true]]) {
  test(`MR-195: a ${wallStepMs > 0 ? '+' : ''}${wallStepMs} ms wall-clock step inside a check with a ${slowWitnessMs} ms witness leaves the outcome (${refuses ? 'refused' : 'answered'}) unchanged`, { timeout: 60000 }, async t => {
    const r = await renewalAtProjectionRetry(t, { count: 2, quorum: 1, slowWitnessMs, wallStepMs });
    if (refuses) notEstablished(r); else answered(r);
  });
}
// MR-212 (M1): an answer counts as fresh only while BOTH its monotonic age and its wall-clock age are within the window. A
// machine suspend is simulated as a wall-clock jump the monotonic clock does not see (on Linux, Node's monotonic clock does
// not advance while the machine or VM is suspended).
test('MR-212 (M1): a simulated suspend inside the check (the wall clock jumps 1100 ms between the two answers, the monotonic clock does not) refuses: the first answer is older than the window on the wall clock', { timeout: 60000 }, async t => {
  const r = await renewalAtProjectionRetry(t, { count: 2, quorum: 1, slowWitnessMs: 300, wallStepMs: 1100 });
  notEstablished(r);
});
test('MR-212 (M1): a simulated suspend right after the renewal check (the wall clock jumps 1500 ms, the monotonic clock does not) sends the next gate back to the witnesses before the write', { timeout: 60000 }, async t => {
  const r = await renewalAtProjectionRetry(t, { suspendAfterCheckMs: 1500 });
  assert.notEqual(r.stalledAt, undefined, 'the suspend landed at the first store entry after the check');
  assert.ok(r.renewsAfter >= 1, `after the suspend the next gate must ask the witnesses again (a new witness/renew-read); renewals after the suspend: ${r.renewsAfter}`);
  assert.ok(r.requestsAfter > 0, `the witnesses were asked again after the suspend; requests after it: ${r.requestsAfter}`);
  answered(r);
});
// The limit MR-212 states: a suspend while the only answer is still in flight is not seen by either clock, because the answer
// is dated when it arrives (as at base). Pinned so that a change here shows.
test('MR-212 (M1, stated limit): a suspend while the only answer is still in flight is not seen: the answer is dated on arrival and the view is established', { timeout: 60000 }, async t => {
  const r = await renewalAtProjectionRetry(t, { count: 1, quorum: 1, slowWitnessMs: 300, wallStepMs: 1100 });
  answered(r);
});

// ---------------------------------------------------------------- MR-411 #7, MR-413: a witness read that expires inside an entry
// The gate69 red at :618. A caller renews the witness read and finds it fresh; the store entry that follows then runs its pooled
// prefix check, whose end (store #checkPooledPrefix: witness reload and opened()) reads the clocks again (witness-session
// #processCovers). If the 1000 ms window ended in between, the requireOnOpen gate is armed again and the entry's first read is
// refused WITNESS_UNAVAILABLE NOT_CHECKED. Here the seam's clocks move 1001 ms at that entry: a synchronous stall (slow I/O, a
// descheduled VM). Each site renews once for its operation (writer-wait renewOnceAfterEntryExpiry) and makes the entry again;
// a second expiry after that one renewal keeps today's refusal. A renewal is counted as the site's when the helper made it (the
// await hook runs synchronously inside the renewal's call).
const HELPER_RENEWAL = /renewOnceAfterEntryExpiry/;
/** plan: [{ after, at }]: the stall lands at the first store entry `at` once an await starting with `after` was seen (after: null = from the start). */
function entryStalls(t, clock, plan, { hold = true } = {}) {
  const s = { stalls: 0, armed: plan[0]?.after === null && plan[0]?.then === undefined, primed: plan[0]?.after === null, renews: 0, allRenews: 0, trace: [], on: true };
  if (hold) clock.hold(); // the planned stalls are the only expiries (round 3: a natural expiry on a slow VM spent the operation's renewal)
  t.after(() => { delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(m) {
    if (!s.on) return undefined;
    if (s.trace.length < 300 && !/#syncFile|#tailIntact|readRange|witnessState\//.test(m.entry)) s.trace.push(m.entry);
    const next = plan[s.stalls];
    if (next !== undefined && s.armed && m.entry === next.at) {
      s.stalls += 1; clock.pass(1001); s.trace.push('<<stall ' + s.stalls + '>>');
      s.primed = plan[s.stalls]?.after === null; s.armed = s.primed && plan[s.stalls]?.then === undefined;
    } else if (next !== undefined && s.primed && !s.armed && next.then === m.entry) s.armed = true;
    return undefined; } });
  s.hook = name => {
    if (!s.on) return;
    s.trace.push('await:' + name);
    const next = plan[s.stalls];
    if (next !== undefined && next.after !== null && name.startsWith(next.after)) { s.primed = true; s.armed = next.then === undefined; }
    if (s.stalls > 0 && name === 'witness/renew-read') { s.allRenews += 1; if (HELPER_RENEWAL.test(new Error().stack ?? '')) s.renews += 1; }
  };
  s.stop = () => { s.on = false; delete HISTORY_READS.beginEntry; };
  return s;
}
/**
 * NEXT-RELEASE 21 (d): the run's own clock stands still. The witness clocks above are the seam's; the run's 5 s bound
 * (writer-wait.ts, WRITER_LOCK_WAIT_MS) reads performance.now(), so a loaded machine could spend it before the second planned
 * stall (rc.3.1 gate, Node 22: the case took 18.6 s, stalls 1, renews 1). Held, only the planned stalls decide the run.
 * pass(ms) moves it. The bound itself is proven with real time elsewhere (MR-426 M1, the held-lock tests).
 */
function holdRunClock(t) {
  const realNow = performance.now;
  let at = performance.now();
  performance.now = () => at;
  const restore = () => { performance.now = realNow; };
  t.after(restore);
  return { pass(ms) { at += ms; }, restore };
}
const consumedOf = (f, intentId) => f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === intentId).length;

// The record step (coordinators #recordDisposition): the recovery of :618 (the reconcile answers RETRY with the retained evidence,
// which is recorded). The prepare entry and the append entry each.
for (const [site, plan, options] of [
  ['record append', [{ after: 'execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1', at: 'store/hashHistoryPrefix/entry' }]],
  // The prepare: the first pooled entry after the record's renewal status read, once the adapter's projection read is done.
  ['record prepare', [{ after: 'coordinators/reconcile/withinPhase:1', then: 'store/witnessStatus/entry', at: 'store/#checkPooledPrefix/entry' }]],
  ['record append, second expiry', [{ after: 'execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1', at: 'store/hashHistoryPrefix/entry' }, { after: 'witness/renew-read', at: 'store/hashHistoryPrefix/entry' }]],
  // MR-415 (3): the round-3 Windows failure kept as a test. A real 1.2 s stall at the reconcile's withinPhase expires the view on
  // its own before the planned stall. Held, the clocks ignore it: the planned stall is still the only expiry, renewed once by the
  // helper. Not held (the contrast), the natural expiry spends the operation's renewal (MR-298) and the planned stall keeps today's
  // OUTCOME_UNKNOWN: so the injection is real, and the hold cannot make a record test vacuous. "Not held" means that the clocks
  // count this one stall, for as long as it really lasted, and nothing else. When they ran freely, the view could also end between
  // the lock wait and the next read; that spent the renewal before the stall, and the planned stall was never reached.
  ['record append, a natural expiry before it, clocks held', [{ after: 'execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1', at: 'store/hashHistoryPrefix/entry' }], { natural: true }],
  ['record append, a natural expiry before it, clocks not held', [{ after: 'execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1', at: 'store/hashHistoryPrefix/entry' }], { natural: true, hold: false }],
]) {
  const { natural = false, hold = true } = options ?? {};
  const contrast = plan.length === 2 || !hold;
  test(`MR-413 ${site}: a witness read that expires inside the entry after its renewal ${plan.length === 2 ? 'is renewed once; the second expiry ends OUTCOME_UNKNOWN, nothing recorded' : !hold ? 'finds the renewal spent by the natural expiry; OUTCOME_UNKNOWN, nothing recorded' : 'is renewed once and the recovery is answered'}`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
    assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result)); assert.equal(first.a.calls, 1);
    const trigger = 'coordinators/reconcile/withinPhase:1', wait = 'reconcile-projection-lock-wait', hf = first.f.config.historyFile;
    let armed = true, waiting = false, spun = false, s;
    clock.hold(); // before the run's own renewals: from then on only the stalls of this test expire the view
    // MR413_TRACE=1 (Astra 20261213T053524Z): every await from the start of the run, in order (renewals, phase and sign hits), with
    // the spin, the stalls, the cause and the adapter calls, one JSON line per run. Diagnostic only: no assertion reads it.
    const full = [], traceAll = process.env.MR413_TRACE === '1';
    setH2AwaitHook(name => {
      if (traceAll && full.length < 600) full.push((spun ? 'S:' : '') + name);
      if (armed && name === trigger) { armed = false; first.holder.hold(hf); }
      // At the reconcile's retry after the lock wait (where round 3's expiry came): the projection read that follows then meets it.
      if (natural && !spun && waiting && name === trigger) { spun = true; const from = performance.now(); spinFor(1200); if (!hold) clock.pass(Math.ceil(performance.now() - from)); }
      if (!waiting && name === wait && first.holder.isHolding(hf)) { waiting = true; first.holder.releaseAfter(hf, 200); s = entryStalls(t, clock, plan, { hold }); }
      s?.hook(name);
      return undefined; });
    const second = await first.shared.run(first.op, first.a.value, { ...hooks(), noDispatchStart: () => false });
    setH2AwaitHook(undefined); first.holder.release(hf); s?.stop();
    if (traceAll) console.log('MR413_TRACE ' + JSON.stringify({ site, hold, natural, spun, stalls: s?.stalls, renews: s?.renews, allRenews: s?.allRenews, calls: first.a.calls, status: second.status, result: second.result?.status, cause: second.result?.cause, records: second.result?.recorded ?? null, awaits: full }));
    console.log(JSON.stringify({ mr413: site, stalls: s?.stalls, renews: s?.renews, allRenews: s?.allRenews, status: second.status, result: second.result?.status, cause: second.result?.cause, trace: s?.trace }));
    assert.equal(s?.stalls, plan.length, 'every planned stall landed');
    assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
    assert.equal(first.a.calls, 1, 'reconciliation never submits again');
    if (natural) assert.equal(spun, true, 'the natural expiry was injected');
    if (!contrast) assert.notEqual(second.result?.status, 'OUTCOME_UNKNOWN', 'answered: ' + JSON.stringify(second.result));
    else {
      assert.equal(second.result?.status, 'OUTCOME_UNKNOWN', 'the second expiry stays fail-closed: ' + JSON.stringify(second.result));
      assert.deepEqual(second.result?.cause, { stage: 'record-append', name: 'EngineError', code: 'WITNESS_UNAVAILABLE' });
      assert.equal(consumedOf(first.f, first.op.intentId), 0, 'nothing recorded');
    }
    assert.equal(s.renews, hold ? 1 : 0, hold ? 'exactly one renewal by the helper' : 'the helper renews nothing: the natural expiry spent the operation\'s renewal');
  });
}

// Site 1 (coordinators invoke, the dispatch-start V1 entry; here the staged first admission, which also appends the declaration
// and the admission in that entry). The refusal comes at the entry's first read: nothing is dispatched or appended before it.
for (const [site, plan] of [
  ['site 1 dispatch start', [{ after: 'coordinators/invokeStaged/invoke', at: 'store/#checkPooledPrefix/entry' }]],
  ['site 1 dispatch start, second expiry', [{ after: 'coordinators/invokeStaged/invoke', at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }]],
]) {
  const contrast = plan.length === 2;
  test(`MR-413 ${site}: a witness read that expires inside the V1 entry after its renewal ${contrast ? 'is renewed once; the second expiry is not admitted, nothing dispatched or appended' : 'is renewed once; one adapter call, SUBMITTED'}`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    const s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
    const a = adapter(), op = operation('mr413-' + site.replaceAll(' ', '-').replaceAll(',', ''));
    const r = await shared.run(op, a.value, hooks());
    setH2AwaitHook(undefined); s.stop();
    const admitted = f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_ADMITTED' && event.data.intentId === op.intentId).length;
    console.log(JSON.stringify({ mr413: site, stalls: s.stalls, renews: s.renews, allRenews: s.allRenews, status: r.invocation?.status ?? r.status, reason: r.invocation?.reason, calls: a.calls, admitted, trace: s.trace }));
    assert.equal(s.stalls, plan.length, 'every planned stall landed');
    if (!contrast) {
      assert.equal(r.invocation?.status, 'SUBMITTED', JSON.stringify(r));
      assert.equal(a.calls, 1, 'exactly one adapter call on the forced run');
      assert.equal(consumedOf(f, op.intentId), 1, 'recorded once');
    } else {
      // The staged first admission is appended in that same entry, so its refusal is the staged admission's own: not admitted,
      // and nothing may have persisted.
      assert.equal(r.status, 'NOT_ADMITTED', JSON.stringify(r)); assert.equal(r.admission?.status, 'UNAVAILABLE', JSON.stringify(r));
      assert.equal(r.admission?.admissionMayHavePersisted, false);
      assert.equal(a.calls, 0, 'nothing dispatched'); assert.equal(admitted, 0, 'the staged admission was not appended');
    }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
  });
}

// MR-415 (5): the open entry (execution gatewaySharedCoreForStore run: pool.open, its writer entry and the first read of
// localExecutionWithHooks). A run that starts after the caller's prepareWitness, once the view has expired (queued behind another
// run, a slow machine), was refused there WITNESS_UNAVAILABLE NOT_CHECKED before any effect. It is renewed once and opened again;
// the run then shares that budget, so a later site in the same operation gets no second renewal.
for (const [site, plan] of [
  ['open entry', [{ after: null, at: 'store/#checkPooledPrefix/entry' }]],
  ['open entry, second expiry', [{ after: null, at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }]],
  ['open entry, then site 1 in the same run', [{ after: null, at: 'store/#checkPooledPrefix/entry' }, { after: 'coordinators/invokeStaged/invoke', at: 'store/#checkPooledPrefix/entry' }]],
]) {
  const kind = plan.length === 1 ? 'renewed' : plan[1].after === 'witness/renew-read' ? 'second' : 'bound';
  test(`MR-415 ${site}: a witness read that expires inside the open entry after prepareWitness ${kind === 'renewed' ? 'is renewed once; one adapter call, SUBMITTED' : kind === 'second' ? 'is renewed once; the second expiry refuses the run NOT_CHECKED, nothing dispatched or appended' : 'is renewed once; the operation has no second renewal, so site 1 is not admitted, nothing dispatched'}`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    const s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
    const a = adapter(), op = operation('mr415-' + site.replaceAll(' ', '-').replaceAll(',', ''));
    let r, error;
    try { r = await shared.run(op, a.value, hooks()); } catch (e) { error = e; }
    setH2AwaitHook(undefined); s.stop();
    const admitted = f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_ADMITTED' && event.data.intentId === op.intentId).length;
    console.log(JSON.stringify({ mr415: site, stalls: s.stalls, renews: s.renews, allRenews: s.allRenews, status: r?.invocation?.status ?? r?.status, error: error && { code: error.code, reason: error.detail?.reason }, calls: a.calls, admitted, trace: s.trace }));
    assert.equal(s.stalls, plan.length, 'every planned stall landed');
    if (kind === 'renewed') {
      assert.equal(error, undefined, String(error?.stack ?? error));
      assert.equal(r.invocation?.status, 'SUBMITTED', JSON.stringify(r));
      assert.equal(a.calls, 1, 'exactly one adapter call on the forced run');
      assert.equal(consumedOf(f, op.intentId), 1, 'recorded once');
    } else if (kind === 'second') {
      // Today's refusal of the open, unchanged: the run is refused before anything is admitted or dispatched.
      assert.equal(r, undefined, JSON.stringify(r));
      assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error?.stack ?? error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED');
      assert.equal(a.calls, 0, 'nothing dispatched'); assert.equal(admitted, 0, 'nothing admitted');
    } else {
      assert.equal(error, undefined, String(error?.stack ?? error));
      assert.equal(r.status, 'NOT_ADMITTED', JSON.stringify(r)); assert.equal(r.admission?.status, 'UNAVAILABLE', JSON.stringify(r));
      assert.equal(r.admission?.admissionMayHavePersisted, false);
      assert.equal(a.calls, 0, 'nothing dispatched'); assert.equal(admitted, 0, 'the staged admission was not appended');
    }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper in the whole operation');
  });
}

// Site 7 (execution withPackState: the QUERY entry before the state is lent to `work`). `work` is called once.
for (const [site, plan] of [
  ['site 7 withPackState', [{ after: null, at: 'store/#checkPooledPrefix/entry' }]],
  ['site 7 withPackState, second expiry', [{ after: null, at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }]],
]) {
  const contrast = plan.length === 2;
  test(`MR-413 ${site}: a witness read that expires inside the QUERY entry after its renewal ${contrast ? 'is renewed once; the second expiry is refused NOT_CHECKED and work never runs' : 'is renewed once; work runs once'}`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    let calls = 0;
    const s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
    let out, error;
    try { out = await shared.withPackState((state) => { calls += 1; return state.head.position; }); } catch (caught) { error = caught; }
    setH2AwaitHook(undefined); s.stop();
    console.log(JSON.stringify({ mr413: site, stalls: s.stalls, renews: s.renews, allRenews: s.allRenews, out, error: error && { code: error.code, reason: error.detail?.reason }, calls, trace: s.trace }));
    assert.equal(s.stalls, plan.length, 'every planned stall landed');
    if (!contrast) { assert.equal(error, undefined, String(error)); assert.equal(typeof out, 'number'); assert.equal(calls, 1, 'work ran once'); }
    else { assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED'); assert.equal(calls, 0, 'work never ran'); }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
  });
}

// Sites 2 and 3 (coordinators stopIfVisibleLapse and #recordStopped): the run's authority is revoked during the host wait, so the
// stop paths run. The host's STOPPING marker (recordVisibleStop) must be cleared by the closure (clearRecordedStop): exactly one
// closure statement, and the marker cleared.
const closuresOf = (f, intentId) => f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_OUTCOME_RECORDED' && event.data.intentId === intentId && event.data.status === 'NOT_DISPATCHED_AUTHORITY_LAPSED').length;
for (const [site, answer, plan, options] of [
  ['site 2 stopIfVisibleLapse', 'NOT_DISPATCHED', [{ after: 'execution/localExecutionWithHooks/waitBeforeInvoke/coordinator.stopIfVisibleLapse:1', at: 'store/#checkPooledPrefix/entry' }]],
  ['site 2 stopIfVisibleLapse, second expiry', 'NOT_DISPATCHED', [{ after: 'execution/localExecutionWithHooks/waitBeforeInvoke/coordinator.stopIfVisibleLapse:1', at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }]],
  ['site 3 recordStopped prepare', 'READY', [{ after: 'coordinators/invoke/this.#recordStopped:1', at: 'store/#checkPooledPrefix/entry' }]],
  ['site 3 recordStopped append', 'READY', [{ after: 'coordinators/#recordStopped/signer.signHash:1', at: 'store/#checkPooledPrefix/entry' }]],
  ['site 3 recordStopped append, second expiry', 'READY', [{ after: 'coordinators/#recordStopped/signer.signHash:1', at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }]],
  // NEXT-RELEASE 21 (d), the recorded red made certain: the run's 5 s bound ends inside the renewal. The same safe answer comes
  // without the second entry, so only the count of stalls tells the two apart.
  ['site 3 recordStopped append, the run bound spent in the renewal', 'READY', [{ after: 'coordinators/#recordStopped/signer.signHash:1', at: 'store/#checkPooledPrefix/entry' }, { after: 'witness/renew-read', at: 'store/#checkPooledPrefix/entry' }], { spent: true }],
]) {
  const contrast = plan.length === 2, spent = options?.spent === true;
  test(`MR-413 ${site}: a witness read that expires inside the stop entry ${contrast ? 'is renewed once; the second expiry records no closure and the marker stays' : 'is renewed once; one closure is recorded and the marker cleared'}`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    // From the start: under load the view also expired before the host wait (the run NOT_ADMITTED, or the revocation refused).
    clock.hold();
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    const markers = new Set(); let visibleStops = 0, cleared = 0, s;
    const a = adapter(), op = operation('mr413-' + site.replaceAll(/[ ,#]+/g, '-'));
    const run = holdRunClock(t);
    // Not staged: the admission is durable before the host wait, so a lapse in the wait is a visible stop.
    const r = await shared.run(op, a.value, { ...hooks(), stageFirstAdmission: false,
      async beforeInvoke() {
        await f.owner.revoke('read'); await f.owner.flush();
        s = entryStalls(t, clock, plan);
        setH2AwaitHook(name => { s.hook(name); if (spent && s.stalls === 1 && name === 'witness/renew-read') run.pass(WRITER_LOCK_WAIT_MS); return undefined; });
        return answer === 'READY' ? { status: 'READY' } : { status: 'NOT_DISPATCHED', reason: 'DELAYED' };
      },
      recordVisibleStop(record) { visibleStops += 1; markers.add(record.intentId); },
      clearRecordedStop(record) { cleared += 1; markers.delete(record.intentId); } });
    run.restore(); setH2AwaitHook(undefined); s?.stop();
    const closures = closuresOf(f, op.intentId);
    console.log(JSON.stringify({ mr413: site, stalls: s?.stalls, renews: s?.renews, allRenews: s?.allRenews, status: r.invocation?.status ?? r.status, reason: r.invocation?.reason ?? r.reason, calls: a.calls, closures, visibleStops, cleared, markers: [...markers], trace: s?.trace }));
    if (spent) assert.equal(s?.stalls, 1, 'no second entry once the run bound is spent');
    else assert.equal(s?.stalls, plan.length, 'every planned stall landed');
    assert.equal(a.calls, 0, 'nothing dispatched');
    if (!contrast) {
      assert.equal(closures, 1, 'exactly one closure statement');
      assert.equal(cleared, 1, 'the marker was cleared once'); assert.deepEqual([...markers], [], 'STOPPING cleared');
    } else {
      // Today's outcome after the one renewal: the stop entry refused again, so no stop (site 2) or no closure, the marker staying
      // for reconciliation (site 3).
      assert.equal(closures, 0, 'no closure recorded');
      if (answer === 'READY') assert.deepEqual([...markers], [op.intentId], 'STOPPING stays for reconciliation');
      else assert.equal(visibleStops, 0, 'no stop recorded');
    }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
  });
}

// Site 8 (execution checkedSign): NOT reachable, pinned (MR-414). Its projection read for the host's current-gate is a plain
// state() read (store #current: guardRead only); the requireOnOpen gate is armed again only at the end of a pooled entry's
// #checkPooledPrefix (store.ts, witness reload and opened()) or at open, never by #reload. The same stall there changes nothing:
// no NOT_CHECKED, no renewal by the helper, the same signatures and statements as the same run without it.
test('MR-413 site 8 checkedSign (not reachable): the same stall at the projection read before a signature changes nothing', { timeout: 60000 }, async t => {
  const once = async (plan) => {
    const clock = witnessClock(t);
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    let gates = 0;
    const s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
    const a = adapter(), op = operation('mr413-site-8-' + plan.length);
    let r, error;
    try { r = await shared.run(op, a.value, { ...hooks(), assertCurrent() { gates += 1; } }); } catch (caught) { error = caught; }
    setH2AwaitHook(undefined); s.stop();
    const events = f.owner.exportHistory().filter(event => event.data?.intentId === op.intentId).map(event => event.type);
    const signatures = s.trace.filter(e => e === 'await:execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1').length;
    return { stalls: s.stalls, renews: s.renews, status: r?.invocation?.status, error: error && { code: error.code, reason: error.detail?.reason }, calls: a.calls, events, signatures, gates };
  };
  const control = await once([]);
  const stalled = await once([{ after: 'execution/guardedSigner/signHash:1', then: 'store/witnessStatus/entry', at: 'store/state/entry' }]);
  console.log(JSON.stringify({ mr413: 'site 8', control, stalled }));
  assert.equal(stalled.stalls, 1, 'the stall landed at the projection read');
  assert.ok(control.gates > 0, 'the current-gate ran, so its projection read is on the path');
  assert.equal(stalled.error, undefined, 'no NOT_CHECKED: ' + JSON.stringify(stalled.error));
  assert.equal(stalled.renews, 0, 'no renewal by the helper');
  assert.equal(stalled.status, 'SUBMITTED'); assert.equal(stalled.calls, 1);
  assert.equal(stalled.signatures, control.signatures, 'the same signatures');
  assert.deepEqual(stalled.events, control.events, 'the same statements');
});

// ---------------------------------------------------------------- MR-426 group A: the renewal's bounds (Fable review of ea859003)
// M1 (pin, no product change), L1, L2 and L3: the one witness renewal per operation (writer-wait renewOnceAfterEntryExpiry and
// coordinators #reconcile's #renewWithinBudget) is spent at most once, within the operation's 5 s deadline, only for the store's
// own refusal, and every effect of the rerun is checked against that deadline.
const EXPIRY_RENEWAL = /renewOnceAfterEntryExpiry|renewWithinBudget/;
const lookAlike = () => Object.assign(new Error('look-alike: thrown by a host callback, not by the store'), { code: 'WITNESS_UNAVAILABLE', detail: { reason: 'NOT_CHECKED' } });
/** A promise that settles once the operation that started at `started` is past its 5 s writer deadline (with a margin). */
const pastDeadline = started => new Promise(resolve => setTimeout(resolve, Math.max(0, Math.ceil(started + 5_000 + 400 - performance.now()))));

// M1 (pin): the renewal is bounded by the operation's 5 s deadline. An adapter call that keeps the run past it, and then an
// expiry inside the record append's entry, give today's fail-closed answer: OUTCOME_UNKNOWN, cause record-append
// WITNESS_UNAVAILABLE, no renewal, nothing recorded (KNOWN-ISSUES 129 names this remaining case).
test('MR-426 M1 (pin): an expiry inside the record append after the run is past its 5 s deadline is not renewed; OUTCOME_UNKNOWN record-append WITNESS_UNAVAILABLE, nothing recorded', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  await shared.prepareWitness();
  // The stall: the record append's entry, after the record's signature (settlement-sign), once the run is past its deadline.
  const s = entryStalls(t, clock, [{ after: 'settlement-sign', at: 'store/hashHistoryPrefix/entry' }]);
  const started = performance.now();
  let slowed = false;
  setH2AwaitHook(name => { s.hook(name); if (name === 'upstream' && !slowed) { slowed = true; return pastDeadline(started); } return undefined; });
  const a = adapter(), op = operation('mr426-m1');
  const r = await shared.run(op, a.value, hooks());
  setH2AwaitHook(undefined); s.stop();
  console.log(JSON.stringify({ mr426: 'M1', stalls: s.stalls, renews: s.renews, elapsedMs: Math.round(performance.now() - started), status: r.invocation?.status, cause: r.invocation?.cause, calls: a.calls }));
  assert.equal(slowed, true, 'the adapter call was held past the deadline');
  assert.equal(s.stalls, 1, 'the planned stall landed at the record append');
  assert.equal(r.invocation?.status, 'OUTCOME_UNKNOWN', 'past the deadline the expiry is not renewed: fail-closed, as before: ' + JSON.stringify(r.invocation));
  assert.deepEqual(r.invocation?.cause, { stage: 'record-append', name: 'EngineError', code: 'WITNESS_UNAVAILABLE' });
  assert.equal(s.renews, 0, 'no renewal: the operation is past its deadline');
  assert.equal(a.calls, 1); assert.equal(consumedOf(f, op.intentId), 0, 'nothing recorded');
});

// L1: one renewal per operation, shared with #reconcile's own. The open entry renews (MR-415), then the run reconciles (the
// admission is already dispatched) and the QUERY entry meets a second expiry: that operation has no second renewal, so the
// reconcile answers OUTCOME_UNKNOWN. Red at ea859003: #reconcile kept its own flag and renewed a second time.
test('MR-426 L1: two forced expiries in one operation (the open entry, then the reconcile QUERY) give exactly one renewal; the second expiry answers OUTCOME_UNKNOWN', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const first = await sharedContended(t, { trigger: 'settlement-sign', wait: 'record-append-lock-wait', releaseMs: null, setupOptions: { count: 1 }, queued: false });
  assert.equal(first.result.invocation?.status, 'OUTCOME_UNKNOWN', JSON.stringify(first.result)); assert.equal(first.a.calls, 1);
  first.holder.release(first.f.config.historyFile);
  await first.shared.prepareWitness();
  let expiryRenews = 0;
  const s = entryStalls(t, clock, [{ after: null, at: 'store/#checkPooledPrefix/entry' }, { after: 'execution/localExecutionWithHooks/run/coordinator.reconcile:1', at: 'store/#checkPooledPrefix/entry' }]);
  setH2AwaitHook(name => { s.hook(name); if (name === 'witness/renew-read' && EXPIRY_RENEWAL.test(new Error().stack ?? '')) expiryRenews += 1; return undefined; });
  const second = await first.shared.run(first.op, first.a.value, { ...hooks(), noDispatchStart: () => false });
  setH2AwaitHook(undefined); s.stop();
  console.log(JSON.stringify({ mr426: 'L1', stalls: s.stalls, renews: s.renews, expiryRenews, status: second.status, result: second.result, trace: s.trace }));
  assert.equal(s.stalls, 2, 'both planned stalls landed: the open entry, then the reconcile QUERY');
  assert.equal(second.status, 'RECONCILIATION_ONLY', JSON.stringify(second));
  assert.equal(expiryRenews, 1, 'exactly one renewal in the operation: the open spent it, so the reconcile renews no second time');
  assert.equal(second.result?.status, 'OUTCOME_UNKNOWN', 'the second expiry keeps the fail-closed answer: ' + JSON.stringify(second.result));
  assert.equal(first.a.calls, 1, 'reconciliation never submits again');
  assert.equal(consumedOf(first.f, first.op.intentId), 0, 'nothing recorded');
});

// L2: the rerun is deadline-checked whether or not the operation waited for the lock. The record prepare's entry is refused (an
// expiry) and renewed in time; the rerun's signature is then held until the run is past its 5 s deadline, so its append is not
// made: OUTCOME_UNKNOWN, cause record-append WRITER_BUDGET_SPENT. Red at ea859003: the run had not waited for the lock, so no
// check applied and the consumption was appended after the deadline.
test('MR-426 L2: a rerun after the renewal whose append would come past the 5 s deadline is not made; OUTCOME_UNKNOWN record-append WRITER_BUDGET_SPENT, nothing recorded', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  await shared.prepareWitness();
  const s = entryStalls(t, clock, [{ after: 'upstream', then: 'store/witnessStatus/entry', at: 'store/#checkPooledPrefix/entry' }]);
  const started = performance.now();
  let held = false;
  setH2AwaitHook(name => { s.hook(name); if (name === 'settlement-sign' && s.renews === 1 && !held) { held = true; return pastDeadline(started); } return undefined; });
  const a = adapter(), op = operation('mr426-l2');
  const r = await shared.run(op, a.value, hooks());
  setH2AwaitHook(undefined); s.stop();
  console.log(JSON.stringify({ mr426: 'L2', stalls: s.stalls, renews: s.renews, held, elapsedMs: Math.round(performance.now() - started), status: r.invocation?.status, cause: r.invocation?.cause, calls: a.calls, trace: s.trace }));
  assert.equal(s.stalls, 1, 'the planned stall landed at the record prepare');
  assert.equal(s.renews, 1, 'the expiry was renewed once, in time');
  assert.equal(held, true, "the rerun's signature was held past the deadline");
  assert.equal(r.invocation?.status, 'OUTCOME_UNKNOWN', 'the rerun past the deadline is not appended: ' + JSON.stringify(r.invocation));
  assert.deepEqual(r.invocation?.cause, { stage: 'record-append', name: 'WriterBudget', code: 'WRITER_BUDGET_SPENT' });
  assert.equal(a.calls, 1); assert.equal(consumedOf(f, op.intentId), 0, 'nothing recorded after the deadline');
});

// L3: only the store's own refusal is renewed for. The host's stop marker callback (recordVisibleStop) throws an error of the
// same shape (WITNESS_UNAVAILABLE, NOT_CHECKED) inside the closure's append entry, after the closure was signed: no renewal,
// no rerun, so the signer is asked exactly once; the closure is not recorded and the marker stays for reconciliation. Red at
// ea859003: the shape alone was renewed for, the closure was signed a second time and recorded.
test('MR-426 L3: a host callback that throws a NOT_CHECKED look-alike inside the closure append is not renewed for: exactly one signer call, no closure', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const f = await setup(t, { count: 1 });
  const signer = { armed: false, calls: 0 };
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) { if (signer.armed) signer.calls += 1; return f.local.signHash(hash); } });
  t.after(() => shared.close().catch(() => {}));
  await shared.prepareWitness();
  const markers = new Set(); let thrown = 0, s;
  const a = adapter(), op = operation('mr426-l3');
  const r = await shared.run(op, a.value, { ...hooks(), stageFirstAdmission: false,
    async beforeInvoke() {
      await f.owner.revoke('read'); await f.owner.flush();
      s = entryStalls(t, clock, []); setH2AwaitHook(name => { s.hook(name); return undefined; });
      signer.armed = true;
      return { status: 'READY' };
    },
    recordVisibleStop(record) {
      // The closure's append entry writes the marker again: after the closure's signature, throw the look-alike once.
      if (signer.calls >= 1 && thrown === 0) { thrown += 1; throw lookAlike(); }
      markers.add(record.intentId);
    },
    clearRecordedStop(record) { markers.delete(record.intentId); } });
  setH2AwaitHook(undefined); s?.stop();
  const closures = closuresOf(f, op.intentId);
  console.log(JSON.stringify({ mr426: 'L3', thrown, signs: signer.calls, renews: s?.renews, status: r.invocation?.status ?? r.status, reason: r.invocation?.reason, closures, markers: [...markers], trace: s?.trace }));
  assert.equal(thrown, 1, "the host's look-alike was thrown inside the closure's append entry");
  assert.equal(signer.calls, 1, 'exactly one signer call: the look-alike is not the store refusal, so the closure is not signed again');
  assert.equal(s.renews, 0, 'no renewal for an error the store did not raise');
  assert.equal(closures, 0, 'no closure recorded'); assert.deepEqual([...markers], [op.intentId], 'STOPPING stays for reconciliation');
  assert.equal(a.calls, 0, 'nothing dispatched');
});

// ---------------------------------------------------------------- MR-430 group A, M-1: the renewal marks only its rerun
// Fable review of 1183d385, M-1: spending the operation's one witness renewal marked the whole operation contended, so an
// operation that renewed in time at its open or dispatch-start entry and then ran long had its later acknowledgment refused at
// the record append (OUTCOME_UNKNOWN, cause record-append WRITER_BUDGET_SPENT), although it never waited for the lock. The mark
// is now the rerun's own (writer-wait writerBudgetSpent's `rerun`): the entry made again after the renewal is deadline-checked
// (the MR-426 L2 test above still holds), the operation's later entries are not. Red at e26674cd: OUTCOME_UNKNOWN, cause
// record-append WRITER_BUDGET_SPENT.
for (const [site, plan] of [
  ['the open entry', [{ after: null, at: 'store/#checkPooledPrefix/entry' }]],
  ['the dispatch start (V1)', [{ after: 'coordinators/invokeStaged/invoke', at: 'store/#checkPooledPrefix/entry' }]],
]) {
  test(`MR-430 M-1: a renewal in time at ${site}, then an adapter call held past the 5 s deadline: the acknowledgment is recorded (SUBMITTED), not refused WRITER_BUDGET_SPENT`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const f = await setup(t, { count: 1 }), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    await shared.prepareWitness();
    const s = entryStalls(t, clock, plan);
    const started = performance.now();
    let held = false;
    // The adapter call (its await, 'upstream') is held until the run is past its 5 s deadline, after the renewal was spent.
    setH2AwaitHook(name => { s.hook(name); if (name === 'upstream' && s.renews === 1 && !held) { held = true; return pastDeadline(started); } return undefined; });
    const a = adapter(), op = operation('mr430-m1-' + site.replaceAll(/[ ()]+/g, '-'));
    const r = await shared.run(op, a.value, hooks());
    setH2AwaitHook(undefined); s.stop();
    console.log(JSON.stringify({ mr430: 'M-1', site, stalls: s.stalls, renews: s.renews, held, elapsedMs: Math.round(performance.now() - started), status: r.invocation?.status, cause: r.invocation?.cause, calls: a.calls }));
    assert.equal(s.stalls, 1, 'the planned stall landed at ' + site);
    assert.equal(s.renews, 1, 'the expiry was renewed once, in time');
    assert.equal(held, true, 'the adapter call was held past the deadline after the renewal');
    assert.ok(performance.now() - started >= 5_000, 'the run is past its 5 s deadline');
    assert.equal(r.invocation?.status, 'SUBMITTED', 'the operation never waited for the lock, and the renewal marks only its rerun, so the later acknowledgment is recorded: ' + JSON.stringify(r.invocation));
    assert.equal(a.calls, 1, 'exactly one adapter call');
    assert.equal(consumedOf(f, op.intentId), 1, 'the consumption is recorded once');
  });
}
