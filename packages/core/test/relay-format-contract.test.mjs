// Accepted relay r4 AT001–026 native controls. ROOT/VM/scale gaps are listed in
// the companion evidence ledger; test counts are not acceptance-case counts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createRelayFixture, signedRelayRow, hooksWith, deferred, turn } from './support/relay-fixture.mjs';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { configuration } from '../src/owner.ts';
import { openHistoryStore, openRelayOperator, openGatewaySharedCore } from '../src/store.ts';
import { relayWrites } from '../src/session-writes.ts';
import { withCompleteValidation } from '../src/h2-boundaries.ts';
import { rebuildReplayState } from '../src/state-rebuild.ts';
import { relayCommandRowId } from '../src/events.ts';
import { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent, signerFromKeyPair } from '../src/signer.ts';
import { POST_APPEND, STORE_CUT } from '#test-seams';

const H = n => '0x' + n.repeat(64);
const kinds = ['ANCHORED', 'EXPIRED', 'CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED'];
const rowKinds = ['INTENT', ...kinds];
const operatorKind = kind => ['CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED'].includes(kind);
const accepted = events => { const r = core.replay(events); assert.equal(r.status, 'ACCEPTED', `${r.code}: ${r.reason}`); return r.state; };
function rejected(events, row, tag) {
  const r = core.replay([...events, row]);
  assert.equal(r.status, 'REJECTED', `${tag} unexpectedly accepted`);
  assert.equal(r.position, events.length);
  assert.ok(r.code === tag || r.reason?.startsWith(tag + ':'), `${tag}: ${r.code}: ${r.reason}`);
  return r;
}
const denied = (reason, code = 'TRANSITION_REJECTED') => error => error?.code === code && error.detail?.reason === reason && error.mayHaveCommitted === false;
const copy = value => JSON.parse(JSON.stringify(value));
const headOf = state => ({ hash: state.head.hash, position: state.head.position });

// Every vector extends a real signed/admitted prefix and is re-signed after a
// deliberate data change, so validation reaches the named rule.
async function row(f, events, kind, options = {}) {
  const state = accepted(events), intentId = options.intentId ?? [...state.relays.keys()].at(-1) ?? 'intent:missing';
  const chain = state.relays.get(intentId), admission = state.intentAdmissions.get(intentId);
  const identity = options.identity ?? (operatorKind(kind) ? f.operatorSigner : f.connectorSigner);
  const type = kind === 'INTENT' ? 'RELAY_INTENT_RECORDED' : kind === 'ANCHORED' ? 'RELAY_RESULT_RECORDED' : 'RELAY_COMPENSATION_RECORDED';
  const timestamp = options.timestamp ?? (kind === 'EXPIRED' ? Math.max(state.head.canonicalTime, chain?.expiresAt ?? 100) : state.head.canonicalTime);
  let data;
  if (kind === 'INTENT') data = { intentId, admissionEventId: admission?.admissionEventId ?? 'admission:missing',
    durableAdmissionHead: admission === undefined ? headOf(state) : { hash: admission.admissionHead.hash, position: admission.admissionHead.position },
    target: 'target:test', expiresAt: timestamp + 60_000, storageId: f.storageBinding.id };
  else if (kind === 'ANCHORED') data = { intentId, seq: (chain?.seq ?? 0) + 1, kind,
    reportDigest: H('c'), statementHead: headOf(state) };
  else data = { intentId, seq: (chain?.seq ?? 0) + 1, kind, reason: 'test',
    ...(operatorKind(kind) ? { commandId: `command:${kind}:${events.length}` } : {}),
    ...(kind === 'RESCHEDULED' ? { expiresAt: timestamp + 120_000 } : {}) };
  data = { ...data, ...options.data };
  const eventId = options.eventId ?? (operatorKind(kind) ? relayCommandRowId(intentId, data.commandId) : `vector:${kind}:${events.length}`);
  return signedRelayRow({ type, data, events, sessionId: identity.session, signHash: identity.signHash, eventId, timestamp });
}
async function extend(f, events, kind, options) { const event = await row(f, events, kind, options); accepted([...events, event]); return [...events, event]; }
async function control(f, events, type, data) {
  const state = accepted(events), signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  return signControlEvent(signer, { id: `control:${type}:${events.length}`, type, timestamp: state.head.canonicalTime, data }, state.genesis.domain, state.head, 'sha256');
}
function writers(t, f, options = {}) {
  const identity = options.identity ?? f.connectorSigner, config = configuration({ ...f.local, ...options.config });
  const store = openHistoryStore(config.historyFile, { witness: false }); t.after(() => store.close());
  const session = store.state().runtimeSessions.get(identity.session); assert.ok(session);
  let signs = 0;
  const native = relayWrites(store, config, identity.session, session, hash => { signs++; return (options.signHash ?? identity.signHash)(hash); },
    undefined, Object.hasOwn(options, 'binding') ? options.binding : f.storageBinding);
  return { store, signs: () => signs,
    intent: input => withCompleteValidation(store, () => native.intent(input)),
    result: input => withCompleteValidation(store, () => native.result(input)),
    compensation: (input, host = () => {}) => withCompleteValidation(store, () => native.compensation(input, host)),
    withoutHost: input => withCompleteValidation(store, () => native.compensation(input)) };
}
const command = (intentId, kind, extras = {}) => ({ intentId, kind, reason: 'test',
  ...(operatorKind(kind) ? { commandId: `write:${kind}` } : {}), ...extras });
async function pending(t, label = 'contract') { const f = await createRelayFixture(t); const p = await f.seedPending(label); return { f, p, intentId: p.intentId, events: f.events() }; }
async function operator(t, f, host = () => true) { const handle = await openRelayOperator({ ...f.local, ...f.operatorSigner, storageBinding: f.storageBinding }, { dispatchNotStarted: host }); t.after(() => handle.close()); return handle; }
async function admitOnly(f, label) {
  const operation = f.operation(label), shared = await f.openShared();
  const result = await shared.run(operation, f.adapter(), hooksWith(() => ({ status: 'NOT_DISPATCHED', reason: 'ADMISSION_ONLY' })));
  assert.equal(result.status, 'NOT_DISPATCHED'); assert.ok(f.state().intentAdmissions.has(operation.intentId)); return operation.intentId;
}
async function sessionHistory(t, versionSet = '2.4') {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'relay-session-contract-'))), historyFile = join(directory, 'history.jsonl');
  const local = { historyFile, domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false, versionSet };
  const owner = await core.createLocalAttemptOwner(local); t.after(async () => { await owner.close(); rmSync(directory, { recursive: true, force: true }); });
  const identities = [];
  for (const name of ['actor', 'connector', 'operator']) {
    const pair = core.generateKeyPair('ed25519', `key:${name}`), session = `session:${name}`;
    await owner.createAgent({ id: name }); await owner.admitRuntime({ agent: name, session, epoch: 1, key: pair.keyId, credential: pair.credential, expiresAt: 1_000_000 });
    identities.push({ session, signHash: core.signHashWith(pair) });
  }
  return { local: { ...local, ...identities[0] }, owner, connectorSigner: identities[1], operatorSigner: identities[2], storageBinding: { slot: 'attempts', id: H('a') },
    events: () => owner.exportHistory(), state: () => accepted(owner.exportHistory()), historyBytes: () => readFileSync(historyFile) };
}
async function recoveryRow(f, events) {
  const state = accepted(events), old = state.storageGenerations.get(f.storageBinding.id);
  return control(f, events, 'STORAGE_GENERATION_ADVANCED', { slot: f.storageBinding.slot, storageId: f.storageBinding.id,
    generationId: H('9'), previousGenerationId: old.generationId, recoveryHead: { ...state.head }, reason: 'test recovery' });
}
async function dispatched(t, label) {
  const { f, p, intentId } = await pending(t, label);
  await writers(t, f).result(f.resultInput(intentId));
  const result = await p.shared.run(p.op, f.adapter(), hooksWith(() => ({ status: 'READY' })));
  assert.equal(result.invocation?.status, 'SUBMITTED', JSON.stringify(result)); assert.ok(f.state().intentConsumptions.has(intentId));
  return { f, p, intentId };
}
async function resignConsumption(f, prefix, original) {
  const state = accepted(prefix), { recordAuthorization, ...data } = original.data;
  const binding = { runtimeSessionId: recordAuthorization.runtimeSessionId, credentialKeyId: recordAuthorization.credentialKeyId, controlEpoch: recordAuthorization.controlEpoch };
  const unsigned = { ...original, timestamp: state.head.canonicalTime, data };
  const hash = core.lifecycleAuthorizationHash(state.genesis.domain, unsigned, state.head, binding);
  return { ...unsigned, data: { ...data, recordAuthorization: { ...binding, hash, signature: await f.local.signHash(hash) } } };
}

test('AT-003:2.3 rejects policy and all row types before any writer signature', async t => {
  const f = await sessionHistory(t, '2.3'), events = f.events(), before = f.historyBytes();
  rejected(events, await control(f, events, 'RELAY_POLICY_SET', { connectorSessionId: f.connectorSigner.session, operatorSessionId: f.operatorSigner.session, reason: 'old version' }), 'VERSION_SET');
  for (const kind of ['INTENT', 'ANCHORED', 'EXPIRED']) rejected(events, await row(f, events, kind), 'VERSION_SET');
  await assert.rejects(f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: f.operatorSigner.session, reason: 'old version' }), e => e.code === 'FORMAT_READ_ONLY' && e.detail?.reason === 'RELAY_VERSION_REQUIRED');
  const write = writers(t, f);
  for (const attempt of [() => write.intent({ intentId: 'missing', target: 'target', expiresAt: 1000 }), () => write.result({ intentId: 'missing', reportDigest: H('c'), statementHead: headOf(f.state()) }), () => write.compensation(command('missing', 'EXPIRED'))]) await assert.rejects(attempt(), denied('VERSION_SET', 'INVALID_INPUT'));
  assert.equal(write.signs(), 0); assert.deepEqual(f.historyBytes(), before);
});

test('AT-001: all twelve section9 histories replay with their exact final relay effects', async t => {
  for (let number = 1; number <= 12; number++) await t.test(`history ${number}`, async t => {
    const { f, intentId, events: initial } = await pending(t, `history-${number}`); let events = initial;
    if (number === 7) { events = f.events().slice(0, f.events().findIndex(e => e.type === 'RELAY_POLICY_SET')); assert.equal(accepted(events).relayPolicy, undefined); assert.equal(accepted(events).relays.size, 0); return; }
    if (number === 1) events = await extend(f, events, 'ANCHORED');
    if (number === 2) events = await extend(f, events, 'EXPIRED');
    if (number === 3) events = await extend(f, events, 'CANCELLED');
    if (number === 4) { events = await extend(f, events, 'ANCHORED'); events = await extend(f, events, 'CANCELLED'); }
    if (number === 5) { const old = accepted(events).relays.get(intentId).expiresAt; events = await extend(f, events, 'RESCHEDULED', { data: { expiresAt: old + 60_000 } }); events = await extend(f, events, 'ANCHORED', { timestamp: old + 1 }); }
    if (number === 6) for (const kind of ['HELD', 'ANCHORED', 'RELEASED']) events = await extend(f, events, kind);
    if (number === 8) {
      const pair = core.generateKeyPair('ed25519', 'key:connector2');
      await f.owner.createAgent({ id: 'connector2' }); await f.owner.admitRuntime({ agent: 'connector2', session: 'session:connector2', epoch: 1, key: pair.keyId, credential: pair.credential, expiresAt: 10_000_000 });
      await f.owner.setRelayPolicy({ connectorSession: 'session:connector2', operatorSession: f.operatorSigner.session, reason: 'rotation' });
      events = await extend(f, f.events(), 'ANCHORED', { identity: { session: 'session:connector2', signHash: core.signHashWith(pair) } });
    }
    if (number === 9) { events = await extend(f, events, 'HELD'); const recovery = await control(f, events, 'STORAGE_GENERATION_ADVANCED', { slot: f.storageBinding.slot, storageId: f.storageBinding.id, generationId: H('d'), previousGenerationId: accepted(events).storageGenerations.get(f.storageBinding.id).generationId, recoveryHead: { ...accepted(events).head }, reason: 'test' }); events.push(recovery); }
    if (number === 10) { await f.owner.advanceStorageGeneration({ slot: 'other', storageId: H('e'), reason: 'other' }); await f.owner.advanceStorageGeneration({ slot: 'other', storageId: H('e'), reason: 'other again' }); events = await extend(f, f.events(), 'CANCELLED'); }
    if (number === 11) { const second = await f.seedPending('history-11-second'); events = await extend(f, f.events(), 'HELD', { intentId, data: { commandId: 'same-command' } }); events = await extend(f, events, 'HELD', { intentId: second.intentId, data: { commandId: 'same-command' } }); }
    if (number === 12) for (const kind of ['HELD', 'RELEASED', 'HELD']) events = await extend(f, events, kind);
    const expectedRows = { 1: ['INTENT', 'ANCHORED'], 2: ['INTENT', 'EXPIRED'], 3: ['INTENT', 'CANCELLED'], 4: ['INTENT', 'ANCHORED', 'CANCELLED'], 5: ['INTENT', 'RESCHEDULED', 'ANCHORED'], 6: ['INTENT', 'HELD', 'ANCHORED', 'RELEASED'], 8: ['INTENT', 'ANCHORED'], 9: ['INTENT', 'HELD'], 10: ['INTENT', 'CANCELLED'], 11: ['INTENT', 'INTENT', 'HELD', 'HELD'], 12: ['INTENT', 'HELD', 'RELEASED', 'HELD'] };
    assert.deepEqual(events.filter(e => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(e.type)).map(e => e.type === 'RELAY_INTENT_RECORDED' ? 'INTENT' : e.data.kind), expectedRows[number]);
    const state = accepted(events), chain = state.relays.get(intentId);
    const status = { 1: 'ANCHORED', 2: 'EXPIRED', 3: 'CANCELLED', 4: 'CANCELLED', 5: 'ANCHORED', 6: 'ANCHORED', 8: 'ANCHORED', 9: 'PENDING', 10: 'CANCELLED', 11: 'PENDING', 12: 'PENDING' }[number];
    assert.equal(chain.status, status); for (const c of state.relays.values()) assert.equal(c.storageId, f.storageBinding.id);
    if (number === 4) assert.equal(chain.reportDigest, H('c'));
    if (number === 5) assert.equal(chain.expiresAt, 120100);
    if (number === 6 || number === 12) { assert.equal(chain.seq, 3); assert.equal(chain.held, number === 12); }
    if (number === 9) { assert.equal(chain.held, true); assert.ok(state.relayRecovered.has(intentId)); assert.ok(!state.relayOpen.has(intentId)); }
    if (number === 11) { assert.equal(state.relays.size, 2); assert.ok([...state.relays.values()].every(c => c.held)); }
  });
});

test('AT-002: every relay-free session-history root and projection matches exact pre-relay base pins', async t => {
  // Generated once on e54c9d3, whose Core predates relay; private evidence retains
  // the old executable/source identity, events and every per-position value.
  const expectedRoots = ["0xc4df6d06290cbd9bab4df348382c13bd84ae839dd1107eeefccc6aba22435b59", "0xc0135bbd2bcca0af4f7ca66ebe6e3cd72f5088ed06af640562910948fccece8b", "0xa2d54595a85da5384368d3ceadd291a8d9b119c6e659e1942b2fc6e2cf3c5a39", "0xc2a227681d72a4dac4b463df0101bfa50353d7805bf33afeca52f0d9c160f88b", "0xf77b7c60a4309c6ac511b3374812979d648f8e6b34a81ef8ad5301049dd385e8", "0xc12a645606e60969d83aacee5f06230b3e1c3b8a370921e6b8906d07fd356ac3", "0xc33f49e403621b0a8acd8049221bf53415ece11928604d92d4b785278c30a312", "0x9782e88af7ced940c63988ad6d82f65fb48659efc3914bbb76c39b1ddd9b0e43", "0x41c68f6871426eb642493ef6d0ac739eafa46e7b9e054e34755291f6e7475c1c"];
  const expectedProjections = ["0x765d4471a390a8d7bbf029e8effcce1ec14072d01bd4891c7f8454c399c45799", "0x8c3ea9eed8097ecdae3288879f2adbddc91ff06628001948e41b2f99066e4894", "0x3016caea5f9ee1f0eca27569de0b7add4454b81580e3b95cfd216d42e8cef250", "0xce716ec7d6ebd708e4b66c24c2743340c6a513f9e9c2f478f6e2153568710323", "0xad6e3f6dcd25e6f3378bb1ef0e8604051c2932dab8fb8904108855c94de44e69", "0x7e45fd7f46ddb4f020a966b42083eeb129d4ac26936c5662965604c1d0d5ea3d", "0xdb2427faa5790918d9095c44f1fb7c84f3e8673471af90bbad28259498ffe5b1", "0xe2db7d65accffe788231e29e2f399489640a22f820cee5c66a22fe2fa9de14e9", "0xcad8db9e72d3a462e69f7735a0491c518378fd5e1c489619d6dfb5e5ca2519a4"];
  const directory = tracked(mkdtempSync(join(tmpdir(), 'relay-free-root-parity-'))); let owner, n = 0;
  t.after(async () => { await owner?.close(); rmSync(directory, { recursive: true, force: true }); });
  const pair = core.keyPairFromPrivateKey('ed25519', 'owner:pinned', '0x' + '0'.repeat(60) + 'ec01');
  const config = { historyFile: join(directory, 'history.jsonl'), domain: { protocol: 'irontrellis', version: '2', deploymentId: 'relay-free-format-contract' },
    owner: 'operations', controller: 'operator', now: () => 100, ids: () => `pinned:${++n}`, signer: signerFromKeyPair(pair), nextKey: false, witness: false, versionSet: '2.4', writtenBy: { implementation: 'irontrellis', release: 'conformance' } };
  owner = await core.createLocalAttemptOwner(config);
  for (const [name, seed] of [['actor', 'ec02'], ['connector', 'ec03'], ['operator', 'ec04']]) {
    const key = core.keyPairFromPrivateKey('ed25519', `key:${name}`, '0x' + '0'.repeat(60) + seed);
    await owner.createAgent({ id: name }); await owner.admitRuntime({ agent: name, session: `session:${name}`, epoch: 1, key: key.keyId, credential: key.credential, expiresAt: 1_000_000 });
  }
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: H('a'), generationId: H('b'), reason: 'root pin' });
  const state = accepted(owner.exportHistory()); assert.equal(state.events.length, 9); assert.equal(state.relayPolicy, undefined); assert.equal(state.relays.size, 0);
  assert.deepEqual([...state.stateRoots], expectedRoots); assert.deepEqual([...state.projectionHeads], expectedProjections);
  assert.deepEqual(core.STATE_RECORD_KINDS.slice(-2), ['relayPolicy', 'relay']); assert.ok(!core.STATE_RECORD_KINDS.includes('relayResolution'));
});

test('AT-004: correctly owner-signed policy unknown sessions and closed schema refusals', async t => {
  const f = await createRelayFixture(t), events = f.events();
  for (const data of [
    { connectorSessionId: 'missing', operatorSessionId: f.operatorSigner.session, reason: 'test' },
    { connectorSessionId: f.connectorSigner.session, operatorSessionId: 'missing', reason: 'test' },
  ]) rejected(events, await control(f, events, 'RELAY_POLICY_SET', data), 'RELAY_SESSION_UNKNOWN');
  for (const data of [
    { connectorSessionId: f.connectorSigner.session, operatorSessionId: f.connectorSigner.session, reason: 'test' },
    { connectorSessionId: f.connectorSigner.session, operatorSessionId: f.operatorSigner.session, reason: 'test', extra: 1 },
  ]) rejected(events, await control(f, events, 'RELAY_POLICY_SET', data), 'EVENT_DATA_INVALID');
  assert.deepEqual(f.events(), events);
});

test('AT-005: all25 signer/policy matrix refusals use real signatures', async t => {
  const { f, events } = await pending(t, 'signer-matrix'); let count = 0;
  for (const kind of rowKinds) {
    for (const identity of [operatorKind(kind) ? f.connectorSigner : f.operatorSigner, { session: f.local.session, signHash: f.local.signHash }]) {
      rejected(events, await row(f, events, kind, { identity }), 'RELAY_SIGNER'); count++;
    }
  }
  const noPolicy = events.slice(0, events.findIndex(e => e.type === 'RELAY_POLICY_SET'));
  for (const kind of rowKinds) { rejected(noPolicy, await row(f, noPolicy, kind), 'RELAY_POLICY_REQUIRED'); count++; }
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'no operator' });
  for (const kind of rowKinds.filter(operatorKind)) { rejected(f.events(), await row(f, f.events(), kind), 'RELAY_SIGNER'); count++; }
  assert.equal(count, 25);
});

test('AT-006: INTENT/CANCELLED authorization, key, fencing and cited-head precedence', async t => {
  for (const kind of ['INTENT', 'CANCELLED']) await t.test(kind, async t => {
    const { f, intentId, events: all } = await pending(t, `authorization-${kind}`);
    const events = kind === 'INTENT' ? all.slice(0, -1) : all;
    const valid = await row(f, events, kind, { intentId });
    const tampered = copy(valid); tampered.data[kind === 'INTENT' ? 'target' : 'reason'] = 'changed'; rejected(events, tampered, 'RELAY_AUTHORIZATION_INVALID');
    const forged = copy(valid); forged.data.relayAuthorization.signature = await core.signHashWith(core.generateKeyPair('ed25519', 'wrong-key'))(forged.data.relayAuthorization.hash); rejected(events, forged, 'RELAY_AUTHORIZATION_INVALID');
    const badHead = copy(tampered); badHead.data.expectedHistoryHead = { ...accepted(events.slice(0, -1)).head }; rejected(events, badHead, 'RELAY_AUTHORIZATION_INVALID');
    const stale = await row(f, events, kind, { intentId, data: { expectedHistoryHead: { ...accepted(events.slice(0, -1)).head } } }); rejected(events, stale, 'RELAY_HEAD');
    const identity = kind === 'INTENT' ? f.connectorSigner : f.operatorSigner;
    await f.owner.advanceEpoch({ agent: kind === 'INTENT' ? 'connector' : 'relay-operator', from: 1, to: 2 });
    const fenced = await row(f, f.events(), kind, { intentId, identity, data: { expectedHistoryHead: { ...accepted(events).head } } });
    const alsoForged = copy(fenced); alsoForged.data.relayAuthorization.signature = forged.data.relayAuthorization.signature;
    rejected(f.events(), fenced, 'SESSION_FENCED'); rejected(f.events(), alsoForged, 'SESSION_FENCED');
  });
});

test('AT-007: intent admission/head/deadline/storage-field binding', async t => {
  const { f, intentId, events } = await pending(t, 'intent-binding'), prefix = events.slice(0, -1), admission = accepted(prefix).intentAdmissions.get(intentId);
  for (const data of [
    { admissionEventId: 'wrong' },
    { durableAdmissionHead: { hash: admission.admissionHead.hash, position: admission.admissionHead.position - 1 } },
    { durableAdmissionHead: { hash: H('f'), position: admission.admissionHead.position } },
  ]) rejected(prefix, await row(f, prefix, 'INTENT', { intentId, data }), 'RELAY_ADMISSION');
  rejected(prefix, await row(f, prefix, 'INTENT', { intentId: 'intent:no-admission' }), 'RELAY_ADMISSION');
  rejected(events, await row(f, events, 'INTENT', { intentId }), 'RELAY_CHAIN');
  rejected(prefix, await row(f, prefix, 'INTENT', { intentId, data: { expiresAt: accepted(prefix).head.canonicalTime } }), 'RELAY_DEADLINE');
  const missing = copy(await row(f, prefix, 'INTENT', { intentId })); delete missing.data.storageId; rejected(prefix, missing, 'EVENT_DATA_INVALID');
});

test('AT-008: all ANCHORED sequence/deadline/report/held boundaries', async t => {
  const { f, intentId, events } = await pending(t, 'anchored-boundaries'), state = accepted(events), chain = state.relays.get(intentId);
  for (const [options, tag] of [
    [{ data: { seq: 2 } }, 'RELAY_CHAIN'], [{ timestamp: chain.expiresAt }, 'RELAY_DEADLINE'],
    [{ data: { statementHead: { hash: state.eventHistoryHashes[chain.anchoredPosition - 1], position: chain.anchoredPosition - 1 } } }, 'RELAY_REPORT'],
    [{ data: { statementHead: { hash: H('f'), position: chain.anchoredPosition } } }, 'RELAY_REPORT'],
    [{ data: { statementHead: { hash: state.head.hash, position: events.length } } }, 'RELAY_REPORT'],
    [{ data: { statementHead: { hash: state.head.hash, position: events.length + 1 } } }, 'RELAY_REPORT'],
  ]) rejected(events, await row(f, events, 'ANCHORED', options), tag);
  const exact = await extend(f, events, 'ANCHORED', { data: { statementHead: { hash: state.eventHistoryHashes[chain.anchoredPosition], position: chain.anchoredPosition } } });
  rejected(exact, await row(f, exact, 'ANCHORED'), 'RELAY_CHAIN');
  const held = await extend(f, events, 'HELD'), anchored = await extend(f, held, 'ANCHORED'); assert.equal(accepted(anchored).relays.get(intentId).held, true);
});

test('AT-009: all42 transition cells and six wrong-sequence cells', async t => {
  const { f, intentId, events } = await pending(t, 'transition-table');
  const held = await extend(f, events, 'HELD'), anchored = await extend(f, events, 'ANCHORED'), anchoredHeld = await extend(f, held, 'ANCHORED');
  const states = [events.slice(0, -1), events, held, anchored, anchoredHeld, await extend(f, events, 'EXPIRED'), await extend(f, events, 'CANCELLED')];
  const table = [
    ['RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN'],
    [null, null, null, null, null, 'RELAY_HOLD'], [null, null, null, null, 'RELAY_HOLD', null],
    ['RELAY_CHAIN', 'RELAY_CHAIN', null, 'RELAY_CHAIN', null, 'RELAY_HOLD'],
    ['RELAY_CHAIN', 'RELAY_CHAIN', null, 'RELAY_CHAIN', 'RELAY_HOLD', null],
    ['RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN'],
    ['RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN', 'RELAY_CHAIN'],
  ];
  let cells = 0;
  for (let i = 0; i < states.length; i++) for (let k = 0; k < kinds.length; k++) {
    const candidate = await row(f, states[i], kinds[k], { intentId }); if (table[i][k] === null) accepted([...states[i], candidate]); else rejected(states[i], candidate, table[i][k]); cells++;
  }
  for (const kind of kinds) rejected(events, await row(f, events, kind, { data: { seq: 8 } }), 'RELAY_CHAIN');
  assert.equal(cells, 42);
});

test('AT-010: no RESOLVED, outcome or PAUSED; internal invalid kind signs nothing', async t => {
  const { f, intentId, events } = await pending(t, 'no-resolved');
  for (const data of [{ kind: 'RESOLVED' }, { outcome: 'done' }, { kind: 'PAUSED' }]) rejected(events, await row(f, events, 'CANCELLED', { data }), 'EVENT_DATA_INVALID');
  const write = writers(t, f, { identity: f.operatorSigner }), before = f.historyBytes();
  await assert.rejects(write.compensation(command(intentId, 'RESOLVED')), e => e.code === 'INVALID_INPUT' && !e.mayHaveCommitted);
  assert.equal(write.signs(), 0); assert.deepEqual(f.historyBytes(), before); assert.ok(!Object.hasOwn(f.state(), 'relayResolutions'));
});

test('AT-012:250 alternating operator rows bound nonclosing rows but permit cancellation', { timeout: 90_000 }, async t => {
  const { f, intentId } = await pending(t, 'full-chain'), op = await operator(t, f);
  for (let seq = 1; seq <= 250; seq++) await op.record(command(intentId, seq % 2 ? 'HELD' : 'RELEASED', { commandId: `full:${seq}` }));
  const events = f.events(), before = f.historyBytes(), write = writers(t, f, { identity: f.operatorSigner });
  for (const kind of ['HELD', 'RESCHEDULED']) {
    const extra = kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 120_000 } : {};
    rejected(events, await row(f, events, kind, { data: extra }), 'RELAY_CHAIN_FULL');
    await assert.rejects(write.compensation(command(intentId, kind, extra)), denied('RELAY_CHAIN_FULL'));
  }
  assert.equal(write.signs(), 0); assert.deepEqual(f.historyBytes(), before);
  await op.record(command(intentId, 'CANCELLED')); assert.equal(f.state().relays.get(intentId).seq, 251);
  assert.equal(core.stateRecordsOf(f.state()).filter(r => r.kind === 'relay').length, 1);
  assert.equal(core.stateRecordsOf(f.state()).filter(r => /command/i.test(r.kind)).length, 0);
});

test('AT-013: connector rotation preserves old rows and rejects the old connector afterwards', async t => {
  const { f, events } = await pending(t, 'rotation'), pair = core.generateKeyPair('ed25519', 'rotation-key');
  await f.owner.createAgent({ id: 'rotation-connector' }); await f.owner.admitRuntime({ agent: 'rotation-connector', session: 'rotation-session', epoch: 1, key: pair.keyId, credential: pair.credential, expiresAt: 1_000_000 });
  await f.owner.setRelayPolicy({ connectorSession: 'rotation-session', operatorSession: f.operatorSigner.session, reason: 'rotation' });
  assert.deepEqual(f.events().slice(0, events.length), events); accepted(f.events());
  rejected(f.events(), await row(f, f.events(), 'ANCHORED'), 'RELAY_SIGNER');
  accepted(await extend(f, f.events(), 'ANCHORED', { identity: { session: 'rotation-session', signHash: core.signHashWith(pair) } }));
});

test('AT-011: actual and re-signed pending consumption block replay and writers', async t => {
  const { f, intentId } = await dispatched(t, 'dispatch-evidence'), full = f.events();
  const consumption = full.find(e => e.type === 'TRANSACTION_INTENT_CONSUMED' && e.data.intentId === intentId);
  const intentPosition = full.findIndex(e => e.type === 'RELAY_INTENT_RECORDED'), pendingPrefix = full.slice(0, intentPosition + 1);
  const forced = [...pendingPrefix, await resignConsumption(f, pendingPrefix, consumption)]; accepted(forced);
  for (const kind of ['CANCELLED', 'HELD']) rejected(full, await row(f, full, kind), 'RELAY_DISPATCHED');
  for (const kind of ['EXPIRED', 'RESCHEDULED']) rejected(forced, await row(f, forced, kind), 'RELAY_DISPATCHED');
  const write = writers(t, f, { identity: f.operatorSigner }), before = f.historyBytes();
  for (const kind of ['CANCELLED', 'HELD']) await assert.rejects(write.compensation(command(intentId, kind)), denied('RELAY_DISPATCHED'));
  assert.equal(write.signs(), 0); assert.deepEqual(f.historyBytes(), before);
  // The pending builder vector is also put through an actual isolated store,
  // using the signed events, never fabricated ReplayState or an injected index.
  const file = join(f.directory, 'forced-pending.jsonl'), store = openHistoryStore(file, { create: true, witness: false, signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)) });
  try { for (const event of forced) store.append(event); await store.flush(); } finally { store.close(); }
  const projected = { ...f, local: { ...f.local, historyFile: file } };
  for (const kind of ['EXPIRED', 'RESCHEDULED']) {
    const w = writers(t, projected, { identity: kind === 'EXPIRED' ? f.connectorSigner : f.operatorSigner });
    await assert.rejects(w.compensation(command(intentId, kind, kind === 'RESCHEDULED' ? { expiresAt: 120100 } : {})), denied('RELAY_DISPATCHED'));
    assert.equal(w.signs(), 0);
  }
});

test('AT-009 order vectors: closed before recovery, dispatch before recovery, recovery before seq', async t => {
  const { f, events } = await pending(t, 'precedence');
  const closed = await extend(f, events, 'CANCELLED'), closedRecovered = [...closed, await recoveryRow(f, closed)]; accepted(closedRecovered);
  rejected(closedRecovered, await row(f, closedRecovered, 'HELD'), 'RELAY_CHAIN');
  const recovered = [...events, await recoveryRow(f, events)]; accepted(recovered);
  rejected(recovered, await row(f, recovered, 'CANCELLED', { data: { seq: 99 } }), 'RELAY_STORAGE_RECOVERED');
  const sent = await dispatched(t, 'precedence-dispatch'), sentRecovered = [...sent.f.events(), await recoveryRow(sent.f, sent.f.events())]; accepted(sentRecovered);
  rejected(sentRecovered, await row(sent.f, sentRecovered, 'CANCELLED'), 'RELAY_DISPATCHED');
});

test('AT-014: serialized record snapshots resume mixed storage chains across recovery', { timeout: 60_000 }, async t => {
  const f = await createRelayFixture(t), other = { slot: 'second', id: H('b') }, intents = [];
  await f.owner.advanceStorageGeneration({ slot: other.slot, storageId: other.id, reason: 'second storage' });
  const seed = async (i, binding) => {
    const shared = await f.openShared({ storageBinding: binding }), operation = f.operation(`snapshot:${i}`);
    await shared.run(operation, f.adapter(), hooksWith(async (_c, relay) => { await relay.recordRelayIntent(f.intentInput(operation.intentId)); return { status: 'NOT_DISPATCHED', reason: 'SNAPSHOT_PENDING' }; }));
    intents.push(operation.intentId); return { shared, operation, intentId: operation.intentId };
  };
  for (let i = 0; i < 10; i++) {
    const binding = i < 7 ? f.storageBinding : other, seeded = await seed(i, binding), identity = f.operatorSigner;
    if ([1, 3].includes(i)) await writers(t, f, { identity, binding }).compensation(command(seeded.intentId, 'HELD'));
    if ([2, 3, 6, 8, 9].includes(i)) await writers(t, f, { binding }).result(f.resultInput(seeded.intentId));
    if (i === 4) { f.clock.set(f.state().relays.get(seeded.intentId).expiresAt); await writers(t, f, { binding }).compensation(command(seeded.intentId, 'EXPIRED')); }
    if (i === 5) await writers(t, f, { identity, binding }).compensation(command(seeded.intentId, 'CANCELLED'));
    if ([6, 8, 9].includes(i)) assert.equal((await seeded.shared.run(seeded.operation, f.adapter(), hooksWith(() => ({ status: 'READY' })))).invocation?.status, 'SUBMITTED');
  }
  const beforeEvents = f.events(), before = new Map(f.state().relays), splitBefore = beforeEvents.length;
  await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id, reason: 'snapshot recovery' });
  const splitAfter = f.events().length; assert.deepEqual([...f.state().relays], [...before]);
  await seed(10, f.storageBinding); await seed(11, f.storageBinding);
  const events = f.events(), full = accepted(events);
  assert.equal(full.relayRecovered.size, 4); assert.deepEqual([...full.relayRecovered].sort(), intents.slice(0, 4).sort()); assert.equal(full.relayOpen.size, 3);
  for (const split of [splitBefore - 3, splitBefore, splitAfter, events.length - 1]) {
    const prefix = events.slice(0, split), prefixState = accepted(prefix);
    const records = copy(core.stateRecordsOf(prefixState));
    const rebuilt = rebuildReplayState(records, [...prefix]), resumed = core.replayFrom(rebuilt, events.slice(split));
    assert.equal(resumed.status, 'ACCEPTED', JSON.stringify(resumed));
    assert.deepEqual(resumed.state.relays, full.relays); assert.deepEqual(resumed.state.relayPolicy, full.relayPolicy);
    assert.deepEqual([...resumed.state.relayOpen].sort(), [...full.relayOpen].sort()); assert.deepEqual([...resumed.state.relayRecovered].sort(), [...full.relayRecovered].sort());
    assert.equal(core.stateRootOf(resumed.state).root, core.stateRootOf(full).root);
    const file = join(f.directory, `snapshot-split-${split}.jsonl`), signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
    let disk = openHistoryStore(file, { create: true, signer, witness: false });
    try { for (const event of prefix) disk.append(event); await disk.flush(); } finally { disk.close(); }
    disk = openHistoryStore(file, { trust: 'CHECKPOINT_RESUME', signer, witness: false });
    try {
      assert.equal(disk.loadedBy(), 'CHECKPOINT_RESUME', `real disk snapshot at split ${split}`);
      assert.deepEqual(disk.state().relays, prefixState.relays);
      for (const event of events.slice(split)) disk.append(event); await disk.flush();
      const loaded = disk.state(); assert.deepEqual(loaded.relays, full.relays); assert.deepEqual(loaded.relayPolicy, full.relayPolicy);
      assert.deepEqual([...loaded.relayOpen].sort(), [...full.relayOpen].sort()); assert.deepEqual([...loaded.relayRecovered].sort(), [...full.relayRecovered].sort());
      assert.equal(core.stateRootOf(loaded).root, core.stateRootOf(full).root);
    } finally { disk.close(); }
  }
});

test('AT-016: direct factory refusal table and precedence sign nothing', async t => {
  const { f, intentId } = await pending(t, 'writer-refusals'), fresh = await admitOnly(f, 'no-chain'), identity = f.operatorSigner;
  const c = writers(t, f), op = writers(t, f, { identity }), absentBinding = writers(t, f, { binding: undefined }), unknownStorage = writers(t, f, { binding: { slot: 'unknown', id: H('e') } }), before = f.historyBytes();
  const checks = [
    [() => op.withoutHost(command(intentId, 'CANCELLED')), 'PRECONDITION_REQUIRED', 'INVALID_INPUT'],
    [() => absentBinding.intent(f.intentInput(fresh)), 'RELAY_STORAGE_REQUIRED', 'INVALID_INPUT'],
    [() => op.compensation({ intentId, kind: 'CANCELLED', reason: 'test' }), 'COMMAND_ID_REQUIRED', 'INVALID_INPUT'],
    [() => c.compensation({ intentId, kind: 'EXPIRED', reason: 'test', commandId: 'forbidden' }), 'COMMAND_ID_REQUIRED', 'INVALID_INPUT'],
    [() => op.intent(f.intentInput(fresh)), 'RELAY_SIGNER'],
    [() => c.intent(f.intentInput('missing')), 'RELAY_ADMISSION'],
    [() => c.intent(f.intentInput(intentId)), 'RELAY_CHAIN_EXISTS'],
    [() => unknownStorage.intent(f.intentInput(fresh)), 'RELAY_STORAGE'],
    [() => op.compensation(command(fresh, 'CANCELLED')), 'RELAY_CHAIN'],
    [() => op.compensation(command(intentId, 'RELEASED')), 'RELAY_HOLD'],
    [() => c.intent({ ...f.intentInput(fresh), expiresAt: f.clock.now() }), 'RELAY_DEADLINE'],
    [() => op.compensation(command(intentId, 'RESCHEDULED', { expiresAt: f.state().relays.get(intentId).expiresAt })), 'RELAY_DEADLINE'],
  ];
  for (const [attempt, reason, code] of checks) await assert.rejects(attempt(), denied(reason, code));
  assert.equal(c.signs(), 0); assert.equal(op.signs(), 0); assert.equal(absentBinding.signs(), 0); assert.equal(unknownStorage.signs(), 0); assert.deepEqual(f.historyBytes(), before);
  await op.compensation(command(intentId, 'HELD', { commandId: 'taken' }));
  const count = op.signs(), heldBytes = f.historyBytes();
  await assert.rejects(op.compensation(command(intentId, 'CANCELLED', { commandId: 'taken' })), denied('RELAY_COMMAND_ID_REUSED'));
  await f.owner.advanceStorageGeneration({ slot: 'other', storageId: H('e'), reason: 'other binding' });
  const wrong = writers(t, f, { identity, binding: { slot: 'other', id: H('e') } }), wrongBytes = f.historyBytes();
  await assert.rejects(wrong.compensation(command(intentId, 'HELD')), denied('RELAY_STORAGE_MISMATCH'));
  assert.equal(wrong.signs(), 0); assert.deepEqual(f.historyBytes(), wrongBytes); assert.equal(op.signs(), count); assert.ok(f.historyBytes().length > heldBytes.length);
  await c.result(f.resultInput(intentId));
  const anchoredBytes = f.historyBytes(), cCount = c.signs();
  await assert.rejects(c.result(f.resultInput(intentId)), denied('RELAY_NOT_PENDING'));
  assert.equal(c.signs(), cCount); assert.deepEqual(f.historyBytes(), anchoredBytes);
  await op.compensation(command(intentId, 'CANCELLED'));
  await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id, reason: 'recovered closed chain' });
  const closedBytes = f.historyBytes(), closedSigns = op.signs();
  await assert.rejects(op.compensation(command(intentId, 'HELD', { commandId: 'after-closed' })), denied('RELAY_CLOSED'));
  assert.equal(op.signs(), closedSigns); assert.deepEqual(f.historyBytes(), closedBytes);
  const noPolicy = await sessionHistory(t); await noPolicy.owner.advanceStorageGeneration({ slot: noPolicy.storageBinding.slot, storageId: noPolicy.storageBinding.id, reason: 'policy missing' });
  const without = writers(t, noPolicy), noPolicyBytes = noPolicy.historyBytes();
  await assert.rejects(without.intent({ intentId: 'missing', target: 'target', expiresAt: 1000 }), denied('RELAY_POLICY_REQUIRED'));
  assert.equal(without.signs(), 0); assert.deepEqual(noPolicy.historyBytes(), noPolicyBytes);
});

test('AT-016 remaining recovery/equality and command-before-policy refusal order', async t => {
  const { f, intentId } = await pending(t, 'writer-recovery-order'), other = { slot: 'other', id: H('e') };
  await f.owner.advanceStorageGeneration({ slot: other.slot, storageId: other.id, reason: 'other writer binding' });
  const fresh = await admitOnly(f, 'admission-at-boundary'), admissionPosition = f.state().intentAdmissions.get(fresh).admissionHead.position;
  assert.equal(f.state().head.position, admissionPosition);
  await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id, reason: 'writer recovery' });
  assert.equal(f.state().storageGenerations.get(f.storageBinding.id).recoveryHeadPosition, admissionPosition);
  const c = writers(t, f), wrong = writers(t, f, { identity: f.operatorSigner, binding: other }), before = f.historyBytes();
  await assert.rejects(c.intent(f.intentInput(fresh)), denied('RELAY_STORAGE_RECOVERED'));
  await assert.rejects(c.result(f.resultInput(intentId)), denied('RELAY_STORAGE_RECOVERED'));
  await assert.rejects(wrong.compensation(command(intentId, 'HELD')), denied('RELAY_STORAGE_RECOVERED'));
  assert.equal(c.signs(), 0); assert.equal(wrong.signs(), 0); assert.deepEqual(f.historyBytes(), before);
  const noPolicy = await sessionHistory(t), without = writers(t, noPolicy, { identity: noPolicy.operatorSigner }), state = without.store.state();
  const id = relayCommandRowId('intent:collision', 'occupied');
  const occupied = await signControlEvent(loadOwnerKeyFile(ownerKeyPathFor(noPolicy.local.historyFile)), { id, type: 'AGENT_CREATED', timestamp: 100, data: { agentId: 'ordinary-occupier', principalId: 'operations', controllerId: 'operator', initialControlEpoch: 1 } }, state.genesis.domain, state.head, 'sha256');
  without.store.append(occupied);
  const bytes = noPolicy.historyBytes(); await assert.rejects(without.compensation(command('intent:collision', 'HELD', { commandId: 'occupied' })), denied('RELAY_COMMAND_ID_REUSED'));
  assert.equal(without.signs(), 0); assert.deepEqual(noPolicy.historyBytes(), bytes);
});

test('AT-016 dispatch precedes a closed chain in the direct writer', async t => {
  const { f, intentId } = await dispatched(t, 'writer-dispatch-order'), events = f.events();
  const prefix = events.slice(0, events.findIndex(e => e.type === 'RELAY_INTENT_RECORDED') + 1);
  const closed = await extend(f, prefix, 'CANCELLED'), consumption = events.find(e => e.type === 'TRANSACTION_INTENT_CONSUMED');
  const withConsumption = [...closed, await resignConsumption(f, closed, consumption)]; accepted(withConsumption);
  const file = join(f.directory, 'closed-dispatch.jsonl'), store = openHistoryStore(file, { create: true, witness: false, signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)) });
  try { for (const event of withConsumption) store.append(event); await store.flush(); } finally { store.close(); }
  const local = { ...f, local: { ...f.local, historyFile: file } }, write = writers(t, local, { identity: f.operatorSigner }), before = readFileSync(file);
  await assert.rejects(write.compensation(command(intentId, 'HELD')), denied('RELAY_DISPATCHED')); assert.equal(write.signs(), 0); assert.deepEqual(readFileSync(file), before);
});

test('AT-024 partial: real max-length ASCII and Unicode rows remain bounded detached data', async t => {
  const { f, intentId: templateId } = await pending(t, 'maximum-template'), intents = [], eventIds = [], op = await operator(t, f);
  const declarationTemplate = f.events().find(e => e.type === 'TRANSACTION_INTENT_DECLARED'), admissionTemplate = f.events().find(e => e.type === 'TRANSACTION_INTENT_ADMITTED');
  await op.record(command(templateId, 'CANCELLED'));
  const appender = writers(t, f).store;
  // Explicit legal nonces avoid shared.run's pre-existing operation:<intentId>
  // expansion. Public declaration/admission challenge builders and the actual
  // store validate each real signature and authority grant; no state is injected.
  for (let i = 0; i < 8; i++) {
    const token = i % 2 ? '😀'.repeat(63) + String(i).padStart(2, '0') : 'i'.repeat(126) + String(i).padStart(2, '0');
    assert.equal(token.length, 128); let state = appender.state();
    const { declarationAuthorization, ...originalFields } = declarationTemplate.data;
    const binding = { runtimeSessionId: declarationAuthorization.runtimeSessionId, credentialKeyId: declarationAuthorization.credentialKeyId, controlEpoch: declarationAuthorization.controlEpoch };
    const fields = { ...originalFields, intentId: token, nonce: `maximum:${i}` }, declaration = { id: 'd'.repeat(126) + String(i).padStart(2, '0'), type: 'TRANSACTION_INTENT_DECLARED', timestamp: state.head.canonicalTime, data: fields };
    const declarationHash = core.intentDeclarationHash(state.genesis.domain, fields, headOf(state), binding, declaration);
    appender.append({ ...declaration, data: { ...fields, declarationAuthorization: { ...binding, hash: declarationHash, signature: await f.local.signHash(declarationHash) } } });
    state = appender.state(); const proof = admissionTemplate.data.authorizationProof, request = proof.request;
    const admissionBinding = { ...binding, roleId: proof.roleId, roleTenureId: proof.roleTenureId, intentId: token, nonce: fields.nonce };
    const challenge = core.createRuntimeAuthorizationChallenge({ domain: state.genesis.domain, request, evaluationTime: 100, policyVersion: state.genesis.policyVersion, historyHead: state.head, binding: admissionBinding });
    const proposal = core.proposeIntentAdmissionState(state, { operationVersion: core.INTENT_ADMISSION_VERSION, expectedHistoryHead: state.head, admissionEventId: 'a'.repeat(126) + String(i).padStart(2, '0'), domain: state.genesis.domain, policyVersion: state.genesis.policyVersion, request, evaluationTime: 100,
      binding: { ...admissionBinding, runtimeSignature: await f.local.signHash(core.hashRuntimeAuthorizationChallenge(challenge, 'sha256')) } });
    assert.equal(proposal.status, 'PROPOSED', JSON.stringify(proposal)); appender.append(proposal.admissionEvent);
    const connector = writers(t, f, { config: { ids: () => 'r'.repeat(120) + String(i).padStart(2, '0') } });
    await connector.intent({ intentId: token, target: i % 2 ? '😀'.repeat(64) : 't'.repeat(128), expiresAt: 60100 });
    const written = await op.record(command(token, 'RESCHEDULED', { expiresAt: 120100, reason: i % 2 ? '😀'.repeat(64) : 'r'.repeat(128), commandId: i % 2 ? '😀'.repeat(64) : 'c'.repeat(128) }));
    intents.push(token); eventIds.push(written.eventId);
  }
  const shared = await f.openShared(), result = shared.inspectRelayLog({ now: 120101, intents, eventIds, pageSize: 256 }); frozenData(result);
  assert.equal(result.relays.length, 8); assert.equal(result.page.length, 8); assert.equal(result.events.length, 8); assert.equal(result.overdue.length, 8);
  const bytes = Buffer.byteLength(JSON.stringify(result)); let nodes = 0; const count = v => { nodes++; if (v && typeof v === 'object') for (const entry of Object.values(v)) count(entry); }; count(result);
  assert.ok(bytes < 1_048_576); assert.ok(nodes < 65_536); for (const relay of result.relays) assert.ok(Buffer.byteLength(JSON.stringify(relay)) <= 2048);
  t.diagnostic(`bounded sample: ${bytes} JSON bytes, ${nodes} nodes; 8 queried open chains plus a closed template (not the required400/16000 scale fixtures)`);
});

function frozenData(value) {
  if (value === null || typeof value !== 'object') { assert.notEqual(typeof value, 'function'); return; }
  assert.ok(Array.isArray(value) || Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
  assert.ok(Object.isFrozen(value)); for (const entry of Object.values(value)) frozenData(entry);
}
async function malformedCalls(call, valid, bytes) {
  let reads = 0;
  const accessor = { ...valid }; Object.defineProperty(accessor, 'intentId', { enumerable: true, get() { reads++; return valid.intentId; } });
  for (const input of [{ ...valid, intentId: () => valid.intentId }, accessor, { ...valid, extra: true }]) {
    const before = bytes(); await assert.rejects(call(input), e => e.code === 'INVALID_INPUT' && e.mayHaveCommitted === false); assert.deepEqual(bytes(), before);
  }
  assert.equal(reads, 0);
}

test('AT-022: queued and all real step inputs capture only data; singleton results', async t => {
  for (const method of ['queued', 'recordRelayIntent', 'recordRelayResult', 'recordRelayExpired']) await t.test(method, async t => {
    const f = await createRelayFixture(t), seeded = method === 'queued' || method === 'recordRelayExpired' ? await f.seedOverdue(`data:${method}`) : method === 'recordRelayResult' ? await f.seedPending(`data:${method}`) : undefined;
    const shared = await f.openShared(); let result;
    if (method === 'queued') {
      const call = input => shared.recording().connector.recordRelayExpired(input), valid = { intentId: seeded.intentId };
      await malformedCalls(call, valid, f.historyBytes); result = await call(valid);
    } else {
      const operation = method === 'recordRelayResult' ? seeded.op : f.operation(`data-trigger:${method}`);
      await shared.run(operation, f.adapter(), hooksWith(async (_context, relay) => {
        const valid = method === 'recordRelayIntent' ? f.intentInput(operation.intentId) : method === 'recordRelayResult' ? f.resultInput(seeded.intentId) : { intentId: seeded.intentId };
        await malformedCalls(input => relay[method](input), valid, f.historyBytes); result = await relay[method](valid);
        return { status: 'NOT_DISPATCHED', reason: 'DATA_CONTROL' };
      }));
    }
    assert.deepEqual(Object.keys(result), ['eventId']); assert.equal(typeof result.eventId, 'string'); frozenData(result);
  });
});

test('AT-022 operator clause partial: invalid data never executes accessors; good result is frozen receipt', async t => {
  const { f, intentId } = await pending(t, 'operator-data'), op = await operator(t, f), valid = command(intentId, 'CANCELLED');
  await malformedCalls(input => op.record(input), valid, f.historyBytes);
  const result = await op.record(valid); frozenData(result); assert.equal(typeof result.eventId, 'string');
  // AT022's literal singleton clause conflicts with 6.7/11.5's structured
  // operator receipt. Preserve the real inventory and report the clause gap.
  assert.deepEqual(Object.keys(result).sort(), ['alreadyRecorded', 'eventId', 'head', 'receipt']);
  t.diagnostic(`operator result keys: ${Object.keys(result).sort().join(',')}`);
});

test('AT-023(a-j,l): inspector detaches/freezes, validates queries, pages, refreshes, fences and checks bytes', async t => {
  const f = await createRelayFixture(t), ids = [];
  for (const label of ['z', 'a', 'm', 'b']) ids.push((await f.seedPending(`view:${label}`)).intentId);
  await writers(t, f).result(f.resultInput(ids[0]));
  const op = await operator(t, f), scheduled = await op.record(command(ids[1], 'RESCHEDULED', { expiresAt: 120100 }));
  const shared = await f.openShared(), query = { now: f.clock.now(), intents: [...ids], eventIds: [scheduled.eventId, f.events()[0].id, 'unknown:event'], pageSize: 2 };
  const first = shared.inspectRelayLog(query), detached = copy(first); frozenData(first); query.intents.splice(0); query.pageSize = 256; assert.deepEqual(first, detached);
  assert.equal(first.relays.length, 4); assert.equal(first.page.length, 2); assert.notEqual(first.pageNext, null);
  const second = shared.inspectRelayLog({ now: f.clock.now(), pageSize: 2, pageAfter: first.pageNext });
  assert.equal(second.page.length, 2); assert.equal(second.pageNext, null); assert.deepEqual([...first.page, ...second.page].map(r => r.intentId), ids);
  assert.equal(first.events[0].position, f.events().findIndex(e => e.id === scheduled.eventId));
  assert.deepEqual(first.events[0].row, { type: 'RELAY_COMPENSATION_RECORDED', intentId: ids[1], seq: 1, kind: 'RESCHEDULED', timestamp: 100, reason: 'test', expiresAt: 120100, commandId: 'write:RESCHEDULED' });
  assert.equal(first.events[1].position, 0); assert.equal(first.events[1].row, null); assert.deepEqual(first.events[2], { eventId: 'unknown:event', position: null, row: null });
  assert.equal(first.policy.operatorUsable, true);
  for (const r of first.relays) {
    assert.equal(r.storageId, f.storageBinding.id); assert.equal(r.storageRecovered, false); assert.equal(r.dispatchEvidence, false);
    assert.equal(r.termsCommitment, f.state().intentDeclarations.get(r.intentId).data.termsCommitment);
    const facts = shared.operationFacts(r.intentId); assert.deepEqual(facts.relay, r); assert.ok(!Object.hasOwn(facts, 'relayResolution'));
  }
  assert.ok(first.admissions.every(a => !a.storageRecovered && a.termsCommitment === f.state().intentDeclarations.get(a.intentId).data.termsCommitment));
  assert.deepEqual(first.storage, core.storageGenerationView(f.state(), f.storageBinding));
  const noBinding = await openGatewaySharedCore({ ...f.local, connectorSigner: f.connectorSigner }); t.after(() => noBinding.close());
  assert.equal(noBinding.inspectRelayLog({ now: 100 }).storage, null); assert.deepEqual(noBinding.operationFacts(ids[0]).relay, first.relays[0]);
  let gets = 0; const accessor = { get now() { gets++; return 100; } };
  const invalid = [{ now: 100, intents: Array.from({ length: 65 }, (_, i) => `i:${i}`) }, { now: 100, eventIds: Array.from({ length: 65 }, (_, i) => `e:${i}`) }, { now: 100, pageSize: 0 }, { now: 100, pageSize: 257 }, { now: 100, list: 'all' }, { now: 100, overdueAfter: { position: 1 } }, {}, { now: 100, unknown: true }, accessor];
  for (const input of invalid) assert.throws(() => shared.inspectRelayLog(input), e => e.code === 'INVALID_INPUT'); assert.equal(gets, 0);
  assert.equal(shared.inspectRelayLog({ now: 100, intents: [ids[0], ids[0]] }).relays.length, 1);
  await f.owner.createRole({ id: 'view-new-head' }); assert.ok(shared.inspectRelayLog({ now: 100 }).head.position > first.head.position);
  await f.owner.advanceEpoch({ agent: 'relay-operator', from: 1, to: 2 }); assert.equal(shared.inspectRelayLog({ now: 100 }).policy.operatorUsable, false);
  const boundaryIntent = await admitOnly(f, 'view:at-recovery-head'), boundaryPosition = f.state().intentAdmissions.get(boundaryIntent).admissionHead.position;
  assert.equal(f.state().head.position, boundaryPosition);
  await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id, reason: 'view recovery' });
  assert.equal(f.state().storageGenerations.get(f.storageBinding.id).recoveryHeadPosition, boundaryPosition);
  const recovered = shared.inspectRelayLog({ now: 100, intents: ids, list: 'recovered' });
  assert.equal(recovered.openCount, 0); assert.equal(recovered.recoveredCount, 4); assert.deepEqual(recovered.page.map(r => r.intentId), ids); assert.ok(recovered.admissions.every(a => a.storageRecovered));
  assert.equal(shared.inspectRelayLog({ now: 100, intents: [boundaryIntent] }).admissions[0].storageRecovered, true, 'inclusive admission equality is reflected by the detached view');
  assert.equal(shared.inspectRelayLog({ now: 100, list: 'open' }).page.length, 0);
  const fresh = await f.seedPending('view:new-generation');
  assert.equal(shared.inspectRelayLog({ now: 100, intents: [fresh.intentId] }).admissions[0].storageRecovered, false);
  const original = f.historyBytes();
  const edited = Buffer.from(original), at = edited.indexOf('target:test'); assert.ok(at >= 0); edited.write('target:fest', at); assert.equal(edited.length, original.length); writeFileSync(f.local.historyFile, edited);
  try { assert.throws(() => shared.inspectRelayLog({ now: 100 }), e => e.code === 'INVALID_HISTORY'); } finally { writeFileSync(f.local.historyFile, original); }
  await shared.close(); assert.throws(() => shared.inspectRelayLog({ now: 100 }), e => e.code === 'READ_UNAVAILABLE');
});

test('AT-023(k): overdue pages filter the captured storage and advance deadline cursors', async t => {
  const f = await createRelayFixture(t), ids = [];
  for (let i = 0; i < 3; i++) ids.push((await f.seedPending(`overdue:${i}`, { expiresAt: 1000 + i })).intentId);
  const other = { slot: 'other', id: H('e') }; await f.owner.advanceStorageGeneration({ slot: other.slot, storageId: other.id, reason: 'other overdue' });
  const otherShared = await f.openShared({ storageBinding: other }), operation = f.operation('other-overdue');
  await otherShared.run(operation, f.adapter(), hooksWith(async (_c, relay) => { await relay.recordRelayIntent(f.intentInput(operation.intentId, { expiresAt: 900 })); return { status: 'NOT_DISPATCHED', reason: 'OTHER_PENDING' }; }));
  f.clock.set(2000); const shared = await f.openShared(), full = shared.inspectRelayLog({ now: 2000 });
  assert.equal(full.overdueCount, 4); assert.deepEqual(full.overdue.map(r => r.intentId), ids); assert.equal(full.overdueNext, null);
  const tail = shared.inspectRelayLog({ now: 2000, overdueAfter: { expiresAt: full.overdue[0].expiresAt, position: full.overdue[0].intentPosition } });
  assert.deepEqual(tail.overdue.map(r => r.intentId), ids.slice(1)); assert.equal(tail.overdueNext, null);
});

test('AT-025: queued and step SIGN keep close pending until the real row drains', async t => {
  for (const mode of ['queued', 'step']) await t.test(mode, async t => {
    let park = false; const entered = deferred(), release = deferred();
    const f = await createRelayFixture(t, { connectorSignHash: async (hash, sign) => { if (park) { entered.resolve(); await release.promise; } return sign(hash); } });
    const seed = mode === 'queued' ? await f.seedOverdue('close-overdue') : undefined, shared = await f.openShared();
    let result, settled = false, running; park = true;
    if (mode === 'queued') running = shared.recording().connector.recordRelayExpired({ intentId: seed.intentId }).then(r => { result = r; });
    else { const operation = f.operation('close-step'); running = shared.run(operation, f.adapter(), hooksWith(async (_c, relay) => { result = await relay.recordRelayIntent(f.intentInput(operation.intentId)); return { status: 'NOT_DISPATCHED', reason: 'CLOSE_CONTROL' }; })); }
    await entered.promise; const closing = shared.close().then(() => { settled = true; });
    try { await turn(); assert.equal(settled, false); } finally { release.resolve(); }
    await running; await closing; assert.equal(typeof result.eventId, 'string'); assert.ok(f.events().some(e => e.id === result.eventId));
    const bytes = f.historyBytes(); await new Promise(resolve => setTimeout(resolve, 1000)); assert.deepEqual(f.historyBytes(), bytes);
  });
});

// Design03 D1 (accepted6b45e055, lines19-64/102): these fixtures are admitted
// and pending. Read expected signed state BEFORE the locked host callback;
// the callback itself must not reacquire Core/history.
function expectedPendingHostEnvelope(f, intentId) {
  const state = f.state(), admission = state.intentAdmissions.get(intentId), declaration = state.intentDeclarations.get(intentId);
  assert.ok(admission); assert.ok(declaration); assert.equal(state.intentConsumptions.has(intentId), false); assert.equal(state.admissionLapses.has(intentId), false);
  const storage = core.storageGenerationView(state, f.storageBinding), hasTerms = Object.hasOwn(declaration.data, 'termsCommitment');
  const termsCommitment = hasTerms ? declaration.data.termsCommitment : null;
  return { storage, termsCommitment, recordRead: { scope: 'LOCKED_RELAY_CURRENT', selector: { operationId: intentId, packedItem: null }, operation: {
    intentId, historyId: state.eventHistoryHashes[0], head: copy(state.head),
    admission: { admissionEventId: admission.admissionEventId, admissionEventPosition: admission.admissionEventPosition,
      admissionHead: copy(admission.admissionHead), adapterIdentity: { idempotencyKey: admission.adapterIdentity.idempotencyKey, submissionFingerprint: admission.adapterIdentity.submissionFingerprint } },
    declaration: { data: hasTerms ? { termsCommitment } : {} }, storageGeneration: copy(storage), storageAdmissions: state.intentAdmissions.size,
  } } };
}
function assertPendingHostEnvelope(facts, expected) {
  assert.deepEqual(Object.keys(facts).sort(), ['recordRead', 'storage', 'termsCommitment']);
  frozenData(facts); assert.deepEqual(facts, expected);
}

test('AT-026: queued/step host callback is captured, locked, data-only, exact boolean and non-reentrant', { timeout: 60_000 }, async t => {
  const modes = ['true', 'false', 'throw', 'resolved-true', 'resolved-false', 'rejected', 'thenable', 'number', 'string', 'null', 'undefined', 'reentry'];
  for (const path of ['queued', 'step']) for (const mode of modes) await t.test(`${path}/${mode}`, async t => {
    const f = await createRelayFixture(t), seeded = await f.seedOverdue(`host:${path}:${mode}`); let calls = 0, thenCalls = 0, replaced = 0, callbackTurnEnded = false, modeReached = false, expectedFacts, shared;
    const unhandled = [], listener = error => unhandled.push(error); process.on('unhandledRejection', listener); t.after(() => process.off('unhandledRejection', listener));
    const options = { ...f.local, connectorSigner: f.connectorSigner, storageBinding: f.storageBinding,
      relayDispatchNotStarted(...args) {
        calls++; setImmediate(() => { callbackTurnEnded = true; }); assert.equal(args.length, 2); assert.equal(args[0], seeded.intentId); assert.ok(existsSync(f.local.historyFile + '.writer-lock'));
        assertPendingHostEnvelope(args[1], expectedFacts);
        const copied = copy(args[1]); copied.storage.slot = 'copy changed'; assert.equal(args[1].storage.slot, f.storageBinding.slot);
        modeReached = true; // An input-oracle assertion must not masquerade as the intended throw case.
        if (mode === 'reentry') { assert.throws(() => shared.operationFacts(seeded.intentId), e => e.code === 'READ_UNAVAILABLE'); assert.throws(() => shared.inspectRelayLog({ now: f.clock.now() }), e => e.code === 'READ_UNAVAILABLE'); return true; }
        if (mode === 'throw') throw new Error('synthetic host failure');
        if (mode === 'resolved-true') return Promise.resolve(true); if (mode === 'resolved-false') return Promise.resolve(false); if (mode === 'rejected') return Promise.reject(new Error('synthetic promise rejection'));
        if (mode === 'thenable') return { then(resolve) { thenCalls++; resolve(true); } };
        return ({ true: true, false: false, number: 1, string: 'true', null: null, undefined })[mode];
      } };
    shared = await openGatewaySharedCore(options); t.after(() => shared.close()); options.relayDispatchNotStarted = () => { replaced++; return true; };
    let result, error, before, after;
    const attempt = async call => { expectedFacts = expectedPendingHostEnvelope(f, seeded.intentId); before = f.historyBytes(); try { result = await call(); } catch (caught) { error = caught; } after = f.historyBytes(); };
    if (path === 'queued') await attempt(() => shared.recording().connector.recordRelayExpired({ intentId: seeded.intentId }));
    else await shared.run(f.operation(`host-trigger:${mode}`), f.adapter(), hooksWith(async (_c, relay) => { await attempt(() => relay.recordRelayExpired({ intentId: seeded.intentId })); return { status: 'NOT_DISPATCHED', reason: 'HOST_CONTROL' }; }));
    assert.equal(calls, 1); assert.equal(replaced, 0); assert.equal(thenCalls, 0); assert.equal(modeReached, true, 'the intended host return/reentry/throw branch was reached');
    if (mode === 'true' || mode === 'reentry') { assert.equal(error, undefined); assert.equal(typeof result.eventId, 'string'); assert.equal(f.state().relays.get(seeded.intentId).status, 'EXPIRED'); }
    else {
      assert.ok(error); assert.equal(error.mayHaveCommitted, false); assert.deepEqual(after, before);
      if (mode === 'false' || mode === 'throw') { assert.equal(error.code, 'TRANSITION_REJECTED'); assert.equal(error.detail.reason, 'HOST_PRECONDITION_REFUSED'); assert.equal(error.detail.hostCode, mode === 'false' ? 'DISPATCH_STARTED' : 'STORAGE_UNAVAILABLE'); }
      else { assert.equal(error.code, 'INVALID_INPUT'); assert.equal(callbackTurnEnded, false, 'invalid host return settles before the callback turn ends'); }
    }
    await turn(); assert.deepEqual(unhandled, []);
  });
});

test('AT-026 absent/invalid host and missing storage binding refuse without signatures', async t => {
  const f = await createRelayFixture(t), seeded = await f.seedOverdue('missing-host'), base = { ...f.local, connectorSigner: f.connectorSigner, storageBinding: f.storageBinding };
  await assert.rejects(openGatewaySharedCore({ ...base, relayDispatchNotStarted: 1 }), e => e.code === 'INVALID_INPUT');
  const absent = await openGatewaySharedCore(base); t.after(() => absent.close()); let beforeSigns = f.signs(), before = f.historyBytes();
  await assert.rejects(absent.recording().connector.recordRelayExpired({ intentId: seeded.intentId }), e => e.code === 'INVALID_INPUT'); assert.equal(f.signs(), beforeSigns); assert.deepEqual(f.historyBytes(), before);
  await absent.run(f.operation('absent-host-step'), f.adapter(), hooksWith(async (_c, relay) => { const signs = f.signs(), bytes = f.historyBytes(); await assert.rejects(relay.recordRelayExpired({ intentId: seeded.intentId }), e => e.code === 'INVALID_INPUT'); assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), bytes); return { status: 'NOT_DISPATCHED', reason: 'NO_HOST' }; }));
  for (const binding of [undefined, { slot: 'attempts' }]) {
    const shared = await openGatewaySharedCore({ ...base, storageBinding: binding, relayDispatchNotStarted: () => true }); t.after(() => shared.close());
    beforeSigns = f.signs(); before = f.historyBytes();
    await assert.rejects(shared.recording().connector.recordRelayExpired({ intentId: seeded.intentId }), denied('RELAY_STORAGE_REQUIRED', 'INVALID_INPUT'));
    assert.equal(f.signs(), beforeSigns); assert.deepEqual(f.historyBytes(), before);
    const operation = f.operation(binding === undefined ? 'no-binding' : 'no-id');
    await shared.run(operation, f.adapter(), hooksWith(async (_c, relay) => {
      const signs = f.signs(), bytes = f.historyBytes();
      for (const [method, input] of [['recordRelayIntent', f.intentInput(operation.intentId)], ['recordRelayResult', f.resultInput(seeded.intentId)], ['recordRelayExpired', { intentId: seeded.intentId }]]) await assert.rejects(relay[method](input), denied('RELAY_STORAGE_REQUIRED', 'INVALID_INPUT'));
      assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), bytes); return { status: 'NOT_DISPATCHED', reason: 'MISSING_STORAGE' };
    }));
  }
});

test('AT-017: a real second writer cancellation wins while ANCHORED SIGN is parked', async t => {
  const { f, intentId } = await pending(t, 'cas'), gate = deferred(), entered = deferred();
  const write = writers(t, f, { signHash: async hash => { entered.resolve(); await gate.promise; return f.connectorSigner.signHash(hash); } });
  const attempt = write.result(f.resultInput(intentId)), rejectedAttempt = assert.rejects(attempt, e => e.code === 'HISTORY_CONFLICT' && e.mayHaveCommitted === false);
  await entered.promise; f.clock.set(f.state().relays.get(intentId).expiresAt + 1); const op = await operator(t, f); await op.record(command(intentId, 'CANCELLED')); gate.resolve(); await rejectedAttempt;
  assert.equal(f.state().relays.get(intentId).status, 'CANCELLED'); assert.equal(f.rows(intentId).filter(r => r.event.type === 'RELAY_RESULT_RECORDED').length, 0);
});

test('AT-018: every compensation uses the locked data-only host precondition', async t => {
  for (const kind of ['CANCELLED', 'HELD', 'RELEASED', 'RESCHEDULED', 'EXPIRED']) await t.test(kind, async t => {
    const { f, intentId } = await pending(t, `host-${kind}`);
    if (kind === 'RELEASED') await (await operator(t, f)).record(command(intentId, 'HELD'));
    if (kind === 'EXPIRED') f.clock.set(f.state().relays.get(intentId).expiresAt);
    const identity = kind === 'EXPIRED' ? f.connectorSigner : f.operatorSigner, write = writers(t, f, { identity }), expectedFacts = expectedPendingHostEnvelope(f, intentId), before = f.historyBytes(); let calls = 0, intendedRefusalReached = false;
    await assert.rejects(write.compensation(command(intentId, kind, kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 120_000 } : {}), (...args) => {
      calls++; assert.equal(args.length, 2); assert.equal(args[0], intentId); assert.ok(existsSync(f.local.historyFile + '.writer-lock'));
      assertPendingHostEnvelope(args[1], expectedFacts);
      intendedRefusalReached = true;
      throw { code: 'DISPATCH_STARTED' };
    }), e => denied('HOST_PRECONDITION_REFUSED')(e) && e.detail.hostCode === 'DISPATCH_STARTED');
    assert.equal(calls, 1); assert.equal(intendedRefusalReached, true); assert.deepEqual(f.historyBytes(), before);
    await assert.rejects(write.compensation(command(intentId, kind, kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 120_000 } : {}), () => Promise.resolve()), e => e.code === 'INVALID_INPUT' && e.mayHaveCommitted === false);
    assert.deepEqual(f.historyBytes(), before);
  });
});

for (const method of ['intent', 'result', 'expired', 'operator']) {
  test(`AT-019/020: ${method} keeps its committed or unconfirmed candidate identity`, async t => {
    for (const fault of ['POST', 'line-appended', 'before-append']) await t.test(fault, async t => {
      const { f, intentId: seeded } = await pending(t, `fault-${method}-${fault}`);
      const intentId = method === 'intent' ? await admitOnly(f, `unregistered-${fault}`) : seeded;
      if (method === 'expired') f.clock.set(f.state().relays.get(intentId).expiresAt);
      const write = writers(t, f, { identity: method === 'operator' ? f.operatorSigner : f.connectorSigner });
      const before = f.historyBytes(), count = f.events().length, candidateId = method === 'operator' ? relayCommandRowId(intentId, 'write:CANCELLED') : undefined; let error;
      if (fault === 'POST') POST_APPEND.attestation = () => { throw new TypeError('synthetic post-append finding'); };
      else STORE_CUT.hook = name => { if (name === fault) throw new Error(`synthetic ${fault}`); };
      try {
        const input = method === 'intent' ? f.intentInput(intentId) : method === 'result' ? f.resultInput(intentId) : command(intentId, method === 'expired' ? 'EXPIRED' : 'CANCELLED');
        try { await (method === 'intent' ? write.intent(input) : method === 'result' ? write.result(input) : write.compensation(input)); } catch (caught) { error = caught; }
      } finally { delete POST_APPEND.attestation; delete STORE_CUT.hook; }
      assert.ok(error, 'the actual seam must fail this write'); assert.equal(error.mayHaveCommitted, true); assert.equal(typeof error.detail?.eventId, 'string');
      if (fault === 'POST') assert.equal(error.code, 'COMMITTED_WITH_FINDING');
      if (method === 'operator') assert.equal(error.detail.eventId, candidateId, 'the derived candidate was known before calling the writer');
      const fresh = openHistoryStore(f.local.historyFile, { inspect: true, witness: false });
      try { assert.equal(fresh.state().events.some(e => e.id === error.detail.eventId), fault !== 'before-append'); assert.equal(fresh.state().events.length, count + (fault === 'before-append' ? 0 : 1)); } finally { fresh.close(); }
      if (fault === 'before-append') assert.deepEqual(f.historyBytes(), before);
    });
  });
}
