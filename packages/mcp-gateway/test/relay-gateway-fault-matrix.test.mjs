// AT059's thirteen missing real Gateway cells. POST/intent is already pinned
// in Ops05 and is deliberately not repeated here. No production seam is added.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { randomUUID, createHash } from 'node:crypto';
import { join } from 'node:path';
import { syncBuiltinESMExports } from 'node:module';
import { IronTrellisError, openHistoryStore } from '@ramex-labs/irontrellis';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
import { readDispatchRequest } from '../dist/dispatch-files.js';
import { algorithmFor, durableCreate } from '../dist/data.js';
import { ATTEMPT_PRESENT_NOTICE } from '../dist/gateway.js';
import { POST_APPEND, STORE_CUT, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';

const CORE = new URL('../../core/dist/index.js', import.meta.url).href;
const TARGET = {
  INTENT: { await: 'gateway/relay-await-001', type: 'RELAY_INTENT_RECORDED' },
  ANCHORED: { await: 'gateway/relay-await-003', type: 'RELAY_RESULT_RECORDED' },
  EXPIRED: { await: 'gateway/relay-await-002', type: 'RELAY_COMPENSATION_RECORDED', kind: 'EXPIRED' },
};
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const targetRows = h => h.f.state().events.filter(event => event.type === TARGET[h.write].type
  && event.data.intentId === h.f.operationId && (h.write !== 'EXPIRED' || event.data.kind === 'EXPIRED'));
const baseAnswer = answer => ({ status: answer.status,
  ...(Object.hasOwn(answer, 'reason') ? { reason: answer.reason } : {}),
  ...(Object.hasOwn(answer, 'externalOutcome') ? { externalOutcome: answer.externalOutcome } : {}) });
function n0(h, extra = []) {
  const visit = directory => {
    assert.equal(fs.existsSync(directory), true, 'N0 inspects live storage');
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      assert.equal(entry.name.includes('relay'), false, `N0: ${join(directory, entry.name)}`);
      if (entry.isDirectory()) visit(join(directory, entry.name));
    }
  };
  for (const directory of [h.f.config.storage, ...extra]) visit(directory);
}
function record(t, label, h, before, answer, extra = {}) {
  const after = h.f.historyBytes(), rows = targetRows(h);
  t.diagnostic('AT059_FACTS_JSON_BASE64 ' + Buffer.from(JSON.stringify({ label, write: h.write,
    historyBeforeSha256: digest(before), historyAfterSha256: digest(after), historyBytesUnchanged: before.equals(after),
    historyBeforeBase64: before.toString('base64'), historyAfterBase64: after.toString('base64'),
    H: h.f.state().events.length, U: h.f.countCalls(), A: fs.existsSync(h.f.paths().attempt),
    targetRows: rows.map(event => ({ id: event.id, type: event.type, data: event.data })),
    answer, trace: h.control.snapshot(), ...extra })).toString('base64'));
}
function peerAppend(h, ordinal) {
  const role = `fault059-peer-${randomUUID()}`;
  const input = JSON.stringify(h.f.local); // data only; functions are intentionally not serialized
  const source = `
import { openLocalOwner, openHistoryStore } from ${JSON.stringify(CORE)};
const local = ${input};
const owner = openLocalOwner({ ...local, now: Date.now });
try {
  const written = await owner.createRole({ id: ${JSON.stringify(role)} });
  await owner.flush();
  const read = openHistoryStore(local.historyFile, { inspect: true, witness: false });
  try { process.stdout.write(JSON.stringify({ pid: process.pid, role: ${JSON.stringify(role)}, eventId: written.eventId, head: read.state().head }) + '\\n'); }
  finally { read.close(); }
} finally { owner.close(); }
`;
  const beforeHead = h.f.state().head;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', source], { encoding: 'utf8', timeout: 10_000 });
  h.peerAttempts.push({ ordinal, pid: child.pid, status: child.status, signal: child.signal,
    stdoutBase64: Buffer.from(child.stdout ?? '').toString('base64'), stderrBase64: Buffer.from(child.stderr ?? '').toString('base64') });
  assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, 0, child.stderr + child.stdout);
  const peer = JSON.parse(child.stdout);
  assert.equal(peer.pid, child.pid); assert.notEqual(peer.pid, process.pid); assert.equal(typeof peer.eventId, 'string');
  assert.equal(peer.head.position, beforeHead.position + 1, 'the independent process made exactly one real head move');
  const row = h.f.state().events.find(event => event.id === peer.eventId);
  assert.ok(row, 'the independent process actually appended its event');
  assert.equal(row.data.roleId, role);
  h.clock(Math.max(h.now(), Date.now(), peer.head.canonicalTime));
  return { ordinal, ...peer, stderr: child.stderr };
}
async function harness(t, write, label, { relayForCall = true } = {}) {
  const f = await relayStorageFixture(t, { label: `fault059-${label}` });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'fault059' });
  let tick = Math.max(Date.now(), f.state().head.canonicalTime), serial = 0;
  const identity = randomUUID(), state = { enabled: false, mode: 'none', phase: false, allocations: [],
    signatures: [], peers: [], awaitVisits: 0, hookHits: [], pendingId: undefined };
  let entered = Promise.withResolvers(), release = Promise.withResolvers();
  const h = { f, write, now: () => tick, clock: value => { tick = value; }, gateway: undefined, control: undefined, peerAttempts: [] };
  const local = { ...f.local, now: () => tick, ids() {
    const raw = `fault059:${identity}:${++serial}`;
    if (state.enabled && state.phase) state.allocations.push({ id: `event:${raw}`, visit: state.awaitVisits });
    return raw;
  } };
  const connectorSigner = { session: f.connectorSigner.session, async signHash(hash) {
    if (!state.enabled || !state.phase) return f.connectorSigner.signHash(hash);
    const allocated = state.allocations.filter(entry => entry.visit === state.awaitVisits);
    assert.equal(allocated.length, 1, 'the public event-ID provider identifies exactly one target candidate per await');
    const candidate = allocated[0].id;
    const sign = { id: candidate, visit: state.awaitVisits, writerLockPresent: fs.existsSync(f.local.historyFile + '.writer-lock') };
    state.signatures.push(sign); state.pendingId = candidate; state.phase = false;
    assert.equal(sign.writerLockPresent, false, 'target SIGN remains outside the writer lock');
    if (state.mode === 'three-moved-heads') state.peers.push(peerAppend(h, state.signatures.length));
    if (state.mode === 'folder-mismatch') { entered.resolve(sign); await release.promise; }
    const signed = await f.connectorSigner.signHash(hash);
    sign.nativeReturned = true;
    return signed;
  } };
  const options = { local, connectorSigner, relay: { expiresAfterMs: 60_000 } };
  h.gateway = await f.open(options);
  if (write !== 'INTENT') {
    const pending = await h.gateway.run('create_incident_ticket', relayTitle);
    assert.equal(pending.status, 'NOT_DISPATCHED', JSON.stringify(pending)); assert.equal(pending.reason, 'DELAYED');
    assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    if (write === 'ANCHORED') f.persist();
  }
  if (!relayForCall) {
    await h.gateway.close();
    h.gateway = await f.open({ ...options, relay: undefined });
  }
  if (write === 'EXPIRED') tick = Math.max(tick, f.state().relays.get(f.operationId).expiresAt + 1);
  assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
  const snapshot = () => ({ enabled: state.enabled, mode: state.mode, awaitVisits: state.awaitVisits,
    allocations: state.allocations.map(x => ({ ...x })), signatures: state.signatures.map(x => ({ ...x })),
    peers: state.peers.map(x => ({ ...x })), peerAttempts: h.peerAttempts.map(x => ({ ...x })), hookHits: state.hookHits.map(x => ({ ...x })) });
  function disarm() { state.enabled = false; state.phase = false; delete POST_APPEND.witness; delete STORE_CUT.hook; setH2AwaitHook(undefined); release.resolve(); }
  h.control = { snapshot, disarm, enter: () => entered.promise, release: () => release.resolve(), arm(mode) {
    state.enabled = true; state.mode = mode; state.phase = false; entered = Promise.withResolvers(); release = Promise.withResolvers();
    setH2AwaitHook(name => {
      if (state.enabled && name === TARGET[write].await) { state.awaitVisits++; state.phase = true; }
    });
    if (mode === 'POST') POST_APPEND.witness = committed => {
      if (!state.enabled || committed.eventId !== state.pendingId) return;
      const row = f.state().events.find(event => event.id === committed.eventId);
      assert.ok(row); assert.equal(row.type, TARGET[write].type);
      if (write === 'EXPIRED') assert.equal(row.data.kind, 'EXPIRED');
      state.hookHits.push({ point: 'POST', eventId: committed.eventId }); delete POST_APPEND.witness;
      throw new IronTrellisError('WITNESS_SPLIT_VIEW', false, 'synthetic severe finding after actual relay append');
    };
    if (mode === 'line-appended' || mode === 'before-append') STORE_CUT.hook = name => {
      if (!state.enabled || name !== mode || state.pendingId === undefined) return;
      state.hookHits.push({ point: name, eventId: state.pendingId }); delete STORE_CUT.hook;
      throw Object.assign(new Error(`synthetic actual Gateway ${mode} uncertainty`), { code: 'EIO' });
    };
  } };
  t.after(disarm);
  return h;
}
async function cleanFollowup(t, h, label) {
  h.control.disarm();
  const beforeU = h.f.countCalls(), before = h.f.historyBytes(), result = await h.gateway.run('create_incident_ticket', relayTitle);
  record(t, label + ':clean', h, before, result);
  if (h.write === 'EXPIRED') {
    assert.equal(result.status, 'NOT_DISPATCHED'); assert.equal(result.reason, 'ANCHOR_EXPIRED');
    assert.equal(targetRows(h).length, 1); assert.equal(h.f.countCalls(), 0);
    const stable = h.f.historyBytes(), again = await h.gateway.run('create_incident_ticket', relayTitle);
    assert.equal(again.status, 'NOT_DISPATCHED'); assert.equal(again.reason, 'ANCHOR_EXPIRED');
    assert.equal(targetRows(h).length, 1); assert.equal(h.f.historyBytes().equals(stable), true);
  } else if (h.write === 'INTENT') {
    assert.equal(result.status, 'NOT_DISPATCHED'); assert.equal(result.reason, 'DELAYED');
    assert.equal(targetRows(h).length, 1); assert.equal(h.f.countCalls(), 0);
    h.f.persist();
    const sent = await h.gateway.run('create_incident_ticket', relayTitle);
    record(t, label + ':clean-report', h, before, sent);
    assert.equal(sent.status, 'RESPONSE_RETAINED'); assert.equal(sent.dispatchPerformed, true);
    assert.equal(h.f.countCalls(), 1); assert.equal(targetRows(h).length, 1);
  } else {
    // Base gateway.ts chooses the report-present status from actual forwarding.
    // The independent prior upstream count fixes one expected branch per cell.
    assert.equal(beforeU === 0 || beforeU === 1, true);
    assert.equal(result.status, beforeU === 0 ? 'RESPONSE_RETAINED' : 'RECONCILIATION_ONLY');
    assert.equal(h.f.countCalls(), 1);
    if (beforeU === 0) assert.equal(result.dispatchPerformed, true);
    assert.equal(targetRows(h).length, 1);
    const stable = h.f.historyBytes(), again = await h.gateway.run('create_incident_ticket', relayTitle);
    record(t, label + ':already-dispatched-repeat', h, stable, again);
    assert.equal(again.status, 'RECONCILIATION_ONLY'); assert.equal(h.f.countCalls(), 1); assert.equal(targetRows(h).length, 1);
  }
  n0(h);
}
for (const fault of ['POST', 'line-appended', 'before-append', 'three-moved-heads']) {
  for (const write of ['INTENT', 'ANCHORED', 'EXPIRED']) {
    if (fault === 'POST' && write === 'INTENT') continue; // dedup: existing exact Ops05 cell
    test(`AT-059 ${fault}/${write}: real Gateway outcome and clean followup`, { timeout: 45_000 }, async t => {
      const h = await harness(t, write, `${fault}-${write}`), before = h.f.historyBytes();
      try {
        h.control.arm(fault);
        const first = await h.gateway.run('create_incident_ticket', relayTitle);
        record(t, `${fault}/${write}:fault`, h, before, first);
        const trace = h.control.snapshot(), actualRows = targetRows(h);
        assert.equal(trace.awaitVisits, fault === 'three-moved-heads' ? 3 : 1);
        assert.equal(trace.signatures.length, fault === 'three-moved-heads' ? 3 : 1);
        assert.ok(trace.signatures.every(sign => sign.nativeReturned === true));
        if (fault === 'three-moved-heads') {
          assert.equal(trace.peers.length, 3); assert.equal(new Set(trace.peers.map(peer => peer.pid)).size, 3);
          assert.equal(new Set(trace.peers.map(peer => peer.eventId)).size, 3);
          assert.equal(new Set(trace.peers.map(peer => peer.head.hash)).size, 3);
          assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, 'RELAY_STATE_CHANGED');
          assert.equal(actualRows.length, 0); assert.equal(h.f.countCalls(), 0);
          for (const sign of trace.signatures) assert.equal(h.f.state().events.some(event => event.id === sign.id), false);
        } else {
          assert.equal(trace.hookHits.length, 1, 'requested live fault fired exactly once in the real caller');
          const candidate = trace.signatures[0].id;
          assert.equal(trace.hookHits[0].eventId, candidate);
          if (fault === 'POST') {
            assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, 'COMMITTED_WITH_FINDING');
            assert.equal(first.relayWrite.written, true); assert.equal(first.relayWrite.kind, write);
            assert.equal(first.relayWrite.eventId, candidate); assert.equal(actualRows.length, 1);
            assert.equal(actualRows[0].id, candidate); assert.equal(h.f.countCalls(), 0);
          } else if (fault === 'before-append') {
            assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, 'WRITE_UNCONFIRMED');
            assert.equal(first.relayWrite.written, 'UNKNOWN'); assert.equal(first.relayWrite.kind, write);
            assert.equal(first.relayWrite.eventId, candidate); assert.equal(actualRows.length, 0); assert.equal(h.f.countCalls(), 0);
            assert.equal(h.f.state().events.some(event => event.id === candidate), false);
          } else {
            assert.equal(actualRows.length, 1); assert.equal(actualRows[0].id, candidate);
            if (write === 'ANCHORED') {
              assert.equal(first.status, 'RESPONSE_RETAINED'); assert.equal(first.dispatchPerformed, true); assert.equal(h.f.countCalls(), 1);
            } else {
              assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, write === 'INTENT' ? 'DELAYED' : 'ANCHOR_EXPIRED');
              assert.equal(h.f.countCalls(), 0);
            }
          }
        }
        if (actualRows.length === 1) noRefusedClaim(first);
        n0(h);
        await cleanFollowup(t, h, `${fault}/${write}`);
      } finally { h.control.disarm(); }
    });
  }
}

function plantAttempt(h) {
  const state = h.f.state(), admission = state.intentAdmissions.get(h.f.operationId);
  const declaration = state.intentDeclarations.get(h.f.operationId);
  assert.ok(admission); assert.ok(declaration);
  const retained = readDispatchRequest(h.f.config.storage, h.f.operationId,
    declaration.data.termsCommitment, algorithmFor(h.f.local.domain));
  const marker = { version: 'irontrellis-mcp-attempt/1', identity: admission.adapterIdentity, terms: retained.terms };
  // Exactly the existing production durableCreate call/format in gateway.submit.
  durableCreate(h.f.paths().attempt, marker);
  return { bytesSha256: digest(fs.readFileSync(h.f.paths().attempt)), marker };
}
function noRefusedClaim(answer) {
  const inspect = value => {
    assert.notEqual(value, 'REFUSED', 'a landed target write must not be described as REFUSED');
    if (value !== null && typeof value === 'object') for (const child of Object.values(value)) inspect(child);
  };
  inspect(answer);
}
function startedDispatchAnswer(answer) {
  assert.equal(answer.status, 'OUTCOME_UNKNOWN');
  assert.equal(answer.coreStatus, 'RECONCILIATION_ONLY');
  assert.equal(answer.canonicalDisposition, 'OUTCOME_UNKNOWN');
  assert.equal(answer.externalOutcome, 'NOT_PROVEN');
  assert.equal(answer.enforcement, 'GATEWAY_ADMISSION');
  assert.equal(answer.notice, ATTEMPT_PRESENT_NOTICE);
  assert.equal(Object.hasOwn(answer, 'reason'), false, 'the concrete base started-dispatch answer omits reason');
}
// The two real relay-disabled base calls below are oracle setup for their one
// matrix cell each. They are not additional acceptance cells or standalone tests.
test('AT-059 attempt-check/EXPIRED: real attempt presence skips expiry and keeps the base started-dispatch answer', { timeout: 30_000 }, async t => {
  const baseline = await harness(t, 'EXPIRED', 'attempt-base', { relayForCall: false });
  const baseMarker = plantAttempt(baseline);
  const baseBefore = baseline.f.historyBytes(), expected = await baseline.gateway.run('create_incident_ticket', relayTitle);
  record(t, 'attempt-check:base-control', baseline, baseBefore, expected, { actualAttemptInput: baseMarker });
  startedDispatchAnswer(expected);
  assert.equal(targetRows(baseline).length, 0); assert.equal(baseline.f.countCalls(), 0);
  const h = await harness(t, 'EXPIRED', 'attempt-target');
  const targetMarker = plantAttempt(h), attemptPath = h.f.paths().attempt;
  const original = fs.lstatSync; let checks = 0;
  fs.lstatSync = (path, ...args) => { if (path === attemptPath) checks++; return original(path, ...args); };
  syncBuiltinESMExports();
  try {
    const before = h.f.historyBytes(), first = await h.gateway.run('create_incident_ticket', relayTitle);
    record(t, 'attempt-check:target', h, before, first, { observedAttemptChecks: checks, singleBaseOracle: baseAnswer(expected), actualAttemptInput: targetMarker });
    assert.ok(checks > 0, 'the real attempt check inspected the planted file');
    startedDispatchAnswer(first);
    assert.deepEqual(baseAnswer(first), baseAnswer(expected)); assert.equal(targetRows(h).length, 0); assert.equal(h.f.countCalls(), 0);
    const again = await h.gateway.run('create_incident_ticket', relayTitle);
    record(t, 'attempt-check:clean', h, before, again);
    startedDispatchAnswer(again);
    assert.deepEqual(baseAnswer(again), baseAnswer(expected)); assert.equal(targetRows(h).length, 0);
    assert.equal(fs.existsSync(h.f.paths().attempt), true, 'do not erase an uncertain attempt to manufacture expiry');
    assert.equal(h.f.countCalls(), 0); n0(h); n0(baseline);
  } finally { fs.lstatSync = original; syncBuiltinESMExports(); h.control.disarm(); baseline.control.disarm(); }
});

function observeWriterErrors(h) {
  const inspect = openHistoryStore(h.f.local.historyFile, { inspect: true, witness: false });
  const prototype = Object.getPrototypeOf(inspect), original = prototype.withExclusiveWriter;
  inspect.close(); const errors = [];
  prototype.withExclusiveWriter = function (...args) {
    try { return original.apply(this, args); }
    catch (error) {
      if (this.path === h.f.local.historyFile) errors.push({ code: error.code, name: error.name,
        ...(Object.hasOwn(error, 'detail') ? { detail: error.detail } : {}) });
      throw error;
    }
  };
  return { errors, restore() { prototype.withExclusiveWriter = original; } };
}
function folderInventory(path) {
  const result = [];
  const visit = (directory, prefix = '') => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
      const relative = prefix + entry.name, full = join(directory, entry.name);
      if (entry.isDirectory()) { result.push({ path: relative, type: 'directory' }); visit(full, relative + '/'); }
      else if (entry.isFile()) result.push({ path: relative, type: 'file', sha256: digest(fs.readFileSync(full)) });
      else assert.fail('unexpected non-regular original storage entry: ' + relative);
    }
  };
  visit(path); return result;
}
function folderIdentity(path) { const stat = fs.statSync(path, { bigint: true }); return { device: String(stat.dev), inode: String(stat.ino) }; }
function restoreFolder(h, held) {
  const empty = h.f.config.storage + '.fault059-empty';
  fs.renameSync(h.f.config.storage, empty); fs.renameSync(held, h.f.config.storage);
  return empty;
}
test('AT-059 folder-mismatch/EXPIRED: real locked host refusal keeps the base unknown-dispatch answer, then clean expiry applies', { timeout: 30_000 }, async t => {
  const baseline = await harness(t, 'EXPIRED', 'folder-base', { relayForCall: false });
  const baseHeld = baseline.f.replaceStorage();
  let baseEmpty;
  try {
    const before = baseline.f.historyBytes(), expected = await baseline.gateway.run('create_incident_ticket', relayTitle);
    record(t, 'folder-mismatch:base-control', baseline, before, expected);
    assert.equal(expected.status, 'OUTCOME_UNKNOWN'); assert.equal(baseline.f.countCalls(), 0); assert.equal(targetRows(baseline).length, 0);
    const h = await harness(t, 'EXPIRED', 'folder-target'), observer = observeWriterErrors(h);
    const originalIdentity = folderIdentity(h.f.config.storage), originalInventory = folderInventory(h.f.config.storage), beforeTarget = h.f.historyBytes();
    let held, empty, running;
    try {
      h.control.arm('folder-mismatch');
      running = h.gateway.run('create_incident_ticket', relayTitle);
      const marker = await Promise.race([h.control.enter(), running.then(answer => assert.fail('run ended before own EXPIRED SIGN: ' + JSON.stringify(answer)))]);
      assert.equal(marker.writerLockPresent, false);
      held = h.f.replaceStorage(); h.control.release();
      const first = await running;
      record(t, 'folder-mismatch:target', h, beforeTarget, first, { actualWriterErrors: observer.errors, singleBaseOracle: baseAnswer(expected), originalFolderIdentity: originalIdentity, originalFolderInventory: originalInventory });
      assert.equal(h.control.snapshot().signatures.length, 1);
      assert.equal(h.control.snapshot().signatures[0].nativeReturned, true);
      assert.ok(observer.errors.some(error => error.code === 'TRANSITION_REJECTED'
        && error.detail?.reason === 'HOST_PRECONDITION_REFUSED' && error.detail?.hostCode === 'STORAGE_UNAVAILABLE'), 'actual Core host refusal is STORAGE_UNAVAILABLE');
      assert.equal(first.status, 'OUTCOME_UNKNOWN'); assert.deepEqual(baseAnswer(first), baseAnswer(expected));
      assert.equal(targetRows(h).length, 0); assert.equal(h.f.countCalls(), 0);
      h.control.disarm(); observer.restore();
      empty = restoreFolder(h, held); held = undefined;
      assert.deepEqual(folderIdentity(h.f.config.storage), originalIdentity, 'clean followup restores the intact original generation folder');
      assert.deepEqual(folderInventory(h.f.config.storage), originalInventory, 'restored marker and retained request bytes are unchanged');
      await cleanFollowup(t, h, 'folder-mismatch'); n0(h, [empty]);
    } finally {
      h.control.release(); if (running !== undefined) await running;
      h.control.disarm(); observer.restore();
      if (held !== undefined) restoreFolder(h, held);
    }
  } finally {
    baseEmpty = restoreFolder(baseline, baseHeld); n0(baseline, [baseEmpty]); baseline.control.disarm();
  }
});
