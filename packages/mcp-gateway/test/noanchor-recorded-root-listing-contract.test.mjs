// Count-based B3 no-anchor regression. Public signed Gateway effects are the
// connected control; BARRIER_LISTING observes only production listDirectory,
// not all fs reads, currentness, writer-lock spans, or raw-Node zero reads.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { createGateway } from '../dist/gateway.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';
const { BARRIER_LISTING } = await import('#test-seams');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const unrelatedCount = 1_000;
const title = { title: 'No-anchor listing regression' };

function countEffects(directory) {
  const file = join(directory, 'tickets.calls.jsonl');
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).length : 0;
}
function readState(historyFile, work) {
  const store = openHistoryStore(historyFile);
  try { return work(store.state()); } finally { store.close(); }
}

async function exercise(t, mode) {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), 'b3-noanchor-listing-'))));
  const output = process.env.B3_NOANCHOR_LISTING_EVIDENCE === undefined
    ? join(root, 'evidence') : resolve(process.env.B3_NOANCHOR_LISTING_EVIDENCE);
  fs.mkdirSync(output, { recursive: true, mode: 0o700 });
  const observed = { mode, unrelatedCount, runtime: { node: process.version, v8: process.versions.v8, platform: process.platform, arch: process.arch }, rootListings: [], results: {}, connectedBaselineComplete: false };
  let fixture, gateway, storage, phase = 'fixture';
  const save = () => {
    fs.writeFileSync(join(output, mode + '.json'), JSON.stringify(observed, null, 2) + '\n', { mode: 0o600 });
    if (fixture !== undefined && fs.existsSync(fixture.config.historyFile))
      fs.writeFileSync(join(output, mode + '.history.jsonl'), fs.readFileSync(fixture.config.historyFile), { mode: 0o600 });
  };
  t.after(async () => {
    phase = 'close';
    try { if (gateway !== undefined) await gateway.close(); }
    finally {
      try { if (fixture !== undefined) await fixture.owner.close(); }
      finally {
        delete BARRIER_LISTING.listed;
        save();
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
      }
    }
  });
  try {
    fixture = await setup(join(root, 'case'), { versionSet: '2.4', mode, ...(mode === 'per-call' ? { recordCalls: true } : {}) });
    storage = fs.realpathSync(fixture.config.storage);
    const identity = fs.lstatSync(storage, { bigint: true });
    // Ordinary unrelated family basenames, as in the existing barrier namespace
    // contrast. These private JSON placeholders are never supplied as evidence
    // for this call, and are not claimed to represent signed unrelated histories.
    for (let n = 1; n <= unrelatedCount; n++) {
      const stem = n.toString(16).padStart(64, '0');
      fs.writeFileSync(join(storage, stem + '.attempt.json'), '{}\n', { flag: 'wx', mode: 0o600 });
    }
    observed.rootEntriesBeforeOpen = fs.readdirSync(storage).length;
    BARRIER_LISTING.listed = (directory, entries) => {
      if (directory === storage) observed.rootListings.push({ phase, entries });
    };
    phase = 'open';
    gateway = await createGateway({ ...fixture.config, local: fixture.local, connectorSigner: fixture.connectorSigner });
    assert.equal(gateway.mode, mode);
    phase = 'first-call';
    const first = await gateway.run('create_incident_ticket', title);
    observed.results.first = first;
    assert.equal(first.status, mode === 'exactly-once' ? 'RESPONSE_RETAINED' : 'FORWARDED');
    assert.equal(first.canonicalDisposition, 'SUBMITTED');
    if (mode === 'per-call') assert.equal(first.recorded, true);
    assert.equal(countEffects(fixture.directory), 1, 'the real synthetic provider was called');
    assert.equal(JSON.parse(fs.readFileSync(join(fixture.directory, 'ticket-1.json'))).title, title.title);
    const afterFirst = fs.readFileSync(fixture.config.historyFile);
    if (mode === 'exactly-once') {
      phase = 'first-status';
      const status = gateway.status('create_incident_ticket');
      observed.results.firstStatus = status;
      assert.equal(status.status, 'RESPONSE_RETAINED');
      assert.equal(status.canonicalResponseRecorded, true);
      phase = 'recorded-repeat';
      const repeated = await gateway.run('create_incident_ticket', title);
      observed.results.repeat = repeated;
      assert.equal(repeated.status, 'RECONCILIATION_ONLY');
      phase = 'repeat-status';
      const again = gateway.status('create_incident_ticket');
      observed.results.repeatStatus = again;
      assert.equal(again.status, 'RESPONSE_RETAINED');
      assert.equal(again.canonicalResponseRecorded, true);
      assert.equal(countEffects(fixture.directory), 1);
      assert.deepEqual(fs.readFileSync(fixture.config.historyFile), afterFirst);
      readState(fixture.config.historyFile, state => assert.equal(state.intentConsumptions.size, 1));
    } else {
      phase = 'second-recorded-call';
      const second = await gateway.run('create_incident_ticket', title);
      observed.results.second = second;
      assert.equal(second.status, 'FORWARDED');
      assert.equal(second.recorded, true);
      assert.equal(second.canonicalDisposition, 'SUBMITTED');
      assert.notEqual(second.operationId, first.operationId);
      assert.equal(countEffects(fixture.directory), 2);
      readState(fixture.config.historyFile, state => assert.equal(state.intentConsumptions.size, 2));
      // Per-call exposes no retained operation status lookup: status(name) is
      // NOT_A_JOB. Do not substitute that path for recorded status resolution.
      observed.perCallStatusResolutionClaim = false;
    }
    const finalIdentity = fs.lstatSync(storage, { bigint: true });
    assert.equal(finalIdentity.dev, identity.dev); assert.equal(finalIdentity.ino, identity.ino);
    observed.historyAfterBaselineSha256 = sha(fs.readFileSync(fixture.config.historyFile));
    observed.providerCalls = countEffects(fixture.directory);
    observed.connectedBaselineComplete = true;
    const phases = mode === 'exactly-once'
      ? ['open', 'first-call', 'first-status', 'recorded-repeat', 'repeat-status']
      : ['open', 'first-call', 'second-recorded-call'];
    observed.counts = Object.fromEntries(phases.map(name => [name, observed.rootListings.filter(row => row.phase === name).length]));
    observed.expected = Object.fromEntries(phases.map(name => [name, name === 'open' ? 1 : 0]));
    assert.ok(observed.rootListings.length > 0, 'the live listing observer is connected to an actual Gateway path');
    save();
    // Check only after the real signed lookup/effect controls have completed,
    // so the old implementation's failure is a listing-count regression.
    assert.deepEqual(observed.counts, observed.expected, 'one root listing at recorded Gateway open, none per call/status');
    assert.equal(observed.rootListings[0].entries, observed.rootEntriesBeforeOpen);
  } catch (error) {
    observed.failure = { phase, name: error?.name, code: error?.code, message: String(error?.message) };
    save();
    throw error;
  }
}

test('no-anchor recorded Gateways list the stable storage root once per open', { timeout: 45_000 }, async t => {
  await t.test('exactly-once: real first effect, retained status and recorded repeat', { timeout: 20_000 }, child => exercise(child, 'exactly-once'));
  await t.test('per-call recorded: two distinct actual recorded effects', { timeout: 20_000 }, child => exercise(child, 'per-call'));
});
