// Native startup contract. The host/report fixture is synthetic offline custody,
// not provider/VM qualification. JSON remains data; only the host supplies anchoring.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { createGateway } from '../dist/gateway.js';
import { loadGatewayConfig, readGatewayConfig } from '../dist/config.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const DETAIL = 'field "relay" requires live anchoring supplied by the embedding host. Start the gateway through that host; see docs/LIVE-ANCHORING.md.';
const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const relayRows = f => f.state().events.filter(e => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(e.type));
async function fixture(t, label) {
  t.after(() => setH2AwaitHook(undefined));
  const f = await relayStorageFixture(t, { label }), raw = { ...f.config, relay: { expiresAfterMs: 60000 } };
  const configFile = join(f.directory, 'relay-startup.json');
  writeFileSync(configFile, JSON.stringify(raw) + '\n', { mode: 0o600 });
  return { ...f, raw, startupConfig: configFile };
}
function untouched(f, before) {
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(relayRows(f), []);
  assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
}

test('relay config-only startup supplies the exact anchoring-required error reason before any relay work', async t => {
  const f = await fixture(t, 'anchoring-required-api'), before = f.historyBytes();
  const loaded = loadGatewayConfig(f.startupConfig);
  assert.deepEqual(loaded.config.relay, { expiresAfterMs: 60000 }); assert.equal(loaded.options.anchoring, undefined);
  let error;
  try { await createGateway(loaded.options); } catch (caught) { error = caught; }
  t.diagnostic(JSON.stringify({ code: error?.code, reasonPresent: error !== undefined && Object.hasOwn(error, 'reason'),
    reasonType: typeof error?.reason, ...(error?.reason === undefined ? {} : { reason: error.reason }), detail: error?.detail,
    Hunchanged: f.historyBytes().equals(before), rows: relayRows(f).length, attempt: existsSync(f.paths().attempt), U: f.countCalls() }));
  assert.equal(error?.code, 'INVALID_CONFIG'); assert.equal(error?.mayHaveCommitted, false);
  assert.equal(error?.reason, 'RELAY_ANCHORING_REQUIRED'); assert.equal(error?.detail, DETAIL);
  untouched(f, before);
});

test('actual configured CLI refuses relay without embedded host anchoring and preserves its startup envelope', async t => {
  const f = await fixture(t, 'anchoring-required-cli'), before = f.historyBytes(), files = readdirSync(f.config.storage).sort();
  const child = spawnSync(process.execPath, [CLI, '--config', f.startupConfig], { encoding: 'utf8', timeout: 12000, input: '' });
  const output = process.env.RELAY_GW07_EVIDENCE ?? join(f.directory, 'startup-evidence');
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, 'before.history.jsonl'), before); writeFileSync(join(output, 'after.history.jsonl'), f.historyBytes());
  writeFileSync(join(output, 'cli.child.json'), JSON.stringify({ status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
    errorCode: child.error?.code ?? null, storageNamesBefore: files, storageNamesAfter: readdirSync(f.config.storage).sort(),
    relayRows: relayRows(f), attemptPresent: existsSync(f.paths().attempt), providerCalls: f.countCalls() }, null, 2) + '\n');
  assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 2); assert.equal(child.stdout, '');
  const result = JSON.parse(child.stderr);
  // Add the underlying reason without replacing the existing startup envelope.
  // MR-173 (f22 step 3, G12): the envelope keeps its keys and gains errorReason, the effect sentence and a next step.
  assert.deepEqual(result, { status: 'REFUSED', reason: 'GATEWAY_CONFIGURATION_UNAVAILABLE', code: 'INVALID_CONFIG',
    configurationReason: 'RELAY_ANCHORING_REQUIRED', errorReason: 'RELAY_ANCHORING_REQUIRED', detail: DETAIL + ' Nothing was started: the gateway is not running.',
    nextStep: 'Correct gateway.json as the detail says, then run the command again.' });
  untouched(f, before); assert.deepEqual(readdirSync(f.config.storage).sort(), files, 'CLI releases its startup lease');
  t.diagnostic(JSON.stringify({ cliExit: child.status, result, Hunchanged: true, relayRows: 0, attempt: false, U: 0 }));
});

test('embedded host supplies anchoring beside the data-only relay block and a real call runs once', async t => {
  const f = await fixture(t, 'anchoring-required-host');
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'startup-contract' });
  const loaded = loadGatewayConfig(f.startupConfig); assert.equal(loaded.options.anchoring, undefined);
  let reads = 0, gateway;
  const anchoring = { ...f.anchoring, async readInstanceImmutables(request) { reads++; return f.anchoring.readInstanceImmutables(request); } };
  setH2AwaitHook(name => {
    if (name !== 'gateway/await-018') return;
    const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), encoded.canonicalText); else f.persist(report);
  });
  try {
    gateway = await createGateway({ ...loaded.options, anchoring }); assert.equal(reads, 1);
    const result = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(result.dispatchPerformed, true, JSON.stringify(result)); assert.equal(result.status, 'RESPONSE_RETAINED');
    assert.equal(f.countCalls(), 1); assert.equal(existsSync(f.paths().attempt), true);
    assert.deepEqual(relayRows(f).map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED', 'ANCHORED']);
    assert.deepEqual(readGatewayConfig(f.startupConfig).relay, { expiresAfterMs: 60000 });
    t.diagnostic(JSON.stringify({ embeddedHostReads: reads, result: result.status, relayRows: relayRows(f).map(e => e.data.kind ?? e.type), attempt: true, U: f.countCalls() }));
  } finally { setH2AwaitHook(undefined); await gateway?.close(); }
});

test('gateway JSON admits no anchoring, module, profile or operator-signer relay fields', async t => {
  const f = await fixture(t, 'anchoring-required-json'), before = f.historyBytes();
  for (const extra of [{ anchoring: {} }, { anchoringModule: './host.mjs' }, { relay: { profile: 'host' } }, { relay: { operatorSigner: 'host' } }]) {
    writeFileSync(f.startupConfig, JSON.stringify({ ...f.raw, ...extra }) + '\n');
    assert.throws(() => readGatewayConfig(f.startupConfig), e => e.code === 'INVALID_INPUT');
  }
  untouched(f, before);
});
