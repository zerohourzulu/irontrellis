// Test-only E08 regression for the primary-owned metadata IO normalization.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { RELAY_CODES, relayCodeMessage } from '../../core/dist/outbox-relay.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const OBSERVER = new URL('./support/config-close-observer.mjs', import.meta.url).href;
const DATA = new URL('../dist/data.js', import.meta.url).href;
const CONFIG = new URL('../dist/config.js', import.meta.url).href;
const OPERATIONS = new URL('../dist/operations-relay.js', import.meta.url).href;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encode = value => JSON.stringify(value, null, 2) + '\n';

test('E08 regression: exact config close EIO selects keyed OPERATION_UNAVAILABLE before signing; healthy exact command records',
  { timeout: 60_000 }, async t => {
    const f = await relayStorageFixture(t, { label: 'e08-config-close' });
    const output = process.env.IRONTRELLIS_E08_CLOSE_REGRESSION_EVIDENCE
      ? resolve(process.env.IRONTRELLIS_E08_CLOSE_REGRESSION_EVIDENCE) : join(f.directory, 'config-close-evidence');
    fs.mkdirSync(output, { recursive: true });
    const save = (name, value, raw = false) => fs.writeFileSync(join(output, name), raw ? value : encode(value), { flag: 'wx' });
    const operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'config-close' });
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    try {
      const answer = await gateway.run('create_incident_ticket', relayTitle);
      assert.equal(answer.status, 'NOT_DISPATCHED'); assert.equal(answer.reason, 'DELAYED');
    } finally { await gateway.close(); }
    const state = f.state(), before = f.historyBytes(), request = f.requestPath();
    assert.equal(state.relays.get(f.operationId).status, 'PENDING');
    assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
    const anchor = fs.readdirSync(dirname(f.local.historyFile)).find(name => name.startsWith('history.jsonl.attempt-storage-'));
    assert.ok(anchor);
    const sidePaths = { config: f.configFile, marker: join(f.config.storage, 'irontrellis-storage-generation.json'),
      anchor: join(dirname(f.local.historyFile), anchor), request };
    const sideBefore = Object.fromEntries(Object.entries(sidePaths).map(([name, path]) => [name, fs.readFileSync(path)]));
    save('before.history.jsonl', before, true);
    for (const [name, bytes] of Object.entries(sideBefore)) save(`${name}-before.json`, bytes, true);
    const namesBefore = fs.readdirSync(f.config.storage).sort();
    const command = ['relay-cancel', '--config', f.configFile, '--operation', f.operationId,
      '--command-id', 'config-close:cancel', '--operator-session', operator.session,
      '--operator-key', operator.keyFile, '--reason', 'config-close'];
    const expectedFrames = [`at readPrivate (${DATA}:`,
      `at readRelayMetadataConfig (${CONFIG}:`, `at relayContext (${OPERATIONS}:`, `at runRelayOperatorCommand (${OPERATIONS}:`];
    function run(label, faultEnabled) {
      const final = join(f.directory, `${label}-final.json`), preload = join(f.directory, `${label}-preload.mjs`);
      const source = `import {installConfigCloseObserver} from ${JSON.stringify(OBSERVER)};\ninstallConfigCloseObserver(${JSON.stringify({ configFile: fs.realpathSync(f.configFile), faultEnabled, output: final, expectedFrames, openFrame: `at openPrivate (${DATA}:` })});\n`;
      fs.writeFileSync(preload, source, { mode: 0o600, flag: 'wx' }); save(`${label}-preload.mjs`, source, true);
      const argv = ['--import', pathToFileURL(preload).href, OPS, ...command], child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 25_000 });
      save(`${label}-stdout.log`, child.stdout ?? '', true); save(`${label}-stderr.log`, child.stderr ?? '', true);
      const result = { pid: child.pid, argv: [process.execPath, ...argv], command, status: child.status, signal: child.signal,
        error: child.error === undefined ? null : { code: child.error.code, message: child.error.message } };
      save(`${label}-child.json`, result);
      if (fs.existsSync(final)) save(`${label}-observation.json`, fs.readFileSync(final), true);
      assert.equal(child.error, undefined, child.stderr); assert.equal(child.signal, null);
      const observation = JSON.parse(fs.readFileSync(final, 'utf8'));
      assert.equal(observation.pid, child.pid); assert.equal(observation.ppid, process.pid);
      assert.equal(observation.authoritative, true); assert.equal(observation.descriptorsRestored, true);
      assert.deepEqual(observation.errors, []); assert.equal(observation.pendingConfigFDs, 0);
      assert.ok(observation.opens.length > 0); assert.ok(observation.closes.some(row => row.framesMatch && row.identityMatches && row.originalCloseReturned));
      return { result, observation, answer: JSON.parse(child.stdout) };
    }
    const faulted = run('faulted', true), afterFault = f.historyBytes();
    save('after-fault.history.jsonl', afterFault, true);
    const faultProof = { Hunchanged: afterFault.equals(before), U: f.countCalls(), attemptPresent: fs.existsSync(f.paths().attempt),
      storageNames: fs.readdirSync(f.config.storage).sort(), sideFiles: {} };
    for (const [name, path] of Object.entries(sidePaths)) {
      const bytes = fs.readFileSync(path); save(`${name}-after-fault.json`, bytes, true);
      faultProof.sideFiles[name] = { before: sha(sideBefore[name]), after: sha(bytes), unchanged: bytes.equals(sideBefore[name]) };
    }
    const selected = { use: 'command', code: faulted.answer.reason,
      explicitOwnKey: Object.hasOwn(RELAY_CODES.command, faulted.answer.reason),
      actualMessage: faulted.answer.message, actualNextStep: faulted.answer.nextStep,
      actualSelectorText: relayCodeMessage('command', faulted.answer.reason),
      expectedCode: 'OPERATION_UNAVAILABLE', expectedText: relayCodeMessage('command', 'OPERATION_UNAVAILABLE'),
      interpretation: 'Strict desired selector asserted only after complete fault custody and healthy same-command positive.' };
    save('faulted-selection.json', selected); save('faulted-proof.json', faultProof);
    assert.equal(faulted.result.status, 2); assert.equal(faulted.result.signal, null);
    assert.equal(faulted.observation.faults.length, 1); assert.equal(faulted.observation.nativeSignCalls, 0);
    assert.equal(faulted.observation.originalCloseCallsForConfig, 1); assert.equal(faulted.observation.opens.length, 1);
    assert.equal(faulted.observation.faults[0].code, 'EIO'); assert.equal(faulted.observation.faults[0].originalCloseReturned, true);
    assert.equal(faulted.answer.status, 'REFUSED'); assert.equal(faulted.answer.written, false);
    assert.equal(faultProof.Hunchanged, true); assert.equal(faultProof.U, 0); assert.equal(faultProof.attemptPresent, false);
    assert.deepEqual(faultProof.storageNames, namesBefore); for (const value of Object.values(faultProof.sideFiles)) assert.equal(value.unchanged, true);
    const healthy = run('healthy', false), afterHealthy = f.historyBytes(), afterState = f.state();
    save('after-healthy.history.jsonl', afterHealthy, true);
    assert.deepEqual(healthy.result.command, faulted.result.command, 'exact actual command arguments, fault retired');
    assert.equal(healthy.result.status, 0); assert.equal(healthy.observation.faults.length, 0); assert.equal(healthy.observation.nativeSignCalls, 1);
    assert.equal(healthy.answer.status, 'RECORDED'); assert.equal(healthy.answer.written, true);
    assert.equal(afterHealthy.subarray(0, before.length).equals(before), true);
    const added = afterState.events.slice(state.events.length); assert.equal(added.length, 1);
    assert.equal(added[0].type, 'RELAY_COMPENSATION_RECORDED'); assert.equal(added[0].data.kind, 'CANCELLED'); assert.equal(added[0].id, healthy.answer.eventId);
    assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
    assert.deepEqual(fs.readdirSync(dirname(f.local.historyFile)).filter(name => /^ticket-\d+\.json$/.test(name)), []);
    const namesAfter = fs.readdirSync(f.config.storage).sort(); assert.equal(namesAfter.some(name => name.includes('relay')), false);
    for (const [name, path] of Object.entries(sidePaths)) {
      const bytes = fs.readFileSync(path); save(`${name}-after-healthy.json`, bytes, true); assert.equal(bytes.equals(sideBefore[name]), true);
    }
    save('healthy-proof.json', { nativeSigns: 1, recorded: true, HprefixUnchanged: true, addedCancelled: 1, U: 0,
      ticketFiles: [], attemptPresent: false, storageNames: namesAfter, exactCommandMatchesFaulted: true });
    save('regression-proof.json', { faultCustodyAndZeroEffectsPassed: true, healthySameCommandPassed: true,
      actualCode: faulted.answer.reason, actualOwnKey: selected.explicitOwnKey, expectedCode: selected.expectedCode,
      expectedOwnKey: Object.hasOwn(RELAY_CODES.command, selected.expectedCode), typedJSONInputRuntimeCoverage: 'not claimed by this one EIO regression' });
    t.diagnostic(JSON.stringify({ regressionOnly: true, fault: { code: faulted.answer.reason, exit: faulted.result.status,
      faults: 1, originalConfigCloseCalls: 1, nativeSigns: 0, commandKey: selected.explicitOwnKey, Hunchanged: true, U: 0 },
      healthy: { status: healthy.answer.status, nativeSigns: 1, sameCommand: true, U: 0 }, expectedCode: selected.expectedCode,
      typedJSONInputRuntimeCoverage: false, acceptanceCredit: false }));
    // FIRST desired-output assertion: old cc42 must be red here after both
    // actual commands and all unchanged-H/fault/healthy-positive prerequisites.
    assert.equal(faulted.answer.reason, 'OPERATION_UNAVAILABLE', 'raw config-close EIO must select existing OPERATION_UNAVAILABLE');
    assert.equal(selected.explicitOwnKey, true, 'the selected command code must have its own catalog entry');
    assert.equal(faulted.answer.message, selected.expectedText.message);
    assert.equal(faulted.answer.nextStep, selected.expectedText.nextStep);
  });
