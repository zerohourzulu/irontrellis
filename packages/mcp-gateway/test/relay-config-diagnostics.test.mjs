// RCR-GW07: field-specific diagnostics and the compatible CLI error envelope.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readGatewayConfig } from '../dist/config.js';
import { relayStorageFixture } from './support/relay-storage-fixture.mjs';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const cli = file => {
  const child = spawnSync(process.execPath, [CLI, '--config', file], { encoding: 'utf8', timeout: 12000, input: '' });
  assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 2); assert.equal(child.stdout, '');
  return { status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr, result: JSON.parse(child.stderr) };
};
async function fixture(t, label) {
  const f = await relayStorageFixture(t, { label });
  const out = process.env.RELAY_GW07_CONFIG_EVIDENCE === undefined ? join(f.directory, 'config-evidence') : join(process.env.RELAY_GW07_CONFIG_EVIDENCE, label);
  mkdirSync(out, { recursive: true });
  return { ...f, out, file: join(f.directory, 'diagnostic.json') };
}
const save = (f, observation) => {
  writeFileSync(join(f.out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
  writeFileSync(join(f.out, 'after.history.jsonl'), f.historyBytes());
};
function untouched(f, before, files) {
  assert.deepEqual(f.historyBytes(), before); assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
  assert.deepEqual(readdirSync(f.config.storage).sort(), files);
}

test('RCR-GW07: malformed relay blocks and unknown relay members name field relay in reader and real CLI errors', async t => {
  const f = await fixture(t, 'relay-fields'), before = f.historyBytes(), files = readdirSync(f.config.storage).sort();
  const observation = { cases: [] };
  writeFileSync(join(f.out, 'before.history.jsonl'), before);
  try {
    for (const [label, relay, detail] of [
      ['non-object', null, 'field "relay" must be a JSON object'],
      ['operator-signer-field', { operatorSigner: 'not-a-module' }, 'field "relay" has an unknown field "operatorSigner"'],
      ['module-field', { anchoringModule: './not-loaded.mjs' }, 'field "relay" has an unknown field "anchoringModule"'],
    ]) {
      writeFileSync(f.file, JSON.stringify({ ...f.config, relay }) + '\n', { mode: 0o600 });
      let error; try { readGatewayConfig(f.file); } catch (caught) { error = caught; }
      const child = cli(f.file);
      observation.cases.push({ label, expectedDetail: detail, reader: { code: error?.code, detail: error?.detail }, child });
    }
    untouched(f, before, files);
    for (const item of observation.cases) {
      assert.equal(item.reader.code, 'INVALID_INPUT'); assert.equal(item.reader.detail, item.expectedDetail, item.label);
      // MR-173 (f22 step 3, G12): the startup envelope gains the effect sentence and a next step (keys added, none renamed).
      assert.deepEqual(item.child.result, { status: 'REFUSED', reason: 'GATEWAY_CONFIGURATION_UNAVAILABLE', code: 'INVALID_INPUT', detail: 'gateway.json ' + item.expectedDetail + '. Nothing was started: the gateway is not running.',
        nextStep: 'Correct the argument or file the detail names, then run the command again.' });
      assert.equal(Object.hasOwn(item.child.result, 'configurationReason'), false);
    }
  } finally { save(f, observation); }
});

test('RCR-GW07: existing deadline detail and ordinary INVALID_INPUT CLI startup prefix stay unchanged', async t => {
  const f = await fixture(t, 'ordinary-errors'), before = f.historyBytes(), files = readdirSync(f.config.storage).sort();
  const observation = {};
  writeFileSync(join(f.out, 'before.history.jsonl'), before);
  try {
    writeFileSync(f.file, JSON.stringify({ ...f.config, relay: { expiresAfterMs: 999 } }) + '\n', { mode: 0o600 });
    let error; try { readGatewayConfig(f.file); } catch (caught) { error = caught; }
    observation.deadline = { code: error?.code, detail: error?.detail };
    assert.equal(error?.code, 'INVALID_INPUT');
    assert.equal(error?.detail, 'field "relay.expiresAfterMs" must be an integer from 1000 to 2592000000');
    writeFileSync(f.file, JSON.stringify({ ...f.config, operations: [] }) + '\n', { mode: 0o600 });
    observation.ordinaryCli = cli(f.file);
    // MR-173 (f22 step 3, G12): the same prefix, then the effect sentence; a next step is added.
    assert.deepEqual(observation.ordinaryCli.result, { status: 'REFUSED', reason: 'GATEWAY_CONFIGURATION_UNAVAILABLE', code: 'INVALID_INPUT',
      detail: 'the upstreams, operations or tools in gateway.json: INVALID_INPUT. Nothing was started: the gateway is not running.',
      nextStep: 'Correct the argument or file the detail names, then run the command again.' });
    assert.equal(Object.hasOwn(observation.ordinaryCli.result, 'configurationReason'), false);
    untouched(f, before, files);
  } finally { save(f, observation); }
});
