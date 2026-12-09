import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, truncateSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../src/gateway.ts';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { tracked } from './support/tmp.mjs';

const title = { title: 'synthetic exactly-once history diagnostic' };
const calls = directory => {
  const file = join(directory, 'tickets.calls.jsonl');
  return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').length : 0;
};
function rewritePrefix(file) {
  const bytes = readFileSync(file), offset = Math.floor(bytes.length / 3);
  const match = /"0x[0-9a-f]{8}/.exec(bytes.subarray(offset).toString('latin1'));
  assert.ok(match, 'a signed hex value in the existing prefix is required');
  const at = offset + match.index + 5;
  bytes[at] = bytes[at] === 48 ? 49 : 48;
  writeFileSync(file, bytes);
  for (const line of bytes.toString('utf8').trim().split('\n')) JSON.parse(line);
}

for (const [mutation, alter, detailPattern] of [
  ['prefix rewrite', rewritePrefix, /^record \d+: record integrity check failed$/],
  ['torn tail', file => truncateSync(file, statSync(file).size - 7), /^history file has an incomplete record$/],
]) for (const alreadyDispatched of [false, true]) {
  test(`exactly-once ${mutation}, prior dispatch=${alreadyDispatched}: unknown outcome retains INVALID_HISTORY`, async t => {
    const root = tracked(mkdtempSync(join(tmpdir(), 'it-eo-history-reason-')));
    const f = await createDemoCase(join(root, 'case'));
    let gateway;
    t.after(async () => { await gateway?.close().catch(() => {}); rmSync(root, { recursive: true, force: true }); });
    const file = f.local.historyFile;
    const store = openHistoryStore(file, { inspect: true, witness: false });
    let historyId;
    try { historyId = store.state().eventHistoryHashes[0]; } finally { store.close(); }
    const options = { ...f.config, local: { ...f.local, historyId } };
    gateway = await createGateway(options);
    const warm = alreadyDispatched
      ? await gateway.run('create_incident_ticket', title)
      : await gateway.run('read_incident', { document: 'incident' });
    assert.equal(warm.status, 'RESPONSE_RETAINED', JSON.stringify(warm));
    const beforeCalls = calls(f.directory);
    assert.equal(beforeCalls, alreadyDispatched ? 1 : 0);
    alter(file);
    const afterTamper = readFileSync(file);
    const result = await gateway.run('create_incident_ticket', title);
    assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result));
    assert.equal(result.reason, 'INVALID_HISTORY', JSON.stringify(result));
    assert.equal(result.externalOutcome, 'NOT_PROVEN');
    assert.notEqual(result.mayHaveCommitted, false, 'must not claim no earlier effect');
    assert.match(result.detail, detailPattern);
    assert.ok(result.detail.length <= 160);
    if (mutation === 'prefix rewrite') {
      assert.ok(Number.isSafeInteger(result.position) && result.position >= 0);
      assert.equal(Number(/^record (\d+):/.exec(result.detail)[1]), result.position);
    }
    assert.doesNotMatch(JSON.stringify(result), /[\/\\]/, 'bounded diagnostic carries no host path or record data');
    assert.equal(calls(f.directory), beforeCalls, 'corruption must not dispatch or repeat an effect');
    assert.deepEqual(readFileSync(file), afterTamper, 'no trusted outcome or other append after corruption');
    const repeated = await gateway.run('create_incident_ticket', title);
    assert.equal(repeated.status, 'OUTCOME_UNKNOWN');
    assert.equal(repeated.reason, 'INVALID_HISTORY');
    assert.equal(calls(f.directory), beforeCalls);
    assert.deepEqual(readFileSync(file), afterTamper);
    await gateway.close(); gateway = undefined;
    let fresh;
    try {
      fresh = await createGateway(options);
      const answer = await fresh.run('create_incident_ticket', title);
      assert.equal(answer.reason, result.reason, JSON.stringify(answer));
    } catch (error) { assert.equal(error.code, result.reason, String(error.message)); }
    finally { await fresh?.close().catch(() => {}); }
    assert.equal(calls(f.directory), beforeCalls);
    assert.deepEqual(readFileSync(file), afterTamper);
  });
}
