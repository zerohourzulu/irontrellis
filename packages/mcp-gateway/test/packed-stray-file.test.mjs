// SNAP-1 (the complete check, December 2026): a file that packing does not write in packed/, such as the Finder's .DS_Store, stops
// every call. The refusal stays. The operator's line names the file and the way out; the client's answer names no file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setup } from './fixtures.mjs';
import { createGateway } from '../dist/gateway.js';
import { packCase } from '../dist/operations.js';
import { tracked } from './support/tmp.mjs';

const NOTICE = 'PACKED_FILE_UNKNOWN';
/** A case with one packed job and a running gateway; `lines` gives what the gateway wrote for its operator since the last look. */
async function running(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'packed-stray-')))), f = await setup(join(root, 'case'));
  const open = () => createGateway({ ...f.config, local: f.local });
  const first = await open();
  assert.equal((await first.run('create_incident_ticket', { title: 'one' })).status, 'RESPONSE_RETAINED');
  await first.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const gateway = await open(), aside = join(root, 'aside');
  mkdirSync(aside, { mode: 0o700 });
  t.after(() => gateway.close());
  let text = '';
  t.mock.method(process.stderr, 'write', (chunk) => { text += chunk; return true; });
  const lines = () => { const got = text.split('\n').filter((l) => l.includes(NOTICE)).map((l) => JSON.parse(l)); text = ''; return got; };
  return { packed: join(f.config.storage, 'packed'), aside, lines, read: () => gateway.run('read_incident', { document: 'incident' }) };
}
function refusedWithoutName(answer, ...names) {
  assert.equal(answer.reason, 'STORAGE_UNAVAILABLE', JSON.stringify(answer));
  assert.match(answer.nextStep, /Ask the operator of this gateway/);
  for (const name of [...names, 'packed/']) assert.ok(!JSON.stringify(answer).includes(name), 'the client is told no file: ' + JSON.stringify(answer));
}

test('SNAP-1: the operator line names each stray file in packed/ once, with its way out, and the same gateway goes on after the move', async (t) => {
  const g = await running(t);
  for (const name of ['.DS_Store', 'Thumbs.db']) writeFileSync(join(g.packed, name), 'x', { mode: 0o644 });
  const left = new Set(['.DS_Store', 'Thumbs.db']);
  for (let i = 0; i < 2; i += 1) {
    refusedWithoutName(await g.read(), '.DS_Store', 'Thumbs.db');
    const told = g.lines(), name = [...left].find((n) => told[0]?.detail.includes(n));
    assert.equal(told.length, 1, JSON.stringify(told));
    assert.ok(name !== undefined && told[0].detail.includes(g.packed), told[0].detail);
    assert.match(told[0].nextStep, /^Move it out of this folder; no restart is needed\./);
    refusedWithoutName(await g.read(), '.DS_Store', 'Thumbs.db');
    assert.deepEqual(g.lines(), [], 'the same file is not named at every call');
    renameSync(join(g.packed, name), join(g.aside, name));
    left.delete(name);
  }
  assert.equal((await g.read()).status, 'RESPONSE_RETAINED', 'no restart is needed');
  assert.deepEqual(g.lines(), []);
  renameSync(join(g.aside, '.DS_Store'), join(g.packed, '.DS_Store'));
  assert.notEqual((await g.read()).status, 'RESPONSE_RETAINED');
  assert.equal(g.lines().length, 1, 'a file that comes back is named again');
});

test('SNAP-1: a name with a hidden character is written with an escape, and nobody is told to move a file of a record away', async (t) => {
  const g = await running(t), turn = String.fromCharCode(0x202e), hidden = 'a' + turn + 'gpj.txt';
  writeFileSync(join(g.packed, hidden), 'x', { mode: 0o600 });
  refusedWithoutName(await g.read(), hidden);
  const [told] = g.lines();
  assert.ok(told !== undefined, 'the operator reads the name');
  assert.ok(told.detail.includes('"a' + String.fromCharCode(92) + 'u202egpj.txt"') && !told.detail.includes(turn), JSON.stringify(told));
  renameSync(join(g.packed, hidden), join(g.aside, 'hidden'));
  if (process.platform === 'win32') return; // no mode bits there
  chmodSync(join(g.packed, 'seg-00000001.jsonl'), 0o644);
  refusedWithoutName(await g.read(), 'seg-00000001');
  assert.deepEqual(g.lines(), []);
});
