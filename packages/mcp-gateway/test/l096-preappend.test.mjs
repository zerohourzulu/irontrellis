// L-096 Builder AMEND: a known publication environment failure refuses before a recovery generation append.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { readGatewayConfig } from '../dist/config.js';
import { describeError, hash } from '../dist/data.js';
import { recoverAttemptStorage } from '../dist/operations.js';
import { STORAGE_PAIR_VERSION } from '../dist/storage-generation.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const H = digit => `0x${digit.repeat(64)}`;
const anchor = (history, storage) => `${history}.attempt-storage-${hash({ storage: resolve(storage) }).slice(2)}.json`;
function stateOf(history) {
  const reader = openHistoryStore(history, { inspect: true, witness: false });
  try { return reader.state(); } finally { reader.close(); }
}
const generations = history => stateOf(history).events.filter(row => row.type === 'STORAGE_GENERATION_ADVANCED');
async function fixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'l096-preappend-'))));
  let f;
  t.after(async () => { try { await f?.owner.close(); } finally { rmSync(root, { recursive: true, force: true, maxRetries: 5 }); } });
  f = await setup(join(root, 'case'));
  return f;
}
function snapshot(f) {
  const config = readGatewayConfig(f.configFile), parent = dirname(config.historyFile);
  return {
    history: readFileSync(config.historyFile), generationCount: generations(config.historyFile).length,
    historyFiles: readdirSync(parent).sort(), storageFiles: readdirSync(config.storage).sort(),
    marker: readFileSync(join(config.storage, 'irontrellis-storage-generation.json')),
    anchor: readFileSync(anchor(config.historyFile, config.storage)),
  };
}
function cli(f, ...flags) {
  const child = spawnSync(process.execPath, [OPS, 'recover-storage', '--config', f.configFile, ...flags], {
    encoding: 'utf8', timeout: 20_000,
  });
  assert.equal(child.error, undefined, String(child.error));
  assert.equal(child.signal, null, child.stderr);
  return child;
}
for (const kind of ['malformed', '4097 entries', '65 anchors']) {
  test(`L-096 preappend: actual --new refuses ${kind} with its real cause and no generation or publication`, async t => {
    const f = await fixture(t), config = readGatewayConfig(f.configFile), parent = dirname(config.historyFile);
    let bad;
    if (kind === 'malformed') {
      bad = `${config.historyFile}.attempt-storage-${'a'.repeat(64)}.json`;
      writeFileSync(bad, '{}', { mode: 0o600 });
    } else if (kind === '4097 entries') {
      for (let count = readdirSync(parent).length; count < 4097; count++)
        writeFileSync(join(parent, `unrelated-${count}.txt`), '', { mode: 0o600 });
      assert.equal(readdirSync(parent).length, 4097);
    } else {
      // The current publication is one candidate; add 64 valid older, unrelated publications.
      for (let i = 0; i < 64; i++) {
        const storage = join(parent, `old-${i}`);
        writeFileSync(anchor(config.historyFile, storage), JSON.stringify({ version: STORAGE_PAIR_VERSION,
          historyId: config.historyId, slot: 'old', storageId: H('7'), storage, generationId: H('8'),
          eventPosition: 0, directoryDevice: '1', directoryInode: '1' }), { mode: 0o600 });
      }
      assert.equal(readdirSync(parent).filter(name => name.startsWith(`${basename(config.historyFile)}.attempt-storage-`)).length, 65);
    }
    const before = snapshot(f), reason = bad === undefined ? 'GENERATION_SCAN_LIMIT' : 'GENERATION_ANCHOR_INVALID';
    const checkDetail = detail => {
      if (bad !== undefined) {
        assert.ok(detail.includes(basename(bad)), 'the bad anchor is named');
        assert.match(detail, /unreadable, malformed or inconsistent/);
        assert.match(detail, /owner inspect and restore/);
        assert.match(detail, /Do not delete anchors or repeat `--new`/);
      } else {
        assert.match(detail, /4096 total directory entries or 64 exact anchor-family candidates/);
        assert.match(detail, /Keep all files/);
        assert.match(detail, /review and correct the history directory layout/);
        assert.match(detail, /Repeating `--new` cannot resolve this scan limit/);
      }
      assert.ok(detail.length <= 300, 'cause and remedy fit the existing operator formatter');
    };
    let result, error;
    try { result = await recoverAttemptStorage(f.configFile, { new: true }); } catch (cause) { error = cause; }
    const afterCount = generations(config.historyFile).length;
    t.diagnostic(JSON.stringify({ kind, status: result?.status ?? 'REFUSED', reason: error?.reason ?? result?.reason,
      generationsBefore: before.generationCount, generationsAfter: afterCount }));
    assert.equal(afterCount, before.generationCount, 'a known environmental refusal appends no recovery generation');
    assert.equal(result, undefined, JSON.stringify(result)); assert.ok(error, 'the operation refuses');
    assert.equal(error.code, 'STORAGE_UNAVAILABLE'); assert.equal(error.reason, reason);
    assert.equal(error.mayHaveCommitted, false); checkDetail(error.detail);
    assert.equal(describeError(error), error.detail, 'the formatter preserves the whole cause and remedy');
    assert.deepEqual(snapshot(f), before, 'the API refusal appends no generation or marker/anchor and removes no files');
    const child = cli(f, '--new');
    assert.equal(child.status, 2, child.stderr + child.stdout); assert.equal(child.stdout, '');
    const output = JSON.parse(child.stderr.trim());
    // MR-173 (f22 step 3, §3): the command prints the whole cause and remedy, then recover-storage's effect sentence.
    const effect = ' Some files may have been written; check the recorded storage generation and its publication in the record directory.';
    assert.equal(output.status, 'REFUSED'); assert.equal(output.reason, 'STORAGE_UNAVAILABLE'); assert.equal(output.detail, error.detail + effect); checkDetail(error.detail);
    assert.deepEqual(snapshot(f), before, 'the repeated real CLI refusal also leaves history and publication unchanged');
    if (bad !== undefined) assert.equal(readFileSync(bad, 'utf8'), '{}', 'the bad anchor is retained for owner review');
  });
}
for (const rebind of [false, true]) {
  test(`L-096 preappend: actual allowed --new${rebind ? ' --rebind' : ''} publishes one generation`, async t => {
    const f = await fixture(t), before = readGatewayConfig(f.configFile), count = generations(before.historyFile).length;
    if (rebind) {
      const raw = JSON.parse(readFileSync(f.configFile, 'utf8'));
      raw.storageId = H('9');
      writeFileSync(f.configFile, JSON.stringify(raw, null, 2), { mode: 0o600 });
    }
    const child = cli(f, '--new', ...(rebind ? ['--rebind'] : []));
    assert.equal(child.status, 0, child.stderr + child.stdout); assert.equal(child.stderr, '');
    const result = JSON.parse(child.stdout), config = readGatewayConfig(f.configFile), events = generations(config.historyFile);
    assert.equal(result.status, 'STORAGE_RECOVERED'); assert.equal(result.historyChanged, true);
    assert.equal(events.length, count + 1); assert.equal(events.at(-1).data.storageId, config.storageId);
    const marker = readFileSync(join(config.storage, 'irontrellis-storage-generation.json'));
    assert.deepEqual(marker, readFileSync(anchor(config.historyFile, config.storage)));
    assert.equal(JSON.parse(marker).generationId, result.generationId);
    if (rebind) {
      assert.equal(events.at(-1).data.rebind.previousStorageId, before.storageId);
      assert.equal(stateOf(config.historyFile).storageGenerations.get(before.storageId).retired, true);
    }
  });
}
