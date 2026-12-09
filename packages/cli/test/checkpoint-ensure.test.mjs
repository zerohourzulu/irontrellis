// Actual command coverage, synthetic owner keys/history only. Build Core+CLI before the reviewed focused run.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { spawnBounded } from './support/bounded-child.mjs';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLocalOwner, createLocalDomain, createOwnerKeyFile, ownerKeyPathFor } from '@ramex-labs/irontrellis';
import { createFormat1TestOwner } from '@ramex-labs/irontrellis/internal-format1';
import { tracked } from './support/tmp.mjs';
import { writtenUnattested } from '../src/history.ts';
import { IronTrellisError } from '@ramex-labs/irontrellis';
const BIN = fileURLToPath(new URL('../bin/irontrellis.mjs', import.meta.url));
const run = (argv) => {
  const child = spawnSyncBounded(process.execPath, [BIN, ...argv, '--json'], { encoding: 'utf8', timeout: 10000,
    env: { ...process.env, NO_COLOR: '1' } });
  return { code: child.status, json: (() => { try { return JSON.parse(child.stdout); } catch { return undefined; } })(), stdout: child.stdout, stderr: child.stderr };
};
const okay = (result) => { assert.equal(result.code, 0, result.stdout + result.stderr); return result.json; };
const directory = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), 'it-cli-ensure-')));
  t.after(() => rmSync(dir, { recursive: true, force: true })); return dir;
};

test('ensure default128 is a successful no-op at a current signed pin; invalid distances refuse before opening', async (t) => {
  const dir = directory(t), historyFile = join(dir, 'history.jsonl');
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: 'operations', controller: 'operator', now: Date.now, witness: false });
  await owner.flush(); owner.close();
  const before = readFileSync(historyFile), first = okay(run(['checkpoint', 'ensure', '--history', historyFile]));
  assert.equal(first.written, false); assert.equal(first.distance, 0); assert.equal(first.root.kind, 'PIN_ATTESTATION');
  assert.deepEqual(readFileSync(historyFile), before);
  for (const value of ['0', '256', '-1', '1.5', 'no', '9007199254740992']) {
    const result = run(['checkpoint', 'ensure', '--max-distance', value, '--history', join(dir, 'absent.jsonl')]);
    assert.equal(result.code, 1, result.stdout + result.stderr); assert.equal(result.json.error.code, 'USAGE');
  }
  assert.equal(readdirSync(dir).some(name => name.startsWith('absent')), false);
});

test('ensure format1 refusal matches checkpoint create; neither appends', async (t) => {
  const dir = directory(t), historyFile = join(dir, 'format1.jsonl');
  const owner = await createFormat1TestOwner({ historyFile, domain: createLocalDomain({ format: 'irontrellis-event/1' }),
    format: 'irontrellis-event/1', owner: 'operations', controller: 'operator', now: Date.now, witness: false });
  await owner.flush(); owner.close();
  const before = readFileSync(historyFile), create = run(['checkpoint', 'create', '--history', historyFile]), ensure = run(['checkpoint', 'ensure', '--history', historyFile]);
  assert.equal(create.code, 1); assert.equal(ensure.code, 1);
  assert.equal(create.json.error.code, 'FORMAT_READ_ONLY'); assert.equal(ensure.json.error.code, create.json.error.code);
  assert.deepEqual(ensure.json.error.context, create.json.error.context);
  assert.deepEqual(readFileSync(historyFile), before);
});

test('ensure uses real cosign-dir flow for an absent usable root, then repeats without asking again', { timeout: 60000 }, async (t) => {
  const dir = directory(t), historyFile = join(dir, 'history.jsonl'), secondFile = join(dir, 'second.owner-key.json');
  const first = createOwnerKeyFile(ownerKeyPathFor(historyFile), 'owner:1'), second = createOwnerKeyFile(secondFile, 'owner:2');
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: 'operations', controller: 'operator', now: Date.now,
    signer: first, reuseExistingKey: true, witness: false,
    coOwnerKeys: [{ keyId: second.keyId, scheme: second.scheme, credential: second.credential }],
    ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 2 } } });
  await owner.flush(); owner.close();
  const cosignDir = join(dir, 'cosign'); mkdirSync(cosignDir, { mode: 0o700 });
  // MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
  const child = spawnBounded(process.execPath, [BIN, 'checkpoint', 'ensure', '--history', historyFile, '--cosign-dir', cosignDir, '--cosign-timeout', '30s', '--json'],
    { env: { ...process.env, NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'] }, { limitMs: 120_000 });
  let stdout = '', stderr = '', finished = false;
  child.stdout.on('data', b => { stdout += b; }); child.stderr.on('data', b => { stderr += b; });
  const done = child.ended.then(({ code }) => code).finally(() => { finished = true; });
  t.after(async () => {
    if (!finished) { child.kill('SIGTERM'); await Promise.race([done.catch(() => {}), new Promise(resolve => setTimeout(resolve, 2000))]); }
    if (!finished) { child.kill('SIGKILL'); await done.catch(() => {}); }
  });
  let prepared;
  const end = Date.now() + 20000;
  while (prepared === undefined) {
    const found = readdirSync(cosignDir).filter(name => name.endsWith('.prepared.json'));
    assert.ok(found.length <= 1, 'one command prepares only one checkpoint');
    if (found.length === 1) { prepared = join(cosignDir, found[0]); break; }
    assert.equal(finished, false, stdout + stderr); assert.ok(Date.now() < end, 'prepared checkpoint was not emitted');
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  const envelope = JSON.parse(readFileSync(prepared, 'utf8'));
  assert.equal(envelope.commandId, 'irontrellis checkpoint ensure');
  okay(run(['cosign', prepared, '--key', secondFile, '--yes']));
  assert.equal(await done, 0, stdout + stderr);
  const result = JSON.parse(stdout); assert.equal(result.written, true); assert.equal(result.recorded, 'checkpoint');
  const after = readFileSync(historyFile), files = readdirSync(cosignDir).sort();
  const repeat = okay(run(['checkpoint', 'ensure', '--history', historyFile, '--cosign-dir', cosignDir, '--cosign-timeout', '2s']));
  assert.equal(repeat.written, false); assert.equal(repeat.root.kind, 'STATE_CHECKPOINT'); assert.equal(repeat.distance, 1);
  assert.deepEqual(readFileSync(historyFile), after); assert.deepEqual(readdirSync(cosignDir).sort(), files);
});

// New no-op result shape must not turn an earlier queued-attestation error into a false current-write claim.
test('no-op submission failure keeps its original code; a written checkpoint keeps WRITTEN_UNATTESTED', () => {
  const failure = new IronTrellisError('SIGNER_FAILED', false, 'synthetic signer refused');
  assert.equal(writtenUnattested(failure, { written: false, distance: 0, root: { position: 1, kind: 'PIN_ATTESTATION' } }), undefined);
  assert.equal(writtenUnattested(failure, { written: true, eventId: 'event:checkpoint', head: { position: 2 } }).code, 'WRITTEN_UNATTESTED');
});
