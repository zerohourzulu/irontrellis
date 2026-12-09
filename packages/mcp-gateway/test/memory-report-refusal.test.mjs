import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {before, test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {tracked} from './support/tmp.mjs';

const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const seam = new URL('./support/memory-report-range.mjs', import.meta.url).href;
const fixture = new URL('./fixtures/d26-snapshot-copy/format2/', import.meta.url);
const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'm33-'))));
const source = ['--history', join(root, 'history.jsonl'), '--storage', join(root, 'records')];
const goodSnapshot = join(root, 'good');
const remedy = 'The snapshot directory may or may not be complete. Run `verify` on it. If `verify` refuses it, delete it, then take the snapshot again.';

function run(args, count) {
  const env = {...process.env, IRONTRELLIS_WITNESS_POLICY: join(root, 'witness.json')};
  delete env.NODE_TEST_CONTEXT;
  const flags = ['--max-semi-space-size=8', '--heap-growing-percent=30'];
  if (count !== undefined) {
    flags.push('--import', seam);
    env.M33_TABLES = String(count);
  }
  const result = spawnSync(process.execPath, [...flags, cli, ...args], {encoding: 'utf8', env, timeout: 120000});
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

before(() => {
  mkdirSync(join(root, 'records'), {mode: 0o700});
  for (const [from, to] of [['history.jsonl', 'history.jsonl'], ['history-pin.json', 'history.jsonl.head']]) {
    writeFileSync(join(root, to), readFileSync(new URL(from, fixture)), {mode: 0o600});
  }
  writeFileSync(join(root, 'witness.json'), '{"witnesses":[]}\n', {mode: 0o600});
  const setup = run(['snapshot', ...source, '--directory', goodSnapshot]);
  assert.equal(setup.status, 0, setup.stderr);
  assert.equal(JSON.parse(setup.stdout).memory.mode, 'BOUNDED');
});

for (const command of ['snapshot', 'verify', 'inspect']) {
  for (const count of [-1, 2 ** 53]) {
    test(`${command} names memory when the tables count is ${count}`, t => {
      const target = join(root, 'snapshot-' + count);
      const args = command === 'verify' ? ['--directory', goodSnapshot] : [...source];
      if (command === 'snapshot') args.push('--directory', target);
      const {status, stdout, stderr} = run([command, ...args], count);
      t.diagnostic(JSON.stringify({command, tables: count, status, stdout, stderr}));
      assert.equal(status, 2);
      assert.equal(stdout, '');
      const refusal = JSON.parse(stderr);
      assert.equal(refusal.status, 'REFUSED');
      assert.equal(refusal.reason, 'READ_UNAVAILABLE');
      // FIX-PUBLIC-REFUSALS-01: SPEC §10's READ_UNAVAILABLE {PROJECTION_UNSUPPORTED} text, the command's outcome and a next step
      // (before: the bare 'PROJECTION_UNSUPPORTED: memory', with no next step on verify and inspect).
      const report = 'This is a defect: report it to the maintainers with the field name memory.';
      assert.equal(refusal.errorReason, 'PROJECTION_UNSUPPORTED');
      assert.equal(refusal.field, 'memory');
      if (command === 'snapshot') {
        assert.ok(existsSync(join(target, 'snapshot.jsonl')));
        assert.equal(refusal.nextStep, `${report} ${remedy}`);
        assert.doesNotMatch(stderr, /nothing was written/i);
      } else assert.equal(refusal.nextStep, report);
      const outcome = {snapshot: 'The snapshot directory may or may not be complete.', verify: 'Nothing was verified.', inspect: 'Nothing was reported.'}[command];
      assert.equal(refusal.detail, `This release cannot read part of this history in bounded memory (memory). ${outcome}`);
    });
  }
}
