import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { openHistoryFacts } from '../src/adapter.ts';
import { createRelayFixture } from './support/relay-fixture.mjs';

// Port of m63-writer180. Bracket only facts acquisition, after withPackState has entered its writer.
test('M63 writer tenure refuses facts before reading the history descriptor', async t => {
  const fixture = await createRelayFixture(t);
  const shared = await fixture.openShared();
  const history = fixture.local.historyFile;
  const fd = fs.openSync(history, 'r');
  const size = fs.fstatSync(fd).size;
  const pin = fs.readFileSync(history + '.head');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const input = { history: { fd, size }, companions: { pin: { bytes: pin, label: 'pin' } }, witness: false };
  const historySha = sha(fs.readFileSync(history));
  let reads = 0;
  let active = false;
  let refusal;
  const original = { readSync: fs.readSync, readFileSync: fs.readFileSync, readvSync: fs.readvSync };
  try {
    for (const [name, read] of Object.entries(original)) {
      fs[name] = function (...args) {
        if (active) reads++;
        return Reflect.apply(read, this, args);
      };
    }
    syncBuiltinESMExports();
    await shared.withPackState(() => {
      active = true;
      try {
        assert.throws(() => {
          const facts = openHistoryFacts(input);
          facts.close();
        }, error => {
          refusal = { code: error.code, message: error.message, detail: error.detail };
          return error.code === 'READ_UNAVAILABLE' && error.message === 'history pass is unavailable during an active writer tenure';
        });
      } finally { active = false; }
      return null;
    });
    assert.equal(reads, 0);
    active = true;
    let control;
    try { control = openHistoryFacts(input); } finally { active = false; }
    try { assert.equal(control.identity().sha256.replace(/^0x/, ''), historySha); }
    finally { control.close(); }
    assert.ok(reads > 0);
    t.diagnostic(JSON.stringify({ historySha, pinSha: sha(pin), size, refusal, writerReads: 0, unlockedReads: reads }));
  } finally {
    Object.assign(fs, original);
    syncBuiltinESMExports();
    fs.closeSync(fd);
  }
});
