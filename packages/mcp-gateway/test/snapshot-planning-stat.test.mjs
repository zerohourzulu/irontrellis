import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { syncBuiltinESMExports } from 'node:module';
import { planSnapshot, releasePlan } from '../dist/snapshot2.js';

function fixture(t) {
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'plan-stat-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(path.join(directory, 'ordinary.json'), '{}', { mode: 0o600 });
  const state = { eventHistoryHashes: ['0x' + '0'.repeat(64)], intentAdmissions: new Map(), intentDeclarations: new Map() };
  return { directory, plan: () => releasePlan(planSnapshot(directory, state, null, 2)) };
}

test('planning checks an ordinary file without materializing bigint timestamps', t => {
  const { plan } = fixture(t);
  const fstat = fs.fstatSync;
  const reads = [];
  fs.fstatSync = (fd, options) => {
    const s = fstat(fd, options);
    // f21 round 3: a plain stat whose identity is not a safe integer (NTFS file IDs often pass 2^53) falls back to one bigint
    // read, by design (planFileStat); the expectation names which one this disk gave.
    if (s.isFile()) reads.push(options?.bigint === true ? "bigint" : [s.dev, s.ino, s.size, s.nlink].every(Number.isSafeInteger) ? "plain" : "plain, identity past 2^53");
    return s;
  };
  syncBuiltinESMExports();
  try { plan(); } finally { fs.fstatSync = fstat; syncBuiltinESMExports(); }
  assert.deepEqual(reads, reads[0] === "plain, identity past 2^53" ? ["plain, identity past 2^53", "bigint"] : ["plain"]);
});

test('planning compares wide inode identities with full precision', t => {
  const { plan } = fixture(t);
  const fstat = fs.fstatSync, lstat = fs.lstatSync;
  // Adjacent 64-bit inode numbers that round to the same double.
  const held = (1n << 53n) + 3n, named = held + 1n;
  assert.equal(Number(held), Number(named));
  fs.fstatSync = (fd, options) => {
    const s = fstat(fd, options);
    if (s.isFile()) s.ino = options?.bigint ? held : Number(held);
    return s;
  };
  fs.lstatSync = (filename, options) => {
    const s = lstat(filename, options);
    if (s.isFile()) s.ino = options?.bigint ? named : Number(named);
    return s;
  };
  syncBuiltinESMExports();
  try { assert.throws(plan, { code: 'WALK_CHANGED' }); }
  finally { fs.fstatSync = fstat; fs.lstatSync = lstat; syncBuiltinESMExports(); }
});

for (const field of ['dev', 'ino']) {
  test(`planning accepts an unchanged directory with a signed BigInt ${field}`, t => {
    const { directory, plan } = fixture(t);
    const fstat = fs.fstatSync, lstat = fs.lstatSync;
    const original = lstat(directory, { bigint: true });
    // The same unsigned stat field is negative in Node's BigInt representation.
    const signed = -2n;
    const unsigned = Number(BigInt.asUintN(64, signed));
    fs.fstatSync = (fd, options) => {
      const s = fstat(fd, options);
      if (options?.bigint && s.isDirectory() && s.dev === original.dev && s.ino === original.ino) s[field] = signed;
      return s;
    };
    fs.lstatSync = (filename, options) => {
      const s = lstat(filename, options);
      if (filename === directory) s[field] = options?.bigint ? signed : unsigned;
      return s;
    };
    syncBuiltinESMExports();
    try { assert.doesNotThrow(plan); }
    finally { fs.fstatSync = fstat; fs.lstatSync = lstat; syncBuiltinESMExports(); }
  });
}
