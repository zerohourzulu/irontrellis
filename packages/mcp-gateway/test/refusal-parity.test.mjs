// H2 bar G5 (refusal parity; the Coordinator, 10 Nov 2026, after the harness-06 dry run; item 5, Astra 20261110T022257Z):
// when the case is altered during a session, the pooled gateway's next call is refused with the same code a fresh open
// gives, with the core's code and the gateway's fixed detail, never GATEWAY_UNAVAILABLE. Five alterations: one hex digit
// inside an earlier record, a torn tail, a rollback (truncated to before the last call), another history in its place,
// and an altered attempt-storage anchor.
import { test } from 'node:test';
import { openHistoryStore } from '../../core/dist/index.js';
import assert from 'node:assert/strict';
import { mkdtempSync, openSync, readSync, writeSync, closeSync, fstatSync, statSync, truncateSync, copyFileSync, renameSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createDemoCase } from '../dist/demo.js';
import * as gatewayModule from '../dist/gateway.js';
const { createGateway } = gatewayModule;
// Read as a property, so a build without the mapping fails these tests on behavior, not at load.
const CORE_REFUSALS = gatewayModule.CORE_REFUSALS ?? {};
import { tracked } from "./support/tmp.mjs";

// Changes one hex digit of the first "0x… string at or after `at`: the file stays valid JSON, its content is wrong.
function flipHexAfter(file, at) {
  const fd = openSync(file, 'r+');
  try {
    const buf = Buffer.alloc(Math.min(65536, fstatSync(fd).size - at)); readSync(fd, buf, 0, buf.length, at);
    const m = /"0x[0-9a-f]{8}/.exec(buf.toString('latin1')); assert.ok(m, 'no hex string to alter');
    const pos = at + m.index + 5, was = buf.toString('latin1')[m.index + 5];
    writeSync(fd, Buffer.from(was === '0' ? '1' : '0', 'latin1'), 0, 1, pos);
  } finally { closeSync(fd); }
}
const CASES = {
  'prefix rewrite': { code: 'INVALID_HISTORY', detail: /^record \d+: record integrity check failed$/, alter: ({ file }) => flipHexAfter(file, Math.floor(statSync(file).size / 3)) },
  'torn tail': { code: 'INVALID_HISTORY', detail: /^history file has an incomplete record$/, alter: ({ file }) => truncateSync(file, statSync(file).size - 7) },
  'rollback': { code: 'ROLLBACK_DETECTED', alter: ({ file, beforeLast }) => truncateSync(file, beforeLast) },
  // Coordinator 20261110T094014Z: invalid history precedes configured identity,
  // then rollback, then storage. Swaps bind the original id on both parity paths.
  'another history, shorter': { code: 'HISTORY_IDENTITY_MISMATCH', otherCalls: 0, alter: ({ file, other }) => { copyFileSync(other, `${file}.swap`); renameSync(`${file}.swap`, file); } },
  'another history, longer': { code: 'HISTORY_IDENTITY_MISMATCH', otherCalls: 8, alter: ({ file, other }) => { copyFileSync(other, `${file}.swap`); renameSync(`${file}.swap`, file); } },
  'another history with its side files': { code: 'HISTORY_IDENTITY_MISMATCH', otherCalls: 8, alter: ({ file, other }) => {
    for (const ext of ['', '.head', '.state', '.state.journal']) {
      try { statSync(`${other}${ext}`); } catch { continue; }
      copyFileSync(`${other}${ext}`, `${file}${ext}.swap`); renameSync(`${file}${ext}.swap`, `${file}${ext}`);
    } } },
  // L13 (FABLE-REVIEW-01): the storage pair is asserted exactly (storageReason, errorReason), never "if present".
  'storage anchor': { code: 'STORAGE_UNAVAILABLE', storagePair: { storageReason: 'GENERATION_MISMATCH', errorReason: 'GENERATION_MISMATCH' }, alter: ({ file }) => {
    const dir = dirname(file), anchor = readdirSync(dir).find((n) => /\.attempt-storage-[0-9a-f]+\.json$/.test(n));
    assert.ok(anchor, 'no attempt-storage anchor in the case'); flipHexAfter(join(dir, anchor), 0); } },
};
const outcome = async (fn) => { try { return await fn(); } catch (error) { return { thrown: true, code: error.code, message: String(error.message) }; } };

for (const [name, c] of Object.entries(CASES)) {
  test(`G5 parity, ${name}: refused as ${[c.code].flat().join(' or ')} in the pooled session and on a fresh open`, { timeout: 300000 }, async () => {
    const dir = tracked(mkdtempSync(join(tmpdir(), 'it-refusal-parity-')));
    const f = await createDemoCase(join(dir, 'case'), { mode: 'per-call', recordCalls: true });
    const options = { ...f.config, local: f.local }, file = f.local.historyFile;
    const readId = path => { const store = openHistoryStore(path); try { return store.state().eventHistoryHashes[0]; } finally { store.close(); } };
    const originalHistoryId = readId(file);
    const freshOptions = { ...options, local: { ...f.local, historyId: originalHistoryId } };
    let other, replacementHistoryId;
    if (c.otherCalls !== undefined) {
      const o = await createDemoCase(join(dir, 'other'), { mode: 'per-call', recordCalls: true }); other = o.local.historyFile;
      replacementHistoryId = readId(other);
      if (c.otherCalls > 0) { const og = await createGateway({ ...o.config, local: o.local }); for (let i = 0; i < c.otherCalls; i++) assert.equal((await og.run('create_incident_ticket', { title: `other ${i}` })).status, 'FORWARDED'); await og.close(); }
    }
    const g = await createGateway(options);
    let beforeLast;
    for (let i = 0; i < 3; i++) { beforeLast = statSync(file).size; assert.equal((await g.run('create_incident_ticket', { title: `before ${i}` })).status, 'FORWARDED'); }
    if (c.otherCalls !== undefined) assert.ok(c.otherCalls === 0 ? statSync(other).size < statSync(file).size : statSync(other).size > statSync(file).size);
    c.alter({ file, beforeLast, other });
    const inSession = await g.run('create_incident_ticket', { title: 'after the alteration' });
    await g.close();
    // Behavior: refused, nothing committed, the expected code, a detail, no path anywhere in the refusal.
    assert.equal(inSession.status, 'REFUSED', JSON.stringify(inSession));
    assert.equal(inSession.mayHaveCommitted, false);
    assert.ok([c.code].flat().includes(inSession.reason), JSON.stringify(inSession));
    if (c.detail) assert.match(String(inSession.detail), c.detail);
    else if (inSession.reason === 'STORAGE_UNAVAILABLE') {
      // MR-173 (f22 §6, FLIPS-02 §3 item 3): the exclusion is removed. A storage refusal names an operator next step, its fixed
      // remedy with any closed storageReason, and (opt-in, G7) the innermost closed subreason; the fresh open names the same pair.
      assert.ok(typeof inSession.nextStep === 'string' && inSession.nextStep.length > 0, `no next step: ${JSON.stringify(inSession)}`);
      // L13 (FABLE-REVIEW-01): the exact pair the case names (a missing key fails), and the remedy of that storage reason.
      assert.deepEqual({ storageReason: inSession.storageReason, errorReason: inSession.errorReason }, c.storagePair, `storage pair: ${JSON.stringify(inSession)}`);
      assert.ok(typeof inSession.remedy === 'string' && inSession.remedy.length > 0, `no remedy: ${JSON.stringify(inSession)}`);
    } else {
      // A core code: the gateway's fixed sentence for it (present in the mapping, non-empty, the same text).
      assert.ok(typeof inSession.detail === 'string' && inSession.detail.length > 0, `no detail for ${inSession.reason}: ${JSON.stringify(inSession)}`);
      assert.equal(inSession.detail, CORE_REFUSALS[inSession.reason]);
    }
    assert.doesNotMatch(JSON.stringify(inSession), /\//, 'no path in a refusal');
    // A fresh open of the same case gives the same code, at the open or at its first call.
    const fresh = await outcome(async () => { const h = await createGateway(freshOptions); try { const r = await h.run('create_incident_ticket', { title: 'fresh' }); return { code: r.reason ?? r.status, detail: r.detail, storageReason: r.storageReason, errorReason: r.errorReason }; } finally { await h.close(); } });
    assert.equal(fresh.code, inSession.reason, `fresh open: ${JSON.stringify(fresh)}`);
    // MR-173 (f22 §6): a storage refusal names the same pair in the session and on a fresh open.
    if (inSession.reason === 'STORAGE_UNAVAILABLE' && !fresh.thrown) assert.deepEqual([fresh.storageReason, fresh.errorReason], [inSession.storageReason, inSession.errorReason]);
    if (replacementHistoryId !== undefined) {
      // Diagnostic only: no id may refuse or serve the replacement, never the
      // original. Do not fold this deliberately different configuration into parity.
      const noId = await outcome(async () => {
        const h = await createGateway(options);
        try {
          const servedHistoryId = readId(file);
          const r = await h.run('create_incident_ticket', { title: 'no-id diagnostic' });
          return { code: r.reason ?? r.status, historyId: servedHistoryId };
        } finally { await h.close(); }
      });
      if (noId.code === 'FORWARDED') { assert.equal(noId.historyId, replacementHistoryId); assert.notEqual(noId.historyId, originalHistoryId); }
      else assert.notEqual(noId.code, undefined, JSON.stringify(noId));
      console.log(JSON.stringify({ case: name, originalHistoryId, replacementHistoryId, pooledSession: { code: inSession.reason },
        freshOpen: { code: fresh.code, historyId: originalHistoryId }, freshOpenNoId: noId }));
    }
    if (c.detail && fresh.thrown) assert.ok(fresh.message.includes(inSession.detail), `fresh open: ${fresh.message}`);
  });
}

// Astra-Sec 20261110T022549Z item 1: same bytes under a new inode is accepted, and the write must reach the file now at the
// path (not the replaced one a held descriptor would still point to): the visible file grows by the call, and a fresh open
// of it accepts the next call at that head.
test('same bytes, new inode: the session accepts and its write lands in the file now at the path', { timeout: 300000 }, async () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), 'it-refusal-parity-')));
  const f = await createDemoCase(join(dir, 'case'), { mode: 'per-call', recordCalls: true });
  const options = { ...f.config, local: f.local }, file = f.local.historyFile;
  const g = await createGateway(options);
  for (let i = 0; i < 3; i++) assert.equal((await g.run('create_incident_ticket', { title: `before ${i}` })).status, 'FORWARDED');
  const inode = statSync(file).ino;
  copyFileSync(file, `${file}.swap`); renameSync(`${file}.swap`, file);
  assert.notEqual(statSync(file).ino, inode, 'the swap made a new inode');
  const size = statSync(file).size;
  assert.equal((await g.run('create_incident_ticket', { title: 'after the swap' })).status, 'FORWARDED');
  await g.close();
  assert.ok(statSync(file).size > size, `the accepted write did not reach the visible file (size ${size} -> ${statSync(file).size})`);
  const h = await createGateway(options);
  try { assert.equal((await h.run('create_incident_ticket', { title: 'fresh' })).status, 'FORWARDED'); } finally { await h.close(); }
});
