// Snapshot /2 (B2-PACKING-06 §7.2; B3 spec r3 §15.4; SNAPSHOT2-CHOICES-02 to -06, ruled 11 Nov 2026), on real gateway cases:
// one dispatched call, closed, packed. Every refusal checks its code and reason, and every pre-pass refusal that nothing was
// written. The manifest is rewritten byte-exactly (canonicalEncode + LF, trailer recomputed) where a control needs a
// consistent manifest around a wrong value, and edited raw where the control is the framing itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { canonicalEncode, openHistoryStore, ownerKeyPathFor } from '@ramex-labs/irontrellis';
import { WALK } from '#test-seams';
import { setup } from './fixtures.mjs';
import { readGatewayConfig } from '../dist/config.js';
import { createGateway } from '../dist/gateway.js';
import { inspectCase, packCase, recoverAttemptStorage, snapshotCase, verifySnapshot } from '../dist/operations.js';
import { snapshotFailureDiagnostic } from '../dist/snapshot-public-error.js';
import { parseIndex } from '../dist/pack-format.js';
import { encodeRecord } from '../dist/pack-records.js';
import {packedRecovery, unusableSnapshot} from './support/packed-refusal-steps.mjs';
import { tracked } from './support/tmp.mjs';
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const title = { title: 'Investigate incident 42' };
const sha = (b) => createHash('sha256').update(b).digest('hex');
/** A case with one dispatched call, closed and packed; `location` and `configFile` for snapshot. */
async function packedCase(t, name = 'case') {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'snapshot2-'))));
  t.after(() => { try { chmodSync(root, 0o700); } catch { /* gone */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, name)), g = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  await g.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  return { ...f, root, location: { historyFile: f.local.historyFile, storage: f.config.storage } };
}
/** A private copy of a snapshot (cpSync makes directories under the umask; they are set to 0700 again). */
function privateCopy(from, to) {
  cpSync(from, to, { recursive: true });
  const fix = (dir) => { chmodSync(dir, 0o700); for (const n of readdirSync(dir)) if (statSync(join(dir, n)).isDirectory()) fix(join(dir, n)); };
  fix(to);
  return to;
}
const lines = (dir) => readFileSync(join(dir, 'snapshot.jsonl'), 'utf8').split('\n').slice(0, -1).map((l) => JSON.parse(l));
/** Write a manifest from values, byte-exactly, with a recomputed trailer (a consistent manifest around a chosen change). */
function writeManifest(dir, values) {
  const entries = values.slice(0, -1).map((v) => Buffer.from(`${canonicalEncode(v)}\n`, 'utf8'));
  const trailer = Buffer.from(`${canonicalEncode({ files: entries.length - 1, sha256OfLines: sha(Buffer.concat(entries)) })}\n`, 'utf8');
  writeFileSync(join(dir, 'snapshot.jsonl'), Buffer.concat([...entries, trailer]), { mode: 0o600 });
}
const refuses = (fn, code, reason) => assert.throws(fn, (e) => e.code === code && (reason === undefined || e.reason === reason), `${code} ${reason ?? ''}`);

test('bounded verify of a /1 snapshot counts each listed file once', () => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'snapshot1-'))));
  mkdirSync(join(dir, 'records'), {mode: 0o700});
  const source = new URL('./fixtures/d26-snapshot-copy/format2/', import.meta.url);
  const pin = readFileSync(new URL('history-pin.json', source));
  const files = [
    ['history.jsonl', readFileSync(new URL('history.jsonl', source))],
    ['history.jsonl.head', pin],
    ['history.jsonl.witness.json', Buffer.from('{} \n')],
    ['records/sample.json', Buffer.from('{}\n')],
  ].map(([path, bytes]) => {
    writeFileSync(join(dir, path), bytes, {mode: 0o600});
    return {path, bytes: bytes.length, sha256: sha(bytes)};
  });
  const {hash, position, canonicalTime} = JSON.parse(pin);
  writeFileSync(join(dir, 'snapshot.json'), JSON.stringify({version: 'irontrellis-private-snapshot/1',
    head: {hash, position, canonicalTime}, files, restoreAuthorized: false}), {mode: 0o600});

  const verified = verifySnapshot(dir);
  assert.equal(verified.status, 'PRIVATE_SNAPSHOT_VERIFIED');
  assert.equal(verified.memory.mode, 'BOUNDED');
  assert.equal(verified.files, files.length);
  assert.equal(verified.memory.commandListEntries, files.length);
  // A same-length formatting change preserves the JSON value but changes the listed digest.
  let changes = 0;
  WALK.between = stage => {
    if (stage === 'semantic') {
      changes++;
      writeFileSync(join(dir, 'history.jsonl.witness.json'), '{ }\n');
    }
  };
  try {
    assert.throws(() => verifySnapshot(dir), error =>
      error.code === 'SNAPSHOT_MISMATCH' && error.detail === 'history.jsonl.witness.json does not match its checksum');
    assert.equal(changes, 1);
  } finally { delete WALK.between; }
});

// Astra's M40 review (HIGH, MR-408): edition 1's semantic pass holds the history and each listed companion, checks them against the
// manifest, and lends exactly those descriptors to replay; the companion set is listed again before and after. Before the fix, Core
// reopened the companions by name, so a change between the passes was judged, not the listed bytes.
function snapshot1(anchors) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'snapshot1-'))));
  mkdirSync(join(dir, 'records'), {mode: 0o700});
  const source = new URL('./fixtures/d26-snapshot-copy/format2/', import.meta.url);
  const pin = readFileSync(new URL('history-pin.json', source));
  const files = [['history.jsonl', readFileSync(new URL('history.jsonl', source))], ['history.jsonl.head', pin],
    ...(anchors === undefined ? [] : [['history.jsonl.anchors', Buffer.from(anchors)]]), ['records/sample.json', Buffer.from('{}\n')]]
    .map(([path, bytes]) => { writeFileSync(join(dir, path), bytes, {mode: 0o600}); return {path, bytes: bytes.length, sha256: sha(bytes)}; });
  const {hash, position, canonicalTime} = JSON.parse(pin);
  writeFileSync(join(dir, 'snapshot.json'), JSON.stringify({version: 'irontrellis-private-snapshot/1', head: {hash, position, canonicalTime}, files, restoreAuthorized: false}), {mode: 0o600});
  return {dir, files};
}
const betweenOnce = (fn, run) => { let n = 0; WALK.between = (stage) => { if (stage === 'semantic') { n++; fn(); } }; try { return run(); } finally { delete WALK.between; assert.equal(n, 1, 'the change ran between the passes'); } };
test('MR-408: an edition-1 snapshot whose listed anchors go between the passes is refused (never VERIFIED with anchors: true)', () => {
  const {dir} = snapshot1('');
  const r = betweenOnce(() => unlinkSync(join(dir, 'history.jsonl.anchors')), () => { try { return verifySnapshot(dir); } catch (e) { return e; } });
  assert.ok(!(r?.status === 'PRIVATE_SNAPSHOT_VERIFIED'), 'removed anchors: verified with anchors ' + r?.anchors);
  assert.equal(r.code, 'SNAPSHOT_MISMATCH'); assert.equal(r.reason, 'COMPANION_SET_MISMATCH');
});
test('MR-408: an edition-1 snapshot whose listed anchors are replaced between the passes is refused: Core judges only the listed bytes', () => {
  // The listed bytes are not an anchor log Core would accept; the file put in their place between the passes (an empty log) is.
  const {dir} = snapshot1('not an anchor log\n');
  const r = betweenOnce(() => writeFileSync(join(dir, 'history.jsonl.anchors'), ''), () => { try { return verifySnapshot(dir); } catch (e) { return e; } });
  assert.ok(!(r?.status === 'PRIVATE_SNAPSHOT_VERIFIED'), 'replaced anchors: verified with anchors ' + r?.anchors);
  assert.equal(r.code, 'SNAPSHOT_MISMATCH'); assert.equal(r.detail, 'history.jsonl.anchors does not match its checksum');
});
test('MR-408: an untouched edition-1 snapshot verifies exactly as before (with and without anchors)', () => {
  for (const anchors of [undefined, '']) {
    const {dir, files} = snapshot1(anchors);
    const v = verifySnapshot(dir);
    assert.deepEqual([v.status, v.files, v.anchors, v.witnessState, v.configuration, v.currentnessEstablished, v.restoreAuthorized],
      ['PRIVATE_SNAPSHOT_VERIFIED', files.length, anchors !== undefined, false, false, false, false], String(anchors));
    assert.equal(v.memory.commandListEntries, files.length);
  }
});

test('round trip with packed records: snapshot /2 copies the tree, the manifest is byte-exact canonical JSON lines, verify passes with the slot from gateway.json', async (t) => {
  const c = await packedCase(t), dir = join(c.root, 'snap');
  const made = snapshotCase({ ...c.location, directory: dir, configFile: c.configFile });
  assert.deepEqual([made.format, made.packedFiles, made.configuration], [2, 2, true]);
  const text = readFileSync(join(dir, 'snapshot.jsonl'), 'utf8');
  for (const line of text.split('\n').slice(0, -1)) assert.equal(`${canonicalEncode(JSON.parse(line))}`, line);
  assert.ok(text.endsWith('\n') && !text.includes('\r'));
  const values = lines(dir), header = values[0], trailer = values.at(-1);
  assert.equal(header.slot, readGatewayConfig(c.configFile).storageSlot ?? 'attempts');
  assert.equal(trailer.files, values.length - 2);
  assert.ok(values.some((v) => v.path === 'records/packed' && v.directory === true));
  const v = verifySnapshot(dir);
  assert.deepEqual([v.status, v.format, v.packedIndexes, v.packedOperations], ['PRIVATE_SNAPSHOT_VERIFIED', 2, 1, 1]);
});

test('D4: packed records need gateway.json; a configurationless snapshot refuses with nothing written, and a hand-made one refuses at verify', async (t) => {
  const c = await packedCase(t), bare = join(c.root, 'bare');
  refuses(() => snapshotCase({ ...c.location, directory: bare }), 'SNAPSHOT_UNSUPPORTED', 'CONFIGURATION_REQUIRED');
  assert.equal(existsSync(bare), false);
  const dir = join(c.root, 'snap');
  snapshotCase({ ...c.location, directory: dir, configFile: c.configFile });
  const values = lines(dir).filter((v) => v.path !== 'gateway.json');
  values[0] = { ...values[0], slot: null };
  unlinkSync(join(dir, 'gateway.json'));
  writeManifest(dir, values);
  refuses(() => verifySnapshot(dir), 'SNAPSHOT_INVALID', 'CONFIGURATION_REQUIRED');
});

test('D4: one history, two slots — slot A\'s segments under a gateway.json that names slot B refuse at verify (the slot is never the manifest\'s)', async (t) => {
  const c = await packedCase(t), other = '0x' + 'b'.repeat(64);
  await c.owner.advanceStorageGeneration({ slot: 'b', storageId: other, generationId: '0x' + 'c'.repeat(64), reason: 'initial-recovery' });
  const configB = join(c.root, 'gateway-b.json');
  writeFileSync(configB, JSON.stringify({ ...JSON.parse(readFileSync(c.configFile, 'utf8')), storageSlot: 'b', storageId: other }), { mode: 0o600 });
  const dir = join(c.root, 'snap-b');
  snapshotCase({ ...c.location, directory: dir, configFile: configB });
  assert.equal(lines(dir)[0].slot, 'b');
  refuses(() => verifySnapshot(dir), 'SNAPSHOT_INVALID', 'PACK_FOREIGN_STORAGE');
});

test('S5: a pending index or a temporary in packed/ refuses PACK_RECOVERY_NEEDED before the target exists', async (t) => {
  const c = await packedCase(t), packed = join(c.config.storage, 'packed');
  for (const name of ['seg-00000002.index.pending.json', `.tmp-${'0'.repeat(32)}`]) {
    writeFileSync(join(packed, name), '{}', { mode: 0o600 });
    const dir = join(c.root, `snap-${name.length}`);
    refuses(() => snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }), 'SNAPSHOT_UNSUPPORTED', 'PACK_RECOVERY_NEEDED');
    assert.equal(existsSync(dir), false);
    unlinkSync(join(packed, name));
  }
});

test('an interrupted pack and a missing --config each print their own next step, never the one for a case of another format', async (t) => {
  const c = await packedCase(t), step = (name, location) => {
    const dir = join(c.root, name);
    try { snapshotCase({ ...c.location, directory: dir, ...location }); } catch (error) { assert.equal(existsSync(dir), false); return snapshotFailureDiagnostic(error, 'BEFORE_TARGET'); }
    assert.fail('not refused');
  };
  const bare = step('bare', {}); assert.deepEqual([bare.reason, bare.errorReason], ['SNAPSHOT_UNSUPPORTED', 'CONFIGURATION_REQUIRED']);
  assert.match(bare.nextStep, /with --config <gateway\.json>/); assert.doesNotMatch(bare.nextStep, /migrate/);
  writeFileSync(join(c.config.storage, 'packed', 'seg-00000002.index.pending.json'), '{}', { mode: 0o600 });
  const pending = step('pending', { configFile: c.configFile }); assert.deepEqual([pending.reason, pending.errorReason], ['SNAPSHOT_UNSUPPORTED', 'PACK_RECOVERY_NEEDED']);
  assert.match(pending.nextStep, /^Run irontrellis-mcp-ops pack --config <gateway\.json>, then take the snapshot again/); assert.doesNotMatch(pending.nextStep, /migrate/);
});

test('a final index whose segment is gone refuses the snapshot before the target exists (verify would refuse the copy), names the file, and is taken once the file is back', async (t) => {
  const c = await packedCase(t), segment = join(c.config.storage, 'packed', 'seg-00000001.jsonl'), aside = join(c.root, 'segment.aside'), dir = join(c.root, 'snap');
  renameSync(segment, aside);
  let line;
  try { snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }); } catch (error) { line = snapshotFailureDiagnostic(error, 'BEFORE_TARGET'); }
  assert.ok(line !== undefined, 'no snapshot without the segment'); assert.equal(existsSync(dir), false);
  assert.deepEqual([line.reason, line.errorReason], ['PACK_TAMPERED', 'SEGMENT_MISSING']);
  assert.match(line.detail, /seg-00000001\.jsonl is missing.*No snapshot was created\.$/); assert.match(line.nextStep, /Restore the missing segment from a verified backup/);
  renameSync(aside, segment);
  snapshotCase({ ...c.location, directory: dir, configFile: c.configFile });
  assert.equal(verifySnapshot(dir).status, 'PRIVATE_SNAPSHOT_VERIFIED');
});

test('S7: a segment and index spliced in from another case, with a consistent manifest, refuse at verify (the snapshot\'s own history only)', async (t) => {
  const a = await packedCase(t, 'a'), b = await packedCase(t, 'b'), dir = join(a.root, 'snap');
  snapshotCase({ ...a.location, directory: dir, configFile: a.configFile });
  const values = lines(dir);
  for (const name of ['seg-00000001.jsonl', 'seg-00000001.index.json']) {
    const bytes = readFileSync(join(b.config.storage, 'packed', name));
    writeFileSync(join(dir, 'records', 'packed', name), bytes, { mode: 0o600 });
    const i = values.findIndex((v) => v.path === `records/packed/${name}`);
    values[i] = { path: values[i].path, bytes: bytes.length, sha256: sha(bytes) };
  }
  writeManifest(dir, values);
  refuses(() => verifySnapshot(dir), 'SNAPSHOT_INVALID');
});

test('S4: framing and shape tampering each refuse, with the reason', async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  const raw = readFileSync(join(good, 'snapshot.jsonl'), 'utf8');
  let n = 0;
  const copy = () => privateCopy(good, join(c.root, `t${n++}`));
  const rawCase = (text, reason) => { const d = copy(); writeFileSync(join(d, 'snapshot.jsonl'), text, { mode: 0o600 }); refuses(() => verifySnapshot(d), 'SNAPSHOT_INVALID', reason); };
  const consistent = (mutate, code, reason) => { const d = copy(); const v = lines(d); mutate(v); writeManifest(d, v); refuses(() => verifySnapshot(d), code, reason); };
  const rows = raw.split('\n').slice(0, -1);
  rawCase(raw.replace('\n', '\r\n'), 'LINE_INVALID');
  rawCase(raw.replace('\n', '\n\n'), 'LINE_INVALID');
  rawCase(raw + 'x', 'TRAILING_BYTES');
  rawCase(rows.slice(0, -1).join('\n') + '\n', 'TRAILER_MISSING');
  // Two file lines after history.jsonl swapped (history.jsonl must stay first: moving it is LINE_INVALID, the row below).
  rawCase([rows[0], rows[1], rows[3], rows[2], ...rows.slice(4)].join('\n') + '\n', 'TRAILER_MISMATCH');
  rawCase([rows[0], rows[2], rows[1], ...rows.slice(3)].join('\n') + '\n', 'LINE_INVALID');
  rawCase([...rows.slice(0, -1), canonicalEncode({ ...JSON.parse(rows.at(-1)), files: JSON.parse(rows.at(-1)).files + 1 })].join('\n') + '\n', 'TRAILER_MISMATCH');
  rawCase([rows[0], rows[1].replace('{"bytes":', '{"bytes":1,"bytes":'), ...rows.slice(2)].join('\n') + '\n', 'LINE_INVALID');
  consistent((v) => { v[1] = { ...v[1], extra: 1 }; }, 'SNAPSHOT_INVALID', 'LINE_INVALID');
  consistent((v) => { v.splice(2, 0, v[1]); }, 'SNAPSHOT_INVALID', 'PATH_LISTED_TWICE');
  for (const path of ['/etc/passwd', 'records/../history.jsonl', 'records//x', '../x']) consistent((v) => { v.splice(-1, 0, { path, bytes: 1, sha256: '0'.repeat(64) }); }, 'SNAPSHOT_INVALID', 'PATH_OUTSIDE_LAYOUT');
  consistent((v) => { v[0] = { ...v[0], admissions: v[0].admissions + 1 }; }, 'SNAPSHOT_INVALID', 'HEADER_INVALID');
  consistent((v) => { v[0] = { ...v[0], slot: 'other' }; }, 'SNAPSHOT_INVALID', 'SLOT_MISMATCH');
  consistent((v) => { v[0] = { ...v[0], restoreAuthorized: true }; }, 'SNAPSHOT_INVALID', 'HEADER_INVALID');
});

test('D1 to D3 on the snapshot side: an extra empty directory, an unlisted file, a link and a hard-linked file each refuse', { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  let n = 0;
  const copy = () => privateCopy(good, join(c.root, `t${n++}`));
  let d = copy(); mkdirSync(join(d, 'records', 'empty'), { mode: 0o700 }); refuses(() => verifySnapshot(d), 'SNAPSHOT_INVALID', 'UNLISTED_ENTRY');
  d = copy(); writeFileSync(join(d, 'records', 'extra.json'), '{}', { mode: 0o600 }); refuses(() => verifySnapshot(d), 'SNAPSHOT_INVALID', 'UNLISTED_ENTRY');
  d = copy(); symlinkSync(join(d, 'history.jsonl'), join(d, 'records', 'link.json')); refuses(() => verifySnapshot(d), 'SNAPSHOT_INVALID', 'ENTRY_INVALID');
  d = copy(); const listed = lines(d).find((v) => typeof v.path === 'string' && v.path.startsWith('records/') && v.bytes !== undefined).path;
  linkSync(join(d, listed), join(c.root, `hard-${n}`)); refuses(() => verifySnapshot(d), 'SNAPSHOT_INVALID', 'ENTRY_INVALID');
});

test('D1: bounded live orphans are kept — a stray barrier tree three levels deep is copied and verifies; a hard-linked source file refuses before anything is written', async (t) => {
  const c = await packedCase(t), deep = join(c.config.storage, 'barriers', 'stray', 'a', 'b', 'c');
  mkdirSync(deep, { recursive: true, mode: 0o700 });
  for (const p of ['barriers/stray', 'barriers/stray/a', 'barriers/stray/a/b', 'barriers/stray/a/b/c']) chmodSync(join(c.config.storage, p), 0o700);
  writeFileSync(join(deep, 'file.json'), '{}', { mode: 0o600 });
  const dir = join(c.root, 'snap');
  assert.ok(snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }).liveOrphans >= 5);
  assert.equal(readFileSync(join(dir, 'records', 'barriers', 'stray', 'a', 'b', 'c', 'file.json'), 'utf8'), '{}');
  assert.equal(verifySnapshot(dir).status, 'PRIVATE_SNAPSHOT_VERIFIED');
  linkSync(join(deep, 'file.json'), join(c.root, 'hard'));
  const refused = join(c.root, 'refused');
  refuses(() => snapshotCase({ ...c.location, directory: refused, configFile: c.configFile }), 'PRIVATE_FILE_INVALID');
  assert.equal(existsSync(refused), false);
});

test('D3/05: a static symlink in a parent component refuses on either route (the history parent through the ancestry walk; storage through its canonical-path check)', { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const c = await packedCase(t), link = join(c.root, 'via');
  symlinkSync(dirname(c.local.historyFile), link);
  refuses(() => snapshotCase({ ...c.location, historyFile: join(link, 'history.jsonl'), directory: join(c.root, 'snap'), configFile: c.configFile }), 'PRIVATE_FILE_INVALID');
  assert.equal(existsSync(join(c.root, 'snap')), false);
  refuses(() => snapshotCase({ ...c.location, storage: join(link, 'storage'), directory: join(c.root, 'snap'), configFile: c.configFile }), 'STORAGE_UNAVAILABLE');
  assert.equal(existsSync(join(c.root, 'snap')), false);
});

/** Route A needs every ancestor of the test's temporary directory private; name the first that is not (outside this test's control). */
function nonPrivateAncestor() {
  let p = realpathSync(tmpdir());
  for (; p !== dirname(p); p = dirname(p)) { const s = statSync(p); if ((s.mode & 0o022) !== 0 || (s.mode & 0o1000) !== 0) return p; }
  return undefined;
}
test('05 route A (forced on Linux through the walk seam): group-writable, other-writable and sticky ancestors refuse before the target exists; a private round trip passes', { skip: nonPrivateAncestor() !== undefined ? `the test machine's temporary directory has a non-private ancestor (${nonPrivateAncestor()}), so route A refuses every run here; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  WALK.ancestry = true;
  t.after(() => { delete WALK.ancestry; });
  const c = await packedCase(t);
  const ok = join(c.root, 'private');
  assert.equal(snapshotCase({ ...c.location, directory: ok, configFile: c.configFile }).walk, 'macos-private-ancestry');
  assert.equal(verifySnapshot(ok).walk, 'macos-private-ancestry');
  // The loosened ancestor is a grandparent only the target sits under. Loosening the case's own root is refused earlier
  // by the record directory's private check, and loosening the target's parent by snapshot's own 0700-parent check (both
  // STORAGE_UNAVAILABLE, gate1 s2q-03 and s2q-04); route A's ancestry check is the one that sees a loosened grandparent.
  const out = join(c.root, 'out'), parent = join(out, 'parent'), reached = [];
  mkdirSync(parent, { recursive: true, mode: 0o700 }); chmodSync(out, 0o700);
  for (const [mode, what] of [[0o770, 'group-writable'], [0o702, 'other-writable'], [0o1700, 'sticky']]) {
    const dir = join(parent, `snap-${mode.toString(8)}`);
    chmodSync(out, mode);
    try { assert.throws(() => snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }), (e) => e.code === 'PRIVATE_FILE_INVALID' && e.detail.includes(out) && /is not a private ancestor/.test(e.detail) && /Move the case to a private location\./.test(e.detail), what); reached.push(what); }
    finally { chmodSync(out, 0o700); }
    assert.equal(existsSync(dir), false, what);
  }
  assert.deepEqual(reached, ['group-writable', 'other-writable', 'sticky'], 'each mode was refused');
});

test('an upper folder that this user may pass but not read is named, with the step for a folder above', { skip: process.platform === 'win32' || process.getuid() === 0 ? 'needs a folder this user cannot read (Windows has no such mode, root reads all)' : process.platform !== 'linux' && nonPrivateAncestor() !== undefined ? `the test machine's temporary directory has a non-private ancestor (${nonPrivateAncestor()}), which refuses first` : false }, async (t) => {
  const c = await packedCase(t), out = join(c.root, 'out'), parent = join(out, 'parent'), dir = join(parent, 'snap');
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const take = () => spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), 'snapshot', '--config', c.configFile, '--directory', dir], { encoding: 'utf8' });
  t.after(() => { try { chmodSync(out, 0o700); } catch { /* gone */ } });
  chmodSync(out, 0o311);
  const r = take();
  chmodSync(out, 0o755);
  assert.equal(r.status, 2, r.stderr);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /FILE_UNAVAILABLE/);
  const line = JSON.parse(r.stderr.trim().split('\n').at(-1));
  assert.deepEqual([line.reason, line.errorReason, line.path], ['FILE_UNAVAILABLE', 'EACCES', out]);
  assert.match(line.detail, /^The upper folder named in path could not be used: permission was denied \(EACCES\)\. No snapshot was created\.$/);
  assert.match(line.nextStep, /^This command opens every folder above.*Give this user read access to the folder in path/);
  assert.equal(existsSync(dir), false);
  const again = take();
  assert.equal(again.status, 0, again.stderr);
});

test('05 route A: an ancestor owned by another user refuses (needs a second account: run only as root)', { skip: typeof process.getuid !== 'function' || process.getuid() !== 0 ? 'needs root to give a directory to another uid; docs/TESTING.md says when it last ran' : false }, async (t) => {
  WALK.ancestry = true;
  t.after(() => { delete WALK.ancestry; });
  const c = await packedCase(t), { chownSync } = await import('node:fs');
  chownSync(c.root, 65534, 65534);
  refuses(() => snapshotCase({ ...c.location, directory: join(c.root, 'snap'), configFile: c.configFile }), 'PRIVATE_FILE_INVALID');
});

test('06 D3: a component swapped and not restored during the copy refuses WALK_CHANGED, under route A and on Linux alike (CHOICES-05 controls); on Linux the held directory is still the one read until the refusal', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), deep = join(c.config.storage, 'barriers', 'stray', 'a', 'b', 'c');
  mkdirSync(deep, { recursive: true, mode: 0o700 });
  for (const p of ['barriers/stray', 'barriers/stray/a', 'barriers/stray/a/b', 'barriers/stray/a/b/c']) chmodSync(join(c.config.storage, p), 0o700);
  writeFileSync(join(deep, 'file.json'), '{"original":true}', { mode: 0o600 });
  const swap = () => {
    WALK.between = (stage, path) => {
      if (stage !== 'confirm' || !path.endsWith(join('c', 'file.json'))) return;
      delete WALK.between;
      renameSync(deep, `${deep}-old`);
      mkdirSync(deep, { mode: 0o700 });
      writeFileSync(join(deep, 'file.json'), '{"swapped":true}', { mode: 0o600 });
    };
  };
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  WALK.ancestry = true;
  swap();
  refuses(() => snapshotCase({ ...c.location, directory: join(c.root, 'snap-a'), configFile: c.configFile }), 'WALK_CHANGED');
  delete WALK.ancestry;
  rmSync(deep, { recursive: true }); renameSync(`${deep}-old`, deep);
  if (process.platform === 'linux') {
    // The open goes through the held parent (/proc/self/fd), so the swapped-in file is never read; the chain recheck after
    // the copy then sees the unrestored swap and refuses, as on route A.
    swap();
    const dir = join(c.root, 'snap-linux');
    refuses(() => snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }), 'WALK_CHANGED');
    const copied = join(dir, 'records', 'barriers', 'stray', 'a', 'b', 'c', 'file.json');
    if (existsSync(copied)) assert.equal(readFileSync(copied, 'utf8'), '{"original":true}', 'anything copied came from the held directory');
  }
});

test('D3/IMPL-01 (Astra-Sec 143004Z): verify\'s semantic pass reads only what its manifest pass hashed — between the passes, a byte-identical packed/ swapped in refuses WALK_CHANGED and a gateway.json rewritten to other valid bytes (same slot) refuses SNAPSHOT_MISMATCH, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  let n = 0;
  const copy = () => privateCopy(good, join(c.root, `t${n++}`));
  /** Run `change` once, at the seam between verify's manifest pass and its semantic pass; report that it ran. */
  const between = (change) => {
    const ran = { done: false };
    WALK.between = (stage, path) => { if (stage !== 'semantic') return; delete WALK.between; change(path); ran.done = true; };
    return ran;
  };
  const swapPacked = (dir) => {
    const packed = join(dir, 'records', 'packed');
    renameSync(packed, `${packed}-held`);
    privateCopy(`${packed}-held`, packed);
    for (const name of readdirSync(packed)) assert.deepEqual(readFileSync(join(packed, name)), readFileSync(join(`${packed}-held`, name)), name);
  };
  const rewriteConfig = (dir) => {
    const file = join(dir, 'gateway.json'), before = readFileSync(file, 'utf8'), after = `${JSON.stringify(JSON.parse(before), null, 3)}\n`;
    assert.notEqual(after, before);
    writeFileSync(file, after); // in place: same inode, one link, mode kept
  };
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    let d = copy(), ran = between(() => {});
    assert.equal(verifySnapshot(d).status, 'PRIVATE_SNAPSHOT_VERIFIED', `${route}: the seam alone changes nothing`);
    assert.ok(ran.done, `${route}: the seam ran`);
    d = copy(); ran = between(swapPacked);
    refuses(() => verifySnapshot(d), 'WALK_CHANGED');
    assert.ok(ran.done, `${route}: packed/ was swapped between the passes`);
    d = copy(); ran = between(rewriteConfig);
    refuses(() => verifySnapshot(d), 'SNAPSHOT_MISMATCH');
    assert.ok(ran.done, `${route}: gateway.json was rewritten between the passes`);
  }
});

test('Astra-Sec 161453Z finding 2: verify accounts for exactly the manifest\'s packed set — between the passes, removing a listed high-water.json, the final index, its segment or every packed file refuses PACKED_SET_MISMATCH, and packed/ replaced by an empty directory refuses WALK_CHANGED, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  // A listed high-water.json: planted and listed by a consistent manifest. The control removes it before anything parses it.
  const withHighWater = join(c.root, 'good-hw');
  privateCopy(good, withHighWater);
  const hw = Buffer.from('{"planted":true}\n');
  writeFileSync(join(withHighWater, 'records', 'packed', 'high-water.json'), hw, { mode: 0o600 });
  const values = lines(withHighWater);
  values.splice(-1, 0, { path: 'records/packed/high-water.json', bytes: hw.length, sha256: sha(hw) });
  writeManifest(withHighWater, values);
  let n = 0;
  const copy = (from = good) => privateCopy(from, join(c.root, `p${n++}`));
  const atSeam = (change) => { const ran = { done: false }; WALK.between = (stage, path) => { if (stage !== 'semantic') return; delete WALK.between; change(join(path, 'records', 'packed')); ran.done = true; }; return ran; };
  const packedName = (dir, kind) => readdirSync(dir).find((f) => (kind === 'index' ? f.endsWith('.index.json') : /^seg-\d+\.jsonl$/.test(f)));
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    let ran = atSeam(() => {});
    assert.equal(verifySnapshot(copy()).status, 'PRIVATE_SNAPSHOT_VERIFIED', `${route}: stable control`);
    assert.ok(ran.done);
    const removal = [
      ['the listed high-water.json', withHighWater, (p) => unlinkSync(join(p, 'high-water.json'))],
      ['the final index', good, (p) => unlinkSync(join(p, packedName(p, 'index')))],
      ['its segment', good, (p) => unlinkSync(join(p, packedName(p, 'segment')))],
      ['every packed file', good, (p) => { for (const f of readdirSync(p)) unlinkSync(join(p, f)); }],
    ];
    for (const [what, from, change] of removal) {
      const d = copy(from); ran = atSeam(change);
      assert.throws(() => verifySnapshot(d), (e) => e.code === 'SNAPSHOT_MISMATCH' && e.reason === 'PACKED_SET_MISMATCH', `${route}: ${what}`);
      assert.ok(ran.done, `${route}: ${what} was removed between the passes`);
    }
    const d = copy(); ran = atSeam((p) => { renameSync(p, `${p}-held`); mkdirSync(p, { mode: 0o700 }); });
    refuses(() => verifySnapshot(d), 'WALK_CHANGED');
    assert.ok(ran.done, `${route}: packed/ was replaced by an empty directory`);
  }
});

test('Astra-Sec 170951Z: snapshot creation plans and copies from one held view — between the plan and the copy, a packed member replaced by an identical file or changed in place, packed/ replaced by an identical copy, the history replaced by an identical copy and its parent replaced by an identical copy each refuse WALK_CHANGED, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), packed = join(c.config.storage, 'packed');
  let n = 0;
  const atPlan = (change) => { const ran = { done: false }; WALK.between = (stage) => { if (stage !== 'plan') return; delete WALK.between; change(); ran.done = true; }; return ran; };
  const replaceFile = (file) => { const bytes = readFileSync(file); unlinkSync(file); writeFileSync(file, bytes, { mode: 0o600 }); };
  const replaceDir = (dir) => { renameSync(dir, `${dir}-held`); cpSync(`${dir}-held`, dir, { recursive: true }); const fix = (d) => { chmodSync(d, 0o700); for (const x of readdirSync(d)) if (statSync(join(d, x)).isDirectory()) fix(join(d, x)); }; fix(dir); };
  const restoreDir = (dir) => { if (existsSync(`${dir}-held`)) { rmSync(dir, { recursive: true, force: true }); renameSync(`${dir}-held`, dir); } };
  const member = (kind) => join(packed, readdirSync(packed).find((f) => (kind === 'index' ? f.endsWith('.index.json') : /^seg-\d+\.jsonl$/.test(f))));
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    let ran = atPlan(() => {}), dir = join(c.root, `plan${n++}`);
    assert.equal(snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }).status, 'PRIVATE_SNAPSHOT_CREATED', `${route}: stable control`);
    assert.ok(ran.done); assert.equal(verifySnapshot(dir).status, 'PRIVATE_SNAPSHOT_VERIFIED');
    // The case directory holds both the history and the storage (with its host lease), so replacing it is refused by
    // whichever check meets it first: the lease (HOST_NOT_OWNED) or the held chain (WALK_CHANGED). Either way nothing is kept.
    const changes = [
      ['the final index replaced by an identical file', () => replaceFile(member('index')), () => {}, ['WALK_CHANGED']],
      ['the segment changed in place', () => { const f = member('segment'); const b = readFileSync(f); writeFileSync(f, b); }, () => {}, ['WALK_CHANGED']],
      ['packed/ replaced by an identical copy', () => replaceDir(packed), () => restoreDir(packed), ['WALK_CHANGED']],
      ['history.jsonl replaced by an identical file', () => replaceFile(c.local.historyFile), () => {}, ['WALK_CHANGED']],
    ];
    for (const [what, change, undo, codes] of changes) {
      dir = join(c.root, `plan${n++}`); ran = atPlan(change);
      try { assert.throws(() => snapshotCase({ ...c.location, directory: dir, configFile: c.configFile }), (e) => codes.includes(e.code), `${route}: ${what}`); } finally { undo(); }
      assert.ok(ran.done, `${route}: ${what} happened between the plan and the copy`);
    }
    // The history's parent replaced: on its own case, because the replaced directory carries the case's host lease away
    // with it (the original case keeps a stale lease, so it is not reused).
    const p = await packedCase(t, `parent-${route.replace(' ', '')}`), parentDir = dirname(p.local.historyFile);
    ran = atPlan(() => replaceDir(parentDir));
    assert.throws(() => snapshotCase({ ...p.location, directory: join(p.root, 'plan-parent'), configFile: p.configFile }), (e) => ['WALK_CHANGED', 'HOST_NOT_OWNED'].includes(e.code), `${route}: the history's parent replaced by an identical copy`);
    assert.ok(ran.done, `${route}: the history's parent was replaced between the plan and the copy`);
  }
});

test('Astra-Review 183146Z: what creation records, what the loader lists and what the copy copies are one set — a packed pair vanishing between the plan\'s two walks, a pair vanishing between the plan and the copy, and a packed file appearing before the copy each refuse WALK_CHANGED, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  const removePair = (packed) => { for (const f of readdirSync(packed)) if (f.endsWith('.index.json') || /^seg-\d+\.jsonl$/.test(f)) unlinkSync(join(packed, f)); };
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    const cases = [
      ['a pair vanishing between the two walks', 'plan-walks', removePair],
      ['a pair vanishing between the plan and the copy', 'plan', removePair],
      ['a packed file appearing before the copy', 'plan', (packed) => writeFileSync(join(packed, 'high-water.json'), '{}\n', { mode: 0o600 })],
    ];
    for (const [what, stage, change] of cases) {
      const c = await packedCase(t, `vanish-${route.replace(' ', '')}-${stage}-${what.length}`), packed = join(c.config.storage, 'packed');
      let ran = false;
      WALK.between = (s) => { if (s !== stage) return; delete WALK.between; change(packed); ran = true; };
      assert.throws(() => snapshotCase({ ...c.location, directory: join(c.root, 'snap'), configFile: c.configFile }), (e) => e.code === 'WALK_CHANGED', `${route}: ${what}`);
      assert.ok(ran, `${route}: ${what} happened at the ${stage} seam`);
    }
  }
});

test('Astra-Review 192539Z / Astra-Sec 192638Z: the walk and the copy boundary cover the full packed namespace — a pending index or temporary vanishing or appearing between the two walks, and one appearing between the plan and the copy, each refuse WALK_CHANGED, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  const pending = 'seg-00000002.index.pending.json', temporary = `.tmp-${'0'.repeat(32)}`;
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    const cases = [
      ['a pending index vanishing between the two walks', pending, true, 'plan-walks', (p, n) => unlinkSync(join(p, n))],
      ['a temporary vanishing between the two walks', temporary, true, 'plan-walks', (p, n) => unlinkSync(join(p, n))],
      ['a pending index appearing between the two walks', pending, false, 'plan-walks', (p, n) => writeFileSync(join(p, n), '{}', { mode: 0o600 })],
      ['a pending index appearing between the plan and the copy', pending, false, 'plan', (p, n) => writeFileSync(join(p, n), '{}', { mode: 0o600 })],
      ['a temporary appearing between the plan and the copy', temporary, false, 'plan', (p, n) => writeFileSync(join(p, n), '{}', { mode: 0o600 })],
    ];
    for (const [what, name, planted, stage, change] of cases) {
      const c = await packedCase(t, `ns-${route.replace(' ', '')}-${stage}-${what.length}`), packed = join(c.config.storage, 'packed');
      if (planted) writeFileSync(join(packed, name), '{}', { mode: 0o600 });
      let ran = false;
      WALK.between = (s) => { if (s !== stage) return; delete WALK.between; change(packed, name); ran = true; };
      assert.throws(() => snapshotCase({ ...c.location, directory: join(c.root, 'snap'), configFile: c.configFile }), (e) => e.code === 'WALK_CHANGED', `${route}: ${what}`);
      assert.ok(ran, `${route}: ${what} happened at the ${stage} seam`);
    }
  }
});

test('Astra-Sec 203124Z: name-set comparison is linear — compareNameSets finds the missing, extra and duplicate name, and a 200,000-name namespace with one name missing at the very end is compared well within a linear-time bound', async () => {
  const { compareNameSets } = await import('../dist/snapshot2.js');
  assert.deepEqual(compareNameSets(['a', 'b'], ['b', 'a']), {});
  assert.deepEqual(compareNameSets(['a', 'b'], ['a']), { missing: 'b' });
  assert.deepEqual(compareNameSets(['a'], ['a', 'c']), { extra: 'c' });
  assert.deepEqual(compareNameSets(['a', 'a'], ['a']), { duplicate: 'a' });
  const n = 200_000, names = Array.from({ length: n }, (_, i) => `seg-${String(i).padStart(8, '0')}.jsonl`);
  const actual = names.slice(0, n - 1).reverse(); // the last name is missing; the order is reversed
  const t0 = performance.now(), delta = compareNameSets(names, actual), ms = performance.now() - t0;
  assert.deepEqual(delta, { missing: names[n - 1] });
  assert.ok(ms < 1500, `200,000 names compared in ${ms.toFixed(0)} ms (a quadratic comparison takes minutes)`);
});

test('Astra-Sec 170951Z: a listed packed metadata file rewritten between verify\'s passes refuses with the top-level code SNAPSHOT_MISMATCH (not wrapped by the loader\'s catch)', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  const d = privateCopy(good, join(c.root, 'hw'));
  const hw = Buffer.from('{"planted":true}\n');
  writeFileSync(join(d, 'records', 'packed', 'high-water.json'), hw, { mode: 0o600 });
  const values = lines(d);
  values.splice(-1, 0, { path: 'records/packed/high-water.json', bytes: hw.length, sha256: sha(hw) });
  writeManifest(d, values);
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    const e = privateCopy(d, join(c.root, `hw-${route.replace(' ', '')}`));
    let ran = false;
    WALK.between = (stage, path) => { if (stage !== 'semantic') return; delete WALK.between; writeFileSync(join(path, 'records', 'packed', 'high-water.json'), '{"planted":false}\n'); ran = true; };
    // MR-185: the file is no longer named in the detail (anchored-walk.ts readHeldFile gives it as a field, which this top-level
    // error does not carry: next-release finding). Runs only where TMPDIR's ancestors are private (macOS's per-user folder; skipped
    // under Linux's sticky /tmp), so this expectation had not run since MR-185.
    assert.throws(() => verifySnapshot(e), (err) => err.code === 'SNAPSHOT_MISMATCH' && err.detail === 'a listed file does not match its manifest line', `${route}: exact top-level code`);
    assert.ok(ran);
  }
});

test('Astra-Sec 161453Z finding 1: the pin and anchor bytes Core judges are the manifest\'s — between the passes, a listed companion replaced or removed refuses SNAPSHOT_MISMATCH, an unlisted one planted refuses COMPANION_SET_MISMATCH, and a pin swapped while Core judges refuses WALK_CHANGED, under route A and on Linux alike', { skip: nonPrivateAncestor() !== undefined ? `non-private ancestor ${nonPrivateAncestor()}; it runs with TMPDIR in a private folder; docs/TESTING.md says when it last ran` : false }, async (t) => {
  const c = await packedCase(t), good = join(c.root, 'good');
  snapshotCase({ ...c.location, directory: good, configFile: c.configFile });
  const listed = new Set(lines(good).map((v) => v.path));
  assert.ok(listed.has('history.jsonl.head'), 'the fixture pins its head, so the pin is a listed companion');
  let n = 0;
  const copy = () => privateCopy(good, join(c.root, `c${n++}`));
  const atSeam = (change) => { const ran = { done: false }; WALK.between = (stage, path) => { if (stage !== 'semantic') return; delete WALK.between; change(path); ran.done = true; }; return ran; };
  t.after(() => { delete WALK.between; delete WALK.ancestry; });
  for (const route of process.platform === 'linux' ? ['route A', 'linux'] : ['route A']) {
    if (route === 'route A') WALK.ancestry = true; else delete WALK.ancestry;
    let ran = atSeam(() => {});
    assert.equal(verifySnapshot(copy()).status, 'PRIVATE_SNAPSHOT_VERIFIED', `${route}: stable control`);
    assert.ok(ran.done);
    for (const name of ['history.jsonl.head', 'history.jsonl.anchors']) {
      if (listed.has(name)) {
        let d = copy(); ran = atSeam((p) => { const f = join(p, name); writeFileSync(f, Buffer.concat([readFileSync(f), Buffer.from(' ')])); });
        assert.throws(() => verifySnapshot(d), (e) => e.code === 'SNAPSHOT_MISMATCH', `${route}: ${name} replaced`);
        assert.ok(ran.done);
        d = copy(); ran = atSeam((p) => unlinkSync(join(p, name)));
        assert.throws(() => verifySnapshot(d), (e) => e.code === 'SNAPSHOT_MISMATCH' && e.reason === 'COMPANION_SET_MISMATCH', `${route}: ${name} removed`);
        assert.ok(ran.done);
      } else {
        const d = copy(); ran = atSeam((p) => writeFileSync(join(p, name), '{}\n', { mode: 0o600 }));
        assert.throws(() => verifySnapshot(d), (e) => e.code === 'SNAPSHOT_MISMATCH' && e.reason === 'COMPANION_SET_MISMATCH', `${route}: ${name} planted`);
        assert.ok(ran.done);
      }
    }
    // The pin swapped for a copy of itself while Core judges: the post-judgment confirm sees another file under the name.
    const d = copy();
    let confirms = 0, swapped = false;
    WALK.between = (stage, path) => {
      if (stage !== 'confirm' || !path.endsWith('history.jsonl.head')) return;
      if (++confirms !== 2) return; // the first confirm ends the pre-check stream; the second follows Core's judgment
      delete WALK.between; const bytes = readFileSync(path); unlinkSync(path); writeFileSync(path, bytes, { mode: 0o600 }); swapped = true;
    };
    refuses(() => verifySnapshot(d), 'WALK_CHANGED');
    assert.ok(swapped, `${route}: the pin was swapped after Core judged it`);
  }
});

function packedRecordFixture(c, config, packed) {
  const store = openHistoryStore(c.local.historyFile, {inspect: true, witness: false});
  try {
    const state = store.state(), position = state.head.position, slot = config.storageSlot ?? 'attempts';
    const generationId = [...state.events].reverse().find(e => e.type === 'STORAGE_GENERATION_ADVANCED' && e.data.slot === slot).data.generationId;
    const common = {historyId: state.eventHistoryHashes[0], slot, storageId: config.storageId, generationId,
      head: {position, hash: state.eventHistoryHashes[position]}};
    const indexBytes = readFileSync(join(packed, 'seg-00000001.index.json'));
    const segment = {storageId: config.storageId, segmentSha256: parseIndex(indexBytes).segmentSha256, indexSha256: '0x' + sha(indexBytes)};
    return {
      removal: (over = {}) => encodeRecord('removal-intent', {version: 'irontrellis-mcp-removal-intent/1', seq: 1, round: 1, ...common, segment, operations: 1, members: 3, ...over}),
      marker: (over = {}) => encodeRecord('marker', {version: 'irontrellis-mcp-retention-marker/1', ...common, policy: 'default', pending: null, ...over}),
      highWater: () => encodeRecord('high-water', {version: 'irontrellis-mcp-high-water/1', historyId: common.historyId, slot, generationId, head: common.head, segments: 1}),
      prune: () => encodeRecord('prune-intent', {version: 'irontrellis-mcp-prune-intent/1', ...common, seq: 1, segment, authorization: {eventId: 'event:prune', position: 5}}),
      head: common.head, segment,
    };
  } finally { store.close(); }
}

test('N7 end to end: a format-2 gateway over packed/ with a receipt, a marker or a high-water record refuses RECORDS_UNVERIFIABLE with the inspect step; inspect, with the full state, names the precise finding; segments and indexes alone are unaffected', async (t) => {
  const c = await packedCase(t), config = readGatewayConfig(c.configFile), packed = join(c.config.storage, 'packed');
  const g = await createGateway({ ...c.config, local: c.local, storageId: config.storageId, storageSlot: config.storageSlot });
  t.after(() => g.close());
  assert.equal(g.status('create_incident_ticket').status, 'RESPONSE_RETAINED', 'segments and indexes alone: unaffected');
  const f = packedRecordFixture(c, config, packed);
  const records = {
    'seg-00000001.removal-1.json': f.removal({segment: {...f.segment, indexSha256: '0x' + '9'.repeat(64)}}),
    'retention-marker.json': f.marker(),
    'high-water.json': f.highWater(),
  };
  for (const [name, bytes] of Object.entries(records)) {
    writeFileSync(join(packed, name), bytes, { mode: 0o600 });
    const answer = JSON.stringify(g.status('create_incident_ticket'));
    assert.match(answer, /RECORDS_UNVERIFIABLE/, name);
    if (name.includes('removal')) assert.throws(() => inspectCase(c.location), (e) => /names another index or segment/.test(e.detail ?? ''), 'inspect names the precise finding');
    else assert.equal(inspectCase(c.location).packed.indexes, 1, `inspect judges ${name} with the full state: valid`);
    unlinkSync(join(packed, name));
  }
});

test('M31 packed findings preserve the old finding and name its file on the built inspect command', async t => {
  const c = await packedCase(t), packed = join(c.config.storage, 'packed');
  const f = packedRecordFixture(c, readGatewayConfig(c.configFile), packed);
  const index = 'seg-00000001.index.json', first = 'seg-00000001.removal-1.json';
  const wrong = '0x' + '9'.repeat(64);
  const cases = [
    // MR-170 (f22): the built inspect command now names the loader's own pair, PACK_TAMPERED and its subreason, as snapshot
    // does for the same file (was STORAGE_UNAVAILABLE / PACK_TAMPERED). The thrown in-process error is unchanged.
    ['missing index', first, f.removal(), 'a receipt of sequence number 1 has no final index', 'RECEIPT_WITHOUT_INDEX'],
    ['wrong digest', first, f.removal({segment: {...f.segment, indexSha256: wrong}}), 'packed/' + first + ' names another index or segment', 'RECEIPT_MISMATCH'],
    ['out of order', 'seg-00000001.removal-2.json', f.removal({round: 2}), 'sequence number 1 has removal round 2 without round 1', 'RECEIPT_MISMATCH'],
    ['other history', 'retention-marker.json', f.marker({historyId: wrong}), 'packed/retention-marker.json names another history', 'RECORD_INVALID'],
  ];
  for (const [label, file, bytes, detail, subreason] of cases) {
    await t.test(label, () => {
      const storage = join(c.root, label);
      privateCopy(c.config.storage, storage);
      if (label === 'missing index') unlinkSync(join(storage, 'packed', index));
      writeFileSync(join(storage, 'packed', file), bytes, {mode: 0o600});
      assert.throws(() => inspectCase({...c.location, storage}), e =>
        e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'PACK_TAMPERED' && e.detail === detail);
      const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
      const child = spawnSync(process.execPath, [cli, 'inspect', '--history', c.local.historyFile, '--storage', storage], {encoding: 'utf8'});
      assert.ifError(child.error);
      assert.equal(child.status, 2, child.stderr);
      assert.equal(child.stdout, '');
      const named = 'packed/' + file;
      assert.deepEqual(JSON.parse(child.stderr), {status: 'REFUSED', reason: 'PACK_TAMPERED', errorReason: subreason,
        detail: (detail.includes(named) ? detail : named + ': ' + detail) + '. Nothing was reported.',
        nextStep: 'Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying.'});
    });
  }
});

test('M31 bound packed findings give the MR-90 recovery step', async t => {
  const c = await packedCase(t), packed = join(c.config.storage, 'packed');
  const f = packedRecordFixture(c, readGatewayConfig(c.configFile), packed);
  const removal = 'seg-00000001.removal-1.json', prune = 'seg-00000001.prune-5.json';
  const cases = [
    ['ahead', removal, f.removal({head: {...f.head, position: f.head.position + 1}}), 'STORAGE_UNAVAILABLE', 'RECORDS_AHEAD_OF_HISTORY', 'beyond this history'],
    ['wrong hash', removal, f.removal({head: {...f.head, hash: '0x' + '9'.repeat(64)}}), 'STORAGE_UNAVAILABLE', 'RECORD_HEAD_MISMATCH', 'other content'],
    ['prune', prune, f.prune(), 'PACK_TAMPERED', 'PRUNE_UNAUTHORIZED', 'no prune authorization'],
  ];
  const clean = join(c.root, 'clean');
  snapshotCase({...c.location, directory: clean, configFile: c.configFile});
  for (const [label, file, bytes, code, reason, finding] of cases) {
    await t.test(label, async t => {
      writeFileSync(join(packed, file), bytes, {mode: 0o600});
      try {
        assert.equal(inspectCase(c.location).packed.indexes, 1);
        const target = join(c.root, label);
        const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
        const damaged = target + '-input';
        {
          privateCopy(clean, damaged);
          const relative = 'records/packed/' + file;
          writeFileSync(join(damaged, relative), bytes, {mode: 0o600});
          const manifest = lines(damaged);
          manifest.splice(-1, 0, {path: relative, sha256: sha(bytes), bytes: bytes.length});
          writeManifest(damaged, manifest);
        }
        const liveStep = packedRecovery[reason] ?? 'Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying.';
        const commands = [
          ['snapshot', ['--config', c.configFile, '--directory', target], 'No snapshot was created.', liveStep],
          // MR-167/MR-170 (f22): no exclusion. Every damage case runs all three commands, and all four fields are asserted.
          ['inspect', ['--config', c.configFile], 'Nothing was reported.', liveStep],
          ['verify', ['--directory', damaged], 'Nothing was verified.', unusableSnapshot],
        ];
        const views = {};
        for (const [command, args, outcome, nextStep] of commands) {
          await t.test(command, () => {
            const child = spawnSync(process.execPath, [cli, command, ...args], {encoding: 'utf8'});
            assert.ifError(child.error);
            assert.equal(child.status, 2, child.stderr);
            assert.equal(child.stdout, '');
            assert.ok(child.stderr.includes(reason), child.stderr);
            const view = JSON.parse(child.stderr);
            views[command] = view;
            if (command === 'verify') {
              assert.equal(view.reason, 'SNAPSHOT_INVALID');
              assert.ok(view.detail.includes('records/packed') && view.detail.includes(reason), view.detail);
            } else {
              assert.equal(view.reason, code);
              assert.ok(view.detail.includes(file) && view.detail.includes(finding), view.detail);
            }
            assert.equal(view.errorReason, reason);
            assert.ok(view.detail.endsWith(outcome), view.detail);
            assert.equal(view.nextStep, nextStep);
          });
        }
        // MR-170: the same damage gives the same errorReason on all three commands, and the same reason on snapshot and inspect.
        assert.deepEqual(Object.keys(views).sort(), ['inspect', 'snapshot', 'verify']);
        assert.deepEqual([views.snapshot.errorReason, views.inspect.errorReason, views.verify.errorReason], [reason, reason, reason]);
        assert.equal(views.inspect.reason, views.snapshot.reason);
        assert.equal(existsSync(target), false);
      } finally { unlinkSync(join(packed, file)); }
    });
  }
});

test('a snapshot leaves out the file that ties the storage to its place: a restored case is refused until recover-storage --new', async (t) => {
  const c = await packedCase(t), copy = join(c.root, 'copy'), back = join(c.root, 'back'), history = join(back, 'history.jsonl');
  const ties = (dir) => readdirSync(dir).filter((n) => /[.]attempt-storage-[0-9a-f]{64}[.]json$/.test(n)).length;
  snapshotCase({ ...c.location, directory: copy, configFile: c.configFile });
  assert.deepEqual([ties(dirname(c.local.historyFile)), ties(copy)], [1, 0]);
  privateCopy(copy, back);
  cpSync(ownerKeyPathFor(c.local.historyFile), ownerKeyPathFor(history));
  const configFile = join(back, 'gateway.json');
  writeFileSync(configFile, JSON.stringify({ ...JSON.parse(readFileSync(configFile, 'utf8')), historyFile: history, storage: join(back, 'records') }), { mode: 0o600 });
  await assert.rejects(recoverAttemptStorage(configFile), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'GENERATION_MISMATCH');
  assert.equal((await recoverAttemptStorage(configFile, { new: true })).status, 'STORAGE_RECOVERED');
  assert.equal(ties(back), 1);
});
