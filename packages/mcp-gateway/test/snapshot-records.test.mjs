// A snapshot's list is not signed, so `verify` compares the loose records with the signed history: every difference refuses
// with the file's path, also when the list was rewritten to fit, and no genuine snapshot is refused.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { packCase, snapshotCase, verifySnapshot } from '../dist/operations.js';
import { hash } from '../dist/data.js';
import { closeHeld, openRoot } from '../dist/anchored-walk.js';
import { checkLooseCopy, compareLooseRecords } from '../dist/snapshot-records.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
import { caseWithCalls } from './support/snapshot-cases.mjs';
import { sha, updateManifest } from './support/snapshot-manifest.mjs';
import { tracked } from './support/tmp.mjs';

const edition = { createDemoCase, createGateway };
const scratch = () => realpathSync(tracked(mkdtempSync(join(tmpdir(), 'snapshot-records-'))));
const recordNames = (snapshot, end) => readdirSync(join(snapshot, 'records')).filter((name) => name.endsWith(end)).sort();
const readRecord = (snapshot, name) => JSON.parse(readFileSync(join(snapshot, 'records', name), 'utf8'));
/** A private copy, changed by `edit`, whose list fits it again: what someone without a key can make. */
function changed(from, edit) {
  const to = join(dirname(from), `changed-${basename(from)}-${Math.random().toString(36).slice(2)}`);
  cpSync(from, to, { recursive: true });
  const fix = (dir) => { chmodSync(dir, 0o700); for (const n of readdirSync(dir)) if (statSync(join(dir, n)).isDirectory()) fix(join(dir, n)); };
  fix(to);
  const names = edit(to).map((name) => `records/${name}`);
  for (const name of names) if (!existsSync(join(to, name))) {
    const file = join(to, 'snapshot.jsonl'), rows = readFileSync(file, 'utf8').split('\n');
    writeFileSync(file, rows.filter((row) => !row.includes(`"${name}"`)).join('\n'));
  }
  updateManifest(to, () => {}, names.filter((name) => existsSync(join(to, name))));
  return to;
}
const rewrite = (name, edit) => (snapshot) => {
  const value = readRecord(snapshot, name); edit(value);
  writeFileSync(join(snapshot, 'records', name), JSON.stringify(value)); return [name];
};
const remove = (...names) => (snapshot) => { for (const name of names) rmSync(join(snapshot, 'records', name)); return names; };
const refused = (snapshot, name, detail) => assert.throws(() => verifySnapshot(snapshot), (error) => {
  assert.equal(error.code, 'SNAPSHOT_MISMATCH', String(error.stack)); assert.equal(error.refusalFields?.path, `records/${name}`); assert.match(error.detail, detail); return true;
});
const verified = (snapshot) => { const answer = verifySnapshot(snapshot); assert.equal(answer.status, 'PRIVATE_SNAPSHOT_VERIFIED'); return answer.records; };
const nothing = { count: 0, paths: [], notShown: 0 }, none = { replies: 0, ...nothing }, GENERATION = { count: 1, paths: ['records/irontrellis-storage-generation.json'], notShown: 0 }, ZERO = `0x${'0'.repeat(64)}`;
/** The attempt of the call whose reply was lost: the only one without a report. */
const lostAttempt = (snapshot) => recordNames(snapshot, '.attempt.json').find((name) => !existsSync(join(snapshot, 'records', name.replace('.attempt.', '.report.'))));

test('recorded calls: a genuine snapshot verifies, every changed record is refused, what cannot be compared is counted', async () => {
  const root = scratch(), f = await caseWithCalls(edition, join(root, 'case'), { perCall: true });
  assert.deepEqual(f.statuses, ['FORWARDED', 'FORWARDED', 'FORWARDED', 'OUTCOME_UNKNOWN']);
  const s = join(root, 'snapshot');
  await snapshotCase({ ...f.location, directory: s, configFile: f.configFile });
  const reports = recordNames(s, '.report.json'), lost = lostAttempt(s);
  assert.ok(reports.some((name) => statSync(join(s, 'records', name)).size > 10000), 'one long reply');
  assert.ok(reports.some((name) => sha(readFileSync(join(s, 'records', name))) !== hash(readRecord(s, name)).slice(2)), 'one reply is stored in another spelling than it is hashed in');

  for (const name of reports) {
    refused(changed(s, rewrite(name, (r) => { r.result.content[0].text += '.'; })), name, /not the one the signed history recorded/);
    refused(changed(s, rewrite(name, (r) => { r.attemptDigest = ZERO; })), name, /not the one the signed history recorded/);
    refused(changed(s, rewrite(name, (r) => { r.version = 'irontrellis-mcp-response/9'; })), name, /not the one the signed history recorded/);
  }
  for (const name of recordNames(s, '.attempt.json')) {
    refused(changed(s, rewrite(name, (a) => { a.terms.arguments = { title: 'other' }; })), name, /kept arguments/);
    refused(changed(s, rewrite(name, (a) => { a.terms.resource = 'queue:other'; })), name, /kept arguments/);
    refused(changed(s, rewrite(name, (a) => { a.identity.submissionFingerprint = ZERO; })), name, /identity/);
    refused(changed(s, rewrite(name, (a) => { a.note = 'added'; })), name, /kept arguments/);
  }
  assert.deepEqual(verified(s), { compared: { attempts: 4, replies: 3, requests: 0 }, notCompared: nothing, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: GENERATION });
  // Another spelling of the same value is the same record.
  verified(changed(s, (dir) => { const name = reports[0]; writeFileSync(join(dir, 'records', name), JSON.stringify(readRecord(dir, name), null, 1)); return [name]; }));
  // A record of a finished call that is not whole is refused; of an unfinished one it is what a crash leaves, and is named.
  const cut = (name) => (dir) => { const file = join(dir, 'records', name); writeFileSync(file, readFileSync(file).subarray(0, 40)); return [name]; };
  refused(changed(s, cut(reports[0])), reports[0], /can't be read/);
  assert.deepEqual(verified(changed(s, cut(lost))).unreadable, { count: 1, paths: [`records/${lost}`], notShown: 0 });
  // Files that are gone pass, and are counted.
  assert.deepEqual(verified(changed(s, remove(reports[0]))).missing, { replies: 1, count: 1, paths: [`records/${reports[0]}`], notShown: 0 });
  assert.equal(verified(changed(s, remove(lost))).callsWithoutRecord, 1);
  // A record of a call the history never admitted.
  const stranger = `${'a'.repeat(64)}.report.json`;
  assert.deepEqual(verified(changed(s, (dir) => { cpSync(join(dir, 'records', reports[0]), join(dir, 'records', stranger)); return [stranger]; })).notCompared, { count: 1, paths: [`records/${stranger}`], notShown: 0 });
});

test('a changed reply under another name: the answer says that records were only counted, and names the reply among twenty others', async () => {
  const root = scratch(), f = await caseWithCalls(edition, join(root, 'case'), { perCall: true, lost: false }), s = join(root, 'snapshot');
  await snapshotCase({ ...f.location, directory: s, configFile: f.configFile });
  const [reply, second] = recordNames(s, '.report.json'), other = `${'f'.repeat(64)}.report.json`, more = Array.from({ length: 20 }, (_, n) => `${String(n).padStart(64, '0')}.stopping.json`);
  assert.equal(Object.hasOwn(verifySnapshot(s), 'note'), false, 'every record was compared');
  const renamed = changed(s, (dir) => {
    rewrite(reply, (r) => { r.result.content[0].text += '.'; })(dir); cpSync(join(dir, 'records', reply), join(dir, 'records', other)); rmSync(join(dir, 'records', reply));
    for (const name of more) writeFileSync(join(dir, 'records', name), '{}', { mode: 0o600 });
    return [reply, other, ...more];
  });
  const answer = verifySnapshot(renamed), { missing, notCompared } = answer.records;
  assert.equal(answer.note, 'Some call records were only counted, not compared with the history: see records. 1 recorded reply has no file.');
  assert.deepEqual(Object.keys(answer).slice(0, 2), ['status', 'note']);
  assert.deepEqual(missing, { replies: 1, count: 1, paths: [`records/${reply}`], notShown: 0 });
  assert.deepEqual([notCompared.count, notCompared.paths.length, notCompared.paths[0], notCompared.notShown], [21, 16, `records/${other}`, 5]);
  assert.match(verifySnapshot(changed(s, remove(reply, second))).note, / 2 recorded replies have no file\.$/);
});

test('jobs: a loose record next to a packed copy must agree with both; a packed call is not missing', async () => {
  const root = scratch(), f = await caseWithCalls(edition, join(root, 'case'));
  assert.deepEqual(f.statuses, ['RESPONSE_RETAINED', 'OUTCOME_UNKNOWN']);
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const s = join(root, 'snapshot');
  await snapshotCase({ ...f.location, directory: s, configFile: f.configFile });
  const genuine = verifySnapshot(s), [report] = recordNames(s, '.report.json'), attempt = report.replace('.report.', '.attempt.');
  assert.equal(genuine.packedOperations, 1);
  refused(changed(s, rewrite(report, (r) => { r.result.content[0].text += '.'; })), report, /not the same as its packed copy/);
  refused(changed(s, rewrite(attempt, (a) => { a.terms.arguments = {}; })), attempt, /not the same as its packed copy/);
  assert.deepEqual(genuine.records, { compared: { attempts: 2, replies: 1, requests: 0 }, notCompared: nothing, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: GENERATION });
  assert.deepEqual(verified(changed(s, remove(report, attempt))), { compared: { attempts: 1, replies: 0, requests: 0 }, notCompared: nothing, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: GENERATION });
});

/** The same snapshot in the list format /1 of earlier releases. */
function asFormat1(from, to) {
  cpSync(from, to, { recursive: true }); chmodSync(to, 0o700); chmodSync(join(to, 'records'), 0o700);
  const header = JSON.parse(readFileSync(join(from, 'snapshot.jsonl'), 'utf8').split('\n')[0]);
  rmSync(join(to, 'snapshot.jsonl')); relist(to, header.head); return to;
}
function relist(dir, head) {
  const paths = [...readdirSync(dir).filter((n) => n !== 'records' && n !== 'snapshot.json'), ...readdirSync(join(dir, 'records')).map((n) => `records/${n}`)];
  const files = paths.map((path) => { const bytes = readFileSync(join(dir, path)); return { path, bytes: bytes.length, sha256: sha(bytes) }; });
  writeFileSync(join(dir, 'snapshot.json'), JSON.stringify({ version: 'irontrellis-private-snapshot/1', head, files, restoreAuthorized: false }), { mode: 0o600 });
}
test('a snapshot with a list of format /1 is compared in the same way', async () => {
  const root = scratch(), f = await caseWithCalls(edition, join(root, 'case'), { perCall: true }), s = join(root, 'snapshot');
  await snapshotCase({ ...f.location, directory: s, configFile: f.configFile });
  const one = asFormat1(s, join(root, 'format-1')), [report] = recordNames(one, '.report.json'), { head } = JSON.parse(readFileSync(join(one, 'snapshot.json'), 'utf8'));
  const other = asFormat1(s, join(root, 'format-1-changed'));
  rewrite(report, (r) => { r.result.content[0].text += '.'; })(other); relist(other, head);
  refused(other, report, /not the one the signed history recorded/);
  assert.deepEqual(verified(one), { compared: { attempts: 4, replies: 3, requests: 0 }, notCompared: nothing, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: GENERATION });
});

test('a reply that came back and was never recorded is named, and still has to belong to its attempt', async () => {
  const root = scratch(), f = await caseWithCalls(edition, join(root, 'case'), { lost: false });
  assert.deepEqual(f.statuses, ['RESPONSE_RETAINED', 'RESPONSE_RETAINED']);
  // The gateway stopped after it kept the last reply and before the history recorded it.
  const lines = readFileSync(f.location.historyFile, 'utf8').split('\n').slice(0, -1);
  const at = lines.findLastIndex((line) => JSON.parse(line).event.type === 'TRANSACTION_INTENT_CONSUMED'), stem = JSON.parse(lines[at]).event.data.intentId.split(':')[1];
  writeFileSync(f.location.historyFile, `${lines.slice(0, at).join('\n')}\n`); openHistoryStore(f.location.historyFile, { witness: false, acceptRollback: true }).close();
  const s = join(root, 'snapshot');
  await snapshotCase({ ...f.location, directory: s, configFile: f.configFile });
  const report = `${stem}.report.json`;
  refused(changed(s, rewrite(report, (r) => { r.attemptDigest = ZERO; })), report, /does not belong to the attempt/);
  refused(changed(s, rewrite(report, (r) => { r.identity.idempotencyKey = ZERO; })), report, /does not belong to the attempt/);
  assert.deepEqual(verified(s), { compared: { attempts: 2, replies: 1, requests: 0 }, notCompared: { count: 1, paths: [`records/${report}`], notShown: 0 }, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: GENERATION });
});

test('live anchoring: a kept request is compared with its call, the wait records are named, and both must fit their packed copies', { timeout: 60_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: 'snapshot-records' }), gateway = await f.open();
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  const location = { historyFile: f.config.historyFile, storage: f.config.storage, configFile: f.configFile }, stem = f.operationId.split(':')[1], request = basename(f.requestPath());
  await gateway.close();
  // Admitted and not sent: the request is there, an attempt is not.
  const waiting = join(f.directory, 'waiting');
  await snapshotCase({ ...location, directory: waiting });
  refused(changed(waiting, rewrite(request, (r) => { r.terms.arguments.title += '.'; })), request, /kept request/);
  assert.deepEqual([verified(waiting).compared, verified(waiting).callsWithoutRecord], [{ attempts: 0, replies: 0, requests: 1 }, 1]);
  const second = await f.open();
  f.persist();
  assert.equal((await second.run('create_incident_ticket', relayTitle)).status, 'RESPONSE_RETAINED');
  await second.close();
  const sent = join(f.directory, 'sent'), barrier = `barriers/${stem}/barrier-0.json`;
  await snapshotCase({ ...location, directory: sent });
  assert.deepEqual(verified(sent), { compared: { attempts: 1, replies: 1, requests: 1 }, notCompared: { count: 1, paths: [`records/${barrier}`], notShown: 0 }, unreadable: nothing, missing: none, callsWithoutRecord: 0, otherFiles: verified(sent).otherFiles });
  // A stray file among the wait records is no call record: it is another file, and there is no note for it.
  const stray = 'barriers/.DS_Store', strayed = (from) => verifySnapshot(changed(from, (dir) => { writeFileSync(join(dir, 'records', stray), 'x', { mode: 0o600 }); return [stray]; }));
  assert.deepEqual([strayed(sent).records.notCompared, strayed(sent).records.otherFiles.paths.includes(`records/${stray}`)], [verified(sent).notCompared, true]);
  assert.deepEqual(verified(sent).otherFiles.paths.map((path) => path.replace(/[0-9a-f]{64}/, 'ID')), ['records/anchor-instance-ID.json', ...GENERATION.paths]);
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const packed = join(f.directory, 'packed-too');
  await snapshotCase({ ...location, directory: packed });
  verified(packed);
  refused(changed(packed, rewrite(barrier, (b) => { b.label = 'OTHER'; })), barrier, /not the same as its packed copy/);
});

test('terms of the older domain are compared with their Keccak-256 digest', () => {
  // This edition can't record a call in such a history, so the history's answers are given here.
  const root = scratch(), stem = 'b'.repeat(64), operationId = `mcp:${stem}`, identity = { idempotencyKey: `0x${'1'.repeat(64)}`, submissionFingerprint: `0x${'2'.repeat(64)}` };
  const terms = { arguments: { title: 'old \n 調査' } }, attempt = { version: 'irontrellis-mcp-attempt/1', identity, terms };
  const bytes = Buffer.from(JSON.stringify(attempt)), listed = [{ path: `records/${stem}.attempt.json`, bytes: bytes.length, sha256: sha(bytes) }];
  writeFileSync(join(root, `${stem}.attempt.json`), bytes, { mode: 0o600 });
  const facts = (protocol, termsCommitment) => ({ fullIdentity: () => ({ domain: { protocol } }), issued: () => true, admittedCalls: () => ({ rows: [{ operationId }], next: null }),
    recordReads: (selectors) => ({ rows: selectors.map((selector) => ({ selector, operation: selector.operationId === operationId ? { intentId: operationId, admission: { adapterIdentity: identity }, declaration: { data: { termsCommitment } } } : {} })) }) });
  const held = openRoot(root), compare = (...args) => compareLooseRecords(facts(...args), held, listed, new Set());
  try {
    assert.equal(compare('continuity', hash(terms, 'keccak256')).compared.attempts, 1);
    assert.equal(compare('irontrellis', hash(terms, 'keccak256')).compared.attempts, 1, 'a migrated history');
    assert.equal(compare('irontrellis', hash(terms)).compared.attempts, 1);
    assert.throws(() => compare('continuity', hash({ ...terms, more: 1 }, 'keccak256')), (error) => error.code === 'SNAPSHOT_MISMATCH' && /kept arguments/.test(error.detail));
  } finally { closeHeld(held); }
});

test('a loose copy is looked for one folder at a time: a link in the way refuses, a folder that is not there is no copy', () => {
  const root = scratch(), elsewhere = scratch(), name = `barriers/${'c'.repeat(64)}/barrier-0.json`, packed = Buffer.from('{}');
  const held = openRoot(root);
  try {
    checkLooseCopy(held, name, packed);
    mkdirSync(join(root, 'barriers'), { mode: 0o700 }); checkLooseCopy(held, name, packed); rmSync(join(root, 'barriers'), { recursive: true });
    // Nothing lies behind the link, so a look that follows it would say that there is no copy.
    symlinkSync(elsewhere, join(root, 'barriers'));
    assert.throws(() => checkLooseCopy(held, name, packed), (error) => error.code === 'PRIVATE_FILE_INVALID');
  } finally { closeHeld(held); }
});
