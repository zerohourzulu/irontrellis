// B3 stage 1, delivery 02 (abe5c9e AMENDs): H2-STAGE1-01 (inspector registry hold released at close), H2-STAGE1-02 (pack at
// close never packs a target its lease does not cover), B3-W0-BOUND-01 (the listing allowance without a named packed item; one
// fresh count for a stale one; a genuine over-bound namespace still refuses; Astra-Review's controls 1 to 3), B3-W0-WITNESS-02 (a packed call's retained reply
// under a required remote witness comes from the witnessed inspection's item, not from loose files).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { RECORD_LOOKUP } from '#test-seams';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/client/stdio';
import { setup } from './fixtures.mjs';
import { readGatewayConfig } from '../dist/config.js';
import { createGateway } from '../dist/gateway.js';
import { acquireHostLease, packCase } from '../dist/operations.js';
import { recordLookupHolds } from '../dist/record-lookup.js';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { tracked } from './support/tmp.mjs';
import { homeEnv } from './support/home-env.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
// MR-464 (pre95 REAL-HOME-CHANGED): the MCP client starts the gateway with the SDK's default environment (HOME, PATH, USER, ...;
// not IRONTRELLIS_HOME), so a refusal the gateway records went to the REAL account's ~/.irontrellis. Every client-started gateway
// gets this file's own home (HOME and USERPROFILE, homeEnv), removed after the file's tests.
const CLIENT_HOME = tracked(mkdtempSync(join(tmpdir(), 'it-gwhome-')));
const clientEnv = () => ({ ...getDefaultEnvironment(), ...homeEnv(CLIENT_HOME) });
const title = { title: 'Investigate incident 42' };
const root = (t, label) => { const r = realpathSync(tracked(mkdtempSync(join(tmpdir(), `stage1-amend-${label}-`)))); t.after(() => rmSync(r, { recursive: true, force: true, maxRetries: 10 })); return r; };
const count = (dir, kind) => (existsSync(join(dir, `${kind}.calls.jsonl`)) ? readFileSync(join(dir, `${kind}.calls.jsonl`), 'utf8').trim().split('\n').length : 0);
/** Remove a call's loose originals by hand (stage A's removal unit, W5, does this for real). */
function removeOriginals(storage) {
  const stem = readdirSync(storage).find((n) => /^[0-9a-f]{64}\.attempt\.json$/.test(n)).slice(0, 64);
  for (const name of readdirSync(storage)) if (name.startsWith(`${stem}.`)) unlinkSync(join(storage, name));
}
const format2 = (f) => { const c = readGatewayConfig(f.configFile); return createGateway({ ...f.config, local: f.local, storageId: c.storageId, storageSlot: c.storageSlot }); };

test('H2-STAGE1-01: a format-2 gateway\'s inspector releases its record-registry hold at close; holds return to their baseline', async (t) => {
  const r = root(t, 'holds'), f = await setup(join(r, 'case')), baseline = recordLookupHolds();
  const g = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  await g.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const g2 = await format2(f);
  assert.equal(g2.status('create_incident_ticket').status, 'RESPONSE_RETAINED');
  assert.ok(recordLookupHolds() > baseline, 'the open gateway holds the registry (execution and inspector)');
  await g2.close();
  assert.equal(recordLookupHolds(), baseline, 'every hold released at close, the inspector\'s included');
  f.owner.close();
});

test('H2-STAGE1-02: pack at close refuses a gateway.json switched to another case while running (HOST_NOT_OWNED); that case is untouched; the stable case still packs', async (t) => {
  const r = root(t, 'lease'), a = await setup(join(r, 'a')), b = await setup(join(r, 'b'));
  const bConfig = readGatewayConfig(b.configFile), bLease = acquireHostLease(bConfig.storage);
  t.after(() => { try { bLease.release(); } catch { /* released */ } });
  const client = new Client({ name: 'test-host', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath, args: [CLI, '--config', a.configFile], stderr: 'pipe', env: clientEnv() });
  let stderr = '';
  transport.stderr?.on('data', (chunk) => { stderr += chunk; });
  await client.connect(transport);
  assert.equal((await client.callTool({ name: 'create_incident_ticket', arguments: title })).structuredContent.status, 'RESPONSE_RETAINED');
  const aConfigBytes = readFileSync(a.configFile);
  writeFileSync(a.configFile, readFileSync(b.configFile), { mode: 0o600 }); // A's gateway.json now names case B
  const before = readdirSync(bConfig.storage).sort();
  await client.close();
  for (let i = 0; i < 500 && !stderr.includes('PACK_AT_CLOSE_SKIPPED'); i++) await new Promise((res) => setTimeout(res, 20));
  assert.match(stderr, /"notice":"PACK_AT_CLOSE_SKIPPED".*"code":"HOST_NOT_OWNED"/);
  assert.deepEqual(readdirSync(bConfig.storage).sort(), before, 'case B is untouched: its own lease is held elsewhere');
  assert.equal(existsSync(join(bConfig.storage, 'packed')), false);
  writeFileSync(a.configFile, aConfigBytes, { mode: 0o600 });
  a.owner.close(); b.owner.close();
});

test('B3-W0-BOUND-01: a long-lived format-2 gateway opened before the first pack answers from the packed item after it (one fresh count), with zero new upstream calls', async (t) => {
  const r = root(t, 'bound'), f = await setup(join(r, 'case'));
  const g = await format2(f);
  t.after(() => g.close());
  const first = await g.run('create_incident_ticket', title);
  assert.equal(first.status, 'RESPONSE_RETAINED');
  const before = g.status('create_incident_ticket');
  assert.equal((await packCase(f.configFile)).committed.length, 1, 'the first pack lands after the gateway counted 0 admissions in packed/');
  removeOriginals(readGatewayConfig(f.configFile).storage);
  const after = g.status('create_incident_ticket');
  assert.deepEqual([after.status, after.responseDigest], [before.status, before.responseDigest], JSON.stringify(after));
  const repeat = await g.run('create_incident_ticket', title);
  assert.equal(JSON.stringify(repeat.upstreamResult), JSON.stringify(first.upstreamResult));
  assert.equal(count(join(r, 'case'), 'tickets'), 1);
});

/** Two legitimate segments: read_incident packed alone, then create_incident_ticket packed alone (admissions 2). */
async function twoSegments(f) {
  const g1 = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g1.run('read_incident', { document: 'incident' })).status, 'RESPONSE_RETAINED');
  await g1.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const g2 = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g2.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  await g2.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const packed = join(readGatewayConfig(f.configFile).storage, 'packed');
  assert.equal(readdirSync(packed).filter((n) => /^seg-[0-9]{8}\.index\.json$/.test(n)).length, 2);
  return packed;
}

test('B3-W0-BOUND-01 control 1: the first pack appears after the gateway looked and after the live read; the reader lists it with the query\'s own count and answers from the item', async (t) => {
  const r = root(t, 'first'), f = await setup(join(r, 'case'));
  const packed = await twoSegments(f), aside = join(r, 'packed-aside');
  const reference = await format2(f);
  const before = reference.status('create_incident_ticket');
  await reference.close();
  assert.equal(before.status, 'RESPONSE_RETAINED', JSON.stringify(before));
  // The reader starts with no packed/ at all: its own look (requestFor) names nothing and its count is never asked for.
  renameSync(packed, aside);
  const g = await format2(f);
  t.after(() => { delete RECORD_LOOKUP.between; return g.close(); });
  let appeared = false;
  // Two segments appear inside the window, after the live read and before the listing (stricter than a real pack can be:
  // a real pack needs the writer lock this inspection holds, so it can only land before Core's locked section).
  RECORD_LOOKUP.between = (stage) => {
    if (stage !== 'live-read') return;
    delete RECORD_LOOKUP.between;
    renameSync(aside, packed);
    appeared = true;
  };
  const after = g.status('create_incident_ticket');
  assert.equal(appeared, true, 'the namespace appeared inside the window');
  assert.deepEqual([after.status, after.responseDigest], [before.status, before.responseDigest], JSON.stringify(after));
});

test('B3-W0-BOUND-01 control 2: a long-lived status reader opened before any pack sees two later packs and refreshes its count once', async (t) => {
  const r = root(t, 'longlived'), f = await setup(join(r, 'case'));
  const reader = await format2(f);
  t.after(() => reader.close());
  await twoSegments(f);
  const answer = reader.status('create_incident_ticket');
  assert.equal(answer.status, 'RESPONSE_RETAINED', JSON.stringify(answer));
  assert.equal(count(join(r, 'case'), 'tickets'), 1);
});

test('B3-W0-BOUND-01: a planted namespace over the bound still refuses after the one fresh count (no unbounded retry)', async (t) => {
  const r = root(t, 'overbound'), f = await setup(join(r, 'case'));
  const g = await format2(f);
  t.after(() => g.close());
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const packed = join(readGatewayConfig(f.configFile).storage, 'packed'), index = readFileSync(join(packed, 'seg-00000001.index.json'));
  for (const seq of [2, 3, 4, 5]) writeFileSync(join(packed, `seg-0000000${seq}.index.json`), index, { mode: 0o600 });
  const answer = JSON.stringify(g.status('create_incident_ticket'));
  assert.doesNotMatch(answer, /"status":"RESPONSE_RETAINED"/, answer);
  assert.match(answer, /STORAGE_UNAVAILABLE|PACK_NAMESPACE_TOO_LARGE/, answer);
});

test('B3-W0-WITNESS-02: under a required remote witness, a repeated run of a packed call whose originals are gone returns the same retained reply from the witnessed item, with zero upstream calls', async (t) => {
  const w = await startFakeWitness({ name: 'stage1-witness-packed' });
  t.after(() => w.close());
  const r = root(t, 'witness'), f = await setup(join(r, 'case'), { mode: 'exactly-once' });
  await f.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: 'sync', requireOnOpen: true, cacheMs: 0 });
  const g = await createGateway({ ...f.config, local: f.local });
  const first = await g.run('create_incident_ticket', title);
  assert.equal(first.status, 'RESPONSE_RETAINED', JSON.stringify(first));
  await g.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const g2 = await format2(f);
  t.after(() => g2.close());
  const repeatBefore = await g2.run('create_incident_ticket', title);
  // A repeated run answers RECONCILIATION_ONLY with the retained reply; with the originals present it must have it.
  assert.equal(repeatBefore.status, 'RECONCILIATION_ONLY', `with the originals present: ${JSON.stringify(repeatBefore)}`);
  assert.ok(repeatBefore.upstreamResult !== undefined, 'the retained reply, before removal');
  removeOriginals(readGatewayConfig(f.configFile).storage);
  const repeatAfter = await g2.run('create_incident_ticket', title);
  assert.deepEqual([repeatAfter.status, JSON.stringify(repeatAfter.upstreamResult)], [repeatBefore.status, JSON.stringify(repeatBefore.upstreamResult)], JSON.stringify(repeatAfter));
  assert.notEqual(repeatAfter.status, 'OUTCOME_UNKNOWN');
  assert.equal(count(join(r, 'case'), 'tickets'), 1, 'zero further upstream calls');
  f.owner.close();
});

test('H2-STAGE1-CONSTRUCTION-01 (c): a failure inside recordedExecution, after its hold was taken (EACCES on packed/ with the record directory unsearchable), releases that hold only; a live holder keeps the registry', { skip: typeof process.getuid === 'function' && process.getuid() === 0 ? 'root ignores the directory mode' : WIN_SKIP_MODES }, async (t) => {
  const r = root(t, 'construct'), f = await setup(join(r, 'case'));
  const storage = readGatewayConfig(f.configFile).storage, baseline = recordLookupHolds();
  const holder = await format2(f);
  const withHolder = recordLookupHolds();
  assert.ok(withHolder > baseline, 'the holder holds the registry');
  chmodSync(storage, 0o600); // owner read/write, no search: the lstat of packed/ inside recordedExecution fails
  try {
    await assert.rejects(format2(f), (e) => e?.code === 'EACCES' && /packed/.test(String(e?.message)), 'the construction fails inside recordedExecution');
  } finally { chmodSync(storage, 0o700); }
  assert.equal(recordLookupHolds(), withHolder, 'the failed construction released its own hold, and only its own');
  assert.notEqual(holder.status('create_incident_ticket').status, undefined, 'the holder still answers');
  await holder.close();
  assert.equal(recordLookupHolds(), baseline, 'back to the baseline once the holder closes');
  f.owner.close();
});
