// Version set 2.4 (design 02 §2.5, §2.6; Astra-Sec acceptance 20261110T034043Z) end to end over a demo configuration:
// `recover-storage` writes storageId and storageSlot into gateway.json BEFORE it signs the event; the crash table
// (append without publication; marker without anchor) is refused until a no-flag republish, which writes no event;
// lost storage needs `--new`; a slot moves to a new id only with `--new --rebind`; a 2.3 history refuses every effect path
// with FORMAT_READ_ONLY {STORAGE_GENERATION_REQUIRED} while status() and why() keep working.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { createGateway } from '../dist/gateway.js';
import { ensureStorageBinding, readGatewayConfig } from '../dist/config.js';
import { recoverAttemptStorage } from '../dist/operations.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const title = { title: 'Investigate document access' };
const stateOf = (file) => { const s = openHistoryStore(file, { inspect: true, witness: false }); try { return s.state(); } finally { s.close(); } };
const recoveries = (file) => stateOf(file).events.filter((e) => e.type === 'STORAGE_GENERATION_ADVANCED');

async function demo(t, options = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'storage-recovery-'))));
  const f = await setup(join(root, 'case'), options);
  const gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 5 }); });
  const open = async () => { const g = await createGateway({ ...readGatewayConfig(f.configFile), local: f.local }); gateways.push(g); return g; };
  return { ...f, open };
}

test('setup records the first recovery: gateway.json names the storage id and slot, the history holds the event, and a call runs', { skip: WIN_SKIP_MODES }, async (t) => {
  const f = await demo(t);
  const config = readGatewayConfig(f.configFile);
  assert.match(config.storageId, /^0x[0-9a-f]{64}$/);
  assert.equal(config.storageSlot, 'attempts');
  assert.equal(statSync(f.configFile).mode & 0o777, 0o600, 'gateway.json stays owner-only');
  const [event] = recoveries(f.local.historyFile);
  assert.deepEqual([event.data.storageId, event.data.slot, event.data.previousGenerationId], [config.storageId, 'attempts', null]);
  const g = await f.open();
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  // No flag, nothing to do: STORAGE_CURRENT, and no event.
  const again = await recoverAttemptStorage(f.configFile);
  assert.deepEqual([again.status, again.historyChanged], ['STORAGE_CURRENT', false]);
  assert.equal(recoveries(f.local.historyFile).length, 1);
});

test('acceptance condition 1: the binding is durable in gateway.json before any event; a rerun after a crash there uses the same id', async (t) => {
  const f = await demo(t, { versionSet: '2.4' });
  // Simulate a configuration from before the first recovery, then a crash right after the binding was written.
  const raw = JSON.parse(readFileSync(f.configFile, 'utf8')), setupId = raw.storageId;
  delete raw.storageId; delete raw.storageSlot;
  writeFileSync(f.configFile, JSON.stringify(raw, null, 2), { mode: 0o600 });
  const before = recoveries(f.local.historyFile).length;
  const written = ensureStorageBinding(f.configFile);
  assert.equal(recoveries(f.local.historyFile).length, before, 'nothing is signed or appended by writing the binding');
  assert.deepEqual(readGatewayConfig(f.configFile).storageId, written.id);
  const kept = JSON.parse(readFileSync(f.configFile, 'utf8'));
  for (const key of Object.keys(raw)) assert.deepEqual(kept[key], raw[key], `field ${key} kept exactly`);
  // The slot is bound to the setup's id, so the new id needs an explicit rebind (never a silent switch).
  await assert.rejects(recoverAttemptStorage(f.configFile, { new: true }), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'STORAGE_ID_MISMATCH');
  const result = await recoverAttemptStorage(f.configFile, { new: true, rebind: true });
  assert.equal(result.status, 'STORAGE_RECOVERED');
  assert.equal(result.storageId, written.id, 'the rerun used the id already on disk');
  const latest = recoveries(f.local.historyFile).at(-1);
  assert.equal(latest.data.rebind.previousStorageId, setupId);
  assert.equal(stateOf(f.local.historyFile).storageGenerations.get(setupId).retired, true);
  assert.equal((await (await f.open()).run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
});

test('crash table: the event appended but not published refuses every call (GENERATION_UNPUBLISHED) until a no-flag republish, which writes no event', async (t) => {
  const f = await demo(t);
  const config = readGatewayConfig(f.configFile);
  // A recovery whose publication never happened (the process died after the append).
  await f.owner.advanceStorageGeneration({ slot: config.storageSlot, storageId: config.storageId, reason: 'crash' });
  const g = await f.open();
  const refused = await g.run('create_incident_ticket', title);
  assert.deepEqual([refused.reason, refused.storageReason], ['STORAGE_UNAVAILABLE', 'GENERATION_UNPUBLISHED'], JSON.stringify(refused));
  assert.match(refused.remedy, /recover-storage --config <gateway\.json>` \(no flag\)/);
  const count = recoveries(f.local.historyFile).length;
  const republished = await recoverAttemptStorage(f.configFile);
  assert.deepEqual([republished.status, republished.historyChanged], ['STORAGE_REPUBLISHED', false]);
  assert.equal(recoveries(f.local.historyFile).length, count, 'no new event');
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
});

test('recover-storage says before the start that jobs made after a restored copy are unknown and can be sent again', async (t) => {
  const f = await demo(t), warning = /If this case was restored from a copy: jobs made after this copy was taken are unknown here and can be sent again\. Before you start the gateway, check every job since then with the provider, and enter missing revocations\. Used budget cannot be entered again: if usage is missing, stay stopped\.$/;
  const recover = (...flags) => { const r = spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), 'recover-storage', '--config', f.configFile, ...flags], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout); };
  rmSync(f.config.storage, { recursive: true });
  mkdirSync(f.config.storage, { mode: 0o700 });
  const made = recover('--new');
  assert.equal(made.status, 'STORAGE_RECOVERED');
  assert.match(made.notice, /^Operations this history shows as admitted have unknown outcomes/);
  assert.match(made.notice, warning);
  const { storageSlot: slot, storageId } = readGatewayConfig(f.configFile);
  await f.owner.advanceStorageGeneration({ slot, storageId, reason: 'crash' });
  const again = recover();
  assert.equal(again.status, 'STORAGE_REPUBLISHED');
  assert.match(again.notice, warning);
  const nothing = recover();
  assert.equal(nothing.status, 'STORAGE_CURRENT');
  assert.doesNotMatch(nothing.notice, warning);
});

test('lost storage after publication: a no-flag recovery refuses GENERATION_MISMATCH (no republish); --new records a new boundary', async (t) => {
  const f = await demo(t);
  const g = await f.open();
  assert.equal((await g.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  rmSync(f.config.storage, { recursive: true });
  mkdirSync(f.config.storage, { mode: 0o700 });
  // The admission may have been sent before the loss: unknown, never a clean refusal.
  const refused = await g.run('create_incident_ticket', title);
  assert.deepEqual([refused.status, refused.reason], ['OUTCOME_UNKNOWN', 'STORAGE_UNAVAILABLE'], JSON.stringify(refused));
  const count = recoveries(f.local.historyFile).length;
  await assert.rejects(recoverAttemptStorage(f.configFile), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'GENERATION_MISMATCH');
  assert.equal(recoveries(f.local.historyFile).length, count, 'nothing written by the refused republish');
  const result = await recoverAttemptStorage(f.configFile, { new: true });
  assert.equal(result.status, 'STORAGE_RECOVERED');
  assert.equal(recoveries(f.local.historyFile).length, count + 1);
  // The earlier admission predates the new boundary: unknown, never dispatched again.
  assert.equal((await g.run('create_incident_ticket', title)).status, 'OUTCOME_UNKNOWN');
});

test('GENERATION_MISMATCH names what differs, without its value; only a changed device number alone is explained by a restart', async (t) => {
  const f = await demo(t), dir = f.config.storage, folder = join(f.local.historyFile, '..'), name = 'irontrellis-storage-generation.json';
  const pair = [join(dir, name), join(folder, readdirSync(folder).find((n) => /\.attempt-storage-[0-9a-f]+\.json$/.test(n)))], written = pair.map((file) => readFileSync(file));
  const says = () => {
    const r = spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), 'recover-storage', '--config', f.configFile], { encoding: 'utf8', timeout: 60_000 });
    assert.equal(r.status, 2, r.stdout + r.stderr); assert.equal(r.stdout, ''); assert.match(r.stderr, /GENERATION_MISMATCH/);
    return JSON.parse(r.stderr.trim().split('\n').at(-1));
  };
  const change = (values) => pair.forEach((file, i) => writeFileSync(file, JSON.stringify({ ...JSON.parse(written[i]), ...values })));
  const count = recoveries(f.local.historyFile).length, restart = /^A restart of the machine.*restored or cloned looks the same.*Make sure.*recover-storage --config <gateway\.json> --new.*can only be reconciled/;
  change({ directoryDevice: '987654321' });
  const device = says();
  assert.deepEqual([device.status, device.reason, device.errorReason], ['REFUSED', 'STORAGE_UNAVAILABLE', 'GENERATION_MISMATCH']);
  assert.match(device.detail, /What differs: device number\./); assert.match(device.nextStep, restart); assert.doesNotMatch(JSON.stringify(device), /987654321/);
  change({ directoryDevice: '987654321', directoryInode: '987654322' });
  const both = says();
  assert.match(both.detail, /What differs: device number, file number\./); assert.doesNotMatch(both.nextStep, /restart/);
  // The same device number change where the record names another generation too: a restart doesn't explain that.
  change({ directoryDevice: '987654321', generationId: `0x${'9'.repeat(64)}` });
  const older = says();
  assert.match(older.detail, /What differs: device number\./); assert.doesNotMatch(older.nextStep, /restart/);
  pair.forEach((file, i) => writeFileSync(file, written[i]));
  renameSync(dir, `${dir}-old`); mkdirSync(dir, { mode: 0o700 }); copyFileSync(join(`${dir}-old`, name), pair[0]);
  assert.match(says().detail, /What differs: file number\./);
  assert.equal(recoveries(f.local.historyFile).length, count, 'nothing was signed');
});

test('option checks: --rebind needs --new and another bound id; unknown options are refused', async (t) => {
  const f = await demo(t);
  await assert.rejects(recoverAttemptStorage(f.configFile, { rebind: true }), (e) => e.code === 'INVALID_INPUT');
  await assert.rejects(recoverAttemptStorage(f.configFile, { new: true, rebind: true }), (e) => e.code === 'INVALID_INPUT');
  await assert.rejects(recoverAttemptStorage(f.configFile, { force: true }), (e) => e.code === 'INVALID_INPUT');
});

test('a 2.3 history: every effect path refuses FORMAT_READ_ONLY {STORAGE_GENERATION_REQUIRED} with the fixed remedy; status and why keep working; recover-storage refuses', async (t) => {
  const f = await demo(t, { versionSet: '2.3' });
  assert.equal(readGatewayConfig(f.configFile).storageId, undefined, 'no recovery is recorded below 2.4');
  const g = await f.open();
  const refused = await g.run('create_incident_ticket', title);
  assert.deepEqual([refused.status, refused.reason, refused.storageReason], ['REFUSED', 'FORMAT_READ_ONLY', 'STORAGE_GENERATION_REQUIRED'], JSON.stringify(refused));
  assert.equal(refused.remedy, 'upgrade to 2.4 (irontrellis upgrade --to 2.4), then irontrellis-mcp-ops recover-storage');
  assert.notEqual(g.status('create_incident_ticket').reason, 'FORMAT_READ_ONLY');
  assert.notEqual(g.why('create_incident_ticket').reason, 'FORMAT_READ_ONLY');
  await assert.rejects(recoverAttemptStorage(f.configFile), (e) => e.code === 'FORMAT_READ_ONLY' && e.reason === 'STORAGE_GENERATION_REQUIRED');
  assert.equal(recoveries(f.local.historyFile).length, 0);
});

// Astra-Sec 20261110T061611Z, finding 1: two concurrent first recoveries. The host lease is taken before the history is read
// or gateway.json is touched, and the no-flag / --new decision is made from state read under it. A second recovery started
// at the point the first has read its decision state (the RECOVER_STORAGE.afterRead seam) is refused HOST_ALREADY_OWNED;
// afterwards there is one binding, one generation, and a plain rerun records nothing more.
for (const bindingFirst of [false, true]) test(`concurrent first recovery (binding ${bindingFirst ? 'present, no event yet' : 'absent'}): one binding, one generation, nothing more without --new`, async (t) => {
  const { RECOVER_STORAGE } = await import('#test-seams');
  const f = await demo(t, { versionSet: '2.3' }); // no recovery recorded below 2.4, so the first one happens here
  await f.owner.upgradeHistoryVersion({ to: '2.4', reason: 'storage recovery' });
  if (bindingFirst) ensureStorageBinding(f.configFile);
  const pinned = readGatewayConfig(f.configFile).storageId;
  let inner;
  RECOVER_STORAGE.afterRead = async () => {
    delete RECOVER_STORAGE.afterRead;
    inner = await recoverAttemptStorage(f.configFile).then((r) => r, (e) => e);
  };
  t.after(() => { delete RECOVER_STORAGE.afterRead; });
  const outer = await recoverAttemptStorage(f.configFile);
  assert.equal(inner?.code, 'HOST_ALREADY_OWNED', `the second recovery ran: ${JSON.stringify(inner)}`);
  assert.equal(outer.status, 'STORAGE_RECOVERED');
  const config = readGatewayConfig(f.configFile), events = recoveries(f.local.historyFile);
  assert.equal(events.length, 1, 'one generation');
  assert.equal(events[0].data.storageId, config.storageId, 'the trusted configuration names the recorded id');
  if (bindingFirst) assert.equal(config.storageId, pinned, 'an established binding is never replaced');
  const again = await recoverAttemptStorage(f.configFile);
  assert.equal(again.status, 'STORAGE_CURRENT');
  assert.equal(recoveries(f.local.historyFile).length, 1, 'no further generation without --new');
  assert.equal((await (await f.open()).run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
});
