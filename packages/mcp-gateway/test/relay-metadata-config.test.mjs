// The relay metadata reader accepts large ordinary Job configurations without
// changing live Gateway input/capacity or private-file/strict-JSON contracts.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs, { chmodSync, fstatSync, linkSync, lstatSync, mkdirSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as config from '../dist/config.js';
import * as publicGateway from '../dist/index.js';
import * as operations from '../dist/operations.js';
import { data, readPrivate } from '../dist/data.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const MAX_BYTES = 2 * 1024 * 1024, MAX_NODES = 65536;
const CLI = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const nodes = value => 1 + (value !== null && typeof value === 'object' ? Object.values(value).reduce((n, v) => n + nodes(v), 0) : 0);
const refused = code => error => error?.code === code;
const metadata = path => config.readRelayMetadataConfig(path);
function jobsOf(base, count) {
  const template = base.operations[1];
  return Array.from({ length: count }, (_, i) => i === 0 ? structuredClone(template) : {
    ...structuredClone(template), name: `metadata_job_${String(i).padStart(4, '0')}`, businessKey: `metadata:job:${String(i).padStart(4, '0')}`,
  });
}
function save(f, name, value) {
  const path = join(f.directory, name), bytes = Buffer.from(JSON.stringify(value) + '\n');
  writeFileSync(path, bytes, { mode: 0o600 }); return { path, bytes };
}

test('relay metadata CLI reads 1033 complete Jobs while ordinary readers keep their limits', async t => {
  const f = await relayStorageFixture(t, { label: 'metadata-large-jobs' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'metadata-config' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60000 } });
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED'); await gateway.close();
  const large = structuredClone(f.config); large.operations = jobsOf(large, 1033);
  // Metadata needs neither runtime key. Both are deliberately absent.
  large.keyFile = join(f.directory, 'absent-actor.key'); large.connector.keyFile = join(f.directory, 'absent-connector.key');
  for (const job of large.operations) assert.deepEqual({ ...job, name: f.config.operations[1].name, businessKey: f.config.operations[1].businessKey }, f.config.operations[1]);
  const { path, bytes } = save(f, 'large-metadata.json', large), before = f.historyBytes();
  assert.ok(bytes.length > 131072); assert.ok(nodes(large) > 8192);
  let answer, error;
  try { answer = await operations.relayQueue({ configFile: path }, { operation: f.operationId }); }
  catch (caught) { error = caught; }
  const child = spawnSync(process.execPath, [CLI, 'relay-queue', '--config', path, '--operation', f.operationId], { encoding: 'utf8', timeout: 15000 });
  t.diagnostic(JSON.stringify({ jobs: large.operations.length, bytes: bytes.length, nodes: nodes(large),
    direct: error === undefined ? { health: answer.health, rows: answer.rows.length, status: answer.rows[0]?.status } : { code: error.code, detail: error.detail },
    cli: { exit: child.status, stdout: child.stdout, stderr: child.stderr }, Hunchanged: f.historyBytes().equals(before) }));
  assert.equal(error, undefined, `metadata queue rejected full Jobs: ${error?.code} ${error?.detail}`);
  assert.equal(answer.health, 'OK'); assert.equal(answer.rows.length, 1); assert.equal(answer.rows[0].intentId, f.operationId); assert.equal(answer.rows[0].status, 'PENDING');
  assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 0);
  const reply = JSON.parse(child.stdout); assert.equal(reply.health, 'OK'); assert.equal(reply.rows.length, 1); assert.equal(reply.rows[0].intentId, f.operationId);
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(readFileSync(path), bytes); assert.equal(f.countCalls(), 0);
  assert.throws(() => config.readGatewayConfig(path), refused('STORAGE_UNAVAILABLE'));
  assert.throws(() => config.loadGatewayConfig(path), refused('STORAGE_UNAVAILABLE'));
});

test('internal metadata limits are fixed at 2MiB and 65536 nodes, including final capture', async t => {
  const f = await relayStorageFixture(t, { label: 'metadata-bounds' }), base = structuredClone(f.config);
  const short = JSON.stringify(base), path = join(f.directory, 'metadata-bound.json');
  writeFileSync(path, short + ' '.repeat(MAX_BYTES - Buffer.byteLength(short)), { mode: 0o600 });
  assert.equal(lstatSync(path).size, MAX_BYTES); assert.equal(metadata(path).session, base.session);
  writeFileSync(path, short + ' '.repeat(MAX_BYTES + 1 - Buffer.byteLength(short)), { mode: 0o600 });
  assert.throws(() => metadata(path), refused('STORAGE_UNAVAILABLE'));
  const filled = structuredClone(base); filled.operations = [];
  const perJob = nodes(base.operations[1]), count = Math.floor((MAX_NODES - nodes(filled)) / perJob);
  filled.operations = jobsOf(base, count);
  while (nodes(filled) < MAX_NODES) filled.upstreams[0].args.push('node-limit-padding');
  assert.equal(nodes(filled), MAX_NODES); const file = save(f, 'metadata-node-limit.json', filled);
  assert.ok(file.bytes.length < MAX_BYTES); const captured = metadata(file.path);
  assert.equal(nodes(captured), MAX_NODES); assert.ok(Object.isFrozen(captured) && Object.isFrozen(captured.operations));
  filled.upstreams[0].args.push('one-node-over'); save(f, 'metadata-node-limit.json', filled);
  assert.throws(() => metadata(file.path), refused('JSON_NODES_EXCEEDED'));
  t.diagnostic(JSON.stringify({ exactBytes: MAX_BYTES, byteOver: MAX_BYTES + 1, exactNodes: MAX_NODES, nodeOver: nodes(filled), jobsAtNodeBound: count, nodeBoundBytes: file.bytes.length }));
});

test('ordinary config/load/data and embedded Gateway retain defaults and 32 live Jobs', async t => {
  const f = await relayStorageFixture(t, { label: 'metadata-defaults' }), base = structuredClone(f.config);
  assert.equal(config.readGatewayConfig(f.configFile).session, base.session);
  const nodeHeavy = structuredClone(base);
  for (const upstream of nodeHeavy.upstreams) upstream.args = Array.from({ length: 4090 }, () => 'x');
  const file = save(f, 'ordinary-node-limit.json', nodeHeavy);
  assert.ok(file.bytes.length < 131072 && nodes(nodeHeavy) > 8192);
  assert.throws(() => config.readGatewayConfig(file.path), refused('JSON_NODES_EXCEEDED'));
  assert.throws(() => config.loadGatewayConfig(file.path), refused('JSON_NODES_EXCEEDED'));
  assert.throws(() => readPrivate(file.path), refused('JSON_NODES_EXCEEDED'));
  assert.throws(() => data(nodeHeavy), refused('INVALID_INPUT'));
  assert.equal(readPrivate.length, 1);
  assert.equal(metadata(file.path).session, base.session);
  const thirtyTwo = await f.open({ operations: jobsOf(base, 32) }); await thirtyTwo.close();
  await assert.rejects(f.open({ operations: jobsOf(base, 33) }), refused('INVALID_INPUT'));
  await assert.rejects(f.open({ operations: jobsOf(base, 1033) }), refused('INVALID_INPUT'));
  await assert.rejects(operations.relayQueue({ configFile: f.configFile }, { maxConfigBytes: MAX_BYTES }), refused('INVALID_INPUT'));
  assert.equal(Object.hasOwn(publicGateway, 'readRelayMetadataConfig'), false);
  assert.equal(Object.hasOwn(operations, 'readRelayMetadataConfig'), false);
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(Object.hasOwn(manifest.exports, './config'), false);
});

test('metadata reader retains exact schema, strict JSON and private-file checks', { skip: WIN_SKIP_MODES }, async t => {
  const f = await relayStorageFixture(t, { label: 'metadata-private' }), base = structuredClone(f.config), file = save(f, 'metadata-private.json', base);
  const read = path => metadata(path);
  chmodSync(file.path, 0o644); assert.throws(() => read(file.path), refused('STORAGE_UNAVAILABLE')); chmodSync(file.path, 0o600);
  const linked = join(f.directory, 'metadata-linked.json'); linkSync(file.path, linked);
  assert.throws(() => read(file.path), refused('STORAGE_UNAVAILABLE')); assert.throws(() => read(linked), refused('STORAGE_UNAVAILABLE')); unlinkSync(linked);
  const symlink = join(f.directory, 'metadata-symlink.json'); symlinkSync(file.path, symlink);
  assert.throws(() => read(symlink), e => ['ELOOP', 'STORAGE_UNAVAILABLE'].includes(e?.code));
  const directory = join(f.directory, 'metadata-directory'); mkdirSync(directory, { mode: 0o700 }); assert.throws(() => read(directory), refused('STORAGE_UNAVAILABLE'));
  const fifo = join(f.directory, 'metadata-fifo'); assert.equal(spawnSync('mkfifo', [fifo], { encoding: 'utf8' }).status, 0);
  const start = performance.now(); assert.throws(() => read(fifo), refused('STORAGE_UNAVAILABLE')); assert.ok(performance.now() - start < 1000);
  writeFileSync(file.path, JSON.stringify(base).replace('"owner":', '"owner":"duplicate","owner":'));
  assert.throws(() => read(file.path), refused('DUPLICATE_KEY'));
  writeFileSync(file.path, Buffer.from([0xff])); assert.throws(() => read(file.path), refused('INVALID_UTF8'));
  for (const value of [{ ...base, operatorSigner: 'forbidden' }, { ...base, relay: { operatorSigner: 'forbidden' } }, { ...base, keyFile: join(base.storage, 'key') }]) {
    save(f, 'metadata-private.json', value); assert.throws(() => read(file.path), refused('INVALID_INPUT'));
  }
  save(f, 'metadata-private.json', base);
  const inode = lstatSync(file.path).ino, original = fs.readFileSync; let changed = false;
  fs.readFileSync = (input, ...args) => {
    const bytes = original(input, ...args);
    if (!changed && typeof input === 'number' && fstatSync(input).ino === inode) { changed = true; fs.appendFileSync(file.path, ' '); }
    return bytes;
  };
  syncBuiltinESMExports();
  try { assert.throws(() => read(file.path), refused('STORAGE_UNAVAILABLE')); assert.equal(changed, true); }
  finally { fs.readFileSync = original; syncBuiltinESMExports(); }
});
