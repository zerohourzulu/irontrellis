// AT-110(g), PARTIAL native corroboration only. The existing store seam has no
// exhaustive logical/history-read counter. Public entries and physical file
// operations are different observations; the strict counter clause stays open.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { basename, join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { readGatewayConfig } from '../dist/config.js';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';

const ROOT = new URL('../../../', import.meta.url);
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const OPERATIONS = new URL('../dist/operations-relay.js', import.meta.url).href;
const BINDING = new URL('../dist/outbox-relay.js', import.meta.url).href;
const STORE = new URL('../../core/dist/store.js', import.meta.url).href;
const ADAPTER = new URL('../../core/dist/adapter.js', import.meta.url).href;
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function save(name, value, raw = false) {
  const directory = process.env.IRONTRELLIS_HOST_BOUNDARY_EVIDENCE_DIR;
  if (directory === undefined) return;
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(join(directory, name), raw ? value : JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
}

function sourceAudit() {
  const selected = {
    'packages/mcp-gateway/src/operations-relay.ts': ['relayHostCheck'],
    'packages/mcp-gateway/src/outbox-relay.ts': ['relayDispatchNotStarted'],
    'packages/mcp-gateway/src/retained-request.ts': ['selectorData', 'openRetainedRequestReader', 'readRetainedEvidence'],
    'packages/mcp-gateway/src/record-lookup.ts': ['readMember', 'readLiveFamily'],
    'packages/mcp-gateway/src/history-read-observation.ts': ['observeRelayHost', 'own'],
    'packages/mcp-gateway/src/storage-generation.ts': ['checkStorageGeneration', 'paths', 'directoryIdentity',
      'readPairFile', 'validPair', 'requireVersionSet', 'recordedGeneration', 'refuse'],
    'packages/mcp-gateway/src/dispatch-files.ts': ['readDispatchRequest', 'dispatchPaths', 'dispatchStarted', 'stem'],
    'packages/mcp-gateway/src/data.ts': ['privateDirectory', 'readPrivate', 'privateFileRead', 'openPrivate', 'privateFileProblem',
      'isPrivateMode', 'octal', 'hash', 'same', 'data', 'captureData', 'check', 'fail', 'codeOf', 'describeError'],
    'packages/mcp-gateway/src/strict-json.ts': ['parseStrictJson'],
  };
  const rows = [];
  for (const [path, names] of Object.entries(selected)) {
    const bytes = fs.readFileSync(new URL(path, ROOT));
    const source = ts.createSourceFile(path, bytes.toString('utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    assert.equal(source.parseDiagnostics.length, 0, path);
    const declarations = new Map();
    for (const node of source.statements) {
      if (ts.isFunctionDeclaration(node) && node.name !== undefined) declarations.set(node.name.text, node);
      if (ts.isVariableStatement(node)) for (const declaration of node.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.initializer !== undefined) declarations.set(declaration.name.text, declaration.initializer);
      }
    }
    for (const name of names) {
      const declaration = declarations.get(name);
      assert.ok(declaration, `${path}: ${name} must remain auditable`);
      const calls = [];
      const visit = node => {
        if (ts.isCallExpression(node)) calls.push({ expression: node.expression.getText(source), arguments: node.arguments.length,
          line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1 });
        ts.forEachChild(node, visit);
      };
      visit(declaration);
      rows.push({ path, sha256: hash(bytes), name, line: source.getLineAndCharacterOfPosition(declaration.getStart(source)).line + 1, calls });
    }
  }
  return rows;
}

test('AT110(g) partial source: the real operator host delegates to the side-file check', t => {
  const rows = sourceAudit();
  save('source-callee-audit.json', rows);
  const callsOf = name => rows.find(row => row.name === name).calls;
  assert.deepEqual(callsOf('relayHostCheck').map(call => call.expression), ['observeRelayHost', 'relayDispatchNotStarted']);
  assert.deepEqual(callsOf('relayDispatchNotStarted').map(call => call.expression),
    ['observeRelayHost', 'check', 'host.records.readRelayCurrent', 'check']);
  assert.equal(callsOf('relayDispatchNotStarted')[2].arguments, 2,
    'the production host supplies intentId and detached locked facts to the one central reader');
  assert.ok(callsOf('openRetainedRequestReader').some(call => call.expression === 'openRecordLookup'),
    'the actual reader owns the LIVE/PACKED resolver');
  assert.ok(callsOf('readRetainedEvidence').some(call => call.expression === 'records.resolve'));
  assert.ok(callsOf('readRetainedEvidence').some(call => call.expression === 'readDispatchRequest'),
    'the one LIVE request verifier remains in the central classifier');
  // Bounded callee checks supplement manual source review, not general program analysis.
  const forbidden = /(?:^|\.)(?:openHistoryStore|createHistoryStore|readGenesisLine|readAll|state|head|verify|replay|validateHistory|withExclusiveWriter|writeFileSync|writeSync|unlinkSync|renameSync)$/;
  for (const row of rows) for (const call of row.calls) assert.doesNotMatch(call.expression, forbidden, `${row.path}:${call.line}`);
  t.diagnostic(JSON.stringify({ auditedFunctions: rows.length, strictLogicalReadCounterClause: 'OPEN' }));
});

function preloadSource({ historyFile, output }) {
  return String.raw`
import fs from 'node:fs';
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import { syncBuiltinESMExports, createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import * as storeModule from ${JSON.stringify(STORE)};
import * as adapterModule from ${JSON.stringify(ADAPTER)};
import { storeCounters, SEAMS_LIVE, snapshotHistoryReadsForTests } from ${JSON.stringify(SEAMS)};
const operationsURL = ${JSON.stringify(OPERATIONS)}, bindingURL = ${JSON.stringify(BINDING)};
const descriptors = [], fdPaths = new Map(), errors = [], hostFs = [], targetReads = [], nativeSignStacks = [];
const stackLimitDescriptor = Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit');
descriptors.push({ object: Error, name: 'stackTraceLimit', descriptor: stackLimitDescriptor });
Object.defineProperty(Error, 'stackTraceLimit', { ...stackLimitDescriptor, value: 100 });
const originalWrite = fs.writeFileSync;
const probe = storeModule.openHistoryStore(${JSON.stringify(historyFile)}, { witness: false });
const target = probe.path, prototype = Object.getPrototypeOf(probe);
const historyCaptureBefore = snapshotHistoryReadsForTests();
const coreResolution = createRequire(operationsURL).resolve('@ramex-labs/irontrellis/adapter');
const identity = { storeModule: ${JSON.stringify(STORE)}, adapterModule: ${JSON.stringify(ADAPTER)},
  coreResolution, canonicalHistory: target, probeClass: prototype.constructor.name,
  sameOperatorExport: adapterModule.openRelayOperator === storeModule.openRelayOperator, seamsLive: SEAMS_LIVE };
if (coreResolution !== fileURLToPath(${JSON.stringify(ADAPTER)}) || !identity.sameOperatorExport || !SEAMS_LIVE)
  throw new Error('observer setup must use the production CLI Core module graph');
const methods = ['state','head','readAll'];
const publicEntries = Object.fromEntries(methods.map(method => [method, { targetTotal: 0, withProductionHostOnStack: 0 }]));
const controls = { before: Object.fromEntries(methods.map(method => [method, 0])), after: Object.fromEntries(methods.map(method => [method, 0])) };
const asyncFs = [], asyncControls = [], handlePaths = new WeakMap(), handlePrototypes = new WeakSet();
let asyncControlPhase = null;
let controlPhase = null, signs = 0, droppedHostEvents = 0, firstCounters = null, lastCounters = null;
const snapshot = () => ({ ...storeCounters });
function stackNow() { return new Error('passive host observation').stack ?? ''; }
function isHost(stack) {
  return stack.split('\n').some(line => line.includes('at relayHostCheck (') && line.includes(operationsURL + ':'))
    && stack.split('\n').some(line => line.includes('at relayDispatchNotStarted (') && line.includes(bindingURL + ':'));
}
function observe(work) { try { work(); } catch (error) { errors.push({ name: error?.name, message: String(error?.message ?? error) }); } }
function replace(object, name, wrapper) {
  const descriptor = Object.getOwnPropertyDescriptor(object, name);
  if (descriptor === undefined || typeof descriptor.value !== 'function') throw new Error('missing observable method ' + name);
  descriptors.push({ object, name, descriptor });
  Object.defineProperty(object, name, { ...descriptor, value: wrapper(descriptor.value) });
}
for (const method of methods) replace(prototype, method, original => function(...args) {
  observe(() => {
    if (this.path !== target) return;
    const stack = stackNow(), host = isHost(stack);
    publicEntries[method].targetTotal++;
    if (controlPhase !== null) controls[controlPhase][method]++;
    if (host) { publicEntries[method].withProductionHostOnStack++; targetReads.push({ method, stack }); }
  });
  return Reflect.apply(original, this, args);
});
function pathOf(value) {
  if (typeof value === 'number') return fdPaths.get(value) ?? null;
  if (value instanceof URL) return fileURLToPath(value);
  if (typeof value === 'string') return resolve(value);
  return null;
}
for (const method of ['openSync','readFileSync','readSync','lstatSync','statSync','realpathSync','fstatSync','closeSync']) {
  replace(fs, method, original => function(...args) {
    let event;
    observe(() => {
      const stack = stackNow();
      if (!isHost(stack)) return;
      if (hostFs.length >= 256) { droppedHostEvents++; return; }
      if (firstCounters === null) firstCounters = snapshot();
      event = { index: hostFs.length, method, path: pathOf(args[0]), argumentType: typeof args[0], stack };
      hostFs.push(event);
    });
    try {
      const result = Reflect.apply(original, this, args);
      observe(() => {
        if (method === 'openSync') fdPaths.set(result, pathOf(args[0]));
        if (event !== undefined) { event.returned = true; if (method === 'readFileSync') event.bytes = result.byteLength; }
      });
      return result;
    } catch (error) {
      observe(() => { if (event !== undefined) { event.returned = false; event.errorCode = error?.code ?? null; } });
      throw error;
    } finally {
      observe(() => { if (method === 'closeSync') fdPaths.delete(args[0]); if (event !== undefined) lastCounters = snapshot(); });
    }
  });
}
replace(crypto, 'sign', original => function(...args) {
  observe(() => { signs++; nativeSignStacks.push(stackNow()); });
  return Reflect.apply(original, this, args);
});
function asyncEvent(method, path) {
  let event = null;
  observe(() => {
    const stack = stackNow();
    if (asyncFs.length >= 256) { droppedHostEvents++; return; }
    event = { index: asyncFs.length, method, path, stack,
      withProductionHostOnStack: isHost(stack), controlPhase: asyncControlPhase,
      initiationObserved: true };
    asyncFs.push(event);
  });
  return event;
}
function observePromise(promise, event, fulfilled) {
  // Supporting test instrumentation only. Preserve original Promise identity;
  // this rejection observer affects live-test handled bookkeeping.
  try { void Promise.prototype.then.call(promise, value => observe(() => {
    if (event !== null) { event.settled = true; event.returned = true;
      if (Buffer.isBuffer(value)) event.bytes = value.byteLength;
      else if (typeof value?.bytesRead === 'number') event.bytes = value.bytesRead; }
    fulfilled?.(value);
  }), error => observe(() => { if (event !== null) {
    event.settled = true; event.returned = false; event.errorCode = error?.code ?? null;
  } })); } catch (error) { errors.push({ stage: 'async-observer', message: String(error?.message ?? error) }); }
}
function observeHandle(handle, path) {
  handlePaths.set(handle, path);
  const proto = Object.getPrototypeOf(handle);
  if (handlePrototypes.has(proto)) return;
  handlePrototypes.add(proto);
  for (const method of ['read', 'readFile', 'readv']) replace(proto, method, original => function(...args) {
    const event = asyncEvent('FileHandle.' + method, handlePaths.get(this) ?? null);
    let result;
    try { result = Reflect.apply(original, this, args); }
    catch (error) { observe(() => { if (event !== null) { event.settled = true; event.returned = false; event.errorCode = error?.code ?? null; } }); throw error; }
    observePromise(result, event); return result;
  });
}
for (const object of new Set([fs.promises, fsPromises])) {
  for (const method of ['readFile', 'open']) replace(object, method, original => function(...args) {
    const path = pathOf(args[0]), event = asyncEvent('fs.promises.' + method, path);
    let result;
    try { result = Reflect.apply(original, this, args); }
    catch (error) { observe(() => { if (event !== null) { event.settled = true; event.returned = false; event.errorCode = error?.code ?? null; } }); throw error; }
    observePromise(result, event, method === 'open' ? handle => observeHandle(handle, path) : undefined);
    return result;
  });
}
syncBuiltinESMExports();
function control(phase) {
  controlPhase = phase;
  try { probe.state(); probe.head(); probe.readAll(); } finally { controlPhase = null; }
}
control('before');
// Binding controls prove default and named Promise exports and native file
// handles are observed; no assumption about syncBuiltinESMExports is credited.
const namedPromises = await import('node:fs/promises');
for (const [phase, read] of [
  ['default.readFile', () => fs.promises.readFile(target)],
  ['named.readFile', () => namedPromises.readFile(target)],
]) {
  asyncControlPhase = phase;
  const bytes = await read(); asyncControls.push({ phase, bytes: bytes.byteLength });
}
for (const [phase, open] of [
  ['default.open', () => fs.promises.open(target, 'r')],
  ['named.open', () => namedPromises.open(target, 'r')],
]) {
  asyncControlPhase = phase;
  const handle = await open();
  try {
    asyncControls.push({ phase, opened: true });
    if (phase === 'default.open') {
      asyncControlPhase = 'FileHandle.read';
      const one = await handle.read(Buffer.alloc(1), 0, 1, 0);
      asyncControls.push({ phase: asyncControlPhase, bytes: one.bytesRead });
      asyncControlPhase = 'FileHandle.readFile';
      const all = await handle.readFile();
      asyncControls.push({ phase: asyncControlPhase, bytes: all.byteLength });
      asyncControlPhase = 'FileHandle.readv';
      const vector = await handle.readv([Buffer.alloc(1)], 0);
      asyncControls.push({ phase: asyncControlPhase, bytes: vector.bytesRead });
    }
  } finally { await handle.close(); }
}
asyncControlPhase = null;
process.on('exit', () => {
  const cleanupErrors = [];
  try { control('after'); } catch (error) { cleanupErrors.push({ stage: 'positive-control', message: String(error?.message ?? error) }); }
  for (const { object, name, descriptor } of descriptors.toReversed()) {
    try { Object.defineProperty(object, name, descriptor); }
    catch (error) { cleanupErrors.push({ stage: 'restore:' + name, message: String(error?.message ?? error) }); }
  }
  try { syncBuiltinESMExports(); probe.close(); }
  catch (error) { cleanupErrors.push({ stage: 'restore-or-close', message: String(error?.message ?? error) }); }
  const restored = descriptors.every(({ object, name, descriptor }) => {
    const actual = Object.getOwnPropertyDescriptor(object, name);
    return actual?.value === descriptor.value && actual?.writable === descriptor.writable
      && actual?.enumerable === descriptor.enumerable && actual?.configurable === descriptor.configurable;
  });
  const result = { identity, publicEntries, controls, targetReads, signs, nativeSignStacks, hostFs, asyncFs, asyncControls, droppedHostEvents,
    firstObservedHostSideFileCounters: firstCounters, lastObservedHostSideFileCounters: lastCounters,
    observerErrors: errors, cleanupErrors, descriptorsRestored: restored,
    historyCaptureBefore, historyCaptureAfter: snapshotHistoryReadsForTests(),
    strictLogicalHistoryReadCounterClause: 'SUPPORTING_ONLY_USE_SEPARATE_STRICT_COUNTER_CONTROL',
    asyncTraceQualification: 'Selected native Promise/file-handle initiation and settlement; no stream/readLines/readableWebStream coverage claimed. A live rejection observer changes test-only handled bookkeeping. Logical counter remains the strict oracle.',
    boundary: 'first/last observed host side-file operation, not exact callback entry/return' };
  // Observer failures never replace the native result/error or change the CLI exit code.
  try { originalWrite(${JSON.stringify(output)}, JSON.stringify(result, null, 2) + '\n', { flag: 'wx' }); } catch { /* missing evidence fails the parent test */ }
});
`;
}

test('AT110(g) partial native: the real cancellation host has no observed public-store or physical history read', { timeout: 30_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'host-history-boundary' });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'host-boundary' });
  const label = 'host-history-boundary', operation = retainRelayOperation(f, label);
  const config = readGatewayConfig(f.configFile), ticket = config.operations.find(job => job.name === 'create_incident_ticket');
  assert.ok(ticket);
  fs.writeFileSync(f.configFile, JSON.stringify({ ...config, operations: [{ ...ticket, businessKey: `relay-fixture:${label}` }] }) + '\n', { mode: 0o600 });
  const now = Math.max(Date.now(), f.state().head.canonicalTime);
  f.local.now = () => now;
  // Real signed setup rows only; the target compensation is exclusively the production CLI below.
  const producer = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner, storageBinding: f.binding() });
  try { await producer.seedAnchored(operation, { target: `anchor:${f.manifest.chain.id}`, expiresAt: now + 60_000 }); }
  finally { await producer.close(); }
  const beforeState = f.state(), before = f.historyBytes(), paths = f.paths(operation.intentId);
  assert.equal(beforeState.relays.get(operation.intentId).status, 'ANCHORED');
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  const marker = join(f.config.storage, 'irontrellis-storage-generation.json');
  const anchor = fs.readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
  assert.equal(anchor.length, 1, 'one storage generation anchor for this fixture');
  const sidePaths = { marker, anchor: join(dirname(f.local.historyFile), anchor[0]), request: f.requestPath(operation.intentId) };
  const stem = operation.intentId.slice(operation.intentId.indexOf(':') + 1);
  const absentFamilyPaths = new Set(['attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json']
    .map(rest => resolve(f.config.storage, `${stem}.${rest}`)));
  const absentDirectoryPaths = new Set([resolve(f.config.storage, 'packed'), resolve(f.config.storage, 'barriers', stem)]);
  for (const path of [...absentFamilyPaths, ...absentDirectoryPaths]) assert.equal(fs.existsSync(path), false,
    'this supporting LIVE-only fixture has neither optional members nor packed/barrier directories');
  const sideBytes = Object.fromEntries(Object.entries(sidePaths).map(([name, path]) => [name, fs.readFileSync(path)]));
  save('history-before.jsonl', before, true);
  for (const [name, bytes] of Object.entries(sideBytes)) save(`side-${name}-before.json`, bytes, true);
  const preload = join(f.directory, 'host-boundary-preload.mjs'), observed = join(f.directory, 'host-boundary-observed.json');
  fs.writeFileSync(preload, preloadSource({ historyFile: f.local.historyFile,
    output: observed }), { flag: 'wx', mode: 0o600 });
  save('preload.mjs', fs.readFileSync(preload), true);
  const argv = ['--import', pathToFileURL(preload).href, OPS, 'relay-cancel', '--config', f.configFile, '--operation', operation.intentId,
    '--command-id', 'host-boundary:cancel', '--operator-session', operator.session, '--operator-key', operator.keyFile, '--reason', 'ops:host-boundary'];
  const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 20_000 });
  save('cli-stdout.log', child.stdout ?? '', true); save('cli-stderr.log', child.stderr ?? '', true);
  save('cli-result.json', { argv: [process.execPath, ...argv], status: child.status, signal: child.signal,
    error: child.error === undefined ? null : { code: child.error.code ?? null, message: child.error.message } });
  if (fs.existsSync(observed)) save('host-observed.json', fs.readFileSync(observed), true);
  const after = f.historyBytes(), afterState = f.state();
  save('history-after.jsonl', after, true);
  const historyProof = { before: { sha256: hash(before), bytes: before.length, head: beforeState.head },
    after: { sha256: hash(after), bytes: after.length, head: afterState.head }, sideFiles: {} };
  for (const [name, path] of Object.entries(sidePaths)) {
    const bytes = fs.readFileSync(path); save(`side-${name}-after.json`, bytes, true);
    historyProof.sideFiles[name] = { path, beforeSha256: hash(sideBytes[name]), afterSha256: hash(bytes), unchanged: bytes.equals(sideBytes[name]) };
  }
  save('history-sidefile-proof.json', historyProof);
  assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, 0, child.stdout + child.stderr);
  const answer = JSON.parse(child.stdout.trim());
  assert.equal(answer.status, 'RECORDED'); assert.equal(answer.written, true);
  const newEvents = afterState.events.slice(beforeState.events.length);
  assert.equal(newEvents.length, 1); assert.equal(newEvents[0].type, 'RELAY_COMPENSATION_RECORDED');
  assert.equal(newEvents[0].data.kind, 'CANCELLED'); assert.equal(newEvents[0].id, answer.eventId);
  assert.equal(afterState.relays.get(operation.intentId).status, 'CANCELLED');
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  for (const proof of Object.values(historyProof.sideFiles)) assert.equal(proof.unchanged, true);
  const observation = JSON.parse(fs.readFileSync(observed, 'utf8'));
  assert.equal(observation.identity.canonicalHistory, fs.realpathSync(f.local.historyFile));
  assert.equal(observation.identity.sameOperatorExport, true); assert.equal(observation.identity.seamsLive, true);
  assert.equal(observation.identity.probeClass, 'FileHistoryStore');
  assert.deepEqual(observation.observerErrors, []); assert.deepEqual(observation.cleanupErrors, []);
  for (const capture of [observation.historyCaptureBefore, observation.historyCaptureAfter]) {
    assert.equal(capture.captureEnabled, false); assert.equal(capture.counter, 0);
    for (const key of ['entries', 'spans', 'errors']) assert.deepEqual(capture[key], []);
  }
  assert.equal(observation.descriptorsRestored, true); assert.equal(observation.droppedHostEvents, 0);
  assert.ok(observation.signs > 0, 'actual native signer was called');
  for (const phase of ['before', 'after']) for (const method of ['state', 'head', 'readAll'])
    assert.equal(observation.controls[phase][method], 1, `${phase} ${method}: the public method observer was live`);
  assert.deepEqual(observation.targetReads, []);
  for (const method of ['state', 'head', 'readAll']) assert.equal(observation.publicEntries[method].withProductionHostOnStack, 0);
  assert.ok(observation.hostFs.length > 0, 'actual production host stack attribution must succeed');
  const allowed = new Set([resolve(f.config.storage), ...Object.values(sidePaths).map(path => resolve(path)),
    ...absentFamilyPaths, ...absentDirectoryPaths]);
  for (const event of observation.hostFs) {
    assert.ok(allowed.has(event.path), `unexpected host file activity: ${event.path}`);
    if (absentFamilyPaths.has(event.path)) {
      assert.equal(event.method, 'openSync', 'each optional LIVE family probe uses the bounded private-file opener');
      assert.equal(event.returned, false); assert.equal(event.errorCode, 'ENOENT');
    }
    if (absentDirectoryPaths.has(event.path)) {
      assert.equal(event.method, 'lstatSync'); assert.equal(event.returned, false); assert.equal(event.errorCode, 'ENOENT');
    }
  }
  for (const path of [...absentFamilyPaths, ...absentDirectoryPaths]) assert.equal(fs.existsSync(path), false);
  for (const path of Object.values(sidePaths)) assert.ok(observation.hostFs.some(event => event.method === 'readFileSync'
    && event.path === resolve(path) && event.returned === true && event.bytes > 0), `actual host read ${path}`);
  for (const path of absentFamilyPaths) assert.ok(observation.hostFs.some(event => event.method === 'openSync' && event.path === path
    && event.returned === false && event.errorCode === 'ENOENT'), `actual central host opened the absent family member ${path}`);
  for (const path of absentDirectoryPaths) assert.ok(observation.hostFs.some(event => event.method === 'lstatSync' && event.path === path
    && event.returned === false && event.errorCode === 'ENOENT'), `actual central host looked at the absent directory ${path}`);
  for (const phase of ['default.readFile', 'named.readFile', 'default.open', 'named.open', 'FileHandle.read', 'FileHandle.readFile', 'FileHandle.readv']) {
    const control = observation.asyncControls.find(control => control.phase === phase);
    assert.ok(control && (control.opened === true || control.bytes > 0), 'real asynchronous positive ' + phase);
    assert.ok(observation.asyncFs.some(event => event.controlPhase === phase && event.path === observation.identity.canonicalHistory
      && event.initiationObserved === true && event.settled === true && event.returned === true), 'bound asynchronous observer ' + phase);
  }
  assert.ok(observation.asyncFs.every(event => event.settled === true), 'all observed native async operations settled');
  assert.equal(observation.asyncFs.filter(event => event.withProductionHostOnStack && event.path === observation.identity.canonicalHistory).length, 0);
  assert.deepEqual(observation.lastObservedHostSideFileCounters, observation.firstObservedHostSideFileCounters,
    'only existing replay/cache diagnostics, at a partial side-file span, remain unchanged');
  assert.equal(observation.strictLogicalHistoryReadCounterClause, 'SUPPORTING_ONLY_USE_SEPARATE_STRICT_COUNTER_CONTROL');
  t.diagnostic(JSON.stringify({ status: answer.status, nativeSigns: observation.signs, observedHostFsOperations: observation.hostFs.length,
    publicStoreReadsWithProductionHostStack: 0, observedAsyncInterfaces: observation.asyncControls.length,
    strictLogicalHistoryReadCounterClause: 'SUPPORTING_ONLY_USE_SEPARATE_STRICT_COUNTER_CONTROL' }));
});
