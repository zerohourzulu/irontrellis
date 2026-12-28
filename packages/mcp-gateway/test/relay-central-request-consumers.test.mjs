// Genuine native Q-fault consumer controls, not the complete five-by-condition matrix.
// Existing offline privileged reports are synthetic; no external chain/VM qualification.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const WIN_SKIP_MODES = process.platform === "win32" && "the E05 read observer needs owner-only POSIX folders, and the unreadable case chmods a file to 000; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";
let active;
const signDescriptor = Object.getOwnPropertyDescriptor(crypto, 'sign');
Object.defineProperty(crypto, 'sign', { ...signDescriptor, value(...args) {
  if (active !== undefined) active.signs++;
  return Reflect.apply(signDescriptor.value, this, args);
} });
syncBuiltinESMExports();
after(() => { Object.defineProperty(crypto, 'sign', signDescriptor); syncBuiltinESMExports(); });
const { relayReschedule, relayCancel, relayQueue } = await import('../dist/operations.js');
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const STORE = new URL('../../core/dist/store.js', import.meta.url).href;
const ADAPTER = new URL('../../core/dist/adapter.js', import.meta.url).href;
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const OBSERVER = new URL('./support/logical-node-read-observer-v2.mjs', import.meta.url).href;
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
async function observed(work) {
  const count = { signs: 0 }; active = count;
  try { return { answer: await work(), signs: count.signs }; } finally { active = undefined; }
}
function lockedPreload(input) {
  return `
import fs from 'node:fs';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {installLogicalNodeReadObserver} from ${JSON.stringify(OBSERVER)};
const input=${JSON.stringify(input)}, originalWrite=fs.writeFileSync;
let signs=0, gates=0, applied=false;
const sign=Object.getOwnPropertyDescriptor(crypto,'sign');
Object.defineProperty(crypto,'sign',{...sign,value:function(...args){signs++;return Reflect.apply(sign.value,this,args)}});
const observer=installLogicalNodeReadObserver({historyFile:input.historyFile,sidefilePaths:input.sidefiles,absentMemberPaths:input.members});
syncBuiltinESMExports();
const store=await import(${JSON.stringify(STORE)}),adapter=await import(${JSON.stringify(ADAPTER)}),seams=await import(${JSON.stringify(SEAMS)});
assert.equal(createRequire(${JSON.stringify(OPS)}).resolve('@ramex-labs/irontrellis/adapter'),fileURLToPath(${JSON.stringify(ADAPTER)}));
assert.equal(store.openRelayOperator,adapter.openRelayOperator);assert.equal(seams.SEAMS_LIVE,true);
observer.bindCanonicalHistory(input.historyFile);
seams.bindHistoryReadPathForTests(input.historyFile,input.historyFile);seams.startHistoryReadCaptureForTests();seams.resetHistoryReadsForTests();
observer.attachHostBridge(seams.HISTORY_READS);observer.startCapture();
seams.setH2AwaitHook(name=>{
 if(name!=='execution/guardedSigner/signHash:1')return;
 gates++;assert.equal(gates,1);assert.equal(signs,0);
 if(input.variant==='missing')fs.renameSync(input.request,input.parked);
 else if(input.variant==='mismatch'){const value=JSON.parse(fs.readFileSync(input.request,'utf8'));assert.notEqual(value.operationId,input.wrongId);value.operationId=input.wrongId;fs.writeFileSync(input.request,JSON.stringify(value));}
 else fs.chmodSync(input.request,0o000);
 applied=true;
});
process.on('exit',code=>{
 const proof={scope:'actual public CLI operator with owned Q fault at existing SIGN; Node unknowns retained, no raw-Node-zero claim',code,signs,gates,applied,core:null,node:null,restoration:null,cleanupErrors:[]};
 try{proof.core=seams.snapshotHistoryReadsForTests();proof.node=observer.snapshot();}catch{proof.cleanupErrors.push('SNAPSHOT');}
 try{seams.setH2AwaitHook(undefined);observer.detachHostBridge();observer.stopCapture();seams.stopHistoryReadCaptureForTests();proof.restoration=observer.restoreNative();}catch{proof.cleanupErrors.push('RESTORE');}
 try{Object.defineProperty(crypto,'sign',sign);syncBuiltinESMExports();}catch{proof.cleanupErrors.push('SIGN_RESTORE');}
 originalWrite(input.trace,JSON.stringify(proof,null,2)+'\\n',{flag:'wx',mode:0o600});
});
`;
}
for (const variant of ['missing', 'mismatch', 'unreadable']) {
  test(`central consumer Q ${variant}: queue, known repeat, new decision and actual locked operator stay fail-closed`, { timeout: 45_000, skip: WIN_SKIP_MODES }, async t => {
    const f = await relayStorageFixture(t, { label: `consumer-Q-${variant}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'consumer-Q' });
    const out = process.env.CENTRAL_CONSUMER_EVIDENCE === undefined ? join(f.directory, 'consumer-evidence') : join(resolve(process.env.CENTRAL_CONSUMER_EVIDENCE), variant);
    fs.mkdirSync(out, { recursive: true, mode: 0o700 });
    const save = (name, value, raw = false) => fs.writeFileSync(join(out, name), raw ? value : JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const waiting = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(waiting.status, 'NOT_DISPATCHED'); assert.equal(waiting.reason, 'DELAYED');
    const known = { configFile: f.configFile, operationId: f.operationId, commandId: `consumer-Q:${variant}:known`,
      operatorSession: operator.session, operatorKey: operator.keyFile, expiresAt: Date.now() + 120_000 };
    const initial = await observed(() => relayReschedule(known)); save('initial.json', initial);
    assert.equal(initial.answer.status, 'RECORDED'); assert.equal(initial.answer.written, true); assert.equal(initial.signs, 1);
    const request = f.requestPath(), original = fs.readFileSync(request), parentParked = join(f.directory, 'Q-parent.saved'), childParked = join(f.directory, 'Q-child.saved');
    const wrongId = 'mcp:' + '0'.repeat(64); assert.notEqual(wrongId, f.operationId);
    const restore = () => {
      for (const parked of [parentParked, childParked]) if (fs.existsSync(parked)) fs.renameSync(parked, request);
      if (fs.existsSync(request)) { fs.chmodSync(request, 0o600); fs.writeFileSync(request, original); }
    };
    const fault = () => {
      if (variant === 'missing') fs.renameSync(request, parentParked);
      else if (variant === 'mismatch') { const value = JSON.parse(original); value.operationId = wrongId; fs.writeFileSync(request, JSON.stringify(value)); }
      else { fs.chmodSync(request, 0o000); assert.throws(() => fs.readFileSync(request), { code: 'EACCES' }, 'this environment must produce genuine unreadability'); }
    };
    try {
      const before = f.historyBytes(); save('before.history.jsonl', before, true); save('Q-original.json', original, true);
      fault();
      const expectedState = variant === 'unreadable' ? 'UNVERIFIED' : 'OTHER';
      const embedded = gateway.relayQueue(), metadata = await relayQueue({ configFile: f.configFile }, { operation: f.operationId });
      save('queues.json', { embedded, metadata });
      for (const queue of [embedded, metadata]) {
        assert.equal(queue.health, 'OK'); const row = queue.rows.find(row => row.intentId === f.operationId); assert.ok(row);
        assert.equal(row.storageState, expectedState); assert.equal(row.attemptPresent, null); assert.deepEqual(row.remedies, []);
      }
      const repeated = await observed(() => relayReschedule(known)); save('repeat.json', repeated);
      assert.equal(repeated.answer.status, 'ALREADY_RECORDED'); assert.equal(repeated.answer.eventId, initial.answer.eventId); assert.equal(repeated.answer.written, false);
      assert.equal(repeated.answer.relay.storageState, expectedState); assert.equal(repeated.answer.relay.attemptPresent, null); assert.equal(repeated.signs, 0);
      const fresh = await observed(() => relayReschedule({ ...known, commandId: `consumer-Q:${variant}:fresh`, expiresAt: known.expiresAt + 1000 })); save('fresh.json', fresh);
      assert.equal(fresh.answer.status, 'REFUSED'); assert.equal(fresh.answer.reason, variant === 'unreadable' ? 'STORAGE_UNAVAILABLE' : 'RELAY_STORAGE_MISMATCH'); assert.equal(fresh.answer.written, false); assert.equal(fresh.signs, 0);
      const rerun = await observed(() => gateway.run('create_incident_ticket', relayTitle)); save('pending-rerun.json', rerun);
      assert.equal(rerun.answer.status, 'OUTCOME_UNKNOWN'); assert.equal(rerun.answer.externalOutcome, 'NOT_PROVEN'); assert.equal(rerun.signs, 0);
      for (const name of ['message', 'nextStep', 'dispatchPerformed']) assert.equal(Object.hasOwn(rerun.answer, name), false);
      assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
      restore(); assert.deepEqual(fs.readFileSync(request), original);

      const marker = join(f.config.storage, 'irontrellis-storage-generation.json');
      const anchors = fs.readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
      const anchor = anchors.map(name => join(dirname(f.local.historyFile), name)).find(path => JSON.parse(fs.readFileSync(path, 'utf8')).storage === f.config.storage); assert.ok(anchor);
      const stem = f.operationId.slice(f.operationId.indexOf(':') + 1), members = ['attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json'].map(suffix => join(f.config.storage, `${stem}.${suffix}`));
      const trace = join(out, 'locked-trace.json'), preload = join(out, 'locked-preload.mjs');
      const lockedId = `consumer-Q:${variant}:locked`, input = { historyFile: f.local.historyFile, request, parked: childParked, variant, wrongId, trace, sidefiles: [marker, anchor, request], members };
      fs.writeFileSync(preload, lockedPreload(input), { flag: 'wx', mode: 0o600 });
      const argv = ['--import', pathToFileURL(preload).href, OPS, 'relay-cancel', '--config', f.configFile, '--operation', f.operationId, '--command-id', lockedId,
        '--operator-session', operator.session, '--operator-key', operator.keyFile, '--reason', 'consumer-Q'];
      const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 15_000 });
      save('locked-stdout.json', child.stdout ?? '', true); save('locked-stderr.log', child.stderr ?? '', true);
      save('locked-process.json', { argv: [process.execPath, ...argv], pid: child.pid, status: child.status, signal: child.signal, error: child.error?.code ?? null, preloadSha256: sha(fs.readFileSync(preload)) });
      assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 2, child.stdout + child.stderr);
      const answer = JSON.parse(child.stdout), proof = JSON.parse(fs.readFileSync(trace));
      assert.equal(answer.status, 'REFUSED'); assert.equal(answer.reason, 'STORAGE_UNAVAILABLE'); assert.equal(answer.written, false);
      assert.equal(proof.applied, true); assert.equal(proof.gates, 1); assert.equal(proof.signs, 1); assert.deepEqual(proof.cleanupErrors, []);
      const names = ['relayHostCheck', 'relayDispatchNotStarted'];
      const coreHosts = names.map(name => proof.core.spans.filter(span => span.name === name));
      const nodeHosts = names.map(name => proof.node.spans.filter(span => span.name === name));
      for (const spans of [...coreHosts, ...nodeHosts]) { assert.equal(spans.length, 1); assert.equal(spans[0].outcome, 'threw'); }
      assert.ok(proof.core.counter > 0); assert.equal(proof.core.pendingEntries, 0); assert.equal(proof.core.pendingSpans, 0);
      for (const [span] of coreHosts) assert.deepEqual(span.targetEntryIds, []);
      const protectedIds = new Set(nodeHosts.flatMap(([span]) => span.entryIds)), qEvents = proof.node.events.filter(event => protectedIds.has(event.id) && event.api === 'fs.openSync' && event.resolvedPath === request);
      assert.equal(qEvents.length, 1);
      if (variant !== 'mismatch') {
        assert.equal(qEvents[0].outcome, 'threw'); assert.equal(qEvents[0].nativeError.code, variant === 'missing' ? 'ENOENT' : 'EACCES');
        assert.equal(qEvents[0].attributionComplete, false); assert.equal(Object.hasOwn(qEvents[0], 'registeredAbsenceVerified'), false); assert.ok(proof.node.unknownAttributions > 0);
      }
      assert.equal(proof.restoration.descriptorsRestored, true); assert.deepEqual(proof.restoration.errors, []);
      assert.equal(proof.node.pendingEntries, 0); assert.equal(proof.node.pendingSpans, 0); assert.equal(proof.node.droppedEvents, 0);
      assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
      restore(); assert.deepEqual(fs.readFileSync(request), original);
      const healthyInput = { configFile: f.configFile, operationId: f.operationId, commandId: lockedId, operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'consumer-Q' };
      const healthy = await observed(() => relayCancel(healthyInput)); save('restored-positive.json', healthy);
      assert.equal(healthy.answer.status, 'RECORDED'); assert.equal(healthy.answer.written, true); assert.equal(healthy.signs, 1); assert.equal(healthy.answer.relay.status, 'CANCELLED');
      const after = f.historyBytes(); assert.deepEqual(after.subarray(0, before.length), before); assert.equal(f.countCalls(), 0);
      save('after.history.jsonl', after, true);
      const summary = { variant, queueState: expectedState, repeat: repeated.answer.status, fresh: fresh.answer.reason, pending: rerun.answer.status,
        initialSigns: 1, repeatSigns: 0, freshSigns: 0, lockedSigns: proof.signs, lockedRefusal: answer.reason, restoredSigns: 1,
        coreHostEntries: coreHosts.map(([span]) => span.targetEntryIds), nodeProtectedUnknowns: proof.node.unknownAttributions,
        QnativeError: qEvents[0].nativeError?.code ?? null, noRawNodeZeroClaim: true, noFailedAppend: true, providerCalls: 0 };
      save('summary.json', summary); t.diagnostic(JSON.stringify(summary));
    } finally { active = undefined; restore(); await gateway.close(); }
  });
}
