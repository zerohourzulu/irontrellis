// Native GW05/06: actual private-file/errno refusals through queue and operator.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { relayHold } from '../dist/operations.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

for (const fault of ['request-mode', 'request-emfile', 'attempt-eio']) {
  test(`GW05/06: ${fault} is unverified storage with an actionable bounded remedy`, { skip: fault === 'request-mode' && WIN_SKIP_MODES }, async t => {
    const f = await relayStorageFixture(t, { label: `gw05-${fault}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'gw05:storage' });
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const first = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(first.reason, 'DELAYED'); assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    const request = f.requestPath(f.operationId), attempt = f.paths().attempt, before = f.historyBytes();
    const open = fs.openSync, lstat = fs.lstatSync; let observed = 0;
    if (fault === 'request-mode') fs.chmodSync(request, 0o644);
    if (fault === 'request-emfile') fs.openSync = function(path, ...args) {
      if (path === request) { observed++; throw Object.assign(new Error('test request descriptor unavailable'), { code: 'EMFILE' }); }
      return Reflect.apply(open, this, [path, ...args]);
    };
    if (fault === 'attempt-eio') fs.lstatSync = function(path, ...args) {
      if (path === attempt) { observed++; throw Object.assign(new Error('test attempt metadata unavailable'), { code: 'EIO' }); }
      return Reflect.apply(lstat, this, [path, ...args]);
    };
    syncBuiltinESMExports();
    try {
      const queue = gateway.relayQueue();
      assert.equal(queue.health, 'OK', JSON.stringify(queue));
      assert.equal(queue.rows.length, 1); assert.equal(queue.rows[0].storageState, 'UNVERIFIED');
      const result = await relayHold({ configFile: f.configFile, operationId: f.operationId, commandId: `gw05:${fault}`,
        operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ops:gw05' });
      assert.equal(result.status, 'REFUSED'); assert.equal(result.reason, 'STORAGE_UNAVAILABLE');
      assert.equal(result.relay.storageState, 'UNVERIFIED');
      assert.equal(result.written, false); assert.match(result.nextStep, /^(Follow|Check|Use|Run|No storage|The history|A storage)/);
      assert.doesNotMatch(result.nextStep, /retained request could not be read|test attempt|test request/);
      assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
      if (fault !== 'request-mode') assert.ok(observed > 0, 'the targeted native fs boundary was entered');
      t.diagnostic(JSON.stringify({ fault, observed, queueStorage: queue.rows[0].storageState, result }));
    } finally {
      fs.openSync = open; fs.lstatSync = lstat; syncBuiltinESMExports();
      if (fault === 'request-mode') fs.chmodSync(request, 0o600);
    }
    const restored = await relayHold({ configFile: f.configFile, operationId: f.operationId, commandId: `gw05:${fault}`,
      operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ops:gw05' });
    assert.equal(restored.status, 'RECORDED'); assert.equal(f.state().relays.get(f.operationId).held, true);
    assert.equal(f.countCalls(), 0); await gateway.close();
  });
}
